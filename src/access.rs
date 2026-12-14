//! Who may use the relay.
//!
//! Clients are identified by their iroh endpoint ID (an Ed25519 public key proven during the
//! relay handshake), so access works with any iroh client without extra tokens.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    str::FromStr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use anyhow::{Result, anyhow};
use iroh_base::EndpointId;
use iroh_relay::server::{Access, AccessControl, ClientRequest, ConnectionId};
use serde::{Deserialize, Serialize};

/// How the endpoint list is applied.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// Only listed endpoints may connect.
    #[default]
    Allowlist,
    /// Everyone except listed endpoints may connect.
    Denylist,
    /// Everyone may connect (the list is ignored). Always rate limited.
    Open,
}

impl fmt::Display for AccessMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AccessMode::Allowlist => "allowlist",
            AccessMode::Denylist => "denylist",
            AccessMode::Open => "open",
        })
    }
}

/// Parses one endpoint ID: 64 hex characters or iroh's 52-character base32 form.
pub fn parse_endpoint_id(raw: &str) -> Result<EndpointId> {
    let s = raw.trim();
    let normalized = if s.len() == 64 {
        s.to_ascii_lowercase()
    } else {
        s.to_string()
    };
    EndpointId::from_str(&normalized).map_err(|e| anyhow!("invalid endpoint ID {s:?}: {e}"))
}

/// Parses an endpoint list file: one ID per line, `#` starts a comment, blank lines ignored.
pub fn parse_list(text: &str) -> Result<HashSet<EndpointId>> {
    let mut out = HashSet::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let id = parse_endpoint_id(line).map_err(|e| anyhow!("line {}: {e}", n + 1))?;
        out.insert(id);
    }
    Ok(out)
}

/// The current endpoint list, swapped atomically on reload.
#[derive(Debug, Default)]
pub struct EndpointList {
    ids: RwLock<Arc<HashSet<EndpointId>>>,
}

impl EndpointList {
    pub fn new(ids: HashSet<EndpointId>) -> Self {
        Self {
            ids: RwLock::new(Arc::new(ids)),
        }
    }

    pub fn contains(&self, id: &EndpointId) -> bool {
        self.ids.read().unwrap_or_else(|p| p.into_inner()).contains(id)
    }

    pub fn len(&self) -> usize {
        self.ids.read().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn replace(&self, ids: HashSet<EndpointId>) {
        *self.ids.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(ids);
    }
}

/// Connection caps. `0` means unlimited.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConnectionCaps {
    pub max_total: usize,
    pub max_per_endpoint: usize,
}

#[derive(Debug, Default)]
struct Live {
    per_endpoint: HashMap<EndpointId, usize>,
    total: usize,
    /// The client address each connected endpoint last came from (only with a trusted front).
    ips: HashMap<EndpointId, std::net::IpAddr>,
}

/// Counters exposed on `/healthz`. No endpoint IDs are ever exposed.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct AccessStats {
    pub mode: AccessMode,
    pub list_size: usize,
    pub connections: usize,
    pub endpoints: usize,
    pub allowed_total: u64,
    pub denied_total: u64,
    pub over_capacity_total: u64,
}

/// The relay's [`AccessControl`] implementation.
#[derive(Debug)]
pub struct RelayAccess {
    mode: AccessMode,
    list: Arc<EndpointList>,
    /// The relay's own endpoints (`[endpoint]`), always admitted.
    own: Mutex<HashSet<EndpointId>>,
    /// Endpoints an admin blocked (`[endpoint.admin]`): refused whatever the mode.
    blocked: RwLock<HashSet<EndpointId>>,
    caps: ConnectionCaps,
    live: Mutex<Live>,
    allowed: AtomicU64,
    denied: AtomicU64,
    over_capacity: AtomicU64,
    /// Refusals at the connection limit per endpoint since it was last logged, and when that was:
    /// a client that keeps reconnecting is named at most once a minute (operators can find it).
    refused_log: Mutex<HashMap<EndpointId, (u64, std::time::Instant)>>,
    /// Trust `X-Forwarded-For` (set by our own front or a proxy the operator runs).
    trust_forwarded: AtomicBool,
}

impl RelayAccess {
    pub fn new(mode: AccessMode, list: Arc<EndpointList>, caps: ConnectionCaps) -> Self {
        Self {
            mode,
            list,
            own: Mutex::new(HashSet::new()),
            blocked: RwLock::new(HashSet::new()),
            caps,
            live: Mutex::new(Live::default()),
            allowed: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            over_capacity: AtomicU64::new(0),
            refused_log: Mutex::new(HashMap::new()),
            trust_forwarded: AtomicBool::new(false),
        }
    }

    /// Takes the client address from `X-Forwarded-For` (first entry). Only for a relay whose
    /// HTTP listener is reached through a front that replaces that header.
    pub fn set_trust_forwarded(&self, on: bool) {
        self.trust_forwarded.store(on, Ordering::Relaxed);
    }

    /// The address a connected endpoint came from, when known (for per-client limits).
    pub fn client_ip(&self, id: &EndpointId) -> Option<std::net::IpAddr> {
        self.live
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .ips
            .get(id)
            .copied()
    }

    /// Notes where `id` connected from (`X-Forwarded-For`, when trusted).
    pub fn note_forwarded(&self, id: EndpointId, headers: &hyper::HeaderMap) {
        if !self.trust_forwarded.load(Ordering::Relaxed) {
            return;
        }
        let ip = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok());
        if let Some(ip) = ip {
            self.live
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .ips
                .insert(id, ip.to_canonical());
        }
    }

    pub fn list(&self) -> &Arc<EndpointList> {
        &self.list
    }

    /// Always admits `id` (the relay's own endpoint).
    pub fn allow_own(&self, id: EndpointId) {
        self.own.lock().unwrap_or_else(|p| p.into_inner()).insert(id);
    }

    /// Replaces the endpoints an admin blocked.
    pub fn set_blocked(&self, ids: HashSet<EndpointId>) {
        *self.blocked.write().unwrap_or_else(|p| p.into_inner()) = ids;
    }

    /// Whether an admin blocked this endpoint.
    pub fn is_blocked(&self, id: &EndpointId) -> bool {
        self.blocked
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains(id)
    }

    /// Whether the endpoint passes the list check (ignores connection caps).
    pub fn is_listed_ok(&self, id: &EndpointId) -> bool {
        if self.own.lock().unwrap_or_else(|p| p.into_inner()).contains(id) {
            return true;
        }
        if self
            .blocked
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains(id)
        {
            return false;
        }
        match self.mode {
            AccessMode::Open => true,
            AccessMode::Allowlist => self.list.contains(id),
            AccessMode::Denylist => !self.list.contains(id),
        }
    }

    /// Decides one connection and, when admitted, counts it.
    pub fn admit(&self, id: EndpointId) -> Access {
        if !self.is_listed_ok(&id) {
            self.denied.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(endpoint = %id.fmt_short(), "denied: not permitted by access list");
            return Access::Deny {
                reason: Some("not permitted on this relay".into()),
            };
        }
        let mut live = self.live.lock().unwrap_or_else(|p| p.into_inner());
        let mine = live.per_endpoint.get(&id).copied().unwrap_or(0);
        if (self.caps.max_total != 0 && live.total >= self.caps.max_total)
            || (self.caps.max_per_endpoint != 0 && mine >= self.caps.max_per_endpoint)
        {
            let total = live.total;
            drop(live);
            self.over_capacity.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(endpoint = %id.fmt_short(), "denied: connection limit reached");
            if let Some(n) = self.note_refused(id) {
                tracing::info!(endpoint = %id, live = mine, total, refused = n, "endpoint keeps hitting the connection limit");
            }
            return Access::Deny {
                reason: Some("relay connection limit reached".into()),
            };
        }
        live.total += 1;
        *live.per_endpoint.entry(id).or_insert(0) += 1;
        drop(live);
        self.allowed.fetch_add(1, Ordering::Relaxed);
        Access::Allow
    }

    /// Counts a refusal at the connection limit; returns how many there were since the last
    /// note when this endpoint is due to be logged again (first time, then once a minute).
    fn note_refused(&self, id: EndpointId) -> Option<u64> {
        const EVERY: std::time::Duration = std::time::Duration::from_secs(60);
        let now = std::time::Instant::now();
        let mut log = self.refused_log.lock().unwrap_or_else(|p| p.into_inner());
        if log.len() > 10_000 {
            log.retain(|_, (_, at)| now.duration_since(*at) < EVERY);
        }
        let entry = log.entry(id).or_insert((0, now - EVERY));
        entry.0 += 1;
        if now.duration_since(entry.1) >= EVERY {
            let n = entry.0;
            *entry = (0, now);
            Some(n)
        } else {
            None
        }
    }

    /// Releases one admitted connection.
    pub fn release(&self, id: EndpointId) {
        let mut live = self.live.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = live.per_endpoint.get_mut(&id) {
            *n -= 1;
            if *n == 0 {
                live.per_endpoint.remove(&id);
                live.ips.remove(&id);
            }
            live.total = live.total.saturating_sub(1);
        }
    }

    pub fn stats(&self) -> AccessStats {
        let live = self.live.lock().unwrap_or_else(|p| p.into_inner());
        AccessStats {
            mode: self.mode,
            list_size: self.list.len(),
            connections: live.total,
            endpoints: live.per_endpoint.len(),
            allowed_total: self.allowed.load(Ordering::Relaxed),
            denied_total: self.denied.load(Ordering::Relaxed),
            over_capacity_total: self.over_capacity.load(Ordering::Relaxed),
        }
    }
}

impl AccessControl for RelayAccess {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let a = self.admit(request.endpoint_id());
        if matches!(a, Access::Allow) {
            self.note_forwarded(request.endpoint_id(), request.headers());
        }
        a
    }

    fn on_disconnect(&self, endpoint_id: EndpointId, _connection_id: ConnectionId) {
        self.release(endpoint_id);
    }
}

#[cfg(test)]
mod tests {
    use iroh_base::SecretKey;

    use super::*;

    fn id() -> EndpointId {
        SecretKey::generate().public()
    }

    fn hex(id: &EndpointId) -> String {
        id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn parses_hex_base32_comments_and_blanks() {
        let a = id();
        let b = id();
        let text = format!(
            "# relay users\n\n{}  # laptop\n{}\n   \n",
            hex(&a).to_uppercase(),
            b
        );
        let set = parse_list(&text).unwrap();
        assert_eq!(set.len(), 2);
        assert!(set.contains(&a) && set.contains(&b));
    }

    #[test]
    fn bad_line_reports_line_number() {
        let err = parse_list("# ok\nnot-a-key\n").unwrap_err().to_string();
        assert!(err.contains("line 2"), "{err}");
    }

    #[test]
    fn modes_apply_the_list() {
        let a = id();
        let b = id();
        let list = Arc::new(EndpointList::new([a].into()));
        let caps = ConnectionCaps::default();
        let allow = RelayAccess::new(AccessMode::Allowlist, list.clone(), caps);
        assert_eq!(allow.admit(a), Access::Allow);
        assert!(matches!(allow.admit(b), Access::Deny { .. }));
        let deny = RelayAccess::new(AccessMode::Denylist, list.clone(), caps);
        assert!(matches!(deny.admit(a), Access::Deny { .. }));
        assert_eq!(deny.admit(b), Access::Allow);
        let open = RelayAccess::new(AccessMode::Open, list, caps);
        assert_eq!(open.admit(a), Access::Allow);
        assert_eq!(open.admit(b), Access::Allow);
    }

    #[test]
    fn caps_and_release() {
        let a = id();
        let b = id();
        let acc = RelayAccess::new(
            AccessMode::Open,
            Arc::default(),
            ConnectionCaps {
                max_total: 3,
                max_per_endpoint: 2,
            },
        );
        assert_eq!(acc.admit(a), Access::Allow);
        assert_eq!(acc.admit(a), Access::Allow);
        assert!(matches!(acc.admit(a), Access::Deny { .. }), "per-endpoint cap");
        assert_eq!(acc.admit(b), Access::Allow);
        assert!(matches!(acc.admit(b), Access::Deny { .. }), "total cap");
        acc.release(a);
        assert_eq!(acc.admit(b), Access::Allow);
        let s = acc.stats();
        assert_eq!((s.connections, s.endpoints), (3, 2));
        assert_eq!(s.over_capacity_total, 2);
        // Releasing an unknown endpoint is harmless.
        acc.release(id());
        assert_eq!(acc.stats().connections, 3);
    }

    #[test]
    fn list_replace_takes_effect() {
        let a = id();
        let list = Arc::new(EndpointList::default());
        let acc = RelayAccess::new(AccessMode::Allowlist, list.clone(), ConnectionCaps::default());
        assert!(matches!(acc.admit(a), Access::Deny { .. }));
        list.replace([a].into());
        assert_eq!(acc.admit(a), Access::Allow);
    }

    #[test]
    fn client_address_only_from_a_trusted_front() {
        let acc = RelayAccess::new(
            AccessMode::Open,
            Arc::new(EndpointList::default()),
            ConnectionCaps::default(),
        );
        let a = id();
        let mut h = hyper::HeaderMap::new();
        h.insert("x-forwarded-for", "203.0.113.9, 10.0.0.1".parse().unwrap());
        assert!(matches!(acc.admit(a), Access::Allow));
        acc.note_forwarded(a, &h);
        assert_eq!(acc.client_ip(&a), None, "untrusted header ignored");
        acc.set_trust_forwarded(true);
        acc.note_forwarded(a, &h);
        assert_eq!(acc.client_ip(&a), Some("203.0.113.9".parse().unwrap()));
        acc.release(a);
        assert_eq!(acc.client_ip(&a), None, "forgotten when the endpoint leaves");
    }

    #[test]
    fn a_reconnecting_endpoint_is_named_once_a_minute() {
        let acc = RelayAccess::new(
            AccessMode::Open,
            Arc::new(EndpointList::default()),
            ConnectionCaps {
                max_total: 0,
                max_per_endpoint: 1,
            },
        );
        let a = SecretKey::generate().public();
        assert_eq!(acc.note_refused(a), Some(1), "first refusal is logged");
        assert_eq!(acc.note_refused(a), None);
        assert_eq!(acc.note_refused(a), None);
    }
}
