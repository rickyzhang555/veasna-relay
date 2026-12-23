//! Ephemeral cross-network shake matching (PROTOCOL §9.9, feature `shake`).
//!
//! Clients that shake at roughly the same time submit a short-lived ephemeral X25519
//! `session_pub`, display name, emoji, endpoint hint, and optional coarse `area` token.
//! Entries live **in memory only** for [`SHAKE_TTL_MS`] (15 s), are never logged, and are never
//! written to disk. Responses never echo a peer's `area` token or IP address.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// How long shake entries stay in memory (ms).
pub const SHAKE_TTL_MS: u64 = 15_000;
/// Two shakes within ±this many milliseconds match.
pub const SHAKE_WINDOW_MS: i64 = 10_000;
/// Time bucket width (ms).
pub const SHAKE_BUCKET_MS: i64 = 5_000;
/// Maximum allowed clock skew between client `at_ms` and server time (ms).
pub const SHAKE_MAX_SKEW_MS: i64 = 5_000;
/// Maximum peers returned in one `shake_matches` response.
pub const SHAKE_MAX_PEERS: usize = 20;
/// Field length caps matching `veasna-proto`.
pub const MAX_NAME: usize = 40;
pub const MAX_EMOJI: usize = 16;
pub const MAX_AREA: usize = 8;
/// Default rate limit: at most 2 requests per 10 seconds per client key.
pub const RATE_WINDOW_MS: i64 = 10_000;
pub const RATE_MAX: u32 = 2;
const MAX_RATE_KEYS: usize = 4096;

/// Why a shake request was refused (wire error code and plain message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub &'static str, pub &'static str);

const RATE_LIMITED: Refused = Refused("rate_limited", "too many shake requests; wait a few seconds");

/// Client → relay shake request (PROTOCOL §9.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakeRequest {
    pub v: u8,
    pub at_ms: i64,
    pub session_pub: String,
    pub endpoint: String,
    pub name: String,
    pub emoji: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// One matched ephemeral peer returned to the requester.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakePeer {
    pub session_pub: String,
    pub endpoint: String,
    pub name: String,
    pub emoji: String,
    pub delta_ms: i64,
    #[serde(default)]
    pub same_area: bool,
}

/// Relay → client shake response (PROTOCOL §9.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakeMatches {
    pub at_ms: i64,
    pub ttl_ms: u64,
    pub peers: Vec<ShakePeer>,
}

/// Time bucket index for a shake timestamp.
pub fn shake_bucket(at_ms: i64) -> i64 {
    at_ms.div_euclid(SHAKE_BUCKET_MS)
}

/// True when `area` is a valid coarse location token (1..=8 ASCII alphanumeric chars).
pub fn valid_area(area: &str) -> bool {
    !area.is_empty() && area.len() <= MAX_AREA && area.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn validate(req: &ShakeRequest, server_ms: i64) -> Result<(), Refused> {
    if req.v != 1 {
        return Err(Refused("bad_request", "unsupported shake version"));
    }
    if req.at_ms <= 0 || req.at_ms.abs_diff(server_ms) > SHAKE_MAX_SKEW_MS as u64 {
        return Err(Refused("bad_request", "shake timestamp out of range"));
    }
    let pk_ok = req.session_pub.len() == 64 && req.session_pub.bytes().all(|b| b.is_ascii_hexdigit());
    if !pk_ok {
        return Err(Refused("bad_request", "invalid session_pub"));
    }
    if req.endpoint.trim().is_empty() {
        return Err(Refused("bad_request", "missing endpoint"));
    }
    if req.name.chars().count() > MAX_NAME || req.emoji.chars().count() > MAX_EMOJI {
        return Err(Refused("bad_request", "profile field too long"));
    }
    if let Some(area) = &req.area
        && !valid_area(area)
    {
        return Err(Refused("bad_request", "invalid area token"));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct Entry {
    session_pub: String,
    endpoint: String,
    name: String,
    emoji: String,
    area: Option<String>,
    at_ms: i64,
    expires_ms: i64,
}

#[derive(Debug, Clone, Copy)]
struct RateWindow {
    start_ms: i64,
    count: u32,
}

impl RateWindow {
    fn hit(&mut self, now_ms: i64) -> bool {
        if now_ms.saturating_sub(self.start_ms) >= RATE_WINDOW_MS {
            self.start_ms = now_ms;
            self.count = 0;
        }
        if self.count >= RATE_MAX {
            return false;
        }
        self.count += 1;
        true
    }
}

#[derive(Debug, Default)]
struct Inner {
    buckets: HashMap<i64, Vec<Entry>>,
    rates: HashMap<String, RateWindow>,
}

/// In-memory ephemeral shake-bucket matcher.
#[derive(Debug, Default)]
pub struct ShakeHub {
    inner: Mutex<Inner>,
}

impl ShakeHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes expired entries and empty buckets.
    pub fn prune(&self, server_ms: i64) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        prune_inner(&mut inner, server_ms);
    }

    /// Records a shake request and returns matching peers within ±[`SHAKE_WINDOW_MS`].
    pub fn shake(
        &self,
        client_key: &str,
        req: ShakeRequest,
        server_ms: i64,
    ) -> Result<ShakeMatches, Refused> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.rates.len() >= MAX_RATE_KEYS {
            inner
                .rates
                .retain(|_, w| server_ms.saturating_sub(w.start_ms) < RATE_WINDOW_MS);
        }
        let w = inner.rates.entry(client_key.to_owned()).or_insert(RateWindow {
            start_ms: server_ms,
            count: 0,
        });
        if !w.hit(server_ms) {
            return Err(RATE_LIMITED);
        }
        validate(&req, server_ms)?;
        prune_inner(&mut inner, server_ms);

        let my_pub = req.session_pub.to_ascii_lowercase();
        let my_area = req.area.as_deref().map(str::to_ascii_lowercase);
        let bucket = shake_bucket(req.at_ms);

        // Replace any prior entry with the same session_pub across adjacent buckets.
        for b in [bucket - 1, bucket, bucket + 1] {
            if let Some(list) = inner.buckets.get_mut(&b) {
                list.retain(|e| e.session_pub != my_pub);
            }
        }

        let entry = Entry {
            session_pub: my_pub.clone(),
            endpoint: req.endpoint,
            name: req.name,
            emoji: req.emoji,
            area: my_area.clone(),
            at_ms: req.at_ms,
            expires_ms: server_ms.saturating_add(SHAKE_TTL_MS as i64),
        };
        inner.buckets.entry(bucket).or_default().push(entry);

        let mut peers = Vec::new();
        for b in [bucket - 1, bucket, bucket + 1] {
            let Some(list) = inner.buckets.get(&b) else {
                continue;
            };
            for e in list {
                if e.session_pub == my_pub || e.expires_ms <= server_ms {
                    continue;
                }
                let delta_ms = e.at_ms.saturating_sub(req.at_ms);
                if delta_ms.abs() > SHAKE_WINDOW_MS {
                    continue;
                }
                let same_area = my_area.is_some() && e.area == my_area;
                peers.push(ShakePeer {
                    session_pub: e.session_pub.clone(),
                    endpoint: e.endpoint.clone(),
                    name: e.name.clone(),
                    emoji: e.emoji.clone(),
                    delta_ms,
                    same_area,
                });
            }
        }

        peers.sort_by(|a, b| {
            b.same_area
                .cmp(&a.same_area)
                .then_with(|| a.delta_ms.abs().cmp(&b.delta_ms.abs()))
        });
        peers.truncate(SHAKE_MAX_PEERS);

        Ok(ShakeMatches {
            at_ms: server_ms,
            ttl_ms: SHAKE_TTL_MS,
            peers,
        })
    }
}

fn prune_inner(inner: &mut Inner, server_ms: i64) {
    inner.buckets.retain(|_, list| {
        list.retain(|e| e.expires_ms > server_ms);
        !list.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(ch: char, at_ms: i64, name: &str, area: Option<&str>) -> ShakeRequest {
        ShakeRequest {
            v: 1,
            at_ms,
            session_pub: std::iter::repeat_n(ch, 64).collect(),
            endpoint: format!("ep-{ch}"),
            name: name.into(),
            emoji: "👋".into(),
            area: area.map(str::to_owned),
            nonce: None,
        }
    }

    #[test]
    fn matches_within_window_and_excludes_self() {
        let hub = ShakeHub::new();
        let t = 1_700_000_000_000i64;
        let r1 = hub.shake("ip1", req('a', t, "Alice", None), t).expect("r1");
        assert!(r1.peers.is_empty());

        let r2 = hub
            .shake("ip2", req('b', t + 3_000, "Bob", None), t + 3_000)
            .expect("r2");
        assert_eq!(r2.ttl_ms, SHAKE_TTL_MS);
        assert_eq!(r2.peers.len(), 1);
        assert_eq!(r2.peers[0].name, "Alice");
        assert_eq!(r2.peers[0].delta_ms, -3_000);
        assert!(!r2.peers[0].same_area);
    }

    #[test]
    fn same_area_sorts_first_and_never_leaks_area() {
        let hub = ShakeHub::new();
        let t = 1_700_000_000_000i64;
        hub.shake("ip1", req('a', t, "Far", Some("xxxxx")), t)
            .expect("far");
        hub.shake("ip2", req('b', t + 2_000, "Near", Some("w281z")), t + 2_000)
            .expect("near");

        let r = hub.shake("ip3", req('c', t, "Me", Some("w281z")), t).expect("me");
        assert_eq!(r.peers.len(), 2);
        assert_eq!(r.peers[0].name, "Near");
        assert!(r.peers[0].same_area);
        assert_eq!(r.peers[1].name, "Far");
        assert!(!r.peers[1].same_area);

        let json = serde_json::to_string(&r).expect("json");
        assert!(!json.contains("w281z"));
        assert!(!json.contains("xxxxx"));
    }

    #[test]
    fn prunes_expired_entries_after_ttl() {
        let hub = ShakeHub::new();
        let t = 1_700_000_000_000i64;
        hub.shake("ip1", req('a', t, "Alice", None), t).expect("alice");
        let after = t + SHAKE_TTL_MS as i64;
        let r = hub
            .shake("ip2", req('b', after, "Bob", None), after)
            .expect("bob");
        assert!(r.peers.is_empty());
    }

    #[test]
    fn enforces_rate_limit_per_client() {
        let hub = ShakeHub::new();
        let t = 1_700_000_000_000i64;
        assert!(hub.shake("ip1", req('a', t, "A", None), t).is_ok());
        assert!(hub.shake("ip1", req('a', t + 100, "A", None), t + 100).is_ok());
        assert_eq!(
            hub.shake("ip1", req('a', t + 200, "A", None), t + 200),
            Err(RATE_LIMITED)
        );

        let later = t + RATE_WINDOW_MS;
        assert!(hub.shake("ip1", req('a', later, "A", None), later).is_ok());
    }

    #[test]
    fn rejects_invalid_requests() {
        let hub = ShakeHub::new();
        let t = 1_700_000_000_000i64;

        let mut bad_v = req('a', t, "A", None);
        bad_v.v = 2;
        assert!(hub.shake("k1", bad_v, t).is_err());

        assert!(hub.shake("k2", req('b', t + 6_000, "B", None), t).is_err());
        assert!(hub.shake("k3", req('c', t, "C", Some("bad-area!")), t).is_err());

        let mut bad_pk = req('d', t, "D", None);
        bad_pk.session_pub = "not-hex".into();
        assert!(hub.shake("k4", bad_pk, t).is_err());
    }
}
