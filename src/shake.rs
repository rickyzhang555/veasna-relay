//! Ephemeral cross-network shake matching (PROTOCOL §9.9 draft, feature `shake`).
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
/// Number of neighbouring buckets checked on each side of `bucket`.
/// With 5 s buckets and a ±10 s match window, checking ±2 covers the full range.
const BUCKET_SPAN: i64 = 2;
/// Maximum peers returned in one `shake_matches` response.
pub const SHAKE_MAX_PEERS: usize = 20;
/// Field length caps matching `veasna-proto`.
pub const MAX_NAME: usize = 40;
pub const MAX_EMOJI: usize = 16;
/// Coarse location token cap (5-char geohash ≈ 5 km × 5 km).
pub const MAX_AREA: usize = 5;
/// Maximum length of an `endpoint` hint string.
pub const MAX_ENDPOINT_LEN: usize = 512;
/// Hard cap on total live entries kept in memory.
pub const MAX_ENTRIES: usize = 4096;
/// Hard cap on live entries per client IP key.
pub const MAX_ENTRIES_PER_IP: usize = 16;
/// Rate limit window (ms).
pub const RATE_WINDOW_MS: i64 = 10_000;
/// Per-connection limit: at most 2 requests per 10 seconds.
pub const CONN_RATE_MAX: u32 = 2;
/// Looser per-IP limit so friends on the same Wi-Fi/NAT can shake together.
pub const IP_RATE_MAX: u32 = 20;
/// Hard cap on tracked rate-limit keys.
const MAX_RATE_KEYS: usize = 4096;

/// Why a shake request was refused (wire error code and plain message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub &'static str, pub &'static str);

const RATE_LIMITED: Refused = Refused("rate_limited", "too many shake requests; wait a few seconds");
const BUSY: Refused = Refused("busy", "too many active shakes right now; try again shortly");

/// Client → relay shake request (PROTOCOL §9.9 draft).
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

/// Relay → client shake response (PROTOCOL §9.9 draft).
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

/// True when `area` is a valid coarse location token (1..=5 ASCII alphanumeric chars).
pub fn valid_area(area: &str) -> bool {
    !area.is_empty() && area.len() <= MAX_AREA && area.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Strips control characters and Unicode bidi formatting/override characters.
pub fn clean_display(text: &str, max_chars: usize) -> String {
    text.trim()
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                )
        })
        .take(max_chars)
        .collect()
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
    let ep_len = req.endpoint.trim().len();
    if ep_len == 0 || ep_len > MAX_ENDPOINT_LEN {
        return Err(Refused("bad_request", "invalid endpoint"));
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
    ip_key: String,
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
    fn hit(&mut self, now_ms: i64, max: u32) -> bool {
        if now_ms.saturating_sub(self.start_ms) >= RATE_WINDOW_MS {
            self.start_ms = now_ms;
            self.count = 0;
        }
        if self.count >= max {
            return false;
        }
        self.count += 1;
        true
    }
}

#[derive(Debug, Default)]
struct Inner {
    buckets: HashMap<i64, Vec<Entry>>,
    conn_rates: HashMap<String, RateWindow>,
    ip_rates: HashMap<String, RateWindow>,
}

/// Returns true if `(same_area, abs_delta)` ranks strictly better than the other.
fn better(a_same: bool, a_abs: u64, b_same: bool, b_abs: u64) -> bool {
    (a_same, std::cmp::Reverse(a_abs)) > (b_same, std::cmp::Reverse(b_abs))
}

fn check_rate(
    map: &mut HashMap<String, RateWindow>,
    key: &str,
    server_ms: i64,
    max: u32,
) -> Result<(), Refused> {
    if !map.contains_key(key) && map.len() >= MAX_RATE_KEYS {
        map.retain(|_, w| server_ms.saturating_sub(w.start_ms) < RATE_WINDOW_MS);
        if map.len() >= MAX_RATE_KEYS {
            return Err(RATE_LIMITED);
        }
    }
    let w = map.entry(key.to_owned()).or_insert(RateWindow {
        start_ms: server_ms,
        count: 0,
    });
    if !w.hit(server_ms, max) {
        return Err(RATE_LIMITED);
    }
    Ok(())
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

    /// Convenience wrapper when callers identify a client by a single key (used as both
    /// connection and IP key).
    pub fn shake(
        &self,
        client_key: &str,
        req: ShakeRequest,
        server_ms: i64,
    ) -> Result<ShakeMatches, Refused> {
        self.shake_scoped(client_key, client_key, req, server_ms)
    }

    /// Records a shake request with separate per-connection and per-IP rate keys, and returns
    /// matching peers within ±[`SHAKE_WINDOW_MS`].
    pub fn shake_scoped(
        &self,
        conn_key: &str,
        ip_key: &str,
        req: ShakeRequest,
        server_ms: i64,
    ) -> Result<ShakeMatches, Refused> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        check_rate(&mut inner.conn_rates, conn_key, server_ms, CONN_RATE_MAX)?;
        check_rate(&mut inner.ip_rates, ip_key, server_ms, IP_RATE_MAX)?;
        validate(&req, server_ms)?;
        prune_inner(&mut inner, server_ms);

        let my_pub = req.session_pub.to_ascii_lowercase();
        let my_area = req.area.as_deref().map(str::to_ascii_lowercase);
        let bucket = shake_bucket(req.at_ms);

        // Replace any prior entry with the same session_pub across the full ±BUCKET_SPAN range.
        for b in (bucket - BUCKET_SPAN)..=(bucket + BUCKET_SPAN) {
            if let Some(list) = inner.buckets.get_mut(&b) {
                list.retain(|e| e.session_pub != my_pub);
            }
        }

        // Enforce total and per-IP live entry caps before inserting.
        let mut total = 0usize;
        let mut per_ip = 0usize;
        for list in inner.buckets.values() {
            total += list.len();
            per_ip += list.iter().filter(|e| e.ip_key == ip_key).count();
        }
        if total >= MAX_ENTRIES || per_ip >= MAX_ENTRIES_PER_IP {
            return Err(BUSY);
        }

        let entry = Entry {
            session_pub: my_pub.clone(),
            ip_key: ip_key.to_owned(),
            endpoint: req.endpoint.trim().to_owned(),
            name: clean_display(&req.name, MAX_NAME),
            emoji: clean_display(&req.emoji, MAX_EMOJI),
            area: my_area.clone(),
            at_ms: req.at_ms,
            expires_ms: server_ms.saturating_add(SHAKE_TTL_MS as i64),
        };
        inner.buckets.entry(bucket).or_default().push(entry);

        // Keep only the top SHAKE_MAX_PEERS matches while scanning so memory stays bounded.
        let mut best: Vec<ShakePeer> = Vec::with_capacity(SHAKE_MAX_PEERS);
        for b in (bucket - BUCKET_SPAN)..=(bucket + BUCKET_SPAN) {
            let Some(list) = inner.buckets.get(&b) else {
                continue;
            };
            for e in list {
                if e.session_pub == my_pub || e.expires_ms <= server_ms {
                    continue;
                }
                let delta_ms = e.at_ms.saturating_sub(req.at_ms);
                let abs_delta = delta_ms.unsigned_abs();
                if abs_delta > SHAKE_WINDOW_MS as u64 {
                    continue;
                }
                let same_area = my_area.is_some() && e.area == my_area;
                if best.len() == SHAKE_MAX_PEERS {
                    let last = &best[SHAKE_MAX_PEERS - 1];
                    if !better(same_area, abs_delta, last.same_area, last.delta_ms.unsigned_abs()) {
                        continue;
                    }
                    best.pop();
                }
                let pos = best
                    .iter()
                    .position(|p| better(same_area, abs_delta, p.same_area, p.delta_ms.unsigned_abs()))
                    .unwrap_or(best.len());
                best.insert(
                    pos,
                    ShakePeer {
                        session_pub: e.session_pub.clone(),
                        endpoint: e.endpoint.clone(),
                        name: e.name.clone(),
                        emoji: e.emoji.clone(),
                        delta_ms,
                        same_area,
                    },
                );
            }
        }

        Ok(ShakeMatches {
            at_ms: server_ms,
            ttl_ms: SHAKE_TTL_MS,
            peers: best,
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
    fn matches_full_ten_second_window_and_dedups_across_buckets() {
        let hub = ShakeHub::new();
        let t = 1_700_000_000_000i64;
        // 10 s apart spans 2 buckets of 5 s.
        hub.shake("ip1", req('a', t, "Alice", None), t).expect("alice");
        let r_edge = hub
            .shake("ip2", req('b', t + 10_000, "Bob", None), t + 10_000)
            .expect("bob");
        assert_eq!(r_edge.peers.len(), 1);
        assert_eq!(r_edge.peers[0].name, "Alice");
        assert_eq!(r_edge.peers[0].delta_ms, -10_000);

        // Alice shakes again 10 s later: her previous entry across ±2 buckets must be replaced.
        let _ = hub
            .shake("ip1", req('a', t + 10_000, "Alice2", None), t + 10_000)
            .expect("alice2");
        let r_c = hub
            .shake("ip3", req('c', t + 10_000, "Cara", None), t + 10_000)
            .expect("cara");
        let alices: Vec<_> = r_c
            .peers
            .iter()
            .filter(|p| p.session_pub == "a".repeat(64))
            .collect();
        assert_eq!(alices.len(), 1);
        assert_eq!(alices[0].name, "Alice2");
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
    fn cleans_control_and_bidi_chars_in_display_fields() {
        assert_eq!(clean_display("  A\u{202E}B\u{0007}C  ", MAX_NAME), "ABC");
        let hub = ShakeHub::new();
        let t = 1_700_000_000_000i64;
        hub.shake("ip1", req('a', t, "Al\u{202E}ice\x07", None), t)
            .expect("a");
        let r = hub.shake("ip2", req('b', t, "Bob", None), t).expect("b");
        assert_eq!(r.peers[0].name, "Alice");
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
    fn enforces_conn_and_shared_ip_rate_limits() {
        let hub = ShakeHub::new();
        let t = 1_700_000_000_000i64;
        // Same connection hits limit at 3rd request.
        assert!(hub.shake_scoped("c1", "wifi", req('a', t, "A", None), t).is_ok());
        assert!(
            hub.shake_scoped("c1", "wifi", req('a', t + 100, "A", None), t + 100)
                .is_ok()
        );
        assert_eq!(
            hub.shake_scoped("c1", "wifi", req('a', t + 200, "A", None), t + 200),
            Err(RATE_LIMITED)
        );

        // Friends on the same Wi-Fi (different connection keys) can still shake together.
        assert!(
            hub.shake_scoped("c2", "wifi", req('b', t + 300, "B", None), t + 300)
                .is_ok()
        );
        assert!(
            hub.shake_scoped("c3", "wifi", req('c', t + 400, "C", None), t + 400)
                .is_ok()
        );

        let later = t + RATE_WINDOW_MS;
        assert!(
            hub.shake_scoped("c1", "wifi", req('a', later, "A", None), later)
                .is_ok()
        );
    }

    #[test]
    fn caps_endpoint_len_and_total_peers_and_rejects_bad_area() {
        let hub = ShakeHub::new();
        let t = 1_700_000_000_000i64;

        let mut huge_ep = req('a', t, "A", None);
        huge_ep.endpoint = "x".repeat(MAX_ENDPOINT_LEN + 1);
        assert!(hub.shake("k1", huge_ep, t).is_err());

        // Area capped at 5 chars.
        assert!(hub.shake("k2", req('b', t, "B", Some("w281z1")), t).is_err());
        assert!(hub.shake("k3", req('c', t, "C", Some("bad-area!")), t).is_err());

        // Fill more than SHAKE_MAX_PEERS from distinct IPs; response is capped at 20.
        for i in 0..25usize {
            let mut r = req('0', t + (i as i64) * 100, &format!("U{i}"), None);
            r.session_pub = format!("{i:064x}");
            hub.shake_scoped(&format!("c{i}"), &format!("ip{i}"), r, t + (i as i64) * 100)
                .expect("insert");
        }
        let me = hub
            .shake_scoped("me", "ipme", req('f', t, "Me", None), t)
            .expect("me");
        assert_eq!(me.peers.len(), SHAKE_MAX_PEERS);
    }

    #[test]
    fn rejects_invalid_version_skew_and_pubkey() {
        let hub = ShakeHub::new();
        let t = 1_700_000_000_000i64;

        let mut bad_v = req('a', t, "A", None);
        bad_v.v = 2;
        assert!(hub.shake("k1", bad_v, t).is_err());
        assert!(hub.shake("k2", req('b', t + 6_000, "B", None), t).is_err());

        let mut bad_pk = req('d', t, "D", None);
        bad_pk.session_pub = "not-hex".into();
        assert!(hub.shake("k4", bad_pk, t).is_err());
    }
}
