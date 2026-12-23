//! Ephemeral cross-network shake matching (PROTOCOL §9.9, feature `shake`).
//!
//! Clients submit a shake request over a connection made with a **temporary iroh endpoint key**
//! (never the device's normal endpoint). The relay verifies an Ed25519 ownership signature binding
//! the relay session `challenge`, ephemeral `session_pub`, `at_ms`, and exact 5-character lowercase
//! geohash `area`. Entries live **in memory only** for [`SHAKE_TTL_MS`] (15 s), are never logged,
//! and are never written to disk.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

/// How long shake entries stay in memory (ms).
pub const SHAKE_TTL_MS: u64 = 15_000;
/// Two shakes within ±this many milliseconds match.
pub const SHAKE_WINDOW_MS: i64 = 10_000;
/// Minimum allowed `shake_wait` duration (ms).
pub const SHAKE_WAIT_MIN_MS: u64 = 100;
/// Maximum allowed clock skew between client `at_ms` and server time (ms).
pub const SHAKE_MAX_SKEW_MS: i64 = 5_000;
/// Maximum peers returned in one `shake_matches` response.
pub const SHAKE_MAX_PEERS: usize = 20;
/// Display field character limits.
pub const MAX_NAME: usize = 40;
pub const MAX_EMOJI: usize = 16;
/// Required exact length of the lowercase geohash `area` token (~5 km × 5 km).
pub const AREA_LEN: usize = 5;
/// Hard cap on total live entries kept in memory.
pub const MAX_ENTRIES: usize = 4096;
/// Hard cap on live entries per 5-char geohash area.
pub const MAX_ENTRIES_PER_AREA: usize = 256;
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

const GEOHASH_ALPHABET: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";
const OWNERSHIP_DOMAIN: &[u8] = b"veasna-shake-v1\0";

/// Why a shake request was refused (wire error code and plain message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub &'static str, pub &'static str);

const RATE_LIMITED: Refused = Refused("rate_limited", "too many shake requests; wait a few seconds");
const CONFLICT: Refused = Refused("conflict", "session key already in use by another endpoint");

/// Client → relay shake request (PROTOCOL §9.9).
///
/// The temporary endpoint identity comes from the iroh TLS handshake, so there is no `endpoint`
/// field here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakeRequest {
    pub v: u8,
    pub at_ms: i64,
    pub session_pub: String,
    pub name: String,
    pub emoji: String,
    pub area: String,
    pub sig: String,
}

/// One matched same-area peer returned to the requester (PROTOCOL §9.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakePeer {
    pub session_pub: String,
    pub endpoint: String,
    pub name: String,
    pub emoji: String,
    pub delta_ms: i64,
}

/// Relay → client shake response (PROTOCOL §9.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakeMatches {
    pub at_ms: i64,
    pub ttl_ms: u64,
    pub peers: Vec<ShakePeer>,
}

/// True when `area` is **exactly** 5 lowercase geohash characters.
pub fn valid_area(area: &str) -> bool {
    area.len() == AREA_LEN && area.bytes().all(|b| GEOHASH_ALPHABET.contains(&b))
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

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

/// Canonical bytes signed by the temporary iroh endpoint key (PROTOCOL §9.9).
pub fn ownership_message(
    challenge: &[u8; 32],
    session_pub: &[u8; 32],
    at_ms: i64,
    area: &str,
) -> Option<Vec<u8>> {
    if !valid_area(area) {
        return None;
    }
    let mut out = Vec::with_capacity(OWNERSHIP_DOMAIN.len() + 32 + 32 + 8 + 1 + area.len());
    out.extend_from_slice(OWNERSHIP_DOMAIN);
    out.extend_from_slice(challenge);
    out.extend_from_slice(session_pub);
    out.extend_from_slice(&at_ms.to_be_bytes());
    out.push(area.len() as u8);
    out.extend_from_slice(area.as_bytes());
    Some(out)
}

fn verify_req(
    endpoint_hex: &str,
    challenge: &[u8; 32],
    req: &ShakeRequest,
    server_ms: i64,
) -> Result<([u8; 32], String), Refused> {
    if req.v != 1 {
        return Err(Refused("bad_request", "unsupported shake version"));
    }
    if req.at_ms <= 0 || req.at_ms.abs_diff(server_ms) > SHAKE_MAX_SKEW_MS as u64 {
        return Err(Refused("bad_request", "shake timestamp out of range"));
    }
    if !valid_area(&req.area) {
        return Err(Refused("bad_request", "area must be 5 lowercase geohash chars"));
    }
    if req.name.chars().count() > MAX_NAME || req.emoji.chars().count() > MAX_EMOJI {
        return Err(Refused("bad_request", "profile field too long"));
    }
    let session_pub =
        decode_hex::<32>(&req.session_pub).ok_or(Refused("bad_request", "invalid session_pub"))?;
    let sig_bytes = decode_hex::<64>(&req.sig).ok_or(Refused("bad_request", "invalid sig"))?;
    let ep_bytes = decode_hex::<32>(endpoint_hex).ok_or(Refused("bad_request", "invalid endpoint"))?;
    let vk = VerifyingKey::from_bytes(&ep_bytes).map_err(|_| Refused("bad_request", "invalid endpoint"))?;
    let msg = ownership_message(challenge, &session_pub, req.at_ms, &req.area)
        .ok_or(Refused("bad_request", "invalid area"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(&msg, &sig)
        .map_err(|_| Refused("bad_sig", "ownership signature failed"))?;
    Ok((session_pub, endpoint_hex.to_ascii_lowercase()))
}

#[derive(Debug, Clone)]
struct Entry {
    session_pub: String,
    endpoint: String,
    ip_key: String,
    name: String,
    emoji: String,
    area: String,
    at_ms: i64,
    expires_ms: i64,
    /// Peer `session_pub`s already delivered to this entry (freed on expiry/eviction/replace).
    delivered: HashSet<String>,
    /// True once `shake_wait` has been called for this shake (at most one wait per shake).
    waited: bool,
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
    /// One live entry per temporary endpoint (lowercase 64-char hex).
    entries: HashMap<String, Entry>,
    /// Reverse index enforcing unique `session_pub` across endpoints.
    pub_to_ep: HashMap<String, String>,
    /// Entries indexed by exact 5-char geohash `area` so scans and wakeups stay local to an area.
    area_entries: HashMap<String, HashSet<String>>,
    /// Per-area wakeup channels for `shake_wait` (removed when the last waiter drops).
    area_notifies: HashMap<String, Arc<Notify>>,
    /// Active `shake_wait` connection keys (at most one wait per connection).
    waiting_conns: HashSet<String>,
    ip_rates: HashMap<String, RateWindow>,
    conn_rates: HashMap<String, RateWindow>,
}

/// Checks a rate limit map, evicting expired keys (and oldest if still full) so one IP cannot
/// lock out newcomers.
fn check_rate(
    map: &mut HashMap<String, RateWindow>,
    key: &str,
    server_ms: i64,
    max: u32,
) -> Result<(), Refused> {
    if !map.contains_key(key) && map.len() >= MAX_RATE_KEYS {
        map.retain(|_, w| server_ms.saturating_sub(w.start_ms) < RATE_WINDOW_MS);
        if map.len() >= MAX_RATE_KEYS
            && let Some(oldest_k) = map.iter().min_by_key(|(_, w)| w.start_ms).map(|(k, _)| k.clone())
        {
            map.remove(&oldest_k);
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

/// Removes one entry and keeps `pub_to_ep` and `area_entries` in sync.
fn remove_entry(inner: &mut Inner, ep_key: &str) -> Option<Entry> {
    let removed = inner.entries.remove(ep_key)?;
    inner.pub_to_ep.remove(&removed.session_pub);
    if let Some(set) = inner.area_entries.get_mut(&removed.area) {
        set.remove(ep_key);
        if set.is_empty() {
            inner.area_entries.remove(&removed.area);
        }
    }
    Some(removed)
}

/// Groups IPv6 addresses by `/64` so one user with many addresses shares one IP rate bucket.
pub fn ip_rate_key(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.to_string()
            } else {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        }
    }
}

/// Removes expired entries and keeps `pub_to_ep`, `area_entries`, and `area_notifies` in sync.
fn prune_inner(inner: &mut Inner, server_ms: i64) {
    let expired: Vec<String> = inner
        .entries
        .iter()
        .filter(|(_, e)| e.expires_ms <= server_ms)
        .map(|(ep, _)| ep.clone())
        .collect();
    for ep in expired {
        remove_entry(inner, &ep);
    }
    inner.area_notifies.retain(|_, n| Arc::strong_count(n) > 1);
}

/// Evicts the oldest entry from the IP holding the most live entries in `area`.
fn evict_heaviest_ip_in_area(inner: &mut Inner, area: &str) {
    let Some(area_eps) = inner.area_entries.get(area) else {
        return;
    };
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for ep in area_eps {
        if let Some(e) = inner.entries.get(ep) {
            *counts.entry(e.ip_key.as_str()).or_default() += 1;
        }
    }
    let Some(heaviest_ip) = counts
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(ip, _)| ip.to_owned())
    else {
        return;
    };
    if let Some(ep) = area_eps
        .iter()
        .filter_map(|ep| inner.entries.get(ep).map(|e| (ep, e.at_ms, e.ip_key.as_str())))
        .filter(|(_, _, ip)| *ip == heaviest_ip)
        .min_by_key(|(_, at_ms, _)| *at_ms)
        .map(|(ep, _, _)| ep.clone())
    {
        remove_entry(inner, &ep);
    }
}

/// Evicts the oldest entry from the IP holding the most live entries so a single address cannot
/// fill the hub and block everyone else.
fn evict_heaviest_ip(inner: &mut Inner) {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for e in inner.entries.values() {
        *counts.entry(e.ip_key.as_str()).or_default() += 1;
    }
    let Some(heaviest_ip) = counts
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(ip, _)| ip.to_owned())
    else {
        return;
    };
    if let Some(ep) = inner
        .entries
        .iter()
        .filter(|(_, e)| e.ip_key == heaviest_ip)
        .min_by_key(|(_, e)| e.at_ms)
        .map(|(k, _)| k.clone())
    {
        remove_entry(inner, &ep);
    }
}

/// Releases `waiting_conns` and prunes unused `area_notifies` even when a `shake_wait` future is
/// dropped early (e.g. client disconnect).
struct WaitGuard<'a> {
    hub: &'a ShakeHub,
    conn_key: String,
    area: String,
    notify: Arc<Notify>,
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        let mut inner = self.hub.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.waiting_conns.remove(&self.conn_key);
        if Arc::strong_count(&self.notify) == 2 {
            inner.area_notifies.remove(&self.area);
        }
    }
}

/// In-memory ephemeral shake matcher implementing PROTOCOL §9.9.
#[derive(Debug, Default)]
pub struct ShakeHub {
    inner: Mutex<Inner>,
}

impl ShakeHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes expired entries.
    pub fn prune(&self, server_ms: i64) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        prune_inner(&mut inner, server_ms);
    }

    /// Current live entry count (for tests / metrics).
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).entries.len()
    }

    /// True when no live entries are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Validates, rate-limits, records a shake entry for `endpoint_hex` (from TLS), and returns
    /// up to [`SHAKE_MAX_PEERS`] exact same-area peers within ±[`SHAKE_WINDOW_MS`].
    pub fn shake(
        &self,
        endpoint_hex: &str,
        challenge: &[u8; 32],
        conn_key: &str,
        ip_key: &str,
        req: ShakeRequest,
        server_ms: i64,
    ) -> Result<ShakeMatches, Refused> {
        // 1. Check rate limits under the lock (IP first so flooding never fills `conn_rates`).
        {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            check_rate(&mut inner.ip_rates, ip_key, server_ms, IP_RATE_MAX)?;
            check_rate(&mut inner.conn_rates, conn_key, server_ms, CONN_RATE_MAX)?;
        }

        // 2. Verify Ed25519 ownership signature outside the lock so other shakes never wait.
        let (_, ep_key) = verify_req(endpoint_hex, challenge, &req, server_ms)?;
        let my_pub = req.session_pub.to_ascii_lowercase();

        // 3. Re-lock to prune, enforce uniqueness/caps, insert, and collect immediate matches.
        let (matches, area_notify) = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            prune_inner(&mut inner, server_ms);

            // Refuse session_pub hijacking: another live endpoint already holds this session_pub.
            if let Some(holder) = inner.pub_to_ep.get(&my_pub)
                && holder != &ep_key
            {
                return Err(CONFLICT);
            }

            // Enforce per-IP cap by evicting this IP's oldest entry only when adding a new endpoint.
            let replacing = inner.entries.contains_key(&ep_key);
            if !replacing {
                let per_ip = inner.entries.values().filter(|e| e.ip_key == ip_key).count();
                if per_ip >= MAX_ENTRIES_PER_IP
                    && let Some(old_ep) = inner
                        .entries
                        .iter()
                        .filter(|(_, e)| e.ip_key == ip_key)
                        .min_by_key(|(_, e)| e.at_ms)
                        .map(|(k, _)| k.clone())
                {
                    remove_entry(&mut inner, &old_ep);
                }
                while inner
                    .area_entries
                    .get(&req.area)
                    .is_some_and(|s| s.len() >= MAX_ENTRIES_PER_AREA)
                {
                    evict_heaviest_ip_in_area(&mut inner, &req.area);
                }
                while inner.entries.len() >= MAX_ENTRIES {
                    evict_heaviest_ip(&mut inner);
                }
            } else {
                remove_entry(&mut inner, &ep_key);
            }

            let entry = Entry {
                session_pub: my_pub.clone(),
                endpoint: ep_key.clone(),
                ip_key: ip_key.to_owned(),
                name: clean_display(&req.name, MAX_NAME),
                emoji: clean_display(&req.emoji, MAX_EMOJI),
                area: req.area.clone(),
                at_ms: req.at_ms,
                expires_ms: server_ms.saturating_add(SHAKE_TTL_MS as i64),
                delivered: HashSet::new(),
                waited: false,
            };
            inner.pub_to_ep.insert(my_pub.clone(), ep_key.clone());
            inner
                .area_entries
                .entry(req.area.clone())
                .or_default()
                .insert(ep_key.clone());
            inner.entries.insert(ep_key.clone(), entry);

            let matches = collect_matches(&mut inner, &ep_key, server_ms);
            let notify = inner.area_notifies.get(&req.area).cloned();
            (matches, notify)
        };
        // Wake only waiters parked in this exact area.
        if let Some(notify) = area_notify {
            notify.notify_waiters();
        }
        Ok(matches)
    }

    /// Waits up to `wait_ms` (clamped to [`SHAKE_WAIT_MIN_MS`]..=[`SHAKE_WINDOW_MS`]) for a new
    /// match for `endpoint_hex` on `conn_key`. At most one wait is allowed per accepted `shake`,
    /// at most one active wait runs per connection, each match is delivered at most once per side,
    /// and the wait ends immediately if the entry expires or disappears.
    pub async fn shake_wait<F>(
        &self,
        endpoint_hex: &str,
        conn_key: &str,
        wait_ms: u64,
        now_ms: F,
    ) -> Result<ShakeMatches, Refused>
    where
        F: Fn() -> i64,
    {
        let ep_key = endpoint_hex.to_ascii_lowercase();
        let wait = Duration::from_millis(wait_ms.clamp(SHAKE_WAIT_MIN_MS, SHAKE_WINDOW_MS as u64));
        let deadline = tokio::time::Instant::now() + wait;
        let (area, notify) = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let now = now_ms();
            prune_inner(&mut inner, now);
            let area = {
                let Some(entry) = inner.entries.get_mut(&ep_key) else {
                    return Err(Refused("no_shake", "no active shake entry"));
                };
                if entry.waited {
                    return Err(Refused("already_waited", "one shake_wait per shake"));
                }
                entry.area.clone()
            };
            if !inner.waiting_conns.insert(conn_key.to_owned()) {
                return Err(Refused("already_waiting", "one shake_wait per connection"));
            }
            if let Some(entry) = inner.entries.get_mut(&ep_key) {
                entry.waited = true;
            }
            let notify = inner
                .area_notifies
                .entry(area.clone())
                .or_insert_with(|| Arc::new(Notify::new()))
                .clone();
            (area, notify)
        };
        let _guard = WaitGuard {
            hub: self,
            conn_key: conn_key.to_owned(),
            area,
            notify,
        };
        let result = loop {
            let notified = _guard.notify.notified();
            tokio::pin!(notified);
            let now = now_ms();
            let (found, has_entry) = {
                let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                // Register this waiter before releasing the lock so no wakeup can be missed.
                notified.as_mut().enable();
                prune_inner(&mut inner, now);
                if !inner.entries.contains_key(&ep_key) {
                    (
                        ShakeMatches {
                            at_ms: now,
                            ttl_ms: SHAKE_TTL_MS,
                            peers: Vec::new(),
                        },
                        false,
                    )
                } else {
                    (collect_matches(&mut inner, &ep_key, now), true)
                }
            };
            if !has_entry || !found.peers.is_empty() {
                break found;
            }
            let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remain.is_zero() {
                break ShakeMatches {
                    at_ms: now,
                    ttl_ms: SHAKE_TTL_MS,
                    peers: Vec::new(),
                };
            }
            let _ = tokio::time::timeout(remain, notified).await;
        };
        Ok(result)
    }
}

fn collect_matches(inner: &mut Inner, ep_key: &str, server_ms: i64) -> ShakeMatches {
    let Some(me) = inner.entries.get(ep_key) else {
        return ShakeMatches {
            at_ms: server_ms,
            ttl_ms: SHAKE_TTL_MS,
            peers: Vec::new(),
        };
    };
    let my_pub = me.session_pub.clone();
    let my_area = me.area.clone();
    let my_at_ms = me.at_ms;
    let mut best: Vec<ShakePeer> = Vec::with_capacity(SHAKE_MAX_PEERS);
    if let Some(area_eps) = inner.area_entries.get(&my_area) {
        for peer_ep in area_eps {
            if peer_ep == ep_key {
                continue;
            }
            let Some(e) = inner.entries.get(peer_ep) else {
                continue;
            };
            if e.session_pub == my_pub || e.expires_ms <= server_ms {
                continue;
            }
            if me.delivered.contains(&e.session_pub) {
                continue;
            }
            let delta_ms = e.at_ms.saturating_sub(my_at_ms);
            let abs_delta = delta_ms.unsigned_abs();
            if abs_delta > SHAKE_WINDOW_MS as u64 {
                continue;
            }
            if best.len() == SHAKE_MAX_PEERS {
                if abs_delta >= best[SHAKE_MAX_PEERS - 1].delta_ms.unsigned_abs() {
                    continue;
                }
                best.pop();
            }
            let pos = best
                .iter()
                .position(|p| abs_delta < p.delta_ms.unsigned_abs())
                .unwrap_or(best.len());
            best.insert(
                pos,
                ShakePeer {
                    session_pub: e.session_pub.clone(),
                    endpoint: e.endpoint.clone(),
                    name: e.name.clone(),
                    emoji: e.emoji.clone(),
                    delta_ms,
                },
            );
        }
    }
    if let Some(me_mut) = inner.entries.get_mut(ep_key) {
        for p in &best {
            me_mut.delivered.insert(p.session_pub.clone());
        }
    }
    ShakeMatches {
        at_ms: server_ms,
        ttl_ms: SHAKE_TTL_MS,
        peers: best,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    fn signed_req(
        ep_sk: &SigningKey,
        ch: &[u8; 32],
        pk_byte: u8,
        at_ms: i64,
        name: &str,
        area: &str,
    ) -> (String, ShakeRequest) {
        let ep_hex = hex(&ep_sk.verifying_key().to_bytes());
        let session_pub = [pk_byte; 32];
        let msg = ownership_message(ch, &session_pub, at_ms, area).expect("msg");
        let sig = ep_sk.sign(&msg).to_bytes();
        (
            ep_hex,
            ShakeRequest {
                v: 1,
                at_ms,
                session_pub: hex(&session_pub),
                name: name.into(),
                emoji: "👋".into(),
                area: area.into(),
                sig: hex(&sig),
            },
        )
    }

    #[test]
    fn matches_exact_area_only_and_dedups_over_14s() {
        let hub = ShakeHub::new();
        let ch = [0x22u8; 32];
        let t = 1_767_225_600_000i64;
        let sk_a = SigningKey::from_bytes(&[1u8; 32]);
        let sk_b = SigningKey::from_bytes(&[2u8; 32]);
        let sk_c = SigningKey::from_bytes(&[3u8; 32]);

        let (ep_a, req_a) = signed_req(&sk_a, &ch, 0xaa, t, "Alice", "w281z");
        let (ep_b, req_b) = signed_req(&sk_b, &ch, 0xbb, t + 3_000, "Bob", "w281z");
        let (ep_c, req_c) = signed_req(&sk_c, &ch, 0xcc, t + 3_000, "Far", "w281y");

        assert!(
            hub.shake(&ep_a, &ch, "ca", "ip1", req_a, t)
                .expect("a")
                .peers
                .is_empty()
        );
        assert!(
            hub.shake(&ep_c, &ch, "cc", "ip3", req_c, t + 3_000)
                .expect("c")
                .peers
                .is_empty()
        );
        let rb = hub.shake(&ep_b, &ch, "cb", "ip2", req_b, t + 3_000).expect("b");
        assert_eq!(rb.peers.len(), 1);
        assert_eq!(rb.peers[0].name, "Alice");
        assert_eq!(rb.peers[0].delta_ms, -3_000);

        // Alice shakes again 14 s later: still only one live entry for Alice.
        let (_, req_a2) = signed_req(&sk_a, &ch, 0xaa, t + 14_000, "Alice2", "w281z");
        let _ = hub
            .shake(&ep_a, &ch, "ca", "ip1", req_a2, t + 14_000)
            .expect("a2");
        assert_eq!(hub.len(), 3);
    }

    #[test]
    fn refuses_session_pub_hijacking_and_bad_signature() {
        let hub = ShakeHub::new();
        let ch = [0x22u8; 32];
        let t = 1_767_225_600_000i64;
        let sk_victim = SigningKey::from_bytes(&[10u8; 32]);
        let sk_attacker = SigningKey::from_bytes(&[20u8; 32]);

        let (ep_v, req_v) = signed_req(&sk_victim, &ch, 0xaa, t, "Victim", "w281z");
        hub.shake(&ep_v, &ch, "cv", "ip1", req_v, t).expect("victim");

        // Attacker signs the victim's session_pub with a different endpoint key.
        let (ep_x, req_x) = signed_req(&sk_attacker, &ch, 0xaa, t, "Attacker", "w281z");
        assert_eq!(hub.shake(&ep_x, &ch, "cx", "ip2", req_x, t), Err(CONFLICT));

        // Tampered area invalidates the signature.
        let (_, mut bad) = signed_req(&sk_attacker, &ch, 0xbb, t, "Attacker", "w281z");
        bad.area = "w281y".into();
        assert_eq!(
            hub.shake(&ep_x, &ch, "cx2", "ip2", bad, t)
                .expect_err("bad sig")
                .0,
            "bad_sig"
        );
    }

    #[test]
    fn ip_rate_limit_runs_first_and_never_locks_out_others() {
        let hub = ShakeHub::new();
        let ch = [0x22u8; 32];
        let t = 1_767_225_600_000i64;
        // One flooding IP sending thousands of distinct conn_keys is cut off at IP_RATE_MAX
        // without filling conn_rates and locking out a legitimate user on another IP.
        for i in 0..(MAX_RATE_KEYS + 100) {
            let sk = SigningKey::from_bytes(&[(i % 250 + 1) as u8; 32]);
            let (ep, r) = signed_req(&sk, &ch, 0x01, t, "Flood", "w281z");
            let _ = hub.shake(&ep, &ch, &format!("flood-{i}"), "bad-ip", r, t);
        }
        let sk_ok = SigningKey::from_bytes(&[99u8; 32]);
        let (ep_ok, req_ok) = signed_req(&sk_ok, &ch, 0x99, t, "Friend", "w281z");
        assert!(hub.shake(&ep_ok, &ch, "good-conn", "good-ip", req_ok, t).is_ok());
    }

    #[test]
    fn validates_exact_geohash_and_cleans_display_chars() {
        assert!(valid_area("w281z"));
        assert!(!valid_area("w281"));
        assert!(!valid_area("w281zz"));
        assert!(!valid_area("W281Z"));
        assert!(!valid_area("w281a"));
        assert_eq!(clean_display("  A\u{202E}B\x07C  ", MAX_NAME), "ABC");
    }

    #[tokio::test]
    async fn shake_wait_delivers_match_once_and_settles() {
        let hub = std::sync::Arc::new(ShakeHub::new());
        let ch = [0x22u8; 32];
        let t = 1_767_225_600_000i64;
        let sk_a = SigningKey::from_bytes(&[1u8; 32]);
        let sk_b = SigningKey::from_bytes(&[2u8; 32]);

        let (ep_a, req_a) = signed_req(&sk_a, &ch, 0xaa, t, "Alice", "w281z");
        let (ep_b, req_b) = signed_req(&sk_b, &ch, 0xbb, t + 1_000, "Bob", "w281z");

        assert!(
            hub.shake(&ep_a, &ch, "ca", "ip1", req_a, t)
                .expect("a")
                .peers
                .is_empty()
        );

        let hub_w = hub.clone();
        let ep_a_w = ep_a.clone();
        let waiter =
            tokio::spawn(async move { hub_w.shake_wait(&ep_a_w, "ca", 2_000, move || t + 1_000).await });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let rb = hub.shake(&ep_b, &ch, "cb", "ip2", req_b, t + 1_000).expect("b");
        assert_eq!(rb.peers.len(), 1);
        assert_eq!(rb.peers[0].name, "Alice");

        let wa = waiter.await.expect("join").expect("wait ok");
        assert_eq!(wa.peers.len(), 1);
        assert_eq!(wa.peers[0].name, "Bob");

        // Second wait on the same shake is refused.
        let wa2 = hub.shake_wait(&ep_a, "ca", 100, move || t + 1_000).await;
        assert_eq!(wa2.expect_err("second wait").0, "already_waited");
    }

    #[tokio::test]
    async fn shake_in_other_area_does_not_wake_waiter() {
        let hub = std::sync::Arc::new(ShakeHub::new());
        let ch = [0x22u8; 32];
        let t = 1_767_225_600_000i64;
        let sk_a = SigningKey::from_bytes(&[1u8; 32]);
        let sk_b = SigningKey::from_bytes(&[2u8; 32]);

        let (ep_a, req_a) = signed_req(&sk_a, &ch, 0xaa, t, "Alice", "w281z");
        let (ep_b, req_b) = signed_req(&sk_b, &ch, 0xbb, t, "Other", "w281y");

        hub.shake(&ep_a, &ch, "ca", "ip1", req_a, t).expect("a");

        // Trigger a shake in a different area; Alice's area notify must not be signaled.
        let start = tokio::time::Instant::now();
        let hub_w = hub.clone();
        let ep_a_w = ep_a.clone();
        let waiter = tokio::spawn(async move { hub_w.shake_wait(&ep_a_w, "ca", 150, move || t).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        hub.shake(&ep_b, &ch, "cb", "ip2", req_b, t).expect("b");

        let wa = waiter.await.expect("join").expect("wait ok");
        assert!(wa.peers.is_empty());
        assert!(start.elapsed() >= Duration::from_millis(120));
    }

    #[tokio::test]
    async fn dropped_wait_releases_conn_key_and_notify() {
        let hub = std::sync::Arc::new(ShakeHub::new());
        let ch = [0x22u8; 32];
        let t = 1_767_225_600_000i64;
        let sk_a = SigningKey::from_bytes(&[1u8; 32]);
        let (ep_a, req_a) = signed_req(&sk_a, &ch, 0xaa, t, "Alice", "w281z");
        hub.shake(&ep_a, &ch, "ca", "ip1", req_a, t).expect("a");

        {
            let fut = hub.shake_wait(&ep_a, "ca", 5_000, move || t);
            let _ = tokio::time::timeout(Duration::from_millis(20), fut).await;
        }
        {
            let inner = hub.inner.lock().unwrap();
            assert!(inner.waiting_conns.is_empty());
            assert!(inner.area_notifies.is_empty());
        }

        // After a fresh shake, the same connection key can wait again.
        let (_, req_a2) = signed_req(&sk_a, &ch, 0xaa, t + 1_000, "Alice", "w281z");
        hub.shake(&ep_a, &ch, "ca", "ip1", req_a2, t + 1_000).expect("a2");
        let res = hub.shake_wait(&ep_a, "ca", 100, move || t + 1_000).await;
        assert!(res.is_ok());
    }

    #[test]
    fn eviction_and_expiry_leave_no_stale_indexes() {
        let hub = ShakeHub::new();
        let ch = [0x22u8; 32];
        let t = 1_767_225_600_000i64;

        // Fill one IP past MAX_ENTRIES_PER_IP across multiple rounds so evictions happen.
        for round in 0..4i64 {
            let now = t + round * 10_000;
            for i in 0..20u8 {
                let seed = round as u8 * 30 + i + 1;
                let sk = SigningKey::from_bytes(&[seed; 32]);
                let (ep, req) = signed_req(&sk, &ch, seed, now, "User", "w281z");
                let _ = hub.shake(&ep, &ch, &format!("c-{round}-{i}"), "ip1", req, now);
            }
        }
        {
            let inner = hub.inner.lock().unwrap();
            assert!(inner.entries.len() <= MAX_ENTRIES_PER_IP);
            assert_eq!(inner.pub_to_ep.len(), inner.entries.len());
            let indexed: usize = inner.area_entries.values().map(HashSet::len).sum();
            assert_eq!(indexed, inner.entries.len());
        }

        // After TTL passes, everything is gone.
        hub.prune(t + 4 * 10_000 + SHAKE_TTL_MS as i64);
        let inner = hub.inner.lock().unwrap();
        assert!(inner.entries.is_empty());
        assert!(inner.pub_to_ep.is_empty());
        assert!(inner.area_entries.is_empty());
        assert!(inner.area_notifies.is_empty());
    }

    #[tokio::test]
    async fn repeated_and_unshaken_waits_are_refused() {
        let hub = ShakeHub::new();
        let ch = [0x22u8; 32];
        let t = 1_767_225_600_000i64;
        let sk_a = SigningKey::from_bytes(&[1u8; 32]);
        let (ep_a, req_a) = signed_req(&sk_a, &ch, 0xaa, t, "Alice", "w281z");

        // Waiting without an active shake is refused.
        assert_eq!(
            hub.shake_wait(&ep_a, "ca", 0, move || t)
                .await
                .expect_err("unshaken")
                .0,
            "no_shake"
        );

        hub.shake(&ep_a, &ch, "ca", "ip1", req_a, t).expect("a");
        assert!(hub.shake_wait(&ep_a, "ca", 0, move || t).await.is_ok());
        assert_eq!(
            hub.shake_wait(&ep_a, "ca", 0, move || t)
                .await
                .expect_err("repeat")
                .0,
            "already_waited"
        );
    }

    #[test]
    fn area_is_capped_and_evicts_heaviest_ip_and_groups_ipv6() {
        let hub = ShakeHub::new();
        let ch = [0x22u8; 32];
        let t = 1_767_225_600_000i64;

        // Fill one area beyond MAX_ENTRIES_PER_AREA using many distinct IPs (1 entry each),
        // plus one IP with 2 entries so it is picked as the heaviest in that area.
        for i in 0..(MAX_ENTRIES_PER_AREA + 20) {
            let mut sk_bytes = [0u8; 32];
            sk_bytes[..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            let sk = SigningKey::from_bytes(&sk_bytes);
            let mut pk = [0u8; 32];
            pk[..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            let ep_hex = hex(&sk.verifying_key().to_bytes());
            let msg = ownership_message(&ch, &pk, t + i as i64, "w281z").expect("msg");
            let req = ShakeRequest {
                v: 1,
                at_ms: t + i as i64,
                session_pub: hex(&pk),
                name: "U".into(),
                emoji: "👋".into(),
                area: "w281z".into(),
                sig: hex(&sk.sign(&msg).to_bytes()),
            };
            let ip = if i < 2 {
                "heavy-ip".to_string()
            } else {
                format!("ip-{i}")
            };
            hub.shake(&ep_hex, &ch, &format!("c-{i}"), &ip, req, t + i as i64)
                .expect("shake");
        }
        {
            let inner = hub.inner.lock().unwrap();
            assert_eq!(
                inner.area_entries.get("w281z").map(HashSet::len),
                Some(MAX_ENTRIES_PER_AREA)
            );
            assert_eq!(inner.entries.len(), MAX_ENTRIES_PER_AREA);
            assert_eq!(
                inner.entries.values().filter(|e| e.ip_key == "heavy-ip").count(),
                1
            );
        }

        // IPv6 addresses in the same /64 share one rate key.
        let a: std::net::IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
        let b: std::net::IpAddr = "2001:db8:abcd:1::ffff".parse().unwrap();
        let c: std::net::IpAddr = "2001:db8:abcd:2::1".parse().unwrap();
        assert_eq!(ip_rate_key(a), ip_rate_key(b));
        assert_ne!(ip_rate_key(a), ip_rate_key(c));
        let v4: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let v4_mapped: std::net::IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(ip_rate_key(v4), ip_rate_key(v4_mapped));
    }
}
