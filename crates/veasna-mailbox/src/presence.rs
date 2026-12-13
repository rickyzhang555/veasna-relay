//! Presence: which devices of a person are online on this relay right now (ImCloud nokor #22,
//! "Pathfinder 2").
//!
//! A device that registered its mailbox in a session may **announce** itself: from then on, while
//! that session stays busy (pings, fetches, waits), the relay remembers *this device of this
//! mailbox is online here, reachable at this endpoint*. An entry lives [`PRESENCE_TTL_MS`] after the
//! session's last frame and goes at once when the session ends or the device withdraws.
//!
//! A **lookup** asks which devices of a mailbox are online. It is answered only to the mailbox's
//! own sessions and to its **contacts**, proven by a signature with a contact pass the mailbox
//! listed at registration (the same passes that guard `put`). Strangers learn nothing, not even
//! whether the mailbox exists. A device that doesn't want to be seen simply doesn't announce.
//!
//! No networking here: the relay's session code calls [`Presence`].

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::hex;

/// How long an announced device counts as online after its session's last frame. Sessions ping
/// every 25 s and `wait` answers within 25 s, so a live session refreshes well inside this.
pub const PRESENCE_TTL_MS: i64 = 90_000;
/// Signature domain of a lookup made with a contact pass.
pub const LOOKUP_DOMAIN: &[u8] = b"imcloud-presence-lookup-v1\0";
/// A lookup's `at_ms` may differ from the relay's clock by at most this much.
pub const LOOKUP_SKEW_MS: i64 = 120_000;
/// Lookups a minute per pass and per asking endpoint.
pub const LOOKUPS_PER_MINUTE: u32 = 60;
/// Most devices one mailbox may have online here (the newest win).
pub const MAX_DEVICES: usize = 16;
/// Capabilities a device may announce: at most this many, each at most this long.
pub const MAX_CAPS: usize = 8;
pub const MAX_CAP_LEN: usize = 32;

/// One device of a mailbox, online here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenDevice {
    /// The device's signing key (hex), as in its certificate.
    pub device: String,
    /// The iroh endpoint its session came from (hex): dial it through this relay.
    pub endpoint: String,
    /// When the relay last heard from it (ms since the epoch).
    pub last_seen_ms: i64,
    /// What the device said it can do (e.g. `stream`: it passes mail on to its own devices).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caps: Vec<String>,
    /// `presence_mesh`: the relay URL the device's iroh endpoint is homed on, as it announced
    /// (empty: not said). Dial it through this relay.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub home: String,
    /// `presence_mesh`: the relay that has the device online (filled in answers, never stored).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub relay: String,
}

/// Longest `home` URL kept.
pub const MAX_HOME_LEN: usize = 200;

/// Keeps a plain `http(s)://` URL of at most [`MAX_HOME_LEN`] bytes, else empty.
pub fn clean_home(home: &str) -> String {
    let h = home.trim();
    let ok = h.len() <= MAX_HOME_LEN
        && (h.starts_with("https://") || h.starts_with("http://"))
        && !h.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok { h.to_string() } else { String::new() }
}

#[derive(Debug, Clone)]
struct Entry {
    seen: SeenDevice,
    session: u64,
}

/// The presence table of one relay (in memory only: a restart forgets it, and devices announce
/// again with their next session).
#[derive(Debug, Default)]
pub struct Presence {
    by_tag: HashMap<String, Vec<Entry>>,
    /// Lookup budget per key (`pass:…`, `ep:…`): window start and count.
    rate: HashMap<String, (i64, u32)>,
}

/// What a lookup signature covers: `LOOKUP_DOMAIN ‖ mailbox tag (32) ‖ at_ms (8, BE)`.
pub fn lookup_msg(tag: &[u8; 32], at_ms: i64) -> Vec<u8> {
    let mut m = LOOKUP_DOMAIN.to_vec();
    m.extend_from_slice(tag);
    m.extend_from_slice(&at_ms.to_be_bytes());
    m
}

/// A contact's lookup signature, with the pass seed the mailbox's owner gave them.
pub fn sign_lookup(pass_seed: &[u8; 32], tag: &[u8; 32], at_ms: i64) -> [u8; 64] {
    crate::ed::sign(pass_seed, &lookup_msg(tag, at_ms))
}

pub fn verify_lookup(pass_pub: &[u8; 32], tag: &[u8; 32], at_ms: i64, sig: &[u8; 64]) -> bool {
    crate::ed::verify(pass_pub, &lookup_msg(tag, at_ms), sig)
}

/// Keeps only short, plain capability names.
pub fn clean_caps(caps: &[String]) -> Vec<String> {
    let mut out: Vec<String> = caps
        .iter()
        .map(|c| c.trim().to_lowercase())
        .filter(|c| {
            !c.is_empty()
                && c.len() <= MAX_CAP_LEN
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
        .collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_CAPS);
    out
}

impl Presence {
    pub fn new() -> Self {
        Self::default()
    }

    /// A device of `tag` (registered in session `session`) says it is online here.
    #[allow(clippy::too_many_arguments)]
    pub fn announce(
        &mut self,
        tag: &str,
        device: &[u8; 32],
        endpoint: &[u8; 32],
        caps: &[String],
        home: &str,
        session: u64,
        now: i64,
    ) {
        let tag = tag.trim().to_lowercase();
        let device = hex::encode(device);
        let list = self.by_tag.entry(tag).or_default();
        list.retain(|e| e.seen.device != device);
        list.push(Entry {
            seen: SeenDevice {
                device,
                endpoint: hex::encode(endpoint),
                last_seen_ms: now,
                caps: clean_caps(caps),
                home: clean_home(home),
                relay: String::new(),
            },
            session,
        });
        if list.len() > MAX_DEVICES {
            list.sort_by_key(|e| std::cmp::Reverse(e.seen.last_seen_ms));
            list.truncate(MAX_DEVICES);
        }
    }

    /// The session sent a frame: everything it announced is still online.
    pub fn touch(&mut self, session: u64, now: i64) {
        for list in self.by_tag.values_mut() {
            for e in list.iter_mut().filter(|e| e.session == session) {
                e.seen.last_seen_ms = now;
            }
        }
    }

    /// The session ended (or the device asked to be hidden): its devices are gone at once.
    pub fn withdraw_session(&mut self, session: u64) {
        for list in self.by_tag.values_mut() {
            list.retain(|e| e.session != session);
        }
        self.by_tag.retain(|_, l| !l.is_empty());
    }

    /// One device withdraws from one mailbox.
    pub fn withdraw(&mut self, tag: &str, device: &[u8; 32]) {
        let tag = tag.trim().to_lowercase();
        let device = hex::encode(device);
        if let Some(list) = self.by_tag.get_mut(&tag) {
            list.retain(|e| e.seen.device != device);
            if list.is_empty() {
                self.by_tag.remove(&tag);
            }
        }
    }

    /// The devices of `tag` online now, the most recently heard first.
    pub fn seen(&self, tag: &str, now: i64) -> Vec<SeenDevice> {
        let mut out: Vec<SeenDevice> = self
            .by_tag
            .get(&tag.trim().to_lowercase())
            .into_iter()
            .flatten()
            .filter(|e| now - e.seen.last_seen_ms <= PRESENCE_TTL_MS)
            .map(|e| e.seen.clone())
            .collect();
        out.sort_by_key(|d| std::cmp::Reverse(d.last_seen_ms));
        out
    }

    /// Takes one lookup from `key`'s budget ([`LOOKUPS_PER_MINUTE`]); `false` when it is spent.
    pub fn allow(&mut self, key: &str, now: i64) -> bool {
        let slot = self.rate.entry(key.to_string()).or_insert((now, 0));
        if now - slot.0 >= 60_000 {
            *slot = (now, 0);
        }
        if slot.1 >= LOOKUPS_PER_MINUTE {
            return false;
        }
        slot.1 += 1;
        true
    }

    /// Drops what timed out (call now and then).
    pub fn prune(&mut self, now: i64) {
        for list in self.by_tag.values_mut() {
            list.retain(|e| now - e.seen.last_seen_ms <= PRESENCE_TTL_MS);
        }
        self.by_tag.retain(|_, l| !l.is_empty());
        self.rate.retain(|_, (start, _)| now - *start < 60_000);
    }

    /// Mailboxes with a device online (for status pages).
    pub fn online_mailboxes(&self) -> usize {
        self.by_tag.len()
    }

    /// Devices online now (each device counted once, whatever mailboxes it announced).
    pub fn online_devices(&self, now: i64) -> usize {
        self.by_tag
            .values()
            .flatten()
            .filter(|e| now - e.seen.last_seen_ms <= PRESENCE_TTL_MS)
            .map(|e| e.seen.device.as_str())
            .collect::<std::collections::HashSet<_>>()
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announced_devices_are_seen_until_they_go_quiet() {
        let mut p = Presence::new();
        let tag = "ab".repeat(32);
        p.announce(
            &tag,
            &[1; 32],
            &[2; 32],
            &["stream".into(), "BAD CAP".into()],
            "https://n0.example/relay",
            7,
            1_000,
        );
        p.announce(&tag, &[3; 32], &[4; 32], &[], "", 8, 2_000);
        let s = p.seen(&tag, 3_000);
        assert_eq!(s.len(), 2);
        assert_eq!(
            s.iter().find(|d| d.device == hex::encode(&[1; 32])).unwrap().home,
            "https://n0.example/relay"
        );
        assert_eq!(clean_home("ftp://x"), "");
        assert_eq!(clean_home(&format!("https://{}", "a".repeat(300))), "");
        assert_eq!(s[0].device, hex::encode(&[3; 32]), "newest first");
        assert_eq!(s[1].caps, vec!["stream".to_string()]);
        // Session 7 keeps talking, session 8 goes quiet.
        p.touch(7, 80_000);
        let s = p.seen(&tag, 1_000 + PRESENCE_TTL_MS + 5_000);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].endpoint, hex::encode(&[2; 32]));
        // The session ends: gone at once.
        p.withdraw_session(7);
        assert!(
            p.seen(&tag, 81_000)
                .iter()
                .all(|d| d.endpoint != hex::encode(&[2; 32]))
        );
        p.withdraw_session(8);
        assert_eq!(p.online_mailboxes(), 0);
    }

    #[test]
    fn online_devices_count_each_device_once() {
        let mut p = Presence::new();
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        // Device 1 announces two mailboxes, device 2 one.
        p.announce(&a, &[1; 32], &[2; 32], &[], "", 1, 1_000);
        p.announce(&b, &[1; 32], &[2; 32], &[], "", 1, 1_000);
        p.announce(&a, &[3; 32], &[4; 32], &[], "", 2, 1_000);
        assert_eq!((p.online_devices(1_000), p.online_mailboxes()), (2, 2));
        // Quiet devices drop out.
        assert_eq!(p.online_devices(1_000 + PRESENCE_TTL_MS + 1), 0);
        p.withdraw_session(2);
        assert_eq!(p.online_devices(1_000), 1);
    }

    #[test]
    fn announcing_again_replaces_and_withdraw_hides() {
        let mut p = Presence::new();
        let tag = "cd".repeat(32);
        p.announce(&tag, &[1; 32], &[2; 32], &[], "", 1, 10);
        p.announce(&tag, &[1; 32], &[9; 32], &[], "", 2, 20);
        let s = p.seen(&tag, 30);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].endpoint, hex::encode(&[9; 32]));
        p.withdraw(&tag, &[1; 32]);
        assert!(p.seen(&tag, 30).is_empty());
    }

    #[test]
    fn lookups_are_signed_with_a_pass_and_limited() {
        let seed = [5u8; 32];
        let tag = [6u8; 32];
        let sig = sign_lookup(&seed, &tag, 1_234);
        let pk = crate::pass::pass_public(&seed);
        assert!(verify_lookup(&pk, &tag, 1_234, &sig));
        assert!(!verify_lookup(&pk, &tag, 1_235, &sig));
        assert!(!verify_lookup(&pk, &[7; 32], 1_234, &sig));
        let mut p = Presence::new();
        for _ in 0..LOOKUPS_PER_MINUTE {
            assert!(p.allow("pass:x", 0));
        }
        assert!(!p.allow("pass:x", 59_999));
        assert!(p.allow("pass:y", 59_999));
        assert!(p.allow("pass:x", 60_000));
    }

    #[test]
    fn a_mailbox_keeps_its_newest_devices() {
        let mut p = Presence::new();
        let tag = "ef".repeat(32);
        for i in 0..(MAX_DEVICES as u8 + 4) {
            p.announce(&tag, &[i; 32], &[i; 32], &[], "", i as u64, i as i64);
        }
        let s = p.seen(&tag, 100);
        assert_eq!(s.len(), MAX_DEVICES);
        assert_eq!(s[0].device, hex::encode(&[MAX_DEVICES as u8 + 3; 32]));
    }
}
