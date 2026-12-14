//! Online status without a held session (`presence_beat`, `presence_status`; ImCloud nokor #155,
//! veasna-relay #34).
//!
//! A **beat** is one small frame a device signs with the key its mailbox registration named:
//! *this device of this mailbox is active / away / offline*. Any connection can carry it, so a
//! phone that only wakes now and then, or a LAN agent passing its members' beats on, keeps the
//! person's status without holding a session open. The relay keeps the highest `seq` per device,
//! so a repeated or late beat changes nothing.
//!
//! A **status** question asks how a person is: online, away, or when last seen. Who may ask
//! follows the person's visibility: `public` (anyone with the mailbox tag), `contacts` (a contact
//! pass, as for presence lookups) or `none` (only their own sessions). Everyone else hears
//! `recently`, the same answer an unknown mailbox gets, so nobody learns whether it exists.
//!
//! Nothing here is sent anywhere: beats go one way (device or forwarder → relay) and are never
//! passed on, so they can't loop.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::hex;

/// Signature domain of a beat.
pub const BEAT_DOMAIN: &[u8] = b"veasna-presence-beat-v1\0";
/// How long a beat counts: `active` / `away` (from the moment the relay took it).
pub const ACTIVE_TTL_MS: i64 = 6 * 60_000;
pub const AWAY_TTL_MS: i64 = 32 * 60_000;
/// A beat's `at_ms` may be this old (a forwarder may hold a refresh up to 5 minutes) …
pub const BEAT_MAX_AGE_MS: i64 = 10 * 60_000;
/// … and this far in the future.
pub const BEAT_MAX_AHEAD_MS: i64 = 2 * 60_000;
/// Beats taken per device per minute; more are ignored (and counted against the sender). Apps
/// beat every 5 or 15 minutes plus on each change, so 4 leaves room for a quick active → away →
/// active. An `offline` beat is always taken: it only ever takes a device away.
pub const BEATS_PER_MINUTE: u32 = 4;
/// Most beats in one `beats` frame, and `beats` frames a minute from one sender.
pub const MAX_BATCH: usize = 500;
pub const BATCHES_PER_MINUTE: u32 = 2;
/// Most people in one `status` frame.
pub const MAX_STATUS: usize = 64;
/// Status questions a minute per asking endpoint (each person asked counts once).
pub const STATUS_PER_MINUTE: u32 = 120;
/// A device may beat only while its registration on this relay is at most this old; status
/// data of a mailbox unused this long is forgotten.
pub const STATUS_KEEP_MS: i64 = 14 * 24 * 3_600_000;

/// The three things a beat can say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BeatState {
    Active,
    Away,
    Offline,
}

impl BeatState {
    fn byte(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Away => 2,
            Self::Offline => 3,
        }
    }
}

/// One signed beat (the item of `beat` and `beats` frames).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Beat {
    /// Mailbox tag (hex).
    pub mailbox: String,
    /// The device's signing key (hex), as in its certificate.
    pub device: String,
    pub state: BeatState,
    pub seq: u64,
    pub at_ms: i64,
    /// Ed25519 by the device key over [`beat_msg`] (hex).
    pub sig: String,
}

/// What a beat signature covers:
/// `BEAT_DOMAIN ‖ mailbox tag (32) ‖ device (32) ‖ state (1) ‖ seq (8 BE) ‖ at_ms (8 BE)`.
pub fn beat_msg(tag: &[u8; 32], device: &[u8; 32], state: BeatState, seq: u64, at_ms: i64) -> Vec<u8> {
    let mut m = BEAT_DOMAIN.to_vec();
    m.extend_from_slice(tag);
    m.extend_from_slice(device);
    m.push(state.byte());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(&at_ms.to_be_bytes());
    m
}

/// Makes a beat with the device's signing seed.
pub fn sign_beat(device_seed: &[u8; 32], tag: &[u8; 32], state: BeatState, seq: u64, at_ms: i64) -> Beat {
    let device = crate::ed::public(device_seed);
    let sig = crate::ed::sign(device_seed, &beat_msg(tag, &device, state, seq, at_ms));
    Beat {
        mailbox: hex::encode(tag),
        device: hex::encode(&device),
        state,
        seq,
        at_ms,
        sig: hex::encode(&sig),
    }
}

/// Checks a beat's signature (not whether the device belongs to the mailbox).
pub fn verify_beat(b: &Beat) -> bool {
    let (Some(tag), Some(dev), Some(sig)) = (
        hex::decode_array::<32>(b.mailbox.trim()),
        hex::decode_array::<32>(b.device.trim()),
        hex::decode_array::<64>(b.sig.trim()),
    ) else {
        return false;
    };
    crate::ed::verify(&dev, &beat_msg(&tag, &dev, b.state, b.seq, b.at_ms), &sig)
}

/// Who may see a person's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Public,
    #[default]
    Contacts,
    None,
}

impl Visibility {
    /// From a registration's field (unknown or empty: `contacts`).
    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "public" => Self::Public,
            "none" => Self::None,
            _ => Self::Contacts,
        }
    }
}

/// A person's status as answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonState {
    Online,
    Away,
    Offline,
    /// Hidden, unknown or not allowed (all look the same).
    Recently,
}

impl PersonState {
    fn rank(self) -> u8 {
        match self {
            Self::Online => 3,
            Self::Away => 2,
            Self::Offline => 1,
            Self::Recently => 0,
        }
    }

    /// The better of two answers (for merging what several relays said).
    pub fn best(a: StatusAnswer, b: StatusAnswer) -> StatusAnswer {
        let state = if a.state.rank() >= b.state.rank() {
            a.state
        } else {
            b.state
        };
        let last_seen_ms = if state == PersonState::Recently {
            0
        } else {
            a.last_seen_ms.max(b.last_seen_ms)
        };
        StatusAnswer {
            mailbox: a.mailbox,
            state,
            last_seen_ms,
        }
    }
}

/// One person asked about in a `status` frame. `pass_pub` + `sig` (a contact pass's signature
/// over the presence lookup message, [`crate::presence::sign_lookup`]) are needed for `contacts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusAsk {
    pub mailbox: String,
    #[serde(default)]
    pub at_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pass_pub: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig: String,
}

/// One answer of a `status_list` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusAnswer {
    pub mailbox: String,
    pub state: PersonState,
    /// When the person was last online (ms since the epoch; 0 with `recently`).
    #[serde(default)]
    pub last_seen_ms: i64,
}

/// What became of one beat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BeatResult {
    /// Taken (or already held: a repeat changes nothing, so it is still `ok`).
    Ok,
    /// Over the per-device budget: dropped.
    Ignored,
    /// Bad signature, too old, or a device this mailbox didn't register lately.
    Refused,
}

#[derive(Debug, Clone)]
struct BeatEntry {
    state: BeatState,
    seq: u64,
    at_ms: i64,
    /// When the relay took the beat; it counts until `until_ms`.
    taken_ms: i64,
    /// When this device's current state began (the first beat of it in a row).
    since_ms: i64,
    until_ms: i64,
    /// The forwarder's endpoint (hex), empty when the device sent it itself.
    via: String,
}

/// Beats held by one relay (memory only: a restart forgets them, and devices beat again).
#[derive(Debug, Default)]
pub struct Beats {
    by_tag: HashMap<String, HashMap<String, BeatEntry>>,
    /// Per-device and per-sender budgets: window start and count.
    rate: HashMap<String, (i64, u32)>,
}

impl Beats {
    pub fn new() -> Self {
        Self::default()
    }

    /// Counts one use of `key` in a one-minute window; false when `max` is spent.
    pub fn allow(&mut self, key: &str, max: u32, now: i64) -> bool {
        let slot = self.rate.entry(key.to_string()).or_insert((now, 0));
        if now - slot.0 >= 60_000 {
            *slot = (now, 0);
        }
        if slot.1 >= max {
            return false;
        }
        slot.1 += 1;
        true
    }

    /// Applies a beat whose device the caller checked belongs to the mailbox. `via`: the
    /// forwarder's endpoint, empty when the device itself sent it.
    pub fn apply(&mut self, b: &Beat, via: &str, now: i64) -> BeatResult {
        if !verify_beat(b) || now - b.at_ms > BEAT_MAX_AGE_MS || b.at_ms - now > BEAT_MAX_AHEAD_MS {
            return BeatResult::Refused;
        }
        let tag = b.mailbox.trim().to_lowercase();
        let dev = b.device.trim().to_lowercase();
        if let Some(e) = self.by_tag.get(&tag).and_then(|m| m.get(&dev))
            && (b.seq < e.seq || (b.seq == e.seq && b.at_ms <= e.at_ms))
        {
            // A repeat or a late copy: nothing changes, and it costs no budget.
            return BeatResult::Ok;
        }
        if b.state != BeatState::Offline && !self.allow(&format!("dev:{dev}"), BEATS_PER_MINUTE, now) {
            return BeatResult::Ignored;
        }
        let since_ms = self
            .by_tag
            .get(&tag)
            .and_then(|m| m.get(&dev))
            .filter(|e| e.state == b.state && e.until_ms > now)
            .map_or(now, |e| e.since_ms);
        let until_ms = match b.state {
            BeatState::Active => now + ACTIVE_TTL_MS,
            BeatState::Away => now + AWAY_TTL_MS,
            BeatState::Offline => now,
        };
        self.by_tag.entry(tag).or_default().insert(
            dev,
            BeatEntry {
                state: b.state,
                seq: b.seq,
                at_ms: b.at_ms,
                taken_ms: now,
                since_ms,
                until_ms,
                via: via.trim().to_lowercase(),
            },
        );
        BeatResult::Ok
    }

    /// The best live beat state of a mailbox, and when it was last seen in use.
    /// `(state, last_seen_ms)`: `Online` (last seen now) or `Away` (last seen when its devices
    /// went away) while a beat counts, else `Offline` with when it was last active (0: never).
    pub fn state(&self, tag: &str, now: i64) -> (PersonState, i64) {
        let Some(m) = self.by_tag.get(&tag.trim().to_lowercase()) else {
            return (PersonState::Offline, 0);
        };
        let mut best = PersonState::Offline;
        let mut last = 0i64;
        for e in m.values() {
            let live = e.until_ms > now;
            let s = match (e.state, live) {
                (BeatState::Active, true) => PersonState::Online,
                (BeatState::Away, true) => PersonState::Away,
                _ => PersonState::Offline,
            };
            if s.rank() > best.rank() {
                best = s;
            }
            let seen = match (e.state, live) {
                (BeatState::Active, true) => now,
                (BeatState::Active, false) => e.until_ms,
                // In use until it went away.
                (BeatState::Away, _) => e.since_ms,
                (BeatState::Offline, _) => e.taken_ms,
            };
            last = last.max(seen);
        }
        (best, last)
    }

    /// What a device's latest beat says, while it counts (`Offline` for an offline beat newer than
    /// the device's session; `None` when it has no live beat).
    pub fn device_state(&self, tag: &str, device: &str, now: i64) -> Option<BeatState> {
        let e = self
            .by_tag
            .get(&tag.trim().to_lowercase())?
            .get(&device.trim().to_lowercase())?;
        match e.state {
            BeatState::Offline if now - e.taken_ms < AWAY_TTL_MS => Some(BeatState::Offline),
            BeatState::Offline => None,
            s => (e.until_ms > now).then_some(s),
        }
    }

    /// Devices of a mailbox whose live beat came through a forwarder (`via`), for routing: such
    /// a device is not reachable through this relay.
    pub fn via_forwarder(&self, tag: &str, now: i64) -> Vec<(String, String)> {
        self.by_tag
            .get(&tag.trim().to_lowercase())
            .into_iter()
            .flatten()
            .filter(|(_, e)| e.until_ms > now && !e.via.is_empty())
            .map(|(d, e)| (d.clone(), e.via.clone()))
            .collect()
    }

    /// Forgets a mailbox's beats (its status data expired).
    pub fn forget(&mut self, tag: &str) {
        self.by_tag.remove(&tag.trim().to_lowercase());
    }

    /// Drops beats that ended an hour ago and old budgets.
    pub fn prune(&mut self, now: i64) {
        for m in self.by_tag.values_mut() {
            m.retain(|_, e| e.until_ms + 3_600_000 > now);
        }
        self.by_tag.retain(|_, m| !m.is_empty());
        self.rate.retain(|_, (start, _)| now - *start < 60_000);
    }

    /// Devices with a live beat (for status pages).
    pub fn live_devices(&self, now: i64) -> usize {
        self.by_tag
            .values()
            .flat_map(|m| m.values())
            .filter(|e| e.until_ms > now)
            .count()
    }
}

/// Escalating blocks for senders that keep going over their budgets or keep sending what
/// can't be taken: more than `strikes_per_hour` strikes in an hour block the key for an hour,
/// then a day, then a week.
#[derive(Debug, Default)]
pub struct Penalty {
    keys: HashMap<String, PenaltyEntry>,
}

#[derive(Debug, Clone, Default)]
struct PenaltyEntry {
    window_start: i64,
    strikes: u32,
    level: u8,
    blocked_until: i64,
    /// When the last block ended; a clean week drops the level again.
    last_block_ms: i64,
}

/// Block lengths by level.
pub const BLOCK_STEPS_MS: [i64; 3] = [3_600_000, 24 * 3_600_000, 7 * 24 * 3_600_000];

impl Penalty {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `key` is blocked now.
    pub fn blocked(&self, key: &str, now: i64) -> bool {
        self.keys.get(key).is_some_and(|e| e.blocked_until > now)
    }

    /// Counts one strike against `key`; returns true when it just got blocked.
    pub fn strike(&mut self, key: &str, strikes_per_hour: u32, now: i64) -> bool {
        let e = self.keys.entry(key.to_string()).or_default();
        if e.blocked_until > now {
            return false;
        }
        if e.level > 0 && now - e.last_block_ms > 7 * 24 * 3_600_000 {
            e.level = 0;
        }
        if now - e.window_start >= 3_600_000 {
            e.window_start = now;
            e.strikes = 0;
        }
        e.strikes += 1;
        if e.strikes > strikes_per_hour {
            let step = BLOCK_STEPS_MS[(e.level as usize).min(BLOCK_STEPS_MS.len() - 1)];
            e.blocked_until = now + step;
            e.last_block_ms = now + step;
            e.level = e.level.saturating_add(1);
            e.strikes = 0;
            e.window_start = now;
            return true;
        }
        false
    }

    /// Drops keys that are neither blocked nor carrying a level.
    pub fn prune(&mut self, now: i64) {
        self.keys.retain(|_, e| {
            e.blocked_until > now
                || (e.level > 0 && now - e.last_block_ms <= 7 * 24 * 3_600_000)
                || now - e.window_start < 3_600_000
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn beat_round_trip_and_tamper() {
        let tag = [7u8; 32];
        let b = sign_beat(&seed(1), &tag, BeatState::Active, 3, 1_000);
        assert!(verify_beat(&b));
        let mut t = b.clone();
        t.state = BeatState::Away;
        assert!(!verify_beat(&t));
        let mut t = b.clone();
        t.seq = 4;
        assert!(!verify_beat(&t));
    }

    #[test]
    fn lifetimes_and_states() {
        let tag = [7u8; 32];
        let tag_hex = hex::encode(&tag);
        let mut s = Beats::new();
        let now = 10_000_000;
        assert_eq!(
            s.apply(&sign_beat(&seed(1), &tag, BeatState::Active, 1, now), "", now),
            BeatResult::Ok
        );
        assert_eq!(s.state(&tag_hex, now + 60_000).0, PersonState::Online);
        assert_eq!(s.state(&tag_hex, now + ACTIVE_TTL_MS + 1).0, PersonState::Offline);
        let (_, last) = s.state(&tag_hex, now + ACTIVE_TTL_MS + 1);
        assert_eq!(last, now + ACTIVE_TTL_MS);
        // Away: last seen is when it went away, kept over refreshes.
        let t2 = now + 70_000;
        assert_eq!(
            s.apply(&sign_beat(&seed(1), &tag, BeatState::Away, 2, t2), "", t2),
            BeatResult::Ok
        );
        assert_eq!(s.state(&tag_hex, t2 + 20 * 60_000), (PersonState::Away, t2));
        let t2b = t2 + 15 * 60_000;
        s.apply(&sign_beat(&seed(1), &tag, BeatState::Away, 3, t2b), "", t2b);
        assert_eq!(s.state(&tag_hex, t2b + 1), (PersonState::Away, t2));
        assert_eq!(s.state(&tag_hex, t2b + AWAY_TTL_MS + 1).0, PersonState::Offline);
        let t3 = t2b + 70_000;
        assert_eq!(
            s.apply(&sign_beat(&seed(1), &tag, BeatState::Offline, 4, t3), "", t3),
            BeatResult::Ok
        );
        assert_eq!(s.state(&tag_hex, t3 + 1), (PersonState::Offline, t3));
    }

    #[test]
    fn repeats_and_old_seq_change_nothing() {
        let tag = [7u8; 32];
        let tag_hex = hex::encode(&tag);
        let mut s = Beats::new();
        let now = 10_000_000;
        let away = sign_beat(&seed(1), &tag, BeatState::Away, 5, now);
        assert_eq!(s.apply(&away, "", now), BeatResult::Ok);
        // An older active beat arriving late is a no-op.
        let late = sign_beat(&seed(1), &tag, BeatState::Active, 4, now - 1);
        assert_eq!(s.apply(&late, "", now + 1), BeatResult::Ok);
        assert_eq!(s.state(&tag_hex, now + 2).0, PersonState::Away);
        // The same beat again costs nothing: many repeats never hit the budget.
        for i in 0..50 {
            assert_eq!(s.apply(&away, "", now + i), BeatResult::Ok);
        }
    }

    #[test]
    fn budget_per_device() {
        let tag = [7u8; 32];
        let mut s = Beats::new();
        let now = 10_000_000;
        let mut results = Vec::new();
        for seq in 1..=(BEATS_PER_MINUTE as u64 + 3) {
            results.push(s.apply(&sign_beat(&seed(1), &tag, BeatState::Active, seq, now), "", now));
        }
        assert_eq!(
            results.iter().filter(|r| **r == BeatResult::Ok).count(),
            BEATS_PER_MINUTE as usize
        );
        assert!(results.contains(&BeatResult::Ignored));
        // Next minute it is taken again.
        let later = now + 61_000;
        assert_eq!(
            s.apply(&sign_beat(&seed(1), &tag, BeatState::Active, 9, later), "", later),
            BeatResult::Ok
        );
    }

    #[test]
    fn old_or_future_beats_refused() {
        let tag = [7u8; 32];
        let mut s = Beats::new();
        let now = 100_000_000;
        assert_eq!(
            s.apply(
                &sign_beat(&seed(1), &tag, BeatState::Active, 1, now - BEAT_MAX_AGE_MS - 1),
                "",
                now
            ),
            BeatResult::Refused
        );
        assert_eq!(
            s.apply(
                &sign_beat(&seed(1), &tag, BeatState::Active, 1, now + BEAT_MAX_AHEAD_MS + 1),
                "",
                now
            ),
            BeatResult::Refused
        );
    }

    #[test]
    fn via_forwarder_listed() {
        let tag = [7u8; 32];
        let tag_hex = hex::encode(&tag);
        let mut s = Beats::new();
        let now = 10_000_000;
        s.apply(&sign_beat(&seed(1), &tag, BeatState::Active, 1, now), "AA", now);
        s.apply(&sign_beat(&seed(2), &tag, BeatState::Active, 1, now), "", now);
        let v = s.via_forwarder(&tag_hex, now);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].1, "aa");
    }

    #[test]
    fn best_merges() {
        let a = StatusAnswer {
            mailbox: "m".into(),
            state: PersonState::Offline,
            last_seen_ms: 5,
        };
        let b = StatusAnswer {
            mailbox: "m".into(),
            state: PersonState::Away,
            last_seen_ms: 9,
        };
        let r = PersonState::best(a.clone(), b);
        assert_eq!((r.state, r.last_seen_ms), (PersonState::Away, 9));
        let h = StatusAnswer {
            mailbox: "m".into(),
            state: PersonState::Recently,
            last_seen_ms: 0,
        };
        assert_eq!(PersonState::best(h, a).state, PersonState::Offline);
    }

    #[test]
    fn penalty_escalates() {
        let mut p = Penalty::new();
        let mut now = 1_000_000_000;
        for _ in 0..10 {
            assert!(!p.strike("k", 10, now));
        }
        assert!(p.strike("k", 10, now));
        assert!(p.blocked("k", now + 1));
        assert!(!p.blocked("k", now + BLOCK_STEPS_MS[0] + 1));
        now += BLOCK_STEPS_MS[0] + 1;
        for _ in 0..10 {
            p.strike("k", 10, now);
        }
        assert!(p.strike("k", 10, now));
        assert!(p.blocked("k", now + BLOCK_STEPS_MS[0] + 1));
        assert!(!p.blocked("k", now + BLOCK_STEPS_MS[1] + 1));
    }
}
