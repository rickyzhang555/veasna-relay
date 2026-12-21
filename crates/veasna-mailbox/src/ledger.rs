//! The reputation **ledger** a listed relay keeps (veasna-core PROTOCOL.md §2.7, ImCloud Issue
//! #444): endorsements, badges, owner grants and flags, `@@username` certificates and their
//! witnesses, directory profiles, identity moves, reports and device task leases.
//!
//! Every record is signed by whoever made it, so relays sync them by simply passing them on
//! ([`Ledger::since`] / [`Ledger::apply_peer`]) and each relay checks them again. From the ledger
//! a relay computes each person's score and signs their **score stamp**.
//!
//! No networking here: the relay adds the frames, the sync loop and the rate limits around it.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{
    hex,
    reputation::{self as rep, Level, NameKind},
};

/// Most badge certificates kept per person.
pub const MAX_HONOURS: usize = 32;
/// The relay witness queue is retired (owner and Verified confirmations happen peer-to-peer).
const RETIRED_WITNESS_QUEUE: bool = true;

const DAY: i64 = 86_400_000;
/// Most reports one person may file per day, and the longest reason.
pub const REPORTS_PER_DAY: usize = 10;
pub const MAX_REPORT_REASON: usize = 200;
/// Name witnesses a Verified member's app gives per day, and certificates per queue answer.
pub const MEMBER_WITNESSES_PER_DAY: usize = 50;
pub const WITNESS_QUEUE_MAX: usize = 20;
/// Directory: shortest search, most results.
pub const SEARCH_MIN_CHARS: usize = 3;
pub const SEARCH_MAX_RESULTS: usize = 20;
/// Most records one sync answer carries.
pub const SYNC_MAX: usize = 500;

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

/// One synced record. Signed records are passed as they are; `seen`, `report` and the weight of
/// an endorsement come from a listed relay, which the sync session authenticates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case")]
pub enum Item {
    Honour {
        rec: String,
    },
    Endorse {
        rec: String,
        w: u32,
        normal: bool,
    },
    Points {
        rec: String,
    },
    Flag {
        rec: String,
    },
    Name {
        rec: String,
    },
    Witness {
        rec: String,
    },
    Revoke {
        rec: String,
    },
    Move {
        rec: String,
    },
    Profile {
        rec: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        thumb: String,
    },
    Seen {
        root: String,
        at: i64,
    },
    Report(Report),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub reporter: String,
    pub subject: String,
    pub reason: String,
    pub at: i64,
}

/// Why a record or a request was refused (the code is sent to the client).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// Not a valid record, or a signature fails.
    Invalid,
    /// Signed by a key that may not sign this.
    NotAllowed,
    /// The endorser can't endorse: a normal user below 100, or flagged.
    EndorserScore,
    /// The endorser used up their endorsements for these 30 days.
    Quota,
    /// The endorser is paused for 30 days (someone they endorsed was flagged).
    Paused,
    /// The person is too new to be endorsed (7 days on a relay).
    TooNew,
    /// Dated too far ahead, or too old for a new submission.
    Clock,
    /// The name is taken, locked, or isn't allowed at this level.
    NameTaken,
    NameRules,
    /// No name change left at this level.
    NoChange,
    /// This relay isn't the registrar.
    NotRegistrar,
    /// Too many of these today.
    Limit,
    /// A thumbnail that isn't a 128×128 WebP of at most 16 KiB, or is missing.
    Thumbnail,
}

impl Reject {
    pub fn code(self) -> &'static str {
        match self {
            Reject::Invalid => "invalid",
            Reject::NotAllowed => "not_allowed",
            Reject::EndorserScore => "endorser_score",
            Reject::Quota => "quota",
            Reject::Paused => "paused",
            Reject::TooNew => "too_new",
            Reject::Clock => "clock",
            Reject::NameTaken => "name_taken",
            Reject::NameRules => "name_rules",
            Reject::NoChange => "no_change",
            Reject::NotRegistrar => "not_registrar",
            Reject::Limit => "limit",
            Reject::Thumbnail => "thumbnail",
        }
    }
}

/// What happened to an accepted record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    New,
    Duplicate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Endorsed {
    rec: String,
    w: u32,
    /// From a normal user (counts toward N), else a badge holder or issuer (B).
    normal: bool,
    at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NameEntry {
    cert: String,
    name: String,
    fold: String,
    seq: u16,
    kind: u8,
    registrar: String,
    issued: i64,
    hash: String,
    /// Witness key → witness record.
    witnesses: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Picks {
    /// The free first pick was used.
    first: bool,
    /// Levels whose one change was used.
    levels: Vec<u8>,
    /// A free re-pick (after a revoke, a lost conflict or a move).
    repick: bool,
    /// Highest name seq seen.
    seq: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Lock {
    until: i64,
    /// The only holder who may take the name meanwhile (after an identity move).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    for_holder: Option<String>,
}

/// A device's lease on its identity's background tasks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub device: String,
    pub until: i64,
    /// The holder's rank, lower is better (0 pinned, 1 always-on desktop or agent, 2 desktop,
    /// 3 phone on Wi-Fi and charging, 4 other phone); [`NO_RANK`] for apps that send none.
    #[serde(default = "no_rank")]
    pub rank: u8,
}

/// The rank of a lease asked for without one (older apps): it never takes over a live lease.
pub const NO_RANK: u8 = u8::MAX;

fn no_rank() -> u8 {
    NO_RANK
}

/// A person as the directory shows them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    pub root: String,
    pub name: String,
    pub level: u8,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display: String,
    /// SHA-256 of the public thumbnail (fetch it with its hash).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub thumb: String,
}

/// What the holder sees about themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Standing {
    pub score: u32,
    pub level: u8,
    pub badges: u32,
    pub flagged: bool,
    /// Endorsements received: `(record hex, weight)`.
    pub endorsements: Vec<(String, u32)>,
    pub grants: u32,
    /// Endorsements left to give in these 30 days (`None` = no limit, or can't endorse).
    pub endorsements_left: Option<u32>,
    pub can_endorse: bool,
    pub name: Option<String>,
    pub name_cert: Option<String>,
    pub witnesses: Vec<String>,
    /// What name the holder may ask for now: `first`, `change`, `repick` or empty.
    pub may_pick: String,
    /// The `seq` the holder's next name request must carry.
    #[serde(default)]
    pub next_name_seq: u16,
}

/// The ledger.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ledger {
    /// Trusted issuer keys (the owner's two keys). Set by the holder.
    #[serde(skip)]
    pub issuers: HashSet<[u8; 32]>,
    /// Relays in the current signed list, in its order; the first two are the registrars. Set
    /// by the holder.
    #[serde(skip)]
    pub relays: Vec<[u8; 32]>,

    log: BTreeMap<u64, Item>,
    next_seq: u64,
    seen_recs: HashSet<String>,
    first_seen: HashMap<String, i64>,
    /// subject → endorser → endorsement.
    endorsements: HashMap<String, HashMap<String, Endorsed>>,
    /// endorser → issued times of what they gave.
    given: HashMap<String, Vec<i64>>,
    /// subject → badges of their newest certificate.
    badges: HashMap<String, u32>,
    /// subject → every badge certificate kept (hex), newest last; at most [`MAX_HONOURS`].
    #[serde(default)]
    honours: HashMap<String, Vec<String>>,
    /// subject → serial → points.
    grants: HashMap<String, BTreeMap<u64, u32>>,
    /// subject → (issued, serial, set).
    flags: HashMap<String, (i64, u64, bool)>,
    paused: HashMap<String, i64>,
    names: HashMap<String, NameEntry>,
    by_fold: HashMap<String, String>,
    by_hash: HashMap<String, String>,
    locked: HashMap<String, Lock>,
    picks: HashMap<String, Picks>,
    active: HashMap<String, i64>,
    /// holder → directory profile record (hex).
    profiles: HashMap<String, String>,
    thumbs: HashMap<String, String>,
    moved: HashMap<String, String>,
    reports: Vec<Report>,
    leases: HashMap<String, Lease>,
    /// People waiting for an automatic name: root → since.
    pending_auto: HashMap<String, i64>,
    /// member → times they witnessed (for the daily limit).
    member_witnessed: HashMap<String, Vec<i64>>,
    /// Last stamp per person: (stamp hex, its fields).
    stamps: HashMap<String, String>,
    /// How far this relay pulled each peer's log (peer key → seq).
    #[serde(default)]
    cursors: HashMap<String, u64>,
    #[serde(skip)]
    dirty: bool,
}

/// Where a record comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A member's app (all checks).
    Member,
    /// A member resubmitting their evidence (no freshness check on dates).
    Recalc,
    /// A listed relay (signatures checked; quotas and ages were checked where it was made).
    Peer,
}

impl Ledger {
    pub fn new() -> Self {
        Ledger {
            next_seq: 1,
            ..Default::default()
        }
    }

    /// Restores a snapshot made with [`Ledger::snapshot`].
    pub fn restore(json: &[u8]) -> Option<Self> {
        let mut l: Ledger = serde_json::from_slice(json).ok()?;
        l.next_seq = l.next_seq.max(1);
        Some(l)
    }

    pub fn snapshot(&mut self) -> Vec<u8> {
        self.dirty = false;
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    fn profile_of(&self, holder: &str) -> Option<rep::Profile> {
        hex::decode(self.profiles.get(holder)?).and_then(|b| rep::parse_profile(&b))
    }

    pub fn last_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    fn log(&mut self, item: Item) {
        // Seqs start at 1 (a sync asks for what follows a seq), also in a `Default` ledger.
        self.next_seq = self.next_seq.max(1);
        self.log.insert(self.next_seq, item);
        self.next_seq += 1;
        self.dirty = true;
    }

    fn is_issuer(&self, k: &[u8; 32]) -> bool {
        self.issuers.contains(k)
    }

    fn is_relay(&self, k: &[u8; 32]) -> bool {
        self.relays.contains(k)
    }

    /// Whether `k` is a registrar (the first two relays of the list).
    pub fn is_registrar(&self, k: &[u8; 32]) -> bool {
        self.relays.iter().take(2).any(|r| r == k)
    }

    /// The identity a root moved to, if it moved (followed to the end).
    fn canonical(&self, root: &str) -> String {
        let mut r = root.to_string();
        for _ in 0..8 {
            match self.moved.get(&r) {
                Some(n) => r = n.clone(),
                None => break,
            }
        }
        r
    }

    /// The root and every root that moved into it.
    fn aliases(&self, root: &str) -> Vec<String> {
        let mut v = vec![root.to_string()];
        let mut i = 0;
        while i < v.len() && v.len() < 16 {
            let cur = v[i].clone();
            for (old, new) in &self.moved {
                if *new == cur && !v.contains(old) {
                    v.push(old.clone());
                }
            }
            i += 1;
        }
        v
    }

    /// A person's badge certificates, oldest first (the last decides their badges).
    pub fn honours_of(&self, root: &str) -> Vec<String> {
        self.honours
            .get(&self.canonical(root))
            .cloned()
            .unwrap_or_default()
    }

    pub fn badges_of(&self, root: &str) -> u32 {
        self.aliases(root)
            .iter()
            .map(|r| self.badges.get(r).copied().unwrap_or(0))
            .fold(0, |a, b| a | b)
    }

    /// Whether a person holds a badge: an owner-signed badge certificate (checked against the
    /// issuer keys when it was taken, the newest one decides) or an issuer key of their own.
    pub fn has_badge(&self, root: &str) -> bool {
        let root = self.canonical(root);
        self.badges_of(&root) != 0 || hex::decode_array::<32>(&root).is_some_and(|k| self.is_issuer(&k))
    }

    pub fn flagged(&self, root: &str) -> bool {
        self.aliases(root)
            .iter()
            .any(|r| self.flags.get(r).is_some_and(|f| f.2))
    }

    /// `(score, badges)` of a person.
    pub fn score_of(&self, root: &str) -> (u32, u32) {
        let root = self.canonical(root);
        let badges = self.badges_of(&root);
        let issuer = hex::decode_array::<32>(&root).is_some_and(|k| self.is_issuer(&k));
        let base = if issuer { 1000 } else { rep::badge_base(badges) };
        let mut best: HashMap<String, (u32, bool)> = HashMap::new();
        let mut grants = 0u32;
        for a in self.aliases(&root) {
            for (endorser, e) in self.endorsements.get(&a).into_iter().flatten() {
                let who = self.canonical(endorser);
                if who == root || self.flagged(&who) {
                    continue;
                }
                let slot = best.entry(who).or_insert((0, true));
                if e.w > slot.0 {
                    *slot = (e.w, e.normal);
                }
            }
            grants = grants.saturating_add(self.grants.get(&a).map(|g| g.values().sum()).unwrap_or(0));
        }
        let (b, n) = best.values().fold(
            (0u32, 0u32),
            |(b, n), (w, normal)| {
                if *normal { (b, n + w) } else { (b + w, n) }
            },
        );
        (rep::score(base, b, n, grants, self.flagged(&root)), badges)
    }

    pub fn level_of(&self, root: &str) -> Level {
        Level::of(self.score_of(root).0)
    }

    /// Notes that a person was seen (registration or any reputation request).
    pub fn touch(&mut self, root: &[u8; 32], now: i64) {
        let r = hx(root);
        if !self.first_seen.contains_key(&r) {
            self.first_seen.insert(r.clone(), now);
            self.log(Item::Seen { root: r, at: now });
        }
    }

    /// Marks the holder active (they refreshed their own stamp).
    pub fn mark_active(&mut self, root: &[u8; 32], now: i64) {
        self.active.insert(hx(root), now);
        self.dirty = true;
    }

    fn weight_of(&self, endorser: &str, at: i64, stamp: Option<&[u8]>) -> Option<(u32, bool)> {
        let k = hex::decode_array::<32>(endorser)?;
        if let Some(w) = rep::badge_weight(self.badges_of(endorser), self.is_issuer(&k)) {
            return Some((w, false));
        }
        if self.score_of(endorser).0 >= rep::NORMAL_MIN_SCORE {
            return Some((rep::NORMAL_WEIGHT, true));
        }
        let s = rep::parse_stamp(stamp?)?;
        (hx(&s.subject) == endorser
            && s.score >= rep::NORMAL_MIN_SCORE
            && self.is_relay(&s.relay)
            && s.issued_ms <= at + rep::SKEW_MS
            && s.issued_ms >= at - rep::STAMP_TTL_MS)
            .then_some((rep::NORMAL_WEIGHT, true))
    }

    fn honour(&mut self, rec: &[u8]) -> Result<Applied, Reject> {
        let h = rep::parse_honour(rec).ok_or(Reject::Invalid)?;
        if !self.is_issuer(&h.issuer) {
            return Err(Reject::NotAllowed);
        }
        let k = hx(rec);
        if self.seen_recs.contains(&k) {
            return Ok(Applied::Duplicate);
        }
        self.seen_recs.insert(k.clone());
        let subject = hx(&h.subject);
        let list = self.honours.entry(subject.clone()).or_default();
        list.push(k.clone());
        // Newest last: issued time, then serial, then the bytes (every relay agrees).
        let key = |x: &String| {
            let h = hex::decode(x).and_then(|b| rep::parse_honour(&b));
            (
                h.as_ref().map_or(0, |h| h.issued_ms),
                h.as_ref().map_or(0, |h| h.serial),
                x.clone(),
            )
        };
        list.sort_by_key(key);
        if list.len() > MAX_HONOURS {
            list.drain(..list.len() - MAX_HONOURS);
        }
        let newest = list
            .last()
            .and_then(|x| hex::decode(x))
            .and_then(|b| rep::parse_honour(&b))
            .map_or(0, |h| h.badges);
        self.badges.insert(subject, newest);
        self.log(Item::Honour { rec: k });
        Ok(Applied::New)
    }

    /// Takes an endorsement with its evidence: the endorser's own score stamp (normal users)
    /// and badge certificates. A peer's copy comes with its weight.
    pub fn endorse(
        &mut self,
        rec: &[u8],
        stamp: Option<&[u8]>,
        badges: &[Vec<u8>],
        src: Source,
        peer_weight: Option<(u32, bool)>,
        now: i64,
    ) -> Result<Applied, Reject> {
        let e = rep::parse_endorsement(rec).ok_or(Reject::Invalid)?;
        let key = hx(rec);
        if self.seen_recs.contains(&key) {
            return Ok(Applied::Duplicate);
        }
        if e.issued_ms > now + rep::SKEW_MS || (src == Source::Member && e.issued_ms < now - DAY) {
            return Err(Reject::Clock);
        }
        for b in badges.iter().take(8) {
            if rep::parse_honour(b).is_some_and(|h| h.subject == e.endorser) {
                let _ = self.honour(b);
            }
        }
        let endorser = self.canonical(&hx(&e.endorser));
        let subject = self.canonical(&hx(&e.subject));
        if endorser == subject {
            return Err(Reject::Invalid);
        }
        let (w, normal) = match (src, peer_weight) {
            (Source::Peer, Some((w, n))) => (w.min(100), n),
            _ => {
                if self.flagged(&endorser) {
                    return Err(Reject::EndorserScore);
                }
                let wn = self
                    .weight_of(&endorser, e.issued_ms, stamp)
                    .ok_or(Reject::EndorserScore)?;
                if self.paused.get(&endorser).is_some_and(|u| *u > e.issued_ms) {
                    return Err(Reject::Paused);
                }
                let ek = hex::decode_array::<32>(&endorser).unwrap_or([0; 32]);
                if let Some(q) = rep::endorse_quota(self.badges_of(&endorser), self.is_issuer(&ek)) {
                    let used = self
                        .given
                        .get(&endorser)
                        .map(|v| {
                            v.iter()
                                .filter(|t| **t > e.issued_ms - rep::QUOTA_WINDOW_MS && **t <= e.issued_ms)
                                .count()
                        })
                        .unwrap_or(0);
                    if used as u32 >= q {
                        return Err(Reject::Quota);
                    }
                }
                match self.first_seen.get(&subject) {
                    Some(t) if *t <= e.issued_ms - rep::ENDORSE_MIN_AGE_MS => {}
                    _ => return Err(Reject::TooNew),
                }
                wn
            }
        };
        let had = self
            .endorsements
            .get(&subject)
            .and_then(|m| m.get(&endorser))
            .map(|x| x.w);
        if had.is_some_and(|h| h >= w) {
            self.seen_recs.insert(key);
            return Ok(Applied::Duplicate);
        }
        self.seen_recs.insert(key.clone());
        if had.is_none() {
            self.given.entry(endorser.clone()).or_default().push(e.issued_ms);
        }
        self.endorsements.entry(subject.clone()).or_default().insert(
            endorser,
            Endorsed {
                rec: key.clone(),
                w,
                normal,
                at: e.issued_ms,
            },
        );
        if !self.names.contains_key(&subject) {
            self.pending_auto.entry(subject).or_insert(now);
        }
        self.log(Item::Endorse { rec: key, w, normal });
        Ok(Applied::New)
    }

    fn points(&mut self, rec: &[u8]) -> Result<Applied, Reject> {
        let p = rep::parse_points(rec).ok_or(Reject::Invalid)?;
        if !self.is_issuer(&p.issuer) {
            return Err(Reject::NotAllowed);
        }
        let g = self.grants.entry(hx(&p.subject)).or_default();
        if g.contains_key(&p.serial) {
            return Ok(Applied::Duplicate);
        }
        g.insert(p.serial, p.points);
        self.log(Item::Points { rec: hx(rec) });
        Ok(Applied::New)
    }

    fn flag(&mut self, rec: &[u8], now: i64) -> Result<Applied, Reject> {
        let f = rep::parse_flag(rec).ok_or(Reject::Invalid)?;
        if !self.is_issuer(&f.issuer) {
            return Err(Reject::NotAllowed);
        }
        let s = hx(&f.subject);
        if self
            .flags
            .get(&s)
            .is_some_and(|o| (o.0, o.1) >= (f.issued_ms, f.serial))
        {
            return Ok(Applied::Duplicate);
        }
        self.flags.insert(s.clone(), (f.issued_ms, f.serial, f.set));
        if f.set {
            let until = f.issued_ms + rep::FLAG_PAUSE_MS;
            let endorsers: Vec<String> = self
                .endorsements
                .get(&s)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            for e in endorsers {
                let p = self.paused.entry(e).or_default();
                *p = (*p).max(until);
            }
            self.free_name(&s, now, false);
        }
        self.log(Item::Flag { rec: hx(rec) });
        Ok(Applied::New)
    }

    /// Takes a person's name away: its folded key is locked 90 days; `repick` gives them a free
    /// re-pick.
    fn free_name(&mut self, holder: &str, now: i64, repick: bool) {
        if let Some(n) = self.names.remove(holder) {
            self.by_fold.remove(&n.fold);
            self.by_hash.remove(&n.hash);
            self.locked.insert(
                n.fold,
                Lock {
                    until: now + rep::NAME_LOCK_MS,
                    for_holder: None,
                },
            );
        }
        if repick {
            self.picks.entry(holder.to_string()).or_default().repick = true;
        }
        self.dirty = true;
    }

    fn fold_free(&self, fold: &str, holder: &str, now: i64) -> bool {
        self.by_fold.get(fold).is_none_or(|h| h == holder)
            && self
                .locked
                .get(fold)
                .is_none_or(|l| l.until <= now || l.for_holder.as_deref() == Some(holder))
    }

    /// Takes a name certificate (made here, by a peer registrar, or an owner name). The
    /// earlier certificate wins a folded key; the later holder gets a free re-pick.
    fn name(
        &mut self,
        rec: &[u8],
        src: Source,
        now: i64,
        signer: Option<&[u8; 32]>,
    ) -> Result<Applied, Reject> {
        let c = rep::parse_name_cert(rec).ok_or(Reject::Invalid)?;
        let owner_name = c.kind == NameKind::Owner;
        if owner_name != self.is_issuer(&c.registrar) || (!owner_name && !self.is_registrar(&c.registrar)) {
            return Err(Reject::NotAllowed);
        }
        // Apps don't hand in registrar certificates; they ask the registrar.
        if src == Source::Member && !owner_name {
            return Err(Reject::NotAllowed);
        }
        if !owner_name && c.name.len() < 4 {
            return Err(Reject::NameRules);
        }
        let holder = hx(&c.holder);
        let hash = hx(&c.hash);
        if self.by_hash.contains_key(&hash) {
            return Ok(Applied::Duplicate);
        }
        if self.flagged(&holder) && !owner_name {
            return Err(Reject::NotAllowed);
        }
        if let Some(cur) = self.names.get(&holder)
            && cur.seq >= c.seq
        {
            return Ok(Applied::Duplicate);
        }
        let fold = rep::fold(&c.name);
        if let Some(other) = self.by_fold.get(&fold).cloned()
            && other != holder
        {
            let theirs = self.names.get(&other).map(|n| n.issued).unwrap_or(i64::MAX);
            if theirs <= c.issued_ms && !owner_name {
                if src == Source::Peer {
                    self.picks.entry(holder.clone()).or_default().repick = true;
                }
                return Err(Reject::NameTaken);
            }
            self.free_name(&other, now, true);
        }
        if self.names.contains_key(&holder) {
            self.free_name(&holder, now, false);
        }
        let p = self.picks.entry(holder.clone()).or_default();
        p.seq = p.seq.max(c.seq);
        if c.kind == NameKind::Chosen {
            if p.first {
                p.levels.push(c.level);
            }
            p.first = true;
        }
        if c.kind == NameKind::Repick {
            p.repick = false;
        }
        self.locked.remove(&fold);
        self.pending_auto.remove(&holder);
        self.by_fold.insert(fold.clone(), holder.clone());
        self.by_hash.insert(hash.clone(), holder.clone());
        self.names.insert(
            holder.clone(),
            NameEntry {
                cert: hx(rec),
                name: c.name.clone(),
                fold,
                seq: c.seq,
                kind: c.kind as u8,
                registrar: hx(&c.registrar),
                issued: c.issued_ms,
                hash: hash.clone(),
                witnesses: BTreeMap::new(),
            },
        );
        self.active.entry(holder).or_insert(now);
        self.log(Item::Name { rec: hx(rec) });
        // A listed relay witnesses every certificate it didn't issue.
        if let Some(seed) = signer {
            let me = crate::ed::public(seed);
            if self.is_relay(&me) && me != c.registrar {
                let w = rep::make_witness(seed, &c.hash, now);
                let _ = self.witness(&w, Source::Peer, now);
            }
        }
        Ok(Applied::New)
    }

    /// Takes a witness signature from a listed relay, an issuer key or a Verified member.
    pub fn witness(&mut self, rec: &[u8], src: Source, now: i64) -> Result<Applied, Reject> {
        let w = rep::parse_witness(rec).ok_or(Reject::Invalid)?;
        let holder = self
            .by_hash
            .get(&hx(&w.cert_hash))
            .cloned()
            .ok_or(Reject::Invalid)?;
        let wk = hx(&w.witness);
        let member = !self.is_relay(&w.witness) && !self.is_issuer(&w.witness);
        if member && self.badges_of(&wk) & rep::BADGE_VERIFIED == 0 {
            return Err(Reject::NotAllowed);
        }
        if w.at_ms > now + rep::SKEW_MS {
            return Err(Reject::Clock);
        }
        let Some(entry) = self.names.get(&holder) else {
            return Err(Reject::Invalid);
        };
        if entry.registrar == wk || entry.witnesses.contains_key(&wk) {
            return Ok(Applied::Duplicate);
        }
        if member {
            // Members witness only names a second relay already confirmed, and never one
            // folded name for two holders.
            if Self::relay_witnesses(entry, &self.relays) == 0 {
                return Err(Reject::NotAllowed);
            }
            if src == Source::Member {
                let v = self.member_witnessed.entry(wk.clone()).or_default();
                v.retain(|t| *t > now - DAY);
                if v.len() >= MEMBER_WITNESSES_PER_DAY {
                    return Err(Reject::Limit);
                }
                v.push(now);
            }
        }
        if let Some(e) = self.names.get_mut(&holder) {
            e.witnesses.insert(wk, hx(rec));
        }
        self.log(Item::Witness { rec: hx(rec) });
        Ok(Applied::New)
    }

    fn relay_witnesses(e: &NameEntry, relays: &[[u8; 32]]) -> usize {
        e.witnesses
            .keys()
            .filter(|k| hex::decode_array::<32>(k).is_some_and(|k| relays.contains(&k)))
            .count()
    }

    fn revoke(&mut self, rec: &[u8], now: i64) -> Result<Applied, Reject> {
        let r = rep::parse_revoke(rec).ok_or(Reject::Invalid)?;
        if !self.is_issuer(&r.issuer) {
            return Err(Reject::NotAllowed);
        }
        let k = hx(rec);
        if self.seen_recs.contains(&k) {
            return Ok(Applied::Duplicate);
        }
        self.seen_recs.insert(k.clone());
        let holder = hx(&r.holder);
        if self.names.get(&holder).is_some_and(|n| n.name == r.name) {
            self.free_name(&holder, now, true);
        }
        self.log(Item::Revoke { rec: k });
        Ok(Applied::New)
    }

    fn moved(&mut self, rec: &[u8], now: i64) -> Result<Applied, Reject> {
        let m = rep::parse_move(rec).ok_or(Reject::Invalid)?;
        if !self.is_issuer(&m.issuer) {
            return Err(Reject::NotAllowed);
        }
        let (old, new) = (hx(&m.old), hx(&m.new));
        if self.moved.get(&old) == Some(&new) {
            return Ok(Applied::Duplicate);
        }
        if self.canonical(&new) == old {
            return Err(Reject::Invalid);
        }
        self.moved.insert(old.clone(), new.clone());
        // The name goes with them: the new root may take it (free re-pick) during the lock.
        if let Some(n) = self.names.get(&old).map(|n| n.fold.clone()) {
            self.free_name(&old, now, false);
            self.locked.insert(
                n,
                Lock {
                    until: now + rep::NAME_LOCK_MS,
                    for_holder: Some(new.clone()),
                },
            );
            self.picks.entry(new.clone()).or_default().repick = true;
        }
        let fs = self.first_seen.get(&old).copied();
        if let Some(t) = fs {
            let e = self.first_seen.entry(new).or_insert(t);
            *e = (*e).min(t);
        }
        self.log(Item::Move { rec: hx(rec) });
        Ok(Applied::New)
    }

    /// Takes a directory profile (and its thumbnail, when it names one this relay lacks).
    pub fn profile(
        &mut self,
        rec: &[u8],
        thumb: Option<&[u8]>,
        src: Source,
        now: i64,
    ) -> Result<Applied, Reject> {
        let p = rep::parse_profile(rec).ok_or(Reject::Invalid)?;
        if p.issued_ms > now + rep::SKEW_MS {
            return Err(Reject::Clock);
        }
        let holder = hx(&p.holder);
        if src != Source::Peer && self.level_of(&holder) < Level::Trusted {
            return Err(Reject::NotAllowed);
        }
        let old = self.profile_of(&holder);
        if old.as_ref().is_some_and(|o| o.issued_ms >= p.issued_ms) {
            return Ok(Applied::Duplicate);
        }
        let mut thumb_hex = String::new();
        if let Some(h) = p.thumb {
            let hk = hx(&h);
            if !self.thumbs.contains_key(&hk) {
                let t = thumb.ok_or(Reject::Thumbnail)?;
                if rep::sha256(t) != h || !rep::check_thumbnail(t) {
                    return Err(Reject::Thumbnail);
                }
                self.thumbs.insert(hk.clone(), hx(t));
            }
            thumb_hex = self.thumbs.get(&hk).cloned().unwrap_or_default();
        }
        // Drop the old thumbnail if nobody else uses it.
        if let Some(t) = old.and_then(|o| o.thumb) {
            let others = self
                .profiles
                .keys()
                .filter(|k| **k != holder)
                .any(|k| self.profile_of(k).is_some_and(|x| x.thumb == Some(t)));
            if Some(t) != p.thumb && !others {
                self.thumbs.remove(&hx(&t));
            }
        }
        self.profiles.insert(holder, hx(rec));
        self.log(Item::Profile {
            rec: hx(rec),
            thumb: thumb_hex,
        });
        Ok(Applied::New)
    }

    /// A public thumbnail by its SHA-256 (hex).
    pub fn thumbnail(&self, sha: &str) -> Option<Vec<u8>> {
        hex::decode(self.thumbs.get(&sha.trim().to_lowercase())?)
    }

    /// Takes any signed record a member hands in (owner records, badges, witnesses, profiles,
    /// endorsements, owner names). `Recalc` is the holder resubmitting their evidence.
    pub fn submit(
        &mut self,
        rec: &[u8],
        extra: Option<&[u8]>,
        src: Source,
        now: i64,
        seed: Option<&[u8; 32]>,
    ) -> Result<Applied, Reject> {
        let m = |p: &[u8]| rec.starts_with(p);
        if m(rep::MAGIC_HONOUR) {
            self.honour(rec)
        } else if m(rep::MAGIC_ENDORSE) {
            self.endorse(rec, extra, &[], src, None, now)
        } else if m(rep::MAGIC_POINTS) {
            self.points(rec)
        } else if m(rep::MAGIC_FLAG) {
            self.flag(rec, now)
        } else if m(rep::MAGIC_NAME) {
            // Owner names from the owner's app; registrar certificates on a recalc.
            let src = if src == Source::Recalc { Source::Peer } else { src };
            self.name(rec, src, now, seed)
        } else if m(rep::MAGIC_WITNESS) {
            self.witness(rec, src, now)
        } else if m(rep::MAGIC_REVOKE) {
            self.revoke(rec, now)
        } else if m(rep::MAGIC_MOVE) {
            self.moved(rec, now)
        } else if m(rep::MAGIC_PROFILE) {
            self.profile(rec, extra, src, now)
        } else {
            Err(Reject::Invalid)
        }
    }

    // -----------------------------------------------------------------------------------------
    // Names issued here

    fn may_pick(&self, holder: &str, level: Level) -> &'static str {
        let p = self.picks.get(holder).cloned().unwrap_or_default();
        if p.repick {
            "repick"
        } else if level < Level::Trusted || self.flagged(holder) {
            ""
        } else if !p.first {
            "first"
        } else if level >= Level::Established && !p.levels.contains(&(level as u8)) {
            "change"
        } else {
            ""
        }
    }

    /// Issues the name a holder asked for (registrar only). `request_sig` is the holder's
    /// signature over [`rep::name_request_msg`].
    #[allow(clippy::too_many_arguments)]
    pub fn issue_name(
        &mut self,
        seed: &[u8; 32],
        holder: &[u8; 32],
        name: &str,
        seq: u16,
        kind: u8,
        request_sig: &[u8; 64],
        now: i64,
    ) -> Result<Vec<u8>, Reject> {
        let me = crate::ed::public(seed);
        if !self.is_registrar(&me) {
            return Err(Reject::NotRegistrar);
        }
        let h = hx(holder);
        let level = self.level_of(&h);
        let allowed = self.may_pick(&h, level);
        let kind = match (kind, allowed) {
            (1, "first" | "change") => NameKind::Chosen,
            (3, "repick") | (1, "repick") => NameKind::Repick,
            (1 | 3, _) => return Err(Reject::NoChange),
            _ => return Err(Reject::Invalid),
        };
        let name = name.trim().to_lowercase();
        // A re-pick at New keeps the automatic-name rules (5+ characters with a digit).
        let rule_level = if kind == NameKind::Repick {
            level.max(Level::Trusted)
        } else {
            level
        };
        if !rep::may_pick(&name, rule_level) {
            return Err(Reject::NameRules);
        }
        let want_seq = self.picks.get(&h).map(|p| p.seq).unwrap_or(0).saturating_add(1);
        if seq != want_seq {
            return Err(Reject::Invalid);
        }
        if !crate::ed::verify(
            holder,
            &rep::name_request_msg(holder, &name, seq, kind),
            request_sig,
        ) {
            return Err(Reject::Invalid);
        }
        if !self.fold_free(&rep::fold(&name), &h, now) {
            return Err(Reject::NameTaken);
        }
        let cert = rep::make_name_cert(seed, holder, &name, seq, kind, level as u8, now, request_sig);
        self.name(&cert, Source::Peer, now, Some(seed))?;
        Ok(cert)
    }

    /// Issues the automatic names that are due. The primary registrar issues at once; the
    /// backup only for people waiting longer than 60 s (the primary didn't answer).
    pub fn issue_auto_names(&mut self, seed: &[u8; 32], now: i64) -> usize {
        let me = crate::ed::public(seed);
        let Some(pos) = self.relays.iter().take(2).position(|r| *r == me) else {
            return 0;
        };
        let due: Vec<String> = self
            .pending_auto
            .iter()
            .filter(|(_, since)| pos == 0 || **since + rep::REGISTRAR_FAILOVER_MS <= now)
            .map(|(k, _)| k.clone())
            .take(200)
            .collect();
        let mut n = 0;
        for h in due {
            self.pending_auto.remove(&h);
            if self.names.contains_key(&h) || self.flagged(&h) {
                continue;
            }
            let Some(holder) = hex::decode_array::<32>(&h) else {
                continue;
            };
            let seq = self.picks.get(&h).map(|p| p.seq).unwrap_or(0).saturating_add(1);
            for attempt in 0u8..16 {
                let mut m = b"veasna-auto-name".to_vec();
                m.extend_from_slice(&holder);
                m.extend_from_slice(&now.to_be_bytes());
                m.push(attempt);
                let r = rep::sha256(&crate::ed::sign(seed, &m));
                let name = rep::auto_name(r[..10].try_into().unwrap_or(&[0; 10]));
                if !self.fold_free(&rep::fold(&name), &h, now) {
                    continue;
                }
                let lvl = self.level_of(&h) as u8;
                let cert = rep::make_name_cert(seed, &holder, &name, seq, NameKind::Auto, lvl, now, &[0; 64]);
                if self.name(&cert, Source::Peer, now, Some(seed)).is_ok() {
                    n += 1;
                }
                break;
            }
        }
        n
    }

    /// Retired: the owner and Verified members now confirm names peer-to-peer, the first time
    /// they and the holder have both written in a chat (PROTOCOL.md §2.7.3); the holder hands the
    /// witness in. Always empty; kept so older apps get an answer.
    pub fn witness_queue(&self, member: &[u8; 32], now: i64) -> Result<Vec<String>, Reject> {
        let m = hx(member);
        if !self.is_issuer(member) && self.badges_of(&m) & rep::BADGE_VERIFIED == 0 {
            return Err(Reject::NotAllowed);
        }
        if RETIRED_WITNESS_QUEUE {
            return Ok(Vec::new());
        }
        let used = self
            .member_witnessed
            .get(&m)
            .map(|v| v.iter().filter(|t| **t > now - DAY).count())
            .unwrap_or(0);
        let left = MEMBER_WITNESSES_PER_DAY
            .saturating_sub(used)
            .min(WITNESS_QUEUE_MAX);
        let mut v: Vec<&NameEntry> = self
            .names
            .values()
            .filter(|e| !e.witnesses.contains_key(&m) && Self::relay_witnesses(e, &self.relays) > 0)
            .collect();
        v.sort_by_key(|e| e.issued);
        Ok(v.into_iter().take(left).map(|e| e.cert.clone()).collect())
    }

    // -----------------------------------------------------------------------------------------
    // Stamps, standing and the directory

    fn shown_name(&self, holder: &str) -> Option<&NameEntry> {
        self.names
            .get(holder)
            .filter(|n| !n.witnesses.is_empty() && !self.flagged(holder))
    }

    /// The person's score stamp, signed now (or the last one while still current and fresh).
    pub fn stamp(&mut self, seed: &[u8; 32], root: &[u8; 32], now: i64) -> Vec<u8> {
        let r = self.canonical(&hx(root));
        let (score, badges) = self.score_of(&r);
        let (name, witnesses) = self
            .shown_name(&r)
            .map(|n| (n.name.clone(), n.witnesses.len() as u32))
            .unwrap_or_default();
        let subject = hex::decode_array::<32>(&r).unwrap_or(*root);
        if let Some(old) = self.stamps.get(&r).and_then(|h| hex::decode(h))
            && let Some(s) = rep::parse_stamp(&old)
            && s.score == score
            && s.badges == badges
            && s.witnesses == witnesses
            && s.name == name
            && s.issued_ms + rep::STAMP_REFRESH_MS > now
            && s.issued_ms <= now
        {
            return old;
        }
        let s = rep::Stamp {
            subject,
            score,
            level: Level::of(score) as u8,
            badges,
            witnesses,
            name,
            issued_ms: now,
            expires_ms: now + rep::STAMP_TTL_MS,
            relay: crate::ed::public(seed),
        };
        let b = rep::make_stamp(seed, &s);
        self.stamps.insert(r, hx(&b));
        self.dirty = true;
        b
    }

    /// Everything the holder may see about themselves.
    pub fn standing(&self, root: &[u8; 32], now: i64) -> Standing {
        let r = self.canonical(&hx(root));
        let (score, badges) = self.score_of(&r);
        let level = Level::of(score);
        let mut endorsements = Vec::new();
        for a in self.aliases(&r) {
            for e in self.endorsements.get(&a).into_iter().flatten().map(|(_, e)| e) {
                endorsements.push((e.rec.clone(), e.w));
            }
        }
        let issuer = self.is_issuer(root);
        let can = !self.flagged(&r)
            && self.paused.get(&r).is_none_or(|u| *u <= now)
            && (issuer || rep::badge_weight(badges, false).is_some() || score >= rep::NORMAL_MIN_SCORE);
        let left = rep::endorse_quota(badges, issuer).map(|q| {
            let used = self
                .given
                .get(&r)
                .map(|v| v.iter().filter(|t| **t > now - rep::QUOTA_WINDOW_MS).count())
                .unwrap_or(0) as u32;
            q.saturating_sub(used)
        });
        let n = self.names.get(&r);
        Standing {
            score,
            level: level as u8,
            badges,
            flagged: self.flagged(&r),
            endorsements,
            grants: self
                .aliases(&r)
                .iter()
                .map(|a| self.grants.get(a).map(|g| g.values().sum::<u32>()).unwrap_or(0))
                .sum(),
            endorsements_left: if can { left } else { None },
            can_endorse: can,
            name: n.map(|n| n.name.clone()),
            name_cert: n.map(|n| n.cert.clone()),
            witnesses: n
                .map(|n| n.witnesses.values().cloned().collect())
                .unwrap_or_default(),
            may_pick: self.may_pick(&r, level).to_string(),
            next_name_seq: self.picks.get(&r).map(|p| p.seq).unwrap_or(0).saturating_add(1),
        }
    }

    /// A person's name certificate and witnesses (anyone may ask: it's what the certificate
    /// view shows).
    pub fn certificate(&self, root: &str) -> Option<(String, Vec<String>)> {
        let n = self.names.get(&self.canonical(&root.trim().to_lowercase()))?;
        Some((n.cert.clone(), n.witnesses.values().cloned().collect()))
    }

    fn entry(&self, holder: &str, level: Level) -> Option<DirEntry> {
        let n = self.shown_name(holder)?;
        let p = self.profile_of(holder);
        Some(DirEntry {
            root: holder.to_string(),
            name: n.name.clone(),
            level: level as u8,
            display: p.as_ref().map(|p| p.display.clone()).unwrap_or_default(),
            thumb: p.and_then(|p| p.thumb).map(|t| hx(&t)).unwrap_or_default(),
        })
    }

    /// Exact `@@name` lookup (works for every level).
    pub fn lookup(&self, name: &str) -> Option<DirEntry> {
        let q = name.trim().trim_start_matches("@@").to_lowercase();
        let h = self.by_fold.get(&rep::fold(&q))?;
        let n = self.names.get(h)?;
        (n.name == q).then(|| self.entry(h, self.level_of(h))).flatten()
    }

    /// Directory search: `@@name` exact or prefix, or display name (contains) for those who
    /// allow it. Lists Trusted and above; New people only by their exact name.
    pub fn search(&self, query: &str) -> Vec<DirEntry> {
        let raw = query.trim();
        let by_name_only = raw.starts_with("@@");
        let q = raw.trim_start_matches("@@").to_lowercase();
        let mut out: Vec<(u8, u8, DirEntry)> = Vec::new();
        if let Some(e) = self.lookup(&q) {
            out.push((0, e.level, e));
        }
        if q.chars().count() >= SEARCH_MIN_CHARS {
            for (h, n) in &self.names {
                if out.iter().any(|(_, _, e)| e.root == *h) {
                    continue;
                }
                let rank = if n.name.starts_with(&q) {
                    1
                } else if !by_name_only
                    && self
                        .profile_of(h)
                        .is_some_and(|p| p.find_by_display && p.display.to_lowercase().contains(&q))
                {
                    2
                } else {
                    continue;
                };
                let level = self.level_of(h);
                if level < Level::Trusted {
                    continue;
                }
                if let Some(e) = self.entry(h, level) {
                    out.push((rank, level as u8, e));
                }
            }
        }
        out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)).then(a.2.name.cmp(&b.2.name)));
        out.into_iter().take(SEARCH_MAX_RESULTS).map(|x| x.2).collect()
    }

    /// The level of a registered person, for the mailbox's limits.
    pub fn level_byte(&self, root: &[u8; 32]) -> u8 {
        self.level_of(&hx(root)) as u8
    }

    // -----------------------------------------------------------------------------------------
    // Reports, leases

    pub fn report(
        &mut self,
        reporter: &[u8; 32],
        subject: &[u8; 32],
        reason: &str,
        now: i64,
    ) -> Result<(), Reject> {
        let r = hx(reporter);
        let today = self
            .reports
            .iter()
            .filter(|x| x.reporter == r && x.at > now - DAY)
            .count();
        if today >= REPORTS_PER_DAY || reporter == subject {
            return Err(Reject::Limit);
        }
        let reason: String = reason
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_REPORT_REASON)
            .collect();
        let rep = Report {
            reporter: r,
            subject: hx(subject),
            reason,
            at: now,
        };
        self.reports.push(rep.clone());
        self.log(Item::Report(rep));
        Ok(())
    }

    /// The owner's review queue (issuer keys only). Reports never change a score by themselves.
    pub fn reports(&self, asker: &[u8; 32]) -> Result<Vec<Report>, Reject> {
        if !self.is_issuer(asker) {
            return Err(Reject::NotAllowed);
        }
        Ok(self.reports.iter().rev().take(500).cloned().collect())
    }

    /// The device that runs an identity's background tasks: `device` takes the lease when it's
    /// free or its own; returns who holds it.
    pub fn lease(&mut self, root: &[u8; 32], device: &[u8; 32], now: i64) -> Lease {
        self.lease_ranked(root, device, NO_RANK, now)
    }

    /// The device vote: a device takes the lease when it is free, when it already holds it
    /// (renewing it with its current rank), or when it ranks better (lower) than the holder.
    pub fn lease_ranked(&mut self, root: &[u8; 32], device: &[u8; 32], rank: u8, now: i64) -> Lease {
        let r = hx(root);
        let d = hx(device);
        let cur = self
            .leases
            .get(&r)
            .filter(|l| l.until > now && l.device != d && l.rank <= rank)
            .cloned();

        cur.unwrap_or_else(|| {
            let l = Lease {
                device: d,
                until: now + rep::TASK_LEASE_MS,
                rank,
            };
            self.leases.insert(r, l.clone());
            self.dirty = true;
            l
        })
    }

    // -----------------------------------------------------------------------------------------
    // Sync and upkeep

    /// Records after `seq`, at most `max` (≤ [`SYNC_MAX`]), and the seq to ask from next.
    pub fn since(&self, seq: u64, max: usize) -> (Vec<Item>, u64) {
        let mut out = Vec::new();
        let mut next = seq;
        for (s, item) in self.log.range(seq + 1..).take(max.min(SYNC_MAX)) {
            out.push(item.clone());
            next = *s;
        }
        (out, next)
    }

    /// Like [`Ledger::since`], each record with its seq.
    pub fn since_seq(&self, seq: u64, max: usize) -> Vec<(u64, Item)> {
        self.log
            .range(seq + 1..)
            .take(max.min(SYNC_MAX))
            .map(|(s, i)| (*s, i.clone()))
            .collect()
    }

    /// Applies a record from a listed relay.
    pub fn apply_peer(&mut self, item: &Item, now: i64, seed: Option<&[u8; 32]>) -> Result<Applied, Reject> {
        let b = |s: &str| hex::decode(s).ok_or(Reject::Invalid);
        match item {
            Item::Honour { rec } => self.honour(&b(rec)?),
            Item::Endorse { rec, w, normal } => {
                self.endorse(&b(rec)?, None, &[], Source::Peer, Some((*w, *normal)), now)
            }
            Item::Points { rec } => self.points(&b(rec)?),
            Item::Flag { rec } => self.flag(&b(rec)?, now),
            Item::Name { rec } => self.name(&b(rec)?, Source::Peer, now, seed),
            Item::Witness { rec } => self.witness(&b(rec)?, Source::Peer, now),
            Item::Revoke { rec } => self.revoke(&b(rec)?, now),
            Item::Move { rec } => self.moved(&b(rec)?, now),
            Item::Profile { rec, thumb } => {
                let t = if thumb.is_empty() { None } else { Some(b(thumb)?) };
                self.profile(&b(rec)?, t.as_deref(), Source::Peer, now)
            }
            Item::Seen { root, at } => {
                let k = hex::decode_array::<32>(root).ok_or(Reject::Invalid)?;
                let r = hx(&k);
                match self.first_seen.get(&r) {
                    Some(t) if *t <= *at => Ok(Applied::Duplicate),
                    _ if *at > now + rep::SKEW_MS => Err(Reject::Clock),
                    _ => {
                        self.first_seen.insert(r.clone(), *at);
                        self.log(Item::Seen { root: r, at: *at });
                        Ok(Applied::New)
                    }
                }
            }
            Item::Report(r) => {
                if self.reports.contains(r)
                    || hex::decode_array::<32>(&r.reporter).is_none()
                    || hex::decode_array::<32>(&r.subject).is_none()
                {
                    return Ok(Applied::Duplicate);
                }
                let mut r = r.clone();
                r.reason = r
                    .reason
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(MAX_REPORT_REASON)
                    .collect();
                self.reports.push(r.clone());
                self.log(Item::Report(r));
                Ok(Applied::New)
            }
        }
    }

    /// Frees names inactive for 12 months (people with a badge keep theirs), and drops what
    /// has expired.
    pub fn prune(&mut self, now: i64) {
        let stale: Vec<String> = self
            .names
            .keys()
            .filter(|h| {
                self.badges_of(h) & rep::RANKED_BADGES == 0
                    && self.active.get(*h).copied().unwrap_or(0) + rep::NAME_INACTIVE_MS < now
            })
            .cloned()
            .collect();
        for h in stale {
            self.free_name(&h, now, false);
        }
        let before = (self.locked.len(), self.leases.len(), self.paused.len());
        self.locked.retain(|_, l| l.until > now);
        self.leases.retain(|_, l| l.until > now);
        self.paused.retain(|_, u| *u > now);
        for v in self.given.values_mut() {
            v.retain(|t| *t > now - 2 * rep::QUOTA_WINDOW_MS);
        }
        for v in self.member_witnessed.values_mut() {
            v.retain(|t| *t > now - DAY);
        }
        self.stamps.retain(|_, s| {
            hex::decode(s)
                .and_then(|b| rep::parse_stamp(&b))
                .is_some_and(|s| s.expires_ms > now)
        });
        if before != (self.locked.len(), self.leases.len(), self.paused.len()) {
            self.dirty = true;
        }
    }

    /// How far this relay pulled `peer`'s log.
    pub fn cursor(&self, peer: &str) -> u64 {
        self.cursors.get(peer).copied().unwrap_or(0)
    }

    pub fn set_cursor(&mut self, peer: &str, seq: u64) {
        if self.cursors.insert(peer.to_string(), seq) != Some(seq) {
            self.dirty = true;
        }
    }

    /// How many people the ledger knows, and records it holds.
    pub fn counts(&self) -> (usize, usize) {
        (self.first_seen.len(), self.log.len())
    }
}

#[cfg(test)]
mod tests;
