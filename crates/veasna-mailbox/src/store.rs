//! The mailbox store: registrations, limits, mail and stamps, in memory with a JSON snapshot.
//!
//! Rules (the same as ImCloud's mailbox helpers, docs/SPEC.md §6.23.8.5):
//! - A person registers **their own** mailbox with a valid device certificate; the tag is
//!   derived from the certificate's root key, so nobody registers someone else's mailbox.
//! - Mail is accepted only for registered mailboxes. A secured mailbox (the default) takes mail
//!   only under one of its listed passes, except a small request inbox per day.
//! - A registration not used for [`Limits::idle_expiry_ms`] is dropped with its mail (one never
//!   used after its first hour, holding none, after [`Limits::unused_expiry_ms`]); visitor
//!   registrations (local assist in a shop) expire after [`Limits::visitor_expiry_ms`].
//! - Mail is kept at most [`Limits::mail_ttl_ms`], and deleted when the owner acknowledges it.
//! - A badge holder's mailbox (the holder marks it with [`Mailboxes::set_badge`] after checking
//!   the owner's badge certificate) holds up to [`Limits::badge_max_mail_per_mailbox`] and
//!   [`Limits::badge_max_bytes_per_mailbox`] instead; the per-hour and per-day limits stay.
//! - A fetch returns at most [`Limits::max_fetch_bytes`] of envelopes, so its answer always fits
//!   in one frame.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{
    cert::{DeviceCert, mailbox_tag},
    hex,
    intro::{IntroRelease, IntroTicket, MailIntro, TICKET_TTL_MS},
    pass::MailPass,
    stamp::{StampEvent, StampSigner, TransitStamp},
};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;

/// A mailbox last used within this long of being made counts as never used.
pub const FIRST_USE_MS: i64 = HOUR;

/// Limits of one store. The defaults are those of ImCloud's mailbox helpers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    /// Most registered mailboxes.
    pub max_mailboxes: usize,
    /// A registration not used (registered again or fetched) for this long is dropped.
    pub idle_expiry_ms: i64,
    /// The same for a registration never used after its first hour ([`FIRST_USE_MS`]) that holds no
    /// mail: someone who tried an app once, or an automated test. Never longer than
    /// `idle_expiry_ms`.
    pub unused_expiry_ms: i64,
    /// A visitor's registration (local assist) lasts this long after its last use.
    pub visitor_expiry_ms: i64,
    /// Longest time mail is kept.
    pub mail_ttl_ms: i64,
    /// Largest envelope (its JSON).
    pub max_envelope_bytes: usize,
    /// Most mail held for one mailbox, and its bytes.
    pub max_mail_per_mailbox: usize,
    pub max_bytes_per_mailbox: usize,
    /// The same for a badge holder's mailbox (an owner-signed badge or an issuer key): a higher
    /// safety ceiling, still under `max_total_bytes`. Rate limits are the same for everyone.
    pub badge_max_mail_per_mailbox: usize,
    pub badge_max_bytes_per_mailbox: usize,
    /// Most envelope bytes one fetch returns (the rest comes with the next fetch).
    pub max_fetch_bytes: usize,
    /// All mail held, in bytes.
    pub max_total_bytes: usize,
    /// Mail one mailbox may take per hour.
    pub mailbox_per_hour: u32,
    /// Mail one pass may leave in a mailbox per hour.
    pub pass_per_hour: u32,
    /// Request inbox: mail without a valid pass, per mailbox per day, and per sender per mailbox per day.
    pub request_inbox_per_day: u32,
    pub request_inbox_per_sender_per_day: u32,
    /// Most passes one registration may list.
    pub max_passes: usize,
    /// Intros: most open tickets per sender (people with an intro waiting), and how long one lasts.
    pub intro_open_per_sender: usize,
    pub intro_ttl_ms: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_mailboxes: 20_000,
            idle_expiry_ms: 30 * DAY,
            unused_expiry_ms: 7 * DAY,
            visitor_expiry_ms: HOUR,
            mail_ttl_ms: 7 * DAY,
            max_envelope_bytes: 256 * 1024,
            max_mail_per_mailbox: 2_000,
            max_bytes_per_mailbox: 32 * 1024 * 1024,
            badge_max_mail_per_mailbox: 20_000,
            badge_max_bytes_per_mailbox: 128 * 1024 * 1024,
            max_fetch_bytes: 768 * 1024,
            max_total_bytes: 512 * 1024 * 1024,
            mailbox_per_hour: 300,
            pass_per_hour: 300,
            request_inbox_per_day: 60,
            request_inbox_per_sender_per_day: 20,
            max_passes: 4096,
            intro_open_per_sender: crate::intro::MAX_OPEN_TICKETS,
            intro_ttl_ms: TICKET_TTL_MS,
        }
    }
}

/// Why a registration or a put was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The store is full.
    Full,
    /// Not a registered mailbox (or not one this session registered).
    NotRegistered,
    /// No valid pass for a secured mailbox, and its request inbox is used up for today.
    NoPass,
    /// A limit per hour or per day was reached.
    RateLimited,
    /// The envelope is too large or malformed.
    Invalid,
    /// Already held.
    Duplicate,
    /// The device's pinned ML-DSA-65 key didn't sign this registration.
    PostQuantum,
    /// The sender already has intros waiting with as many people as allowed.
    IntroLimit,
    /// This sender already has an intro waiting in this mailbox.
    IntroPending,
    /// The holder's admin blocked this account.
    Blocked,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Full => "full",
            Refusal::NotRegistered => "not_registered",
            Refusal::NoPass => "no_pass",
            Refusal::RateLimited => "rate_limited",
            Refusal::Invalid => "invalid",
            Refusal::Duplicate => "duplicate",
            Refusal::PostQuantum => "post_quantum",
            Refusal::IntroLimit => "intro_limit",
            Refusal::IntroPending => "intro_pending",
            Refusal::Blocked => "blocked",
        }
    }
}

/// One registered mailbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mailbox {
    pub root_hex: String,
    pub registered_ms: i64,
    pub last_seen_ms: i64,
    /// Takes mail only under a listed pass (plus the request inbox).
    pub secured: bool,
    #[serde(default)]
    pub passes: HashSet<String>,
    /// A visitor's registration (local assist): expires after `visitor_expiry_ms`.
    #[serde(default)]
    pub visitor: bool,
    /// Devices' ML-DSA-65 keys (signing key hex -> ML-DSA key hex), pinned at their first
    /// registration that carried one ([`crate::pq`]).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub pq_keys: HashMap<String, String>,
    /// Online status (`presence_beat`, nokor #155): devices that registered here (signing key
    /// hex -> last registration ms). Only they may beat, and only for
    /// [`crate::status::STATUS_KEEP_MS`] after their last registration.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub devices: HashMap<String, i64>,
    /// Who may see this person's status (`public`, `contacts`, `none`).
    #[serde(default)]
    pub visibility: crate::status::Visibility,
    /// When this person was last online here (beat or session), for "last seen".
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub last_online_ms: i64,
    /// Delegations (`delegate`) issued before this time are void: set by a registration with
    /// `revoke_delegates`.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub delegations_from_ms: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

/// One envelope held.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mail {
    pub seq: u64,
    pub id: String,
    pub mailbox: String,
    pub received_ms: i64,
    pub expires_ms: i64,
    pub size: usize,
    /// The envelope as the sender gave it (opaque to the holder apart from `id`, `mailbox_tag`
    /// and `expires_at_ms`). With a [`Spool`] it lives on disk and is `null` here, except in what
    /// [`Mailboxes::fetch`] returns.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub envelope: serde_json::Value,
    #[serde(default)]
    pub stamps: Vec<TransitStamp>,
    /// Slot key `pass_pub_hex:slot_hex` when left under a slotted contact pass (nokor #242).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub slot_key: String,
    /// Envelope's `hlc_ms` (0 when absent); used for latest-wins slot replacement.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub hlc_ms: i64,
}

/// What became of one envelope of a put.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutOutcome {
    Accepted { stamp: Option<TransitStamp> },
    Refused(Refusal),
}

/// The result of a registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    pub mailbox_hex: String,
    pub root_pub_hex: String,
    pub expires_after_ms: i64,
    pub secured: bool,
    /// Passes kept (invalid entries are skipped).
    pub passes: usize,
}

/// One intro ticket a sender holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenTicket {
    /// The ticket's hash, hex.
    pub h: String,
    pub issued_ms: i64,
    pub expires_ms: i64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct Counter {
    start_ms: i64,
    n: u32,
}

/// The largest envelope (its JSON) a sender at `level` may leave: their relay file size,
/// encoded (base64 or hex grows it up to twice), plus room for the envelope's fields.
pub fn envelope_bytes_for(level: crate::reputation::Level) -> usize {
    crate::reputation::limits(level).relay_file_bytes * 2 + 16 * 1024
}

/// Fetched mail's stamps are kept this long after the mail is gone, so a sender can still ask.
const STAMP_KEEP_MS: i64 = 7 * DAY;

/// The store.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Mailboxes {
    #[serde(default)]
    pub limits: Limits,
    boxes: HashMap<String, Mailbox>,
    /// mailbox → seq → mail.
    mail: HashMap<String, BTreeMap<u64, Mail>>,
    /// envelope id → mailbox, for duplicates and stamp lookups.
    ids: HashMap<String, String>,
    /// Stamps of mail no longer held: envelope id → (kept until, stamps).
    #[serde(default)]
    old_stamps: HashMap<String, (i64, Vec<TransitStamp>)>,
    counters: HashMap<String, Counter>,
    /// Intro tickets handed out: sender's mailbox tag → open tickets.
    #[serde(default)]
    tickets: HashMap<String, Vec<OpenTicket>>,
    /// Intros waiting here: `mailbox tag:sender pass key` → (ticket hash, until).
    #[serde(default)]
    intros_waiting: HashMap<String, (String, i64)>,
    /// Tickets already used here: hash → until (each is good for one intro).
    #[serde(default)]
    used_tickets: HashMap<String, i64>,
    /// Relays whose intro tickets count here (their endpoint ids, hex). Set by the holder.
    #[serde(skip)]
    pub intro_issuers: HashSet<String>,
    /// Reputation levels of registered owners (mailbox tag → level, veasna-core §2.7). Set by
    /// a holder that keeps the reputation ledger; it picks each owner's limits.
    #[serde(skip)]
    pub levels: HashMap<String, u8>,
    /// Mailboxes whose owner holds a badge (mailbox tags), set by the holder after checking the
    /// owner's badge certificate: they get the badge limits.
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    badged: HashSet<String>,
    /// Account roots (hex) an admin blocked: they can't register a mailbox here.
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    blocked_roots: HashSet<String>,
    next_seq: u64,
    total_bytes: usize,
    #[serde(skip)]
    dirty: bool,
    /// Where envelopes are kept when they are not in memory (see [`Mailboxes::with_spool`]).
    #[serde(skip)]
    spool: Option<Spool>,
}

/// Envelopes on disk, one file each (`<dir>/<first 2 hex of id>/<id>.json`), so the store keeps
/// only their index in memory and its snapshot stays small (nokor-im/nokor#236:
/// a relay holding every envelope in memory ran a 1 GB host out of memory).
#[derive(Debug, Clone)]
pub struct Spool {
    dir: std::path::PathBuf,
}

impl Spool {
    fn path(&self, id: &str) -> std::path::PathBuf {
        let shard = id.get(..2).unwrap_or("00");
        self.dir.join(shard).join(format!("{id}.json"))
    }

    fn write(&self, id: &str, envelope: &serde_json::Value) -> std::io::Result<()> {
        let path = self.path(id);
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(envelope).unwrap_or_default())?;
        std::fs::rename(&tmp, &path)
    }

    fn read(&self, id: &str) -> Option<serde_json::Value> {
        std::fs::read(self.path(id))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
    }

    fn remove(&self, id: &str) {
        let _ = std::fs::remove_file(self.path(id));
    }

    /// Ids of every envelope file (for clearing out files the index no longer knows).
    fn ids(&self) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(shards) = std::fs::read_dir(&self.dir) else {
            return out;
        };
        for shard in shards.flatten() {
            let Ok(files) = std::fs::read_dir(shard.path()) else {
                continue;
            };
            for f in files.flatten() {
                let name = f.file_name().to_string_lossy().to_string();
                if let Some(id) = name.strip_suffix(".json") {
                    out.push(id.to_string());
                } else if name.ends_with(".json.tmp") {
                    let _ = std::fs::remove_file(f.path());
                }
            }
        }
        out
    }
}

impl Mailboxes {
    pub fn new(limits: Limits) -> Self {
        Mailboxes {
            limits,
            next_seq: 1,
            ..Default::default()
        }
    }

    /// Restores a snapshot made with [`Mailboxes::snapshot`], under today's limits.
    pub fn restore(json: &[u8], limits: Limits) -> Option<Self> {
        let mut m: Mailboxes = serde_json::from_slice(json).ok()?;
        m.limits = limits;
        m.next_seq = m.next_seq.max(1);
        m.total_bytes = m.mail.values().flat_map(|b| b.values()).map(|x| x.size).sum();
        Some(m)
    }

    /// Keeps envelopes on disk in `dir` from now on: envelopes held in memory (a snapshot from
    /// before the spool) move there, and files the index doesn't know are deleted. An envelope
    /// whose file is missing is dropped from the index. Returns how many envelopes moved.
    pub fn with_spool(&mut self, dir: impl Into<std::path::PathBuf>) -> std::io::Result<usize> {
        let spool = Spool { dir: dir.into() };
        std::fs::create_dir_all(&spool.dir)?;
        let mut moved = 0;
        for box_mail in self.mail.values_mut() {
            for m in box_mail.values_mut() {
                if !m.envelope.is_null() {
                    spool.write(&m.id, &m.envelope)?;
                    m.envelope = serde_json::Value::Null;
                    moved += 1;
                }
            }
        }
        let on_disk: HashSet<String> = spool.ids().into_iter().collect();
        for id in &on_disk {
            if !self.ids.contains_key(id) {
                spool.remove(id);
            }
        }
        let missing: Vec<(String, u64)> = self
            .mail
            .iter()
            .flat_map(|(k, b)| {
                b.values()
                    .filter(|m| !on_disk.contains(&m.id) && m.envelope.is_null())
                    .map(move |m| (k.clone(), m.seq))
            })
            .collect();
        self.spool = Some(spool);
        for (k, seq) in missing {
            self.remove_mail(&k, seq, 0);
        }
        if moved > 0 {
            self.dirty = true;
        }
        Ok(moved)
    }

    pub fn snapshot(&mut self) -> Vec<u8> {
        self.dirty = false;
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Writes the snapshot to `w` as it is made, without building it in memory first (a whole
    /// snapshot every 30 s kept tens of MB of allocator heap in use, veasna-relay#47).
    pub fn write_snapshot<W: std::io::Write>(&mut self, w: W) -> serde_json::Result<()> {
        serde_json::to_writer(w, &*self)?;
        self.dirty = false;
        Ok(())
    }

    /// Whether anything changed since the last snapshot.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn mailbox_count(&self) -> usize {
        self.boxes.len()
    }

    pub fn mail_count(&self) -> usize {
        self.ids.len()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Whether `device` (signing key hex) registered `tag` within the last 14 days.
    pub fn may_beat(&self, tag: &str, device: &str, now: i64) -> bool {
        self.boxes
            .get(&tag.trim().to_lowercase())
            .and_then(|b| b.devices.get(&device.trim().to_lowercase()))
            .is_some_and(|t| now - *t <= crate::status::STATUS_KEEP_MS)
    }

    /// Whether a delegation for `tag` signed by `device` and issued at `issued_ms` counts: the
    /// device registered the mailbox here in the last 14 days and no later registration revoked
    /// delegations ([`crate::delegate`]).
    pub fn may_delegate(&self, tag: &str, device: &str, issued_ms: i64, now: i64) -> bool {
        let Some(b) = self.boxes.get(&tag.trim().to_lowercase()) else {
            return false;
        };
        issued_ms >= b.delegations_from_ms
            && b.devices
                .get(&device.trim().to_lowercase())
                .is_some_and(|t| now - *t <= crate::status::STATUS_KEEP_MS)
    }

    /// Stamps held mail of `mailbox` with these ids as `fetched` (when not yet): a delegate
    /// acknowledges only mail a device of the person already got from it, so its acknowledgement
    /// is the pick-up ([`crate::delegate`]). Mail that isn't held is skipped.
    pub fn stamp_fetched(&mut self, mailbox: &str, ids: &[String], signer: &dyn StampSigner, now: i64) {
        let Some(tag) = hex::key32(mailbox) else { return };
        let Some(box_mail) = self.mail.get_mut(&tag) else {
            return;
        };
        for a in ids {
            let Some(id) = hex::key32(a) else { continue };
            if let Some(m) = box_mail.values_mut().find(|m| m.id == id)
                && !m.stamps.iter().any(|s| s.ev == StampEvent::Fetched)
                && let Some(st) = TransitStamp::sign(signer, &m.id, StampEvent::Fetched, now)
            {
                m.stamps.push(st);
                self.dirty = true;
            }
        }
    }

    /// Voids every delegation of `tag` issued before `now`.
    pub fn revoke_delegations(&mut self, tag: &str, now: i64) {
        if let Some(b) = self.boxes.get_mut(&tag.trim().to_lowercase()) {
            b.delegations_from_ms = now;
            self.dirty = true;
        }
    }

    /// Sets who may see a person's status.
    pub fn set_visibility(&mut self, tag: &str, v: crate::status::Visibility) {
        if let Some(b) = self.boxes.get_mut(&tag.trim().to_lowercase())
            && b.visibility != v
        {
            b.visibility = v;
            self.dirty = true;
        }
    }

    /// Notes that a person was online now (written at most once a minute).
    pub fn note_online(&mut self, tag: &str, now: i64) {
        if let Some(b) = self.boxes.get_mut(&tag.trim().to_lowercase())
            && now - b.last_online_ms >= 60_000
        {
            b.last_online_ms = now;
            self.dirty = true;
        }
    }

    pub fn mailbox(&self, tag_hex: &str) -> Option<&Mailbox> {
        self.boxes.get(&tag_hex.trim().to_lowercase())
    }

    /// Marks a mailbox as a badge holder's (or not). The caller checks the badge: an
    /// owner-signed badge certificate for the mailbox's owner, or an issuer key.
    pub fn set_badge(&mut self, tag_hex: &str, badge: bool) {
        let tag = tag_hex.trim().to_lowercase();
        let changed = if badge {
            self.badged.insert(tag)
        } else {
            self.badged.remove(&tag)
        };
        self.dirty |= changed;
    }

    /// Whether a mailbox gets the badge limits.
    pub fn has_badge(&self, tag_hex: &str) -> bool {
        self.badged.contains(&tag_hex.trim().to_lowercase())
    }

    /// Most mail and bytes this mailbox may hold.
    fn quota_of(&self, tag: &str) -> (usize, usize) {
        let l = &self.limits;
        if self.badged.contains(tag) {
            (
                l.badge_max_mail_per_mailbox.max(l.max_mail_per_mailbox),
                l.badge_max_bytes_per_mailbox.max(l.max_bytes_per_mailbox),
            )
        } else {
            (l.max_mail_per_mailbox, l.max_bytes_per_mailbox)
        }
    }

    fn expiry_of(&self, tag: &str, b: &Mailbox) -> i64 {
        if b.visitor {
            self.limits.visitor_expiry_ms
        } else if b.last_seen_ms - b.registered_ms < FIRST_USE_MS
            && self.mail.get(tag).is_none_or(|m| m.is_empty())
        {
            self.limits.unused_expiry_ms.min(self.limits.idle_expiry_ms)
        } else {
            self.limits.idle_expiry_ms
        }
    }

    /// Drops idle registrations (with their mail), expired mail and old counters and stamps.
    pub fn prune(&mut self, now: i64) {
        let gone: Vec<String> = self
            .boxes
            .iter()
            .filter(|(k, b)| b.last_seen_ms + self.expiry_of(k, b) < now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in gone {
            self.boxes.remove(&k);
            self.badged.remove(&k);
            if let Some(mail) = self.mail.remove(&k) {
                for m in mail.into_values() {
                    self.ids.remove(&m.id);
                    self.total_bytes -= m.size;
                    if let Some(sp) = &self.spool {
                        sp.remove(&m.id);
                    }
                }
            }
            self.dirty = true;
        }
        let mut expired = Vec::new();
        for (k, mail) in &self.mail {
            for m in mail.values() {
                if m.expires_ms < now {
                    expired.push((k.clone(), m.seq));
                }
            }
        }
        for (k, seq) in expired {
            self.remove_mail(&k, seq, now);
        }
        // Status data (nokor #155): devices that haven't registered for 14 days lose the right
        // to beat, and a mailbox unused that long forgets its "last seen".
        let keep = crate::status::STATUS_KEEP_MS;
        for b in self.boxes.values_mut() {
            let before = b.devices.len();
            b.devices.retain(|_, t| now - *t <= keep);
            if now - b.last_seen_ms > keep && b.last_online_ms != 0 {
                b.last_online_ms = 0;
                self.dirty = true;
            }
            if b.devices.len() != before {
                self.dirty = true;
            }
        }
        self.counters.retain(|_, c| now - c.start_ms < 2 * DAY);
        for t in self.tickets.values_mut() {
            t.retain(|x| x.expires_ms > now);
        }
        self.tickets.retain(|_, t| !t.is_empty());
        self.intros_waiting.retain(|_, (_, until)| *until > now);
        self.used_tickets.retain(|_, until| *until > now);
        self.old_stamps.retain(|_, (until, _)| *until >= now);
    }

    fn remove_mail(&mut self, mailbox: &str, seq: u64, now: i64) {
        if let Some(m) = self.mail.get_mut(mailbox).and_then(|b| b.remove(&seq)) {
            self.ids.remove(&m.id);
            self.total_bytes -= m.size;
            if let Some(sp) = &self.spool {
                sp.remove(&m.id);
            }
            if !m.stamps.is_empty() {
                self.old_stamps
                    .insert(m.id.clone(), (now + STAMP_KEEP_MS, m.stamps));
            }
            self.dirty = true;
        }
    }

    /// Registers (or renews) the mailbox of a verified certificate's owner.
    ///
    /// `passes`: `Some` secures the mailbox and makes these public keys (hex) its only passes;
    /// `None` keeps what an earlier registration set (a new mailbox starts secured with no passes,
    /// so it takes only its request inbox until the owner lists passes).
    pub fn register(
        &mut self,
        cert: &DeviceCert,
        passes: Option<&[String]>,
        visitor: bool,
        now: i64,
    ) -> Result<Registered, Refusal> {
        self.register_pq(cert, None, passes, visitor, now)
    }

    /// Like [`Mailboxes::register`], with the device's ML-DSA-65 key whose signature the caller
    /// checked (`None`: no such signature). The first key a device registers with is pinned; a
    /// registration without it (or with another one) is refused from then on.
    pub fn register_pq(
        &mut self,
        cert: &DeviceCert,
        pq_key: Option<&str>,
        passes: Option<&[String]>,
        visitor: bool,
        now: i64,
    ) -> Result<Registered, Refusal> {
        self.prune(now);
        if self.blocked_roots.contains(&hex::encode(&cert.root_pub)) {
            return Err(Refusal::Blocked);
        }
        let tag = hex::encode(&mailbox_tag(&cert.root_pub));
        let dev = hex::encode(&cert.device_sign_pub);
        let pq_key = pq_key.map(|k| k.trim().to_lowercase());
        if let Some(pinned) = self.boxes.get(&tag).and_then(|b| b.pq_keys.get(&dev))
            && pq_key.as_deref() != Some(pinned.as_str())
        {
            return Err(Refusal::PostQuantum);
        }
        if !self.boxes.contains_key(&tag) && self.boxes.len() >= self.limits.max_mailboxes {
            return Err(Refusal::Full);
        }
        let max_passes = self.limits.max_passes;
        let b = self.boxes.entry(tag.clone()).or_insert_with(|| Mailbox {
            root_hex: hex::encode(&cert.root_pub),
            registered_ms: now,
            last_seen_ms: now,
            secured: true,
            passes: HashSet::new(),
            visitor,
            pq_keys: HashMap::new(),
            devices: HashMap::new(),
            visibility: Default::default(),
            last_online_ms: 0,
            delegations_from_ms: 0,
        });
        b.last_seen_ms = now;
        if b.devices.len() < 64 || b.devices.contains_key(&dev) {
            b.devices.insert(dev.clone(), now);
        }
        if let Some(k) = pq_key
            && b.pq_keys.len() < 64
        {
            b.pq_keys.entry(dev).or_insert(k);
        }
        // A member's own registration outlasts a visitor's; never the other way round.
        b.visitor &= visitor;
        if let Some(list) = passes {
            b.secured = true;
            b.passes = list
                .iter()
                .take(max_passes)
                .filter_map(|p| hex::key32(p))
                .collect();
        }
        let b = &self.boxes[&tag];
        let r = Registered {
            expires_after_ms: self.expiry_of(&tag, b),
            root_pub_hex: b.root_hex.clone(),
            secured: b.secured,
            passes: b.passes.len(),
            mailbox_hex: tag,
        };
        self.dirty = true;
        Ok(r)
    }

    /// Counts one use of `key` in a fixed window; false (nothing counted) at `max`.
    fn consume(&mut self, key: String, window_ms: i64, max: u32, now: i64) -> bool {
        let c = self.counters.entry(key).or_default();
        if now - c.start_ms >= window_ms {
            *c = Counter { start_ms: now, n: 0 };
        }
        if c.n >= max {
            return false;
        }
        c.n += 1;
        self.dirty = true;
        true
    }

    /// Takes one envelope from `sender` (a session key, hex: limits the request inbox per sender).
    /// `pass` is the pass signature that came with it, if any. On success the holder signs a
    /// `held` stamp when `signer` is given.
    pub fn put(
        &mut self,
        envelope: serde_json::Value,
        pass: Option<&MailPass>,
        sender: &str,
        signer: Option<&dyn StampSigner>,
        now: i64,
    ) -> PutOutcome {
        self.put_intro(envelope, pass, None, sender, signer, now)
    }

    /// Like [`Mailboxes::put`], with the intro that came with the envelope, if any. An intro
    /// counts only with a valid, unexpired ticket from a relay in [`Mailboxes::intro_issuers`] (or
    /// this holder, `signer`) for this mailbox's owner and the sender's pass over the envelope id;
    /// then the mailbox takes one waiting intro per sender. Anything else is an ordinary request.
    pub fn put_intro(
        &mut self,
        envelope: serde_json::Value,
        pass: Option<&MailPass>,
        intro: Option<&MailIntro>,
        sender: &str,
        signer: Option<&dyn StampSigner>,
        now: i64,
    ) -> PutOutcome {
        self.put_from(envelope, pass, intro, sender, None, signer, now)
    }

    /// Like [`Mailboxes::put_intro`], from a sender whose reputation level is known
    /// (`sender_level`: they registered their own mailbox in the session). Their level sets the
    /// largest envelope (its relay file size) and how many request-inbox messages they may
    /// leave per day across all mailboxes here. `None` keeps the plain limits.
    #[allow(clippy::too_many_arguments)]
    pub fn put_from(
        &mut self,
        envelope: serde_json::Value,
        pass: Option<&MailPass>,
        intro: Option<&MailIntro>,
        sender: &str,
        sender_level: Option<u8>,
        signer: Option<&dyn StampSigner>,
        now: i64,
    ) -> PutOutcome {
        let s = |k: &str| envelope.get(k).and_then(|v| v.as_str()).and_then(hex::key32);
        let (Some(id), Some(tag)) = (s("id"), s("mailbox_tag")) else {
            return PutOutcome::Refused(Refusal::Invalid);
        };
        let size = serde_json::to_vec(&envelope)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        let level = sender_level.and_then(crate::reputation::Level::from_u8);
        let max_size = match level {
            Some(l) if l > crate::reputation::Level::New => {
                self.limits.max_envelope_bytes.max(envelope_bytes_for(l))
            }
            _ => self.limits.max_envelope_bytes,
        };
        if size > max_size {
            return PutOutcome::Refused(Refusal::Invalid);
        }
        let Some(b) = self.boxes.get(&tag) else {
            return PutOutcome::Refused(Refusal::NotRegistered);
        };
        if b.last_seen_ms + self.expiry_of(&tag, b) < now {
            return PutOutcome::Refused(Refusal::NotRegistered);
        }
        if self.ids.contains_key(&id) {
            return PutOutcome::Refused(Refusal::Duplicate);
        }
        // Mail its owner already fetched (its `fetched` stamp is kept for a week after it is
        // gone): a late copy, such as an agent handing over mail it couldn't deliver, or a
        // sender's retry, would only be fetched again.
        if self
            .old_stamps
            .get(&id)
            .is_some_and(|(_, st)| st.iter().any(|s| s.ev == StampEvent::Fetched))
        {
            return PutOutcome::Refused(Refusal::Duplicate);
        }
        let secured = b.secured;
        // An intro: (waiting key, ticket hash).
        let intro_key = intro.and_then(|i| {
            let own = signer.map(|sg| hex::encode(&sg.holder_public()));
            let issuer = i.ticket.issuer.trim().to_lowercase();
            let trusted = self.intro_issuers.contains(&issuer) || own.as_deref() == Some(issuer.as_str());
            let root = hex::decode_array::<32>(&b.root_hex)?;
            let nonce = hex::decode_array::<32>(&i.nonce)?;
            let pk = i.pass.valid_for(&id)?;
            (trusted
                && i.id.trim().eq_ignore_ascii_case(&id)
                && i.ticket.verify(now)
                && i.ticket.is_for(&nonce, &root))
            .then(|| {
                (
                    format!("{tag}:{}", hex::encode(&pk)),
                    i.ticket.h.to_lowercase(),
                    i.ticket.expires_ms,
                )
            })
        });
        if let Some((k, h, _)) = &intro_key {
            if self.used_tickets.contains_key(h) {
                return PutOutcome::Refused(Refusal::Duplicate);
            }
            if self.intros_waiting.get(k).is_some_and(|(_, until)| *until > now) {
                return PutOutcome::Refused(Refusal::IntroPending);
            }
        }
        let listed = pass
            .and_then(|p| p.valid_for(&id))
            .map(|pk| hex::encode(&pk))
            .filter(|pk| b.passes.contains(pk));
        let hlc_ms = envelope.get("hlc_ms").and_then(|v| v.as_i64()).unwrap_or(0);
        // Slotted contact-pass mail (nokor #242 Part B): keyed by `(mailbox, pass_pub, slot)`.
        // Only a valid listed contact pass may name a slot, so strangers cannot spoof or overwrite
        // another sender's slot. When a newer (or equal-HLC) envelope arrives for the same slot,
        // it replaces the held one; a stale older one is refused as `Duplicate`.
        let slot_key = match (&listed, pass.and_then(|p| p.valid_slot())) {
            (Some(pk), Some(slot)) => format!("{pk}:{slot}"),
            _ => String::new(),
        };
        let replace = if !slot_key.is_empty() {
            self.mail.get(&tag).and_then(|m| {
                m.values()
                    .find(|x| !x.slot_key.is_empty() && x.slot_key == slot_key)
                    .map(|x| (x.seq, x.hlc_ms, x.size))
            })
        } else {
            None
        };
        if let Some((_, existing_hlc, _)) = replace
            && hlc_ms < existing_hlc
        {
            return PutOutcome::Refused(Refusal::Duplicate);
        }
        let held = self
            .mail
            .get(&tag)
            .map(|m| (m.len(), m.values().map(|x| x.size).sum::<usize>()))
            .unwrap_or((0, 0));
        let (max_mail, max_bytes) = self.quota_of(&tag);
        let (next_count, next_box_bytes, next_total_bytes) = match replace {
            Some((_, _, old_size)) => (
                held.0,
                held.1.saturating_sub(old_size) + size,
                self.total_bytes.saturating_sub(old_size) + size,
            ),
            None => (held.0 + 1, held.1 + size, self.total_bytes + size),
        };
        if next_count > max_mail
            || next_box_bytes > max_bytes
            || next_total_bytes > self.limits.max_total_bytes
        {
            return PutOutcome::Refused(Refusal::Full);
        }
        if secured {
            let ok = match &listed {
                Some(pk) => self.consume(format!("pass:{tag}:{pk}"), HOUR, self.limits.pass_per_hour, now),
                None => {
                    let per_sender = self.limits.request_inbox_per_sender_per_day;
                    let per_box = self.limits.request_inbox_per_day;
                    // Check both before counting either, so a refused put costs nothing.
                    let left = |m: &Self, k: &str, max: u32| {
                        m.counters
                            .get(k)
                            .is_none_or(|c| now - c.start_ms >= DAY || c.n < max)
                    };
                    let ks = format!("req:{tag}:{}", sender.trim().to_lowercase());
                    let kb = format!("req:{tag}");
                    // By level: request-inbox messages a sender leaves per day, all mailboxes.
                    let out = level.map(|l| {
                        (
                            format!("reqout:{}", sender.trim().to_lowercase()),
                            crate::reputation::limits(l).request_inbox_per_day,
                        )
                    });
                    if !left(self, &ks, per_sender)
                        || !left(self, &kb, per_box)
                        || out.as_ref().is_some_and(|(k, max)| !left(self, k, *max))
                    {
                        return PutOutcome::Refused(Refusal::NoPass);
                    }
                    self.consume(ks, DAY, per_sender, now)
                        && self.consume(kb, DAY, per_box, now)
                        && out.is_none_or(|(k, max)| self.consume(k, DAY, max, now))
                }
            };
            if !ok {
                return PutOutcome::Refused(if listed.is_some() {
                    Refusal::RateLimited
                } else {
                    Refusal::NoPass
                });
            }
        }
        if !self.consume(format!("box:{tag}"), HOUR, self.limits.mailbox_per_hour, now) {
            return PutOutcome::Refused(Refusal::RateLimited);
        }
        let ttl_end = now + self.limits.mail_ttl_ms;
        let expires_ms = match envelope.get("expires_at_ms").and_then(|v| v.as_i64()) {
            Some(e) if e > now => e.min(ttl_end),
            _ => ttl_end,
        };
        // On disk first: a mail that can't be written is refused before anything changes.
        let envelope = match &self.spool {
            Some(sp) => {
                if sp.write(&id, &envelope).is_err() {
                    return PutOutcome::Refused(Refusal::Full);
                }
                serde_json::Value::Null
            }
            None => envelope,
        };
        if let Some((k, h, until)) = intro_key {
            let until = until.min(now + self.limits.intro_ttl_ms);
            self.intros_waiting.insert(k, (h.clone(), until));
            self.used_tickets.insert(h, until);
        }
        if let Some((old_seq, _, _)) = replace {
            self.remove_mail(&tag, old_seq, now);
        }
        let stamp = signer.and_then(|sg| TransitStamp::sign(sg, &id, StampEvent::Held, now));
        let seq = self.next_seq.max(1);
        self.next_seq = seq + 1;
        self.ids.insert(id.clone(), tag.clone());
        self.total_bytes += size;
        self.mail.entry(tag.clone()).or_default().insert(
            seq,
            Mail {
                seq,
                id,
                mailbox: tag,
                received_ms: now,
                expires_ms,
                size,
                envelope,
                stamps: stamp.iter().cloned().collect(),
                slot_key,
                hlc_ms,
            },
        );
        self.dirty = true;
        PutOutcome::Accepted { stamp }
    }

    /// Mail for `mailbox` after `since_seq` (oldest first, at most `limit`), after deleting the
    /// envelopes in `ack_ids` the owner already has. Each returned envelope gets a `fetched`
    /// stamp when `signer` is given. Returns the mail and the cursor for the next fetch.
    pub fn fetch(
        &mut self,
        mailbox: &str,
        since_seq: u64,
        limit: usize,
        ack_ids: &[String],
        signer: Option<&dyn StampSigner>,
        now: i64,
    ) -> Result<(Vec<Mail>, u64), Refusal> {
        let tag = hex::key32(mailbox).ok_or(Refusal::Invalid)?;
        let Some(b) = self.boxes.get_mut(&tag) else {
            return Err(Refusal::NotRegistered);
        };
        b.last_seen_ms = now;
        self.dirty = true;
        for a in ack_ids {
            if let Some(id) = hex::key32(a)
                && self.ids.get(&id) == Some(&tag)
            {
                let seq = self
                    .mail
                    .get(&tag)
                    .and_then(|m| m.values().find(|x| x.id == id).map(|x| x.seq));
                if let Some(seq) = seq {
                    self.remove_mail(&tag, seq, now);
                }
            }
        }
        let mut out = Vec::new();
        let mut next = since_seq;
        // The answer must fit in one frame: stop at `max_fetch_bytes` (always at least one
        // envelope). Before this, a mailbox of large envelopes answered with more than a frame
        // holds, the session failed, and the owner fetched the same first batch for ever.
        let budget = self.limits.max_fetch_bytes.max(1);
        let mut bytes = 0usize;
        let mut lost = Vec::new();
        if let Some(box_mail) = self.mail.get_mut(&tag) {
            for m in box_mail
                .range_mut(since_seq + 1..)
                .map(|(_, m)| m)
                .filter(|m| m.expires_ms >= now)
                .take(limit.max(1))
            {
                // Room for the item's seq and stamps besides the envelope.
                let cost = m.size + 1024;
                if !out.is_empty() && bytes + cost > budget {
                    break;
                }
                bytes += cost;
                if let Some(sg) = signer
                    && !m.stamps.iter().any(|s| s.ev == StampEvent::Fetched)
                    && let Some(st) = TransitStamp::sign(sg, &m.id, StampEvent::Fetched, now)
                {
                    m.stamps.push(st);
                }
                next = next.max(m.seq);
                let mut item = m.clone();
                if item.envelope.is_null() {
                    match self.spool.as_ref().and_then(|sp| sp.read(&item.id)) {
                        Some(e) => item.envelope = e,
                        None => {
                            lost.push(item.seq);
                            continue;
                        }
                    }
                }
                out.push(item);
            }
        }
        // A file gone from disk: drop its entry rather than hand out an empty envelope.
        for seq in lost {
            self.remove_mail(&tag, seq, now);
        }
        Ok((out, next))
    }

    /// The stamps held for these envelope ids (a sender asking where its mail is).
    pub fn stamps(&self, ids: &[String]) -> Vec<TransitStamp> {
        let mut out = Vec::new();
        for id in ids.iter().filter_map(|i| hex::key32(i)).take(200) {
            if let Some(tag) = self.ids.get(&id)
                && let Some(m) = self.mail.get(tag).and_then(|b| b.values().find(|m| m.id == id))
            {
                out.extend(m.stamps.iter().cloned());
            } else if let Some((_, st)) = self.old_stamps.get(&id) {
                out.extend(st.iter().cloned());
            }
        }
        out
    }

    /// Hands the owner of `sender_tag` (a mailbox this session registered) a ticket for the intro
    /// with hash `h_hex`, unless they already hold [`Limits::intro_open_per_sender`] open tickets.
    /// Asking again for a hash they hold gives that ticket again, with its first expiry.
    pub fn issue_ticket(
        &mut self,
        sender_tag: &str,
        h_hex: &str,
        signer: &dyn StampSigner,
        now: i64,
    ) -> Result<IntroTicket, Refusal> {
        let tag = hex::key32(sender_tag).ok_or(Refusal::Invalid)?;
        let h = hex::key32(h_hex).ok_or(Refusal::Invalid)?;
        if !self.boxes.contains_key(&tag) {
            return Err(Refusal::NotRegistered);
        }
        // By level: people a sender may have intros waiting with.
        let max = match self
            .levels
            .get(&tag)
            .and_then(|l| crate::reputation::Level::from_u8(*l))
        {
            Some(l) => crate::reputation::limits(l).open_intros,
            None => self.limits.intro_open_per_sender,
        };
        let ttl = self.limits.intro_ttl_ms;
        let open = self.tickets.entry(tag).or_default();
        open.retain(|x| x.expires_ms > now);
        let t = match open.iter().find(|x| x.h == h) {
            Some(x) => x.clone(),
            None if open.len() >= max => return Err(Refusal::IntroLimit),
            None => {
                let x = OpenTicket {
                    h,
                    issued_ms: now,
                    expires_ms: now + ttl,
                };
                open.push(x.clone());
                self.dirty = true;
                x
            }
        };
        IntroTicket::sign(signer, &t.h, t.issued_ms, t.expires_ms).ok_or(Refusal::Invalid)
    }

    /// The open tickets of `sender_tag`, oldest first.
    pub fn open_tickets(&self, sender_tag: &str, now: i64) -> Vec<OpenTicket> {
        hex::key32(sender_tag)
            .and_then(|t| self.tickets.get(&t))
            .map(|v| v.iter().filter(|x| x.expires_ms > now).cloned().collect())
            .unwrap_or_default()
    }

    /// Frees the tickets of `sender_tag` that these releases (signed by the recipients who
    /// accepted) name. Returns how many were freed.
    pub fn release_tickets(&mut self, sender_tag: &str, releases: &[IntroRelease], now: i64) -> usize {
        let Some(tag) = hex::key32(sender_tag) else {
            return 0;
        };
        let freed: HashSet<String> = releases
            .iter()
            .take(16)
            .filter_map(|r| r.verify(now))
            .map(|h| hex::encode(&h))
            .collect();
        let Some(open) = self.tickets.get_mut(&tag) else {
            return 0;
        };
        let before = open.len();
        open.retain(|x| !freed.contains(&x.h));
        let n = before - open.len();
        if n > 0 {
            self.dirty = true;
        }
        n
    }

    /// The owner of `mailbox` answered these senders' intros (their pass keys, hex): they no
    /// longer wait here, so each may send a new one. Returns how many were cleared.
    pub fn intro_done(&mut self, mailbox: &str, pass_keys: &[String]) -> usize {
        let Some(tag) = hex::key32(mailbox) else {
            return 0;
        };
        let mut n = 0;
        for k in pass_keys.iter().take(256).filter_map(|k| hex::key32(k)) {
            if self.intros_waiting.remove(&format!("{tag}:{k}")).is_some() {
                n += 1;
            }
        }
        if n > 0 {
            self.dirty = true;
        }
        n
    }

    /// Highest seq held for a mailbox (for waiters).
    pub fn last_seq(&self, mailbox: &str) -> u64 {
        hex::key32(mailbox)
            .and_then(|t| self.mail.get(&t))
            .and_then(|m| m.keys().next_back().copied())
            .unwrap_or(0)
    }
}

/// What an admin of the holder may see and do (relay admin, PROTOCOL.md `admin`). Usage lists
/// counts, sizes and ages only: never envelopes, envelope ids, senders or passes.
impl Mailboxes {
    /// Mail usage of every registered mailbox, in no particular order.
    pub fn usage(&self) -> Vec<crate::admin::MailboxUsage> {
        self.boxes
            .iter()
            .map(|(tag, b)| {
                let mail = self.mail.get(tag);
                let (max_mail, max_bytes) = self.quota_of(tag);
                let mut oldest = None;
                let mut newest = None;
                let mut bytes = 0usize;
                let mut count = 0usize;
                for m in mail.into_iter().flat_map(|m| m.values()) {
                    count += 1;
                    bytes += m.size;
                    oldest = Some(oldest.map_or(m.received_ms, |o: i64| o.min(m.received_ms)));
                    newest = Some(newest.map_or(m.received_ms, |n: i64| n.max(m.received_ms)));
                }
                crate::admin::MailboxUsage {
                    mailbox: tag.clone(),
                    root: b.root_hex.clone(),
                    mail: count,
                    bytes,
                    oldest_ms: oldest,
                    newest_ms: newest,
                    registered_ms: b.registered_ms,
                    last_seen_ms: b.last_seen_ms,
                    expires_ms: b.last_seen_ms + self.expiry_of(tag, b),
                    max_mail,
                    max_bytes,
                    secured: b.secured,
                    passes: b.passes.len(),
                    visitor: b.visitor,
                    pq_pinned: !b.pq_keys.is_empty(),
                    badge: self.badged.contains(tag),
                    level: self.levels.get(tag).copied(),
                }
            })
            .collect()
    }

    /// Totals and limits of the whole store.
    pub fn totals(&self) -> crate::admin::MailboxTotals {
        crate::admin::MailboxTotals {
            mailboxes: self.boxes.len(),
            max_mailboxes: self.limits.max_mailboxes,
            mail: self.ids.len(),
            bytes: self.total_bytes,
            max_bytes: self.limits.max_total_bytes,
            visitors: self.boxes.values().filter(|b| b.visitor).count(),
            badged: self.badged.len(),
            blocked_roots: self.blocked_roots.len(),
        }
    }

    /// Deletes all mail of a mailbox (the registration stays). Returns the envelopes and bytes
    /// removed. Their stamps go too: the mail was never fetched.
    pub fn clear_mailbox(&mut self, tag_hex: &str) -> (usize, usize) {
        let tag = tag_hex.trim().to_lowercase();
        let Some(mail) = self.mail.remove(&tag) else {
            return (0, 0);
        };
        let mut n = 0;
        let mut bytes = 0;
        for m in mail.into_values() {
            self.ids.remove(&m.id);
            self.total_bytes -= m.size;
            if let Some(sp) = &self.spool {
                sp.remove(&m.id);
            }
            n += 1;
            bytes += m.size;
        }
        self.dirty = true;
        (n, bytes)
    }

    /// Drops a registration with its mail. Its owner can register again (unless blocked).
    pub fn drop_mailbox(&mut self, tag_hex: &str) -> bool {
        let tag = tag_hex.trim().to_lowercase();
        self.clear_mailbox(&tag);
        self.badged.remove(&tag);
        self.levels.remove(&tag);
        let gone = self.boxes.remove(&tag).is_some();
        self.dirty |= gone;
        gone
    }

    /// Blocks an account root (hex): its mailbox is dropped and it can't register again.
    /// Returns false for a key that isn't 32 bytes of hex.
    pub fn block_root(&mut self, root_hex: &str) -> bool {
        let Some(root) = hex::decode_array::<32>(root_hex.trim()) else {
            return false;
        };
        self.drop_mailbox(&hex::encode(&mailbox_tag(&root)));
        self.blocked_roots.insert(hex::encode(&root));
        self.dirty = true;
        true
    }

    /// Lifts a block. Returns whether the root was blocked.
    pub fn unblock_root(&mut self, root_hex: &str) -> bool {
        let gone = self.blocked_roots.remove(&root_hex.trim().to_lowercase());
        self.dirty |= gone;
        gone
    }

    /// Blocked account roots (hex), sorted.
    pub fn blocked_roots(&self) -> Vec<String> {
        let mut v: Vec<String> = self.blocked_roots.iter().cloned().collect();
        v.sort();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cert::{sign_device_cert, verify_device_cert},
        pass::{derive_pass_seed, pass_public},
        stamp::SeedSigner,
    };

    fn person(seed: u8) -> (DeviceCert, String) {
        let raw = sign_device_cert(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32], 1, 0, 0);
        let c = verify_device_cert(&raw, 0).unwrap();
        let tag = hex::encode(&mailbox_tag(&c.root_pub));
        (c, tag)
    }

    fn env(id: u8, tag: &str) -> serde_json::Value {
        serde_json::json!({ "v": 1, "id": hex::encode(&[id; 32]), "mailbox_tag": tag, "ciphertext": "00" })
    }

    fn big_env(id: u16, tag: &str, bytes: usize) -> serde_json::Value {
        let mut k = [0u8; 32];
        k[..2].copy_from_slice(&id.to_be_bytes());
        serde_json::json!({ "v": 1, "id": hex::encode(&k), "mailbox_tag": tag, "ciphertext": "0".repeat(bytes) })
    }

    fn spool_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("veasna-spool-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn files(dir: &std::path::Path) -> usize {
        Spool {
            dir: dir.to_path_buf(),
        }
        .ids()
        .len()
    }

    /// nokor-im/nokor#236: envelopes live on disk, the index and snapshot stay small, and every
    /// way mail leaves (ack, expiry, clear, idle mailbox) deletes its file.
    #[test]
    fn envelopes_live_on_disk_not_in_memory() {
        let dir = spool_dir("disk");
        let mut m = Mailboxes::new(Limits::default());
        m.with_spool(&dir).unwrap();
        let (alice, alice_tag) = person(90);
        m.register(&alice, None, false, 0).unwrap();
        for i in 0..20u16 {
            assert!(matches!(
                m.put(big_env(i, &alice_tag, 20_000), None, "s", None, 1_000),
                PutOutcome::Accepted { .. }
            ));
        }
        assert_eq!(files(&dir), 20);
        assert!(
            m.mail
                .values()
                .flat_map(|b| b.values())
                .all(|x| x.envelope.is_null()),
            "nothing in memory"
        );
        let snap = m.snapshot();
        assert!(
            snap.len() < 20_000,
            "snapshot holds the index only ({} bytes)",
            snap.len()
        );
        assert_eq!(
            m.total_bytes(),
            m.mail
                .values()
                .flat_map(|b| b.values())
                .map(|x| x.size)
                .sum::<usize>()
        );

        // Fetch hands out the envelopes from disk.
        let (got, next) = m.fetch(&alice_tag, 0, 5, &[], None, 2_000).unwrap();
        assert_eq!(got.len(), 5);
        assert!(got.iter().all(|g| g.envelope.get("ciphertext").is_some()));
        // Ack deletes the files.
        let acks: Vec<String> = got.iter().map(|g| g.id.clone()).collect();
        m.fetch(&alice_tag, next, 5, &acks, None, 3_000).unwrap();
        assert_eq!((files(&dir), m.mail_count()), (15, 15));

        // A restart: the index comes back from the snapshot, the envelopes from disk.
        let mut back = Mailboxes::restore(&m.snapshot(), m.limits.clone()).unwrap();
        assert_eq!(back.with_spool(&dir).unwrap(), 0);
        let (got, _) = back.fetch(&alice_tag, next, 100, &[], None, 4_000).unwrap();
        assert_eq!(got.len(), 15);
        assert!(got.iter().all(|g| !g.envelope.is_null()));

        // A file lost from disk drops its entry instead of handing out an empty envelope.
        let gone = got[0].id.clone();
        std::fs::remove_file(Spool { dir: dir.clone() }.path(&gone)).unwrap();
        let (got2, _) = back.fetch(&alice_tag, next, 100, &[], None, 5_000).unwrap();
        assert_eq!(got2.len(), 14);
        assert_eq!(back.mail_count(), 14);

        // Expiry and clearing delete files too.
        back.prune(i64::MAX / 2);
        assert_eq!((files(&dir), back.mail_count(), back.total_bytes()), (0, 0, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A snapshot from before the spool (envelopes inline) moves to disk on start; files the
    /// index doesn't know (a crash after a put, before the snapshot) are deleted.
    #[test]
    fn an_old_snapshot_moves_its_envelopes_to_disk() {
        let mut old = Mailboxes::new(Limits::default());
        let (bob, bob_tag) = person(100);
        old.register(&bob, None, false, 0).unwrap();
        for i in 0..4u8 {
            assert!(matches!(
                old.put(env(i + 1, &bob_tag), None, "s", None, 1_000),
                PutOutcome::Accepted { .. }
            ));
        }
        let snap = old.snapshot();
        assert!(String::from_utf8_lossy(&snap).contains("ciphertext"));
        let dir = spool_dir("migrate");
        let stray = Spool { dir: dir.clone() };
        stray
            .write(&hex::encode(&[0xee; 32]), &serde_json::json!({ "stray": true }))
            .unwrap();

        let mut m = Mailboxes::restore(&snap, Limits::default()).unwrap();
        assert_eq!(m.with_spool(&dir).unwrap(), 4);
        assert_eq!(files(&dir), 4, "the stray file is gone");
        assert!(!String::from_utf8_lossy(&m.snapshot()).contains("ciphertext"));
        let (got, _) = m.fetch(&bob_tag, 0, 10, &[], None, 2_000).unwrap();
        assert_eq!(got.len(), 4);
        assert_eq!(got[0].envelope, env(1, &bob_tag));
        assert_eq!(m.clear_mailbox(&bob_tag).0, 4);
        assert_eq!(files(&dir), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn admin_usage_clear_drop_and_block() {
        let mut m = Mailboxes::new(Limits::default());
        let (alice, alice_tag) = person(70);
        let (bob, bob_tag) = person(80);
        m.register(&alice, None, false, 0).unwrap();
        m.register(&bob, None, false, 0).unwrap();
        for i in 0..3u16 {
            assert!(matches!(
                m.put(big_env(i, &alice_tag, 100), None, "s", None, 1_000 + i as i64),
                PutOutcome::Accepted { .. }
            ));
        }
        let usage = m.usage();
        let a = usage.iter().find(|u| u.mailbox == alice_tag).unwrap();
        assert_eq!((a.mail, a.oldest_ms, a.newest_ms), (3, Some(1_000), Some(1_002)));
        assert_eq!(a.root, hex::encode(&alice.root_pub));
        assert!(a.bytes > 300 && a.max_mail == 2_000);
        // Usage never carries envelope content or ids.
        let text = serde_json::to_string(&usage).unwrap();
        assert!(!text.contains("ciphertext") && !text.contains(&hex::encode(&[0u8; 30])));
        assert_eq!(m.totals().mail, 3);

        let (n, bytes) = m.clear_mailbox(&alice_tag);
        assert_eq!((n, bytes), (3, a.bytes));
        assert_eq!((m.mail_count(), m.total_bytes()), (0, 0));
        assert!(m.mailbox(&alice_tag).is_some(), "the registration stays");

        assert!(m.drop_mailbox(&bob_tag));
        assert!(m.mailbox(&bob_tag).is_none());
        m.register(&bob, None, false, 10).unwrap();

        assert!(m.block_root(&hex::encode(&bob.root_pub)));
        assert!(m.mailbox(&bob_tag).is_none());
        assert_eq!(m.register(&bob, None, false, 20).unwrap_err(), Refusal::Blocked);
        let back = Mailboxes::restore(&m.snapshot(), m.limits.clone()).unwrap();
        assert_eq!(back.blocked_roots(), vec![hex::encode(&bob.root_pub)]);
        assert!(m.unblock_root(&hex::encode(&bob.root_pub)));
        m.register(&bob, None, false, 30).unwrap();
        assert!(!m.block_root("not hex"));
    }

    #[test]
    fn badge_holders_mailbox_holds_more_but_rate_limits_stay() {
        let limits = Limits {
            max_mail_per_mailbox: 3,
            badge_max_mail_per_mailbox: 6,
            mailbox_per_hour: 5,
            ..Limits::default()
        };
        let mut m = Mailboxes::new(limits);
        let (alice, alice_tag) = person(40);
        let (bob, bob_tag) = person(50);
        m.register(&alice, None, false, 0).unwrap();
        m.register(&bob, None, false, 0).unwrap();
        m.set_badge(&alice_tag, true);
        assert!(m.has_badge(&alice_tag) && !m.has_badge(&bob_tag));
        let put = |m: &mut Mailboxes, id: u16, tag: &str| m.put(big_env(id, tag, 10), None, "s", None, 1_000);
        for i in 0..3 {
            assert!(matches!(put(&mut m, i, &bob_tag), PutOutcome::Accepted { .. }));
        }
        assert_eq!(
            put(&mut m, 3, &bob_tag),
            PutOutcome::Refused(Refusal::Full),
            "normal quota"
        );
        for i in 0..5 {
            assert!(matches!(
                put(&mut m, 100 + i, &alice_tag),
                PutOutcome::Accepted { .. }
            ));
        }
        // Past the normal quota, but the hourly limit is everyone's.
        assert_eq!(
            put(&mut m, 105, &alice_tag),
            PutOutcome::Refused(Refusal::RateLimited)
        );
        // A badge taken back takes the larger quota back (held mail stays until fetched).
        m.set_badge(&alice_tag, false);
        let later = 1_000 + 2 * HOUR;
        assert_eq!(
            m.put(big_env(106, &alice_tag, 10), None, "s", None, later),
            PutOutcome::Refused(Refusal::Full)
        );
        // The mark survives a snapshot.
        m.set_badge(&alice_tag, true);
        let back = Mailboxes::restore(&m.snapshot(), m.limits.clone()).unwrap();
        assert!(back.has_badge(&alice_tag));
    }

    #[test]
    fn a_fetch_fits_in_one_frame() {
        let mut m = Mailboxes::new(Limits::default());
        let (alice, alice_tag) = person(60);
        m.register(&alice, None, false, 0).unwrap();
        // 40 envelopes of ~60 KB (2.4 MB): more than one frame (1 MiB) takes.
        for i in 0..40 {
            assert!(matches!(
                m.put(
                    big_env(i, &alice_tag, 60_000),
                    None,
                    &format!("s{i}"),
                    None,
                    1_000
                ),
                PutOutcome::Accepted { .. }
            ));
        }
        let signer = SeedSigner([9; 32]);
        let mut since = 0;
        let mut got = 0;
        let mut acks: Vec<String> = Vec::new();
        for _ in 0..10 {
            let (mail, next) = m
                .fetch(
                    &alice_tag,
                    since,
                    crate::proto::MAX_FETCH,
                    &acks,
                    Some(&signer),
                    2_000,
                )
                .unwrap();
            if mail.is_empty() {
                break;
            }
            let frame = serde_json::to_vec(&mail).unwrap().len();
            assert!(frame < crate::proto::MAX_FRAME_V2, "{frame} bytes in one answer");
            got += mail.len();
            since = next;
            acks = mail.iter().map(|x| x.id.clone()).collect();
        }
        assert_eq!(got, 40, "every envelope came, a frame at a time");
        m.fetch(&alice_tag, since, 10, &acks, None, 3_000).unwrap();
        assert_eq!(m.mail_count(), 0, "all acknowledged");
        // One envelope larger than the budget still comes (alone).
        let mut one = Mailboxes::new(Limits {
            max_fetch_bytes: 1_000,
            ..Limits::default()
        });
        one.register(&alice, None, false, 0).unwrap();
        one.put(big_env(1, &alice_tag, 5_000), None, "s", None, 1_000);
        one.put(big_env(2, &alice_tag, 5_000), None, "s", None, 1_000);
        assert_eq!(
            one.fetch(&alice_tag, 0, 200, &[], None, 2_000).unwrap().0.len(),
            1
        );
    }

    #[test]
    fn intros_three_people_per_sender_one_waiting_per_mailbox() {
        use crate::intro::{IntroRelease, MailIntro, intro_hash, sign_release};
        let relay = SeedSigner([1; 32]);
        let mut home = Mailboxes::new(Limits::default());
        let mut far = Mailboxes::new(Limits::default());
        far.intro_issuers.insert(hex::encode(&relay.holder_public()));
        let (alice, alice_tag) = person(10);
        home.register(&alice, None, false, 0).unwrap();
        let alice_seed = [10u8; 32];
        // Four people Alice wants to meet, all on the far relay.
        let people: Vec<(DeviceCert, String)> = (0..4).map(|i| person(20 + i * 3)).collect();
        for (c, _) in &people {
            far.register(c, Some(&[]), false, 0).unwrap();
        }
        let mut tickets = Vec::new();
        for (i, (c, _)) in people.iter().enumerate() {
            let nonce = [i as u8 + 1; 32];
            let h = hex::encode(&intro_hash(&nonce, &c.root_pub));
            let r = home.issue_ticket(&alice_tag, &h, &relay, 1_000);
            if i < 3 {
                tickets.push((nonce, r.unwrap()));
            } else {
                assert_eq!(r, Err(Refusal::IntroLimit), "a 4th person waits");
            }
        }
        // Asking again for a held ticket gives it again; a stranger's session can't get one.
        let again = home
            .issue_ticket(&alice_tag, &tickets[0].1.h, &relay, 2_000)
            .unwrap();
        assert_eq!(again.issued_ms, 1_000);
        assert_eq!(
            home.issue_ticket(&"77".repeat(32), &tickets[0].1.h, &relay, 2_000),
            Err(Refusal::NotRegistered)
        );
        assert_eq!(home.open_tickets(&alice_tag, 2_000).len(), 3);

        // Bob (person 0) gets the intro; a second intro from Alice waits on the first.
        let (bob, bob_tag) = &people[0];
        let pass = derive_pass_seed(&alice_seed, &bob.root_pub);
        let intro = |env_id: u8, nonce: [u8; 32], t: &crate::intro::IntroTicket| MailIntro {
            id: hex::encode(&[env_id; 32]),
            ticket: t.clone(),
            nonce: hex::encode(&nonce),
            pass: MailPass::new(&pass, &hex::encode(&[env_id; 32])).unwrap(),
        };
        let i1 = intro(1, tickets[0].0, &tickets[0].1);
        assert!(matches!(
            far.put_intro(env(1, bob_tag), None, Some(&i1), "s1", None, 3_000),
            PutOutcome::Accepted { .. }
        ));
        let i2 = intro(2, tickets[0].0, &tickets[0].1);
        assert_eq!(
            far.put_intro(env(2, bob_tag), None, Some(&i2), "s1", None, 3_000),
            PutOutcome::Refused(Refusal::Duplicate),
            "a ticket is good once"
        );
        // A ticket for Bob can't carry an intro to Carol.
        let (_, carol_tag) = &people[1];
        let wrong = intro(3, tickets[0].0, &tickets[0].1);
        let mut e = env(3, carol_tag);
        e["x"] = 1.into();
        assert!(
            matches!(
                far.put_intro(e, None, Some(&wrong), "s1", None, 3_000),
                PutOutcome::Accepted { .. }
            ),
            "taken as a plain request"
        );
        assert!(far.intros_waiting.keys().all(|k| k.starts_with(bob_tag.as_str())));
        // Bob answers: Alice may send him a new intro (with a new ticket).
        assert_eq!(
            far.intro_done(bob_tag, &[hex::encode(&crate::pass::pass_public(&pass))]),
            1
        );

        // Bob accepts: his release frees Alice's slot; a forged one doesn't.
        let h0 = hex::decode_array::<32>(&tickets[0].1.h).unwrap();
        // Bob's device signing key (person 0's root seed is [20; 32]).
        let bob_dev = sign_device_cert(
            &[20; 32],
            &crate::ed::public(&[21; 32]),
            &bob.device_enc_pub,
            1,
            0,
            0,
        );
        let rel = |seed: [u8; 32]| IntroRelease {
            h: tickets[0].1.h.clone(),
            nonce: hex::encode(&tickets[0].0),
            cert: hex::encode(&bob_dev),
            sig: sign_release(&seed, &h0),
        };
        assert_eq!(home.release_tickets(&alice_tag, &[rel([99; 32])], 4_000), 0);
        assert_eq!(home.release_tickets(&alice_tag, &[rel([21; 32])], 4_000), 1);
        assert_eq!(home.open_tickets(&alice_tag, 4_000).len(), 2);
        let (d, _) = &people[3];
        let h = hex::encode(&intro_hash(&[9; 32], &d.root_pub));
        assert!(
            home.issue_ticket(&alice_tag, &h, &relay, 4_000).is_ok(),
            "the freed slot"
        );
        assert_eq!(
            home.issue_ticket(&alice_tag, &"55".repeat(32), &relay, 4_000),
            Err(Refusal::IntroLimit)
        );
        // A week on, the tickets expire and the slots are free again.
        let week = 1_000 + TICKET_TTL_MS;
        home.prune(week + 4_000);
        assert!(home.open_tickets(&alice_tag, week + 4_000).is_empty());

        // Survives a restart.
        let snap = home.snapshot();
        let back = Mailboxes::restore(&snap, Limits::default()).unwrap();
        assert_eq!(back.tickets.len(), home.tickets.len());
    }

    #[test]
    fn secured_mailbox_takes_mail_under_a_pass_and_a_few_requests() {
        let mut m = Mailboxes::new(Limits {
            request_inbox_per_day: 3,
            request_inbox_per_sender_per_day: 2,
            ..Default::default()
        });
        let (bob, tag) = person(10);
        let alice_root = crate::ed::public(&[20; 32]);
        let pass_seed = derive_pass_seed(&[10; 32], &alice_root);
        let r = m
            .register(&bob, Some(&[hex::encode(&pass_public(&pass_seed))]), false, 1000)
            .unwrap();
        assert!(r.secured);
        assert_eq!(r.mailbox_hex, tag);
        let holder = SeedSigner([99; 32]);

        // A contact with a pass.
        let e = env(1, &tag);
        let p = MailPass::new(&pass_seed, &hex::encode(&[1; 32])).unwrap();
        let PutOutcome::Accepted { stamp: Some(st) } = m.put(e.clone(), Some(&p), "s1", Some(&holder), 1000)
        else {
            panic!()
        };
        assert!(st.verify() && st.ev == StampEvent::Held);
        assert_eq!(
            m.put(e, Some(&p), "s1", None, 1000),
            PutOutcome::Refused(Refusal::Duplicate)
        );

        // A pass for another envelope doesn't count: request inbox, 2 per sender, 3 a day in all.
        let bad = MailPass::new(&pass_seed, &hex::encode(&[2; 32])).unwrap();
        assert!(matches!(
            m.put(env(3, &tag), Some(&bad), "s1", None, 1000),
            PutOutcome::Accepted { .. }
        ));
        assert!(matches!(
            m.put(env(4, &tag), None, "s1", None, 1000),
            PutOutcome::Accepted { .. }
        ));
        assert_eq!(
            m.put(env(5, &tag), None, "s1", None, 1000),
            PutOutcome::Refused(Refusal::NoPass)
        );
        assert!(matches!(
            m.put(env(6, &tag), None, "s2", None, 1000),
            PutOutcome::Accepted { .. }
        ));
        assert_eq!(
            m.put(env(7, &tag), None, "s3", None, 1000),
            PutOutcome::Refused(Refusal::NoPass)
        );
        // ... a day later it opens again.
        assert!(matches!(
            m.put(env(8, &tag), None, "s3", None, 1000 + DAY),
            PutOutcome::Accepted { .. }
        ));

        // Unregistered mailbox and junk.
        let (_, other) = person(30);
        assert_eq!(
            m.put(env(9, &other), None, "s1", None, 1000),
            PutOutcome::Refused(Refusal::NotRegistered)
        );
        assert_eq!(
            m.put(serde_json::json!({"id": "x"}), None, "s1", None, 1000),
            PutOutcome::Refused(Refusal::Invalid)
        );

        // Owner fetches (stamped), then acknowledges; stamps stay for the sender.
        let (mail, next) = m.fetch(&tag, 0, 100, &[], Some(&holder), 2000 + DAY).unwrap();
        assert_eq!(mail.len(), 5);
        assert!(
            mail[0]
                .stamps
                .iter()
                .any(|s| s.ev == StampEvent::Fetched && s.verify())
        );
        let (again, _) = m.fetch(&tag, next, 100, &[], None, 2000 + DAY).unwrap();
        assert!(again.is_empty());
        let first = mail[0].id.clone();
        m.fetch(&tag, next, 100, std::slice::from_ref(&first), None, 2000 + DAY)
            .unwrap();
        assert_eq!(m.mail_count(), 4);
        assert_eq!(
            m.stamps(std::slice::from_ref(&first)).len(),
            2,
            "held + fetched kept after delete"
        );

        // A late copy of mail already collected is a duplicate, not new mail.
        let late = serde_json::json!({ "v": 1, "id": first.clone(), "mailbox_tag": tag, "ciphertext": "00" });
        assert_eq!(
            m.put(late.clone(), Some(&p), "s9", Some(&holder), 3000 + DAY),
            PutOutcome::Refused(Refusal::Duplicate)
        );
        // Once its stamps are gone (a week), the relay can't tell any more.
        m.prune(3000 + 9 * DAY);
        assert!(m.stamps(&[first]).is_empty());
    }

    /// ImCloud Issue #230: a device's ML-DSA-65 key is pinned at its first registration that
    /// carries one; later registrations of that device need the same key. Other devices of the
    /// account (and older clients, until they send one) aren't affected.
    #[test]
    fn post_quantum_keys_are_pinned_per_device() {
        let mut m = Mailboxes::new(Limits::default());
        let (bob, _) = person(10);
        m.register(&bob, None, false, 0).unwrap();
        m.register_pq(&bob, Some("AA11"), None, false, 1).unwrap();
        assert_eq!(m.register(&bob, None, false, 2), Err(Refusal::PostQuantum));
        assert_eq!(
            m.register_pq(&bob, Some("bb22"), None, false, 2),
            Err(Refusal::PostQuantum)
        );
        assert!(m.register_pq(&bob, Some("aa11"), None, false, 3).is_ok());
        let snap = m.snapshot();
        let mut back = Mailboxes::restore(&snap, Limits::default()).unwrap();
        assert_eq!(
            back.register(&bob, None, false, 4),
            Err(Refusal::PostQuantum),
            "kept in snapshots"
        );
    }

    #[test]
    fn registrations_expire_and_snapshots_restore() {
        let mut m = Mailboxes::new(Limits {
            max_mailboxes: 1,
            ..Default::default()
        });
        let (bob, tag) = person(10);
        let (carol, _) = person(40);
        m.register(&bob, None, true, 0).unwrap();
        assert_eq!(m.register(&carol, None, false, 0), Err(Refusal::Full));
        assert!(matches!(
            m.put(env(1, &tag), None, "s", None, 10),
            PutOutcome::Accepted { .. }
        ));
        let snap = m.snapshot();
        let mut back = Mailboxes::restore(
            &snap,
            Limits {
                max_mailboxes: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(back.mail_count(), 1);
        assert_eq!(back.total_bytes(), m.total_bytes());
        // A visitor's registration lasts an hour after its last use; then the mailbox and its mail go.
        back.prune(HOUR + 1);
        assert_eq!(back.mailbox_count(), 0);
        assert_eq!(back.mail_count(), 0);
        assert!(back.register(&carol, None, false, HOUR + 2).is_ok());
    }

    /// nokor #496: mailboxes made once and never used again filled the relays.
    #[test]
    fn a_mailbox_never_used_after_its_first_hour_goes_sooner() {
        let mut m = Mailboxes::new(Limits::default());
        let (once, _) = person(10);
        let (used, used_tag) = person(40);
        let (waiting, waiting_tag) = person(70);
        for p in [&once, &used, &waiting] {
            m.register(p, None, false, 0).unwrap();
        }
        m.register(&once, None, false, FIRST_USE_MS - 1).unwrap();
        m.fetch(&used_tag, 0, 10, &[], None, FIRST_USE_MS).unwrap();
        m.prune(7 * DAY);
        assert_eq!(m.mailbox_count(), 3, "a week for everyone");
        // Mail left for someone who hasn't been back keeps the mailbox while it is held.
        m.boxes.get_mut(&waiting_tag).unwrap().secured = false;
        assert!(matches!(
            m.put(env(1, &waiting_tag), None, "s", None, 6 * DAY),
            PutOutcome::Accepted { .. }
        ));
        m.prune(8 * DAY);
        assert_eq!(m.mailbox_count(), 2, "only the unused, empty one went");
        assert!(m.boxes.contains_key(&used_tag) && m.boxes.contains_key(&waiting_tag));
        // The one that was used keeps its 30 days.
        m.prune(30 * DAY);
        assert!(m.boxes.contains_key(&used_tag));
        m.prune(31 * DAY);
        assert_eq!(m.mailbox_count(), 0);
        // Whoever comes back simply registers again.
        assert!(m.register(&once, None, false, 31 * DAY).is_ok());
    }

    #[test]
    fn member_registration_outlasts_visitor() {
        let mut m = Mailboxes::new(Limits::default());
        let (bob, tag) = person(10);
        m.register(&bob, None, false, 0).unwrap();
        let r = m.register(&bob, None, true, 0).unwrap();
        assert_eq!(
            r.expires_after_ms,
            7 * DAY,
            "a visitor registration doesn't shorten a member's"
        );
        assert!(!m.mailbox(&tag).unwrap().visitor);
    }

    #[test]
    fn limits_follow_the_reputation_level() {
        let mut m = Mailboxes::new(Limits {
            request_inbox_per_day: 1000,
            request_inbox_per_sender_per_day: 1000,
            max_total_bytes: 64 * 1024 * 1024,
            max_bytes_per_mailbox: 64 * 1024 * 1024,
            ..Default::default()
        });
        let (bob, tag) = person(10);
        m.register(&bob, Some(&[]), false, 0).unwrap();
        let (alice, atag) = person(20);
        m.register(&alice, None, false, 0).unwrap();
        let relay = SeedSigner([1; 32]);

        // New: 20 request-inbox messages a day across mailboxes.
        for i in 0..20u8 {
            assert!(matches!(
                m.put_from(env(i, &tag), None, None, "s1", Some(0), None, 1000),
                PutOutcome::Accepted { .. }
            ));
        }
        assert_eq!(
            m.put_from(env(30, &tag), None, None, "s1", Some(0), None, 1000),
            PutOutcome::Refused(Refusal::NoPass)
        );
        // Trusted: 50.
        assert!(matches!(
            m.put_from(env(31, &tag), None, None, "s2", Some(1), None, 1000),
            PutOutcome::Accepted { .. }
        ));

        // Envelope size: 256 KiB for New, the level's file size for Trusted and above.
        let big = |id: u8, kib: usize| serde_json::json!({"v": 1, "id": hex::encode(&[id; 32]), "mailbox_tag": &tag, "ciphertext": "0".repeat(kib * 1024)});
        assert_eq!(
            m.put_from(big(40, 600), None, None, "s3", Some(0), None, 1000),
            PutOutcome::Refused(Refusal::Invalid)
        );
        assert!(matches!(
            m.put_from(big(41, 600), None, None, "s3", Some(1), None, 1000),
            PutOutcome::Accepted { .. }
        ));

        // Open intros by the sender's level.
        m.levels.insert(atag.clone(), 1);
        for i in 0..10u8 {
            m.issue_ticket(&atag, &hex::encode(&[i; 32]), &relay, 1000)
                .unwrap();
        }
        assert_eq!(
            m.issue_ticket(&atag, &hex::encode(&[99; 32]), &relay, 1000),
            Err(Refusal::IntroLimit)
        );
    }

    #[test]
    fn slotted_mail_replaces_latest_and_cleans_spool() {
        let dir = spool_dir("slot");
        let mut m = Mailboxes::new(Limits {
            max_mail_per_mailbox: 2,
            ..Default::default()
        });
        m.with_spool(&dir).unwrap();

        let bob_root = [10u8; 32];
        let (bob, tag) = person(10);
        let alice_pass = crate::pass::derive_pass_seed(&bob_root, &crate::ed::public(&[20u8; 32]));
        let carol_pass = crate::pass::derive_pass_seed(&bob_root, &crate::ed::public(&[21u8; 32]));
        let passes = vec![
            hex::encode(&crate::pass::pass_public(&alice_pass)),
            hex::encode(&crate::pass::pass_public(&carol_pass)),
        ];
        m.register(&bob, Some(&passes), false, 0).unwrap();

        let make_env = |id_byte: u8, hlc_ms: i64| {
            serde_json::json!({
                "v": 1,
                "id": hex::encode(&[id_byte; 32]),
                "mailbox_tag": &tag,
                "hlc_ms": hlc_ms,
                "body": format!("rev-{id_byte}"),
            })
        };
        let profile_slot = crate::pass::derive_slot(&alice_pass, "p2p_profile");
        let hint_slot = crate::pass::derive_slot(&alice_pass, "mailbox_helper");

        // 1. First put in Alice's profile slot (hlc=100).
        let id1 = hex::encode(&[1u8; 32]);
        let p1 = MailPass::new_with_slot(&alice_pass, &id1, profile_slot.clone()).unwrap();
        assert!(matches!(
            m.put_from(make_env(1, 100), Some(&p1), None, "a", None, None, 1000),
            PutOutcome::Accepted { .. }
        ));
        // Second slot (hint_slot) fills the 2-item mailbox quota.
        let id2 = hex::encode(&[2u8; 32]);
        let p2 = MailPass::new_with_slot(&alice_pass, &id2, hint_slot.clone()).unwrap();
        assert!(matches!(
            m.put_from(make_env(2, 100), Some(&p2), None, "a", None, None, 1001),
            PutOutcome::Accepted { .. }
        ));
        assert_eq!(m.totals().mail, 2);

        // 2. Stale put (hlc=99 < 100) for profile_slot is refused as Duplicate; id1 stays.
        let id_stale = hex::encode(&[3u8; 32]);
        let p_stale = MailPass::new_with_slot(&alice_pass, &id_stale, profile_slot.clone()).unwrap();
        assert_eq!(
            m.put_from(make_env(3, 99), Some(&p_stale), None, "a", None, None, 1002),
            PutOutcome::Refused(Refusal::Duplicate)
        );
        assert!(dir.join("01").join(format!("{id1}.json")).exists());

        // 3. Newer put (hlc=200 >= 100) replaces id1 EVEN THOUGH mailbox is at max_mail=2.
        let id_new = hex::encode(&[4u8; 32]);
        let p_new = MailPass::new_with_slot(&alice_pass, &id_new, profile_slot.clone()).unwrap();
        assert!(matches!(
            m.put_from(make_env(4, 200), Some(&p_new), None, "a", None, None, 1003),
            PutOutcome::Accepted { .. }
        ));
        assert_eq!(m.totals().mail, 2);
        // Old spool file is deleted; new spool file exists.
        assert!(!dir.join("01").join(format!("{id1}.json")).exists());
        assert!(dir.join("04").join(format!("{id_new}.json")).exists());

        // 4. Equal HLC (hlc=200 >= 200) also replaces per spec (`new.hlc_ms >= old.hlc_ms`).
        let id_eq = hex::encode(&[5u8; 32]);
        let p_eq = MailPass::new_with_slot(&alice_pass, &id_eq, profile_slot.clone()).unwrap();
        assert!(matches!(
            m.put_from(make_env(5, 200), Some(&p_eq), None, "a", None, None, 1004),
            PutOutcome::Accepted { .. }
        ));
        assert!(!dir.join("04").join(format!("{id_new}.json")).exists());
        assert!(dir.join("05").join(format!("{id_eq}.json")).exists());

        // 5. Carol using the EXACT SAME slot hex cannot overwrite Alice's slot (keyed by pass_pub);
        //    since mailbox is at max_mail=2, Carol's put is refused as Full.
        let id_carol = hex::encode(&[6u8; 32]);
        let p_carol = MailPass::new_with_slot(&carol_pass, &id_carol, profile_slot.clone()).unwrap();
        assert_eq!(
            m.put_from(make_env(6, 999), Some(&p_carol), None, "c", None, None, 1005),
            PutOutcome::Refused(Refusal::Full)
        );

        // 6. Fetch returns only the latest profile (id_eq) and hint (id2).
        let (items, _) = m.fetch(&tag, 0, 10, &[], None, 1010).unwrap();
        let ids: Vec<&str> = items.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, vec![id2.as_str(), id_eq.as_str()]);
    }
}
