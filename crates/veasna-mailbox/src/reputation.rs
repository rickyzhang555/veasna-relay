//! Reputation records, the score formula and `@@username` rules (veasna-core PROTOCOL.md §2.7,
//! ImCloud Issue #444). Written from the open specification; byte for byte the records ImCloud
//! and Veasna Messenger Lite make (checked against the published test vectors).
//!
//! Every record starts with an ASCII magic, uses big-endian integers and 32-byte Ed25519 keys,
//! writes text as `len (1) ‖ UTF-8`, and ends with a strict Ed25519 signature over every byte
//! before it.

use sha2::{Digest, Sha256};

pub const MAGIC_ENDORSE: &[u8] = b"veasna-endorse-v1";
pub const MAGIC_POINTS: &[u8] = b"veasna-points-v1";
pub const MAGIC_FLAG: &[u8] = b"veasna-flag-v1";
pub const MAGIC_NAME_REQ: &[u8] = b"veasna-name-req-v1";
pub const MAGIC_NAME: &[u8] = b"veasna-name-v1";
pub const MAGIC_WITNESS: &[u8] = b"veasna-name-witness-v1";
pub const MAGIC_REVOKE: &[u8] = b"veasna-name-revoke-v1";
pub const MAGIC_MOVE: &[u8] = b"veasna-identity-move-v1";
pub const MAGIC_SCORE: &[u8] = b"veasna-score-v1";
pub const MAGIC_PROFILE: &[u8] = b"veasna-dirprofile-v1";
pub const MAGIC_HONOUR: &[u8] = b"veasna-honour-v1";

const DAY: i64 = 86_400_000;
/// A score stamp lasts 30 days; apps refresh it every 7.
pub const STAMP_TTL_MS: i64 = 30 * DAY;
pub const STAMP_REFRESH_MS: i64 = 7 * DAY;
/// An identity can be endorsed once it has been known to a relay for 7 days.
pub const ENDORSE_MIN_AGE_MS: i64 = 7 * DAY;
/// Endorsement quotas count over 30 days; those who endorsed a flagged person pause 30 days.
pub const QUOTA_WINDOW_MS: i64 = 30 * DAY;
pub const FLAG_PAUSE_MS: i64 = 30 * DAY;
/// A name given up or freed is locked 90 days; a name is freed after 12 months inactive.
pub const NAME_LOCK_MS: i64 = 90 * DAY;
pub const NAME_INACTIVE_MS: i64 = 365 * DAY;
/// The backup registrar takes over after 60 s; a device task lease lasts an hour.
pub const REGISTRAR_FAILOVER_MS: i64 = 60_000;
pub const TASK_LEASE_MS: i64 = 3_600_000;
pub const MAX_REASON_CHARS: usize = 80;
pub const MAX_REASON_BYTES: usize = 240;
pub const MAX_NAME_CHARS: usize = 32;
pub const MAX_DISPLAY_BYTES: usize = 64;
pub const MAX_THUMB_BYTES: usize = 16 * 1024;
pub const THUMB_SIDE: u32 = 128;
/// Clock skew allowed on records dated ahead.
pub const SKEW_MS: i64 = 5 * 60_000;

/// Honour badge bits (§2.6).
pub const BADGE_TESTER: u32 = 1;
pub const BADGE_SUPPORTER: u32 = 2;
pub const BADGE_CONTRIBUTOR: u32 = 4;
pub const BADGE_VERIFIED: u32 = 8;
pub const BADGE_OFFICIAL: u32 = 16;
/// Early Bird (nokor 2026-12-21): some of the first people to use the app. It only gets the badge
/// mailbox limits (owner's call); no reputation base, endorsement weight or quota, and no name keeping.
pub const BADGE_EARLY_BIRD: u32 = 32;
/// Badges that count for reputation and name keeping (all but Early Bird).
pub const RANKED_BADGES: u32 = 0x1f;
const KNOWN_BADGES: u32 = RANKED_BADGES | BADGE_EARLY_BIRD;

/// The project owner's keys, the only signers of grants, flags, revokes, owner names and moves.
pub const OWNER_ISSUERS: [&str; 2] = [
    "1b78e5450cc1297f6e4b9f9b0d1b04019755f316bb85e68734afac011ae2bdcf",
    "e8f1c73da90a18468e304460297046eb258e789ea2b712ed7df84564e5adb9d1",
];

// ---------------------------------------------------------------------------------------------
// Score

/// Levels (§2.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    New = 0,
    Trusted = 1,
    Established = 2,
    Respected = 3,
    Honoured = 4,
}

impl Level {
    pub fn of(score: u32) -> Level {
        match score {
            0..=99 => Level::New,
            100..=299 => Level::Trusted,
            300..=499 => Level::Established,
            500..=999 => Level::Respected,
            _ => Level::Honoured,
        }
    }
    pub fn from_u8(v: u8) -> Option<Level> {
        Some(match v {
            0 => Level::New,
            1 => Level::Trusted,
            2 => Level::Established,
            3 => Level::Respected,
            4 => Level::Honoured,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        ["New", "Trusted", "Established", "Respected", "Honoured"][self as usize]
    }
}

/// What a level unlocks on a relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LevelLimits {
    pub open_intros: usize,
    pub request_inbox_per_day: u32,
    pub relay_file_bytes: usize,
    pub listed: bool,
}

pub fn limits(l: Level) -> LevelLimits {
    let (open_intros, request_inbox_per_day, kib) = match l {
        Level::New => (3, 20, 256),
        Level::Trusted => (10, 50, 2048),
        Level::Established => (20, 100, 8192),
        Level::Respected => (30, 150, 16384),
        Level::Honoured => (50, 200, 32768),
    };
    LevelLimits {
        open_intros,
        request_inbox_per_day,
        relay_file_bytes: kib * 1024,
        listed: l >= Level::Trusted,
    }
}

/// Base score from badges.
pub fn badge_base(badges: u32) -> u32 {
    if badges & (BADGE_VERIFIED | BADGE_OFFICIAL | BADGE_CONTRIBUTOR | BADGE_SUPPORTER) != 0 {
        1000
    } else if badges & BADGE_TESTER != 0 {
        500
    } else {
        0
    }
}

/// Weight of an endorsement from someone with these badges; `None` for a normal user (whose
/// weight is 10 when their score is at least 100, else they can't endorse).
pub fn badge_weight(badges: u32, issuer: bool) -> Option<u32> {
    if issuer || badges & (BADGE_VERIFIED | BADGE_OFFICIAL) != 0 {
        Some(100)
    } else if badges & (BADGE_CONTRIBUTOR | BADGE_SUPPORTER) != 0 {
        Some(50)
    } else if badges & BADGE_TESTER != 0 {
        Some(25)
    } else {
        None
    }
}

pub const NORMAL_WEIGHT: u32 = 10;
pub const NORMAL_MIN_SCORE: u32 = 100;

/// Endorsements one may give per 30 days (`None` = no limit).
pub fn endorse_quota(badges: u32, issuer: bool) -> Option<u32> {
    if issuer {
        None
    } else if badges & (BADGE_VERIFIED | BADGE_OFFICIAL) != 0 {
        Some(30)
    } else if badges & (BADGE_CONTRIBUTOR | BADGE_SUPPORTER) != 0 {
        Some(20)
    } else if badges & BADGE_TESTER != 0 {
        Some(10)
    } else {
        Some(5)
    }
}

/// The score formula. `b`: points from badge holders and issuer keys; `n`: from normal users.
pub fn score(base: u32, b: u32, n: u32, grants: u32, flagged: bool) -> u32 {
    let low = b.saturating_add(n.min(80));
    let earned = if flagged {
        0
    } else if low < 100 {
        low
    } else {
        b.max(b.saturating_add(n).min(300))
    };
    base.saturating_add(earned.min(500)).saturating_add(grants)
}

// ---------------------------------------------------------------------------------------------
// Encoding helpers

fn verify(key: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(sig) = <[u8; 64]>::try_from(sig) else {
        return false;
    };
    let Ok(pk) = ed25519_dalek::VerifyingKey::from_bytes(key) else {
        return false;
    };
    pk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&sig))
        .is_ok()
}

/// Reads fields front to back; `None` on any short read.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8], magic: &[u8]) -> Option<Self> {
        b.starts_with(magic).then_some(Reader { b, at: magic.len() })
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn key(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn time(&mut self) -> Option<i64> {
        let v = u64::from_be_bytes(self.take(8)?.try_into().ok()?);
        i64::try_from(v).ok()
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn text(&mut self) -> Option<String> {
        let n = self.u8()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
    /// The rest must be exactly the signature; checks it with `signer`.
    fn signed_by(self, signer: &[u8; 32]) -> bool {
        self.b.len() == self.at + 64 && verify(signer, &self.b[..self.at], &self.b[self.at..])
    }
}

fn text(out: &mut Vec<u8>, s: &str) {
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

/// Signs `body` with a 32-byte seed and returns `body ‖ sig`.
pub fn sign(seed: &[u8; 32], mut body: Vec<u8>) -> Vec<u8> {
    let sig = crate::ed::sign(seed, &body);
    body.extend_from_slice(&sig);
    body
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

// ---------------------------------------------------------------------------------------------
// Records

/// `veasna-honour-v1` badge certificate (§2.6), 164 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Honour {
    pub subject: [u8; 32],
    /// Known badge bits; 0 takes every badge back (§2.6: the newest certificate decides).
    pub badges: u32,
    pub serial: u64,
    pub issued_ms: i64,
    pub issuer: [u8; 32],
}

pub fn parse_honour(b: &[u8]) -> Option<Honour> {
    if b.len() != 164 {
        return None;
    }
    let mut r = Reader::new(b, MAGIC_HONOUR)?;
    let subject = r.key()?;
    let badges = r.u32()?;
    let serial = r.u64()?;
    let issued_ms = r.time()?;
    let issuer = r.key()?;
    r.signed_by(&issuer).then_some(Honour {
        subject,
        badges: badges & KNOWN_BADGES,
        serial,
        issued_ms,
        issuer,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endorsement {
    pub endorser: [u8; 32],
    pub subject: [u8; 32],
    pub issued_ms: i64,
    pub reason: String,
}

pub fn parse_endorsement(b: &[u8]) -> Option<Endorsement> {
    if b.len() > 17 + 64 + 8 + 1 + MAX_REASON_BYTES + 64 {
        return None;
    }
    let mut r = Reader::new(b, MAGIC_ENDORSE)?;
    let endorser = r.key()?;
    let subject = r.key()?;
    let issued_ms = r.time()?;
    let reason = r.text()?;
    (endorser != subject
        && reason.chars().count() <= MAX_REASON_CHARS
        && !reason.chars().any(char::is_control)
        && r.signed_by(&endorser))
    .then_some(Endorsement {
        endorser,
        subject,
        issued_ms,
        reason,
    })
}

pub fn make_endorsement(seed: &[u8; 32], subject: &[u8; 32], issued_ms: i64, reason: &str) -> Vec<u8> {
    let mut b = MAGIC_ENDORSE.to_vec();
    b.extend_from_slice(&crate::ed::public(seed));
    b.extend_from_slice(subject);
    b.extend_from_slice(&(issued_ms as u64).to_be_bytes());
    text(&mut b, reason);
    sign(seed, b)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Points {
    pub subject: [u8; 32],
    pub points: u32,
    pub serial: u64,
    pub issued_ms: i64,
    pub issuer: [u8; 32],
}

pub fn parse_points(b: &[u8]) -> Option<Points> {
    if b.len() != 164 {
        return None;
    }
    let mut r = Reader::new(b, MAGIC_POINTS)?;
    let p = Points {
        subject: r.key()?,
        points: r.u32()?,
        serial: r.u64()?,
        issued_ms: r.time()?,
        issuer: r.key()?,
    };
    (p.points > 0 && r.signed_by(&p.issuer)).then_some(p)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flag {
    pub subject: [u8; 32],
    pub set: bool,
    pub serial: u64,
    pub issued_ms: i64,
    pub issuer: [u8; 32],
}

pub fn parse_flag(b: &[u8]) -> Option<Flag> {
    if b.len() != 159 {
        return None;
    }
    let mut r = Reader::new(b, MAGIC_FLAG)?;
    let subject = r.key()?;
    let action = r.u8()?;
    let f = Flag {
        subject,
        set: action == 1,
        serial: r.u64()?,
        issued_ms: r.time()?,
        issuer: r.key()?,
    };
    (action <= 1 && r.signed_by(&f.issuer)).then_some(f)
}

/// Name certificate kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameKind {
    Auto = 0,
    Chosen = 1,
    Owner = 2,
    Repick = 3,
}

impl NameKind {
    fn from_u8(v: u8) -> Option<NameKind> {
        Some(match v {
            0 => NameKind::Auto,
            1 => NameKind::Chosen,
            2 => NameKind::Owner,
            3 => NameKind::Repick,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameCert {
    pub holder: [u8; 32],
    pub name: String,
    pub seq: u16,
    pub kind: NameKind,
    pub level: u8,
    pub issued_ms: i64,
    pub request_sig: [u8; 64],
    pub registrar: [u8; 32],
    /// SHA-256 of the whole certificate (what witnesses sign).
    pub hash: [u8; 32],
}

/// The message a holder signs to ask for a name.
pub fn name_request_msg(holder: &[u8; 32], name: &str, seq: u16, kind: NameKind) -> Vec<u8> {
    let mut m = MAGIC_NAME_REQ.to_vec();
    m.extend_from_slice(holder);
    text(&mut m, name);
    m.extend_from_slice(&seq.to_be_bytes());
    m.push(kind as u8);
    m
}

/// Parses and checks a name certificate: syntax, the registrar's signature, and for chosen
/// names and re-picks the holder's own request signature.
pub fn parse_name_cert(b: &[u8]) -> Option<NameCert> {
    if b.len() > 14 + 32 + 33 + 2 + 2 + 8 + 64 + 32 + 64 {
        return None;
    }
    let mut r = Reader::new(b, MAGIC_NAME)?;
    let holder = r.key()?;
    let name = r.text()?;
    let seq = r.u16()?;
    let kind = NameKind::from_u8(r.u8()?)?;
    let level = r.u8()?;
    let issued_ms = r.time()?;
    let request_sig: [u8; 64] = r.take(64)?.try_into().ok()?;
    let registrar = r.key()?;
    if Level::from_u8(level).is_none() || !check_syntax(&name) || !r.signed_by(&registrar) {
        return None;
    }
    let asked = matches!(kind, NameKind::Chosen | NameKind::Repick);
    if asked
        && !verify(
            &holder,
            &name_request_msg(&holder, &name, seq, kind),
            &request_sig,
        )
    {
        return None;
    }
    if !asked && request_sig != [0; 64] {
        return None;
    }
    Some(NameCert {
        holder,
        name,
        seq,
        kind,
        level,
        issued_ms,
        request_sig,
        registrar,
        hash: sha256(b),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn make_name_cert(
    registrar_seed: &[u8; 32],
    holder: &[u8; 32],
    name: &str,
    seq: u16,
    kind: NameKind,
    level: u8,
    issued_ms: i64,
    request_sig: &[u8; 64],
) -> Vec<u8> {
    let mut b = MAGIC_NAME.to_vec();
    b.extend_from_slice(holder);
    text(&mut b, name);
    b.extend_from_slice(&seq.to_be_bytes());
    b.push(kind as u8);
    b.push(level);
    b.extend_from_slice(&(issued_ms as u64).to_be_bytes());
    b.extend_from_slice(request_sig);
    b.extend_from_slice(&crate::ed::public(registrar_seed));
    sign(registrar_seed, b)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    pub cert_hash: [u8; 32],
    pub witness: [u8; 32],
    pub at_ms: i64,
}

pub fn parse_witness(b: &[u8]) -> Option<Witness> {
    if b.len() != 158 {
        return None;
    }
    let mut r = Reader::new(b, MAGIC_WITNESS)?;
    let w = Witness {
        cert_hash: r.key()?,
        witness: r.key()?,
        at_ms: r.time()?,
    };
    r.signed_by(&w.witness).then_some(w)
}

pub fn make_witness(seed: &[u8; 32], cert_hash: &[u8; 32], at_ms: i64) -> Vec<u8> {
    let mut b = MAGIC_WITNESS.to_vec();
    b.extend_from_slice(cert_hash);
    b.extend_from_slice(&crate::ed::public(seed));
    b.extend_from_slice(&(at_ms as u64).to_be_bytes());
    sign(seed, b)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoke {
    pub holder: [u8; 32],
    pub name: String,
    pub issued_ms: i64,
    pub issuer: [u8; 32],
}

pub fn parse_revoke(b: &[u8]) -> Option<Revoke> {
    if b.len() > 21 + 32 + 33 + 8 + 32 + 64 {
        return None;
    }
    let mut r = Reader::new(b, MAGIC_REVOKE)?;
    let v = Revoke {
        holder: r.key()?,
        name: r.text()?,
        issued_ms: r.time()?,
        issuer: r.key()?,
    };
    r.signed_by(&v.issuer).then_some(v)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Move {
    pub old: [u8; 32],
    pub new: [u8; 32],
    pub issued_ms: i64,
    pub issuer: [u8; 32],
}

pub fn parse_move(b: &[u8]) -> Option<Move> {
    if b.len() != 191 {
        return None;
    }
    let mut r = Reader::new(b, MAGIC_MOVE)?;
    let m = Move {
        old: r.key()?,
        new: r.key()?,
        issued_ms: r.time()?,
        issuer: r.key()?,
    };
    (m.old != m.new && r.signed_by(&m.issuer)).then_some(m)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    pub subject: [u8; 32],
    pub score: u32,
    pub level: u8,
    pub badges: u32,
    pub witnesses: u32,
    pub name: String,
    pub issued_ms: i64,
    pub expires_ms: i64,
    pub relay: [u8; 32],
}

pub fn parse_stamp(b: &[u8]) -> Option<Stamp> {
    if b.len() > 15 + 32 + 4 + 1 + 4 + 4 + 33 + 16 + 32 + 64 {
        return None;
    }
    let mut r = Reader::new(b, MAGIC_SCORE)?;
    let s = Stamp {
        subject: r.key()?,
        score: r.u32()?,
        level: r.u8()?,
        badges: r.u32()?,
        witnesses: r.u32()?,
        name: r.text()?,
        issued_ms: r.time()?,
        expires_ms: r.time()?,
        relay: r.key()?,
    };
    (s.level == Level::of(s.score) as u8
        && (s.name.is_empty() || check_syntax(&s.name))
        && s.expires_ms > s.issued_ms
        && r.signed_by(&s.relay))
    .then_some(s)
}

pub fn make_stamp(relay_seed: &[u8; 32], s: &Stamp) -> Vec<u8> {
    let mut b = MAGIC_SCORE.to_vec();
    b.extend_from_slice(&s.subject);
    b.extend_from_slice(&s.score.to_be_bytes());
    b.push(Level::of(s.score) as u8);
    b.extend_from_slice(&s.badges.to_be_bytes());
    b.extend_from_slice(&s.witnesses.to_be_bytes());
    text(&mut b, &s.name);
    b.extend_from_slice(&(s.issued_ms as u64).to_be_bytes());
    b.extend_from_slice(&(s.expires_ms as u64).to_be_bytes());
    b.extend_from_slice(&crate::ed::public(relay_seed));
    sign(relay_seed, b)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub holder: [u8; 32],
    pub find_by_display: bool,
    pub display: String,
    /// SHA-256 of the public thumbnail; `None` = no public photo.
    pub thumb: Option<[u8; 32]>,
    pub issued_ms: i64,
}

pub fn parse_profile(b: &[u8]) -> Option<Profile> {
    if b.len() > 20 + 32 + 1 + 1 + MAX_DISPLAY_BYTES + 32 + 8 + 64 {
        return None;
    }
    let mut r = Reader::new(b, MAGIC_PROFILE)?;
    let holder = r.key()?;
    let flags = r.u8()?;
    let display = r.text()?;
    let thumb = r.key()?;
    let issued_ms = r.time()?;
    (display.len() <= MAX_DISPLAY_BYTES && !display.chars().any(char::is_control) && r.signed_by(&holder))
        .then_some(Profile {
            holder,
            find_by_display: flags & 1 != 0,
            display,
            thumb: (thumb != [0; 32]).then_some(thumb),
            issued_ms,
        })
}

pub fn make_profile(
    seed: &[u8; 32],
    find: bool,
    display: &str,
    thumb: Option<&[u8; 32]>,
    at: i64,
) -> Vec<u8> {
    let mut b = MAGIC_PROFILE.to_vec();
    b.extend_from_slice(&crate::ed::public(seed));
    b.push(find as u8);
    text(&mut b, display);
    b.extend_from_slice(thumb.unwrap_or(&[0; 32]));
    b.extend_from_slice(&(at as u64).to_be_bytes());
    sign(seed, b)
}

/// Whether `b` is a 128×128 WebP of at most 16 KiB.
pub fn check_thumbnail(b: &[u8]) -> bool {
    if b.len() > MAX_THUMB_BYTES || b.len() < 30 || &b[0..4] != b"RIFF" || &b[8..12] != b"WEBP" {
        return false;
    }
    let (w, h) = match &b[12..16] {
        b"VP8 " => {
            if b[23..26] != [0x9d, 0x01, 0x2a] {
                return false;
            }
            (
                u16::from_le_bytes([b[26], b[27]]) as u32 & 0x3fff,
                u16::from_le_bytes([b[28], b[29]]) as u32 & 0x3fff,
            )
        }
        b"VP8L" => {
            if b[20] != 0x2f {
                return false;
            }
            let v = u32::from_le_bytes([b[21], b[22], b[23], b[24]]);
            ((v & 0x3fff) + 1, ((v >> 14) & 0x3fff) + 1)
        }
        b"VP8X" => (
            u32::from_le_bytes([b[24], b[25], b[26], 0]) + 1,
            u32::from_le_bytes([b[27], b[28], b[29], 0]) + 1,
        ),
        _ => return false,
    };
    w == THUMB_SIDE && h == THUMB_SIDE
}

// ---------------------------------------------------------------------------------------------
// @@usernames

/// a–z, 0–9 and `_`; a letter first; no `_` last; no `__`; 1–32; not ending in `bot`.
pub fn check_syntax(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_NAME_CHARS
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
        && b[b.len() - 1] != b'_'
        && !name.contains("__")
        && !name.ends_with("bot")
}

/// The folded key two look-alike names share.
pub fn fold(name: &str) -> String {
    name.to_ascii_lowercase()
        .replace('_', "")
        .replace("rn", "m")
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' => 'l',
            '5' => 's',
            c => c,
        })
        .collect()
}

/// Whether a holder at `level` may ask for `name` themselves (kinds 1 and 3).
pub fn may_pick(name: &str, level: Level) -> bool {
    check_syntax(name)
        && match level {
            Level::New => false,
            Level::Trusted => name.len() >= 5 && name.bytes().any(|c| c.is_ascii_digit()),
            _ => name.len() >= 4,
        }
}

const AUTO_LETTERS: &[u8] = b"abcdefghjkmnpqrstuvwxyz";
const AUTO_DIGITS: &[u8] = b"23456789";

/// The 10-character automatic name from 10 random bytes.
pub fn auto_name(r: &[u8; 10]) -> String {
    let all: Vec<u8> = [AUTO_LETTERS, AUTO_DIGITS].concat();
    let at = 1 + (r[0] % 9) as usize;
    let mut s: Vec<u8> = r
        .iter()
        .enumerate()
        .map(|(i, &x)| {
            if i == 0 {
                AUTO_LETTERS[x as usize % AUTO_LETTERS.len()]
            } else if i == at {
                AUTO_DIGITS[x as usize % AUTO_DIGITS.len()]
            } else {
                all[x as usize % all.len()]
            }
        })
        .collect();
    if s.ends_with(b"bot") {
        s[9] = b'2';
    }
    String::from_utf8(s).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formula() {
        assert_eq!(score(0, 0, 500, 0, false), 80, "normals alone stop at 80");
        assert_eq!(score(0, 25, 80, 0, false), 105);
        assert_eq!(score(0, 25, 1000, 0, false), 300);
        assert_eq!(score(0, 10, 1000, 0, false), 90);
        assert_eq!(score(0, 400, 1000, 0, false), 400);
        assert_eq!(score(0, 900, 0, 0, false), 500);
        assert_eq!(score(1000, 900, 0, 7, true), 1007);
        assert_eq!(Level::of(99), Level::New);
        assert_eq!(Level::of(1000), Level::Honoured);
        assert_eq!(limits(Level::Trusted).relay_file_bytes, 2 * 1024 * 1024);
    }

    #[test]
    fn names() {
        assert!(check_syntax("sok77") && !check_syntax("_a") && !check_syntax("a__b"));
        assert!(!check_syntax("mybot") && !check_syntax("Abc") && !check_syntax("a_"));
        assert_eq!(fold("s0k_77"), "sok77");
        assert_eq!(fold("rnall1"), fold("mall1"));
        assert!(may_pick("sok77", Level::Trusted) && !may_pick("sokha", Level::Trusted));
        assert!(may_pick("sokh", Level::Established) && !may_pick("sok", Level::Honoured));
    }

    /// The published vectors (veasna-core test-vectors `reputation`, ImCloud reputation_v1.json).
    #[test]
    fn vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/reputation_vectors.json")).unwrap();
        let h = |k: &str| crate::hex::decode(v[k].as_str().unwrap()).unwrap();
        let key = |k: &str| crate::hex::decode_array::<32>(v[k].as_str().unwrap()).unwrap();
        let (owner, alice, relay, bob) = (
            key("owner_pub"),
            key("alice_pub"),
            key("relay_pub"),
            key("bob_pub"),
        );
        let t = 1_765_000_000_000;

        let e = parse_endorsement(&h("endorsement_bob_to_alice")).unwrap();
        assert_eq!(
            (e.endorser, e.subject, e.issued_ms, e.reason.as_str()),
            (bob, alice, t, "met in person")
        );
        assert_eq!(
            make_endorsement(&[0x44; 32], &alice, t, "met in person"),
            h("endorsement_bob_to_alice")
        );
        let p = parse_points(&h("points_250")).unwrap();
        assert_eq!((p.points, p.serial, p.issuer), (250, 7, owner));
        let f = parse_flag(&h("flag_set")).unwrap();
        assert!(f.set && f.serial == 8);
        let nc = parse_name_cert(&h("name_cert_sok77")).unwrap();
        assert_eq!(
            (nc.name.as_str(), nc.kind, nc.level, nc.registrar),
            ("sok77", NameKind::Chosen, 1, relay)
        );
        assert_eq!(
            crate::hex::encode(&nc.hash),
            v["name_cert_sha256"].as_str().unwrap()
        );
        assert_eq!(nc.request_sig.to_vec(), h("name_request_sig"));
        let auto = auto_name(&[7, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(auto, v["auto_name_from_bytes_07_01_to_09"].as_str().unwrap());
        assert_eq!(
            make_name_cert(&[0x33; 32], &alice, &auto, 0, NameKind::Auto, 0, t, &[0; 64]),
            h("name_cert_auto")
        );
        let w = parse_witness(&h("witness_bob")).unwrap();
        assert_eq!((w.cert_hash, w.witness), (nc.hash, bob));
        assert_eq!(make_witness(&[0x44; 32], &nc.hash, t), h("witness_bob"));
        assert_eq!(parse_revoke(&h("name_revoke")).unwrap().name, "sok77");
        let m = parse_move(&h("identity_move")).unwrap();
        assert_eq!((m.old, m.new), (alice, bob));
        let s = parse_stamp(&h("score_stamp")).unwrap();
        assert_eq!(
            (s.score, s.level, s.witnesses, s.name.as_str()),
            (105, 1, 3, "sok77")
        );
        assert_eq!(make_stamp(&[0x33; 32], &s), h("score_stamp"));
        let pr = parse_profile(&h("dir_profile")).unwrap();
        assert_eq!(
            (pr.display.as_str(), pr.find_by_display, pr.thumb),
            ("Sokha", true, Some([9; 32]))
        );
        assert_eq!(
            make_profile(&[0x22; 32], true, "Sokha", Some(&[9; 32]), t),
            h("dir_profile")
        );
        assert_eq!(fold("s0k_77"), v["fold_s0k_77"].as_str().unwrap());
        for (k, want) in v["scores"].as_object().unwrap() {
            let (b, n) = k.trim_start_matches("B=").split_once(",N=").unwrap();
            assert_eq!(
                score(0, b.parse().unwrap(), n.parse().unwrap(), 0, false) as u64,
                want.as_u64().unwrap(),
                "{k}"
            );
        }

        // Any changed byte fails.
        let mut bad = h("score_stamp");
        bad[20] ^= 1;
        assert!(parse_stamp(&bad).is_none());
        let mut long = h("points_250");
        long.push(0);
        assert!(parse_points(&long).is_none());
    }

    #[test]
    fn thumbnails() {
        let mut vp8x = b"RIFF\0\0\0\0WEBPVP8X\x0a\0\0\0\0\0\0\0".to_vec();
        vp8x.extend_from_slice(&[127, 0, 0, 127, 0, 0]);
        assert!(check_thumbnail(&vp8x));
        vp8x[24] = 128;
        assert!(!check_thumbnail(&vp8x), "129 wide");
        assert!(!check_thumbnail(&[0; 100]));
    }
}
