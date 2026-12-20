//! Mailbox frames of the ImCloud relay protocol, version 2 (`imcloud/relay/1` ALPN, see
//! `PROTOCOL.md`). Each frame is JSON with a `t` field; the relay's framing carries it.

use serde::{Deserialize, Serialize};

use crate::{
    hex,
    intro::{IntroRelease, IntroTicket, MailIntro},
    pass::MailPass,
    presence::SeenDevice,
    stamp::TransitStamp,
    status::{Beat, BeatResult, StatusAnswer, StatusAsk},
    store::OpenTicket,
};

/// Protocol version that adds the mailbox.
pub const MAILBOX_VERSION: u32 = 2;
/// Largest frame once version 2 is agreed (mail carries whole envelopes).
pub const MAX_FRAME_V2: usize = 1024 * 1024;
/// Most envelopes in one `put`, and most returned by one `fetch`.
pub const MAX_PUT: usize = 64;
pub const MAX_FETCH: usize = 200;
/// Longest `wait`.
pub const MAX_WAIT_MS: u64 = 25_000;
/// Signature domain of a registration.
pub const REGISTER_DOMAIN: &[u8] = b"imcloud-relay-register-v1\0";

/// What a device signs to register its mailbox on one relay in one session:
/// `REGISTER_DOMAIN ‖ relay endpoint id (32) ‖ challenge (32)`, the challenge coming from `welcome`.
pub fn register_msg(relay_id: &[u8; 32], challenge: &[u8; 32]) -> Vec<u8> {
    let mut m = REGISTER_DOMAIN.to_vec();
    m.extend_from_slice(relay_id);
    m.extend_from_slice(challenge);
    m
}

/// Signs a registration with the device's signing seed (the key in its certificate).
pub fn sign_register(device_sign_seed: &[u8; 32], relay_id: &[u8; 32], challenge: &[u8; 32]) -> String {
    hex::encode(&crate::ed::sign(
        device_sign_seed,
        &register_msg(relay_id, challenge),
    ))
}

/// One piece of mail handed to its owner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailItem {
    pub seq: u64,
    pub envelope: serde_json::Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stamps: Vec<TransitStamp>,
}

/// What became of one envelope of a `put`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutItem {
    pub id: String,
    pub ok: bool,
    /// Why it was refused (`full`, `not_registered`, `no_pass`, `rate_limited`, `invalid`, `duplicate`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp: Option<TransitStamp>,
}

/// Mailbox frames (client → relay and relay → client).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum MailboxFrame {
    /// Register the caller's own mailbox. `cert`: its 200-byte device certificate (hex); `sig`:
    /// that device's signature over [`register_msg`]. `passes`: the public halves of the contact
    /// passes it accepts (`None` keeps the earlier list). `visitor`: a visitor's registration on a
    /// local assist relay (expires after an hour). `pq_key` / `pq_sig`: see below.
    Register {
        cert: String,
        sig: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passes: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        visitor: bool,
        /// The device's ML-DSA-65 key (hex) and its signature (hex) over [`register_msg`]
        /// ([`crate::pq`]). Pinned per device on first use; then required. Older clients send none.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pq_key: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pq_sig: String,
        /// `presence_status` (nokor #155): who may see this person's status: `public`,
        /// `contacts` (the default) or `none`. Empty keeps what an earlier registration set.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        visibility: String,
        /// `delegate`: void every delegation of this mailbox issued before now.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        revoke_delegates: bool,
    },
    Registered {
        mailbox: String,
        root: String,
        expires_after_ms: i64,
        secured: bool,
        passes: usize,
    },
    /// Leave mail. `passes`: a pass signature for each envelope that has one. `intros`: the
    /// intro ticket of each envelope that carries an intro message (relays without the `intro`
    /// feature ignore the field and take it as a plain request).
    Put {
        envelopes: Vec<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        passes: Vec<MailPass>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        intros: Vec<MailIntro>,
    },
    PutResult {
        items: Vec<PutItem>,
    },
    /// Fetch mail of a mailbox this session registered, after `since_seq`, deleting `ack` first.
    Fetch {
        mailbox: String,
        #[serde(default)]
        since_seq: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ack: Vec<String>,
    },
    /// Like `fetch`, but waits up to `wait_ms` (≤ 25 s) for mail when there is none.
    Wait {
        mailbox: String,
        #[serde(default)]
        since_seq: u64,
        wait_ms: u64,
    },
    Mail {
        mailbox: String,
        items: Vec<MailItem>,
        next_seq: u64,
    },
    /// `delegate` feature: delegations this session's endpoint shows, so it may `fetch`, `wait`,
    /// `watch` and acknowledge those mailboxes ([`crate::delegate`]). At most 64 a frame.
    Delegate {
        delegations: Vec<crate::delegate::Delegation>,
    },
    Delegated {
        results: Vec<crate::delegate::DelegateResult>,
    },
    /// `delegate` feature: waits up to `wait_ms` (≤ 25 s) until one of these mailboxes (registered
    /// or delegated in this session; at most 256) has mail after its `since_seq`.
    Watch {
        items: Vec<crate::delegate::WatchItem>,
        wait_ms: u64,
    },
    /// The watched mailboxes that have mail now (empty when the wait ran out).
    Ready {
        mailboxes: Vec<String>,
    },
    /// A sender asking where its mail is: the stamps held for these envelope ids.
    Stamps {
        ids: Vec<String>,
    },
    StampList {
        stamps: Vec<TransitStamp>,
    },
    /// Intro feature: a ticket for one intro of the owner of `mailbox` (registered in this
    /// session), `h` being [`crate::intro::intro_hash`]. Refused with `intro_limit` while they
    /// hold 3 open tickets.
    IntroTicket {
        mailbox: String,
        h: String,
    },
    IntroTicketOk {
        ticket: IntroTicket,
        open: Vec<OpenTicket>,
    },
    /// The open tickets of `mailbox` (registered in this session).
    IntroOpen {
        mailbox: String,
    },
    /// Frees tickets of `mailbox` (registered in this session) with the releases of recipients
    /// who accepted; answered with `intro_open_list`.
    IntroRelease {
        mailbox: String,
        releases: Vec<IntroRelease>,
    },
    IntroOpenList {
        open: Vec<OpenTicket>,
    },
    /// The owner of `mailbox` (registered in this session) answered intros from these senders'
    /// pass keys, so each may send a new one.
    IntroDone {
        mailbox: String,
        keys: Vec<String>,
    },
    IntroDoneOk {
        cleared: usize,
    },
    /// Presence (`presence` feature, nokor #22): a device of `mailbox` (registered in this
    /// session) is online here while this session lasts; `caps` says what it can do (`stream`).
    /// `hidden: true` withdraws it.
    Announce {
        mailbox: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        caps: Vec<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        hidden: bool,
        /// `presence_mesh`: the relay URL this device's iroh endpoint is homed on now.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        home: String,
    },
    Announced {
        mailbox: String,
        online: bool,
        ttl_ms: i64,
    },
    /// Which devices of `mailbox` are online here. Answered for a mailbox this session registered,
    /// or with a contact pass the mailbox lists: `sig` = [`crate::presence::sign_lookup`] over
    /// the tag and `at_ms` (within 2 minutes of the relay's clock). Anything else gets an empty
    /// list, so strangers can't tell whether the mailbox exists. `hops`: reserved for relays
    /// asking each other (always 0 today).
    Lookup {
        mailbox: String,
        #[serde(default)]
        at_ms: i64,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pass_pub: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        sig: String,
        #[serde(default, skip_serializing_if = "is_zero")]
        hops: u8,
    },
    Seen {
        mailbox: String,
        devices: Vec<SeenDevice>,
    },
    /// `presence_beat` (nokor #155): one signed beat, sent by the device itself.
    Beat {
        beat: Beat,
    },
    /// `presence_beat`: signed beats of several devices, passed on by a forwarder (a LAN agent).
    /// At most [`crate::status::MAX_BATCH`].
    Beats {
        items: Vec<Beat>,
    },
    /// One result per beat, in order.
    BeatOk {
        results: Vec<BeatResult>,
    },
    /// `presence_status` (nokor #155): how these people are (at most
    /// [`crate::status::MAX_STATUS`]). `hops`: 1 when a mesh relay asks a peer.
    Status {
        items: Vec<StatusAsk>,
        #[serde(default, skip_serializing_if = "is_zero")]
        hops: u8,
    },
    StatusList {
        items: Vec<StatusAnswer>,
    },
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

/// Signature-free proof of work: `SHA-256(POW_DOMAIN ‖ session challenge ‖ nonce)` must start
/// with `bits` zero bits. A New identity makes one per session before writing reputation records.
pub const POW_DOMAIN: &[u8] = b"veasna-rep-pow-v1";

pub fn pow_ok(challenge: &[u8; 32], nonce: &[u8], bits: u32) -> bool {
    if nonce.len() > 32 {
        return false;
    }
    let mut m = POW_DOMAIN.to_vec();
    m.extend_from_slice(challenge);
    m.extend_from_slice(nonce);
    let h = crate::reputation::sha256(&m);
    let zeros = h
        .iter()
        .position(|b| *b != 0)
        .map_or(256, |i| i as u32 * 8 + h[i].leading_zeros());
    zeros >= bits
}

/// Finds a nonce for [`pow_ok`] (about `2^bits` hashes).
pub fn solve_pow(challenge: &[u8; 32], bits: u32) -> Vec<u8> {
    (0u64..)
        .map(|n| n.to_be_bytes().to_vec())
        .find(|n| pow_ok(challenge, n, bits))
        .unwrap_or_default()
}

/// One record handed in, with what goes with it (an endorser's stamp, a thumbnail).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepRecord {
    pub rec: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub extra: String,
}

/// Reputation frames (`reputation` feature, veasna-core PROTOCOL.md §2.7). `root` names which
/// of the session's registered identities asks (default: the first registered).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum RepFrame {
    /// Proof of work for this session ([`pow_ok`] over the `welcome` challenge).
    RepPow {
        nonce: String,
    },
    /// A person's score stamp (anyone may ask; asking for your own keeps your name active).
    RepStamp {
        root: String,
    },
    RepStampOk {
        stamp: String,
    },
    /// What the holder may see about themselves.
    RepStanding {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        root: String,
    },
    RepStandingOk {
        standing: crate::ledger::Standing,
    },
    /// An endorsement with its evidence: the endorser's own stamp (normal users) and badges.
    RepEndorse {
        e: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        stamp: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        badges: Vec<String>,
    },
    /// Any other signed records: badges, owner records, witnesses, profiles. `recalc`: the
    /// holder resubmits all their evidence (once a day).
    RepSubmit {
        recs: Vec<RepRecord>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        recalc: bool,
    },
    /// One result per record: `new`, `duplicate` or why it was refused.
    RepResults {
        results: Vec<String>,
    },
    /// Ask the registrar for a name: `sig` over the name request (§2.7.2).
    RepName {
        name: String,
        seq: u16,
        kind: u8,
        sig: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        root: String,
    },
    RepNameOk {
        cert: String,
    },
    /// A person's name certificate and its witnesses.
    RepCert {
        root: String,
    },
    RepCertOk {
        cert: String,
        witnesses: Vec<String>,
    },
    /// Directory: an exact `@@name`, or a search.
    RepLookup {
        name: String,
    },
    RepSearch {
        q: String,
    },
    RepDir {
        results: Vec<crate::ledger::DirEntry>,
    },
    /// A public thumbnail by its SHA-256.
    RepThumb {
        sha: String,
    },
    RepThumbOk {
        data: String,
    },
    /// A person's badge certificates (hex, oldest first; the last decides their badges).
    RepBadges {
        root: String,
    },
    RepBadgesOk {
        certs: Vec<String>,
    },
    /// Retired (always empty): owner and Verified witnesses are collected peer-to-peer.
    RepWitnessQueue {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        root: String,
    },
    RepWitnessQueueOk {
        certs: Vec<String>,
    },
    /// Report a person to the owner's review queue.
    RepReport {
        subject: String,
        #[serde(default)]
        reason: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        root: String,
    },
    RepOk {},
    /// The owner's review queue (issuer keys only).
    RepReports {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        root: String,
    },
    RepReportsOk {
        reports: Vec<crate::ledger::Report>,
    },
    /// Take (or keep) the identity's task lease for this device.
    RepLease {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        root: String,
        /// The device's rank in the device vote, lower is better (absent: never takes over).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rank: Option<u8>,
    },
    RepLeaseOk {
        device: String,
        until: i64,
        mine: bool,
        /// The holder's rank (absent from older relays).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rank: Option<u8>,
    },
    /// Relay to relay: the ledger after `since`.
    RepSync {
        since: u64,
        #[serde(default)]
        max: usize,
    },
    RepSyncOk {
        items: Vec<crate::ledger::Item>,
        next: u64,
        last: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_of_work() {
        let c = [7u8; 32];
        let n = solve_pow(&c, 12);
        assert!(pow_ok(&c, &n, 12));
        assert!(!pow_ok(&[8; 32], &n, 12) || !pow_ok(&[8; 32], &n, 16));
        let f: RepFrame = serde_json::from_str(r#"{"t":"rep_stamp","root":"ab"}"#).unwrap();
        assert_eq!(f, RepFrame::RepStamp { root: "ab".into() });
    }

    #[test]
    fn frames_are_tagged_json() {
        let f = MailboxFrame::Fetch {
            mailbox: "ab".into(),
            since_seq: 3,
            ack: vec![],
        };
        let s = serde_json::to_string(&f).unwrap();
        assert_eq!(s, r#"{"t":"fetch","mailbox":"ab","since_seq":3}"#);
        let back: MailboxFrame =
            serde_json::from_str(r#"{"t":"wait","mailbox":"ab","wait_ms":5,"extra":1}"#).unwrap();
        assert_eq!(
            back,
            MailboxFrame::Wait {
                mailbox: "ab".into(),
                since_seq: 0,
                wait_ms: 5
            }
        );
        let l: MailboxFrame = serde_json::from_str(r#"{"t":"lookup","mailbox":"ab"}"#).unwrap();
        assert_eq!(
            l,
            MailboxFrame::Lookup {
                mailbox: "ab".into(),
                at_ms: 0,
                pass_pub: String::new(),
                sig: String::new(),
                hops: 0
            }
        );
        let a = serde_json::to_string(&MailboxFrame::Announce {
            mailbox: "ab".into(),
            caps: vec!["stream".into()],
            hidden: false,
            home: String::new(),
        })
        .unwrap();
        assert_eq!(a, r#"{"t":"announce","mailbox":"ab","caps":["stream"]}"#);
    }
}
