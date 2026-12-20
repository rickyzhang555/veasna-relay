//! The open **secured mailbox** of veasna-relay.
//!
//! A mailbox holds sealed mail for one person while their devices are offline. It is *secured*:
//! only the owner's contacts can leave mail, proven by anonymous **contact passes**, and the
//! holder never learns who those contacts are. Strangers can only use a small **request inbox**
//! (contact requests). Every holder signs **transit stamps** (held, fetched), so a sender can see
//! where a message waited and when it was picked up.
//!
//! This crate has no networking. It is shared by:
//! - `veasna-relay` (the `mailbox` feature of the `imcloud/relay/1` protocol, see `PROTOCOL.md`),
//! - ImCloud's Mini LAN Agent (mailbox helper mode), and
//! - clients, for passes, registration signatures, delegations and checking stamps.
//!
//! Formats are byte for byte those of ImCloud (docs/SPEC.md §6.23.2, §6.23.8.5, §6.23.17).

pub mod admin;
pub mod cert;
pub mod delegate;
pub mod hex;
pub mod intro;
pub mod ledger;
pub mod pass;
pub mod pq;
pub mod presence;
pub mod proto;
pub mod reputation;
pub mod stamp;
pub mod status;
pub mod stickers;
pub mod store;

pub use cert::{DeviceCert, mailbox_tag, verify_device_cert};
pub use intro::{IntroRelease, IntroTicket, MailIntro, intro_hash};
pub use pass::{MailPass, derive_pass_seed, pass_public, sign_with_pass, verify_pass};
pub use presence::{Presence, SeenDevice};
pub use stamp::{StampEvent, StampSigner, TransitStamp};
pub use store::{Limits, Mailboxes, OpenTicket, PutOutcome, Refusal, envelope_bytes_for};

/// Ed25519 helpers on 32-byte seeds, as ImCloud uses them.
pub mod ed {
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

    pub fn public(seed: &[u8; 32]) -> [u8; 32] {
        SigningKey::from_bytes(seed).verifying_key().to_bytes()
    }

    pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        SigningKey::from_bytes(seed).sign(msg).to_bytes()
    }

    /// The same check ImCloud's core makes (`ed25519_dalek::VerifyingKey::verify`).
    pub fn verify(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        let Ok(pk) = VerifyingKey::from_bytes(public) else {
            return false;
        };
        pk.verify(msg, &Signature::from_bytes(sig)).is_ok()
    }
}
