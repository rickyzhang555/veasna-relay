//! Anonymous contact passes (ImCloud Issue #319 task 15, docs/SPEC.md §6.23.8.5).
//!
//! When Bob approves Alice, Bob's app derives a **pass seed** for her from Bob's root seed and
//! Alice's root key, so every device of Bob's computes the same pass without syncing, and hands
//! it to Alice inside end-to-end encrypted mail. Bob's mailbox registration lists only the passes'
//! public halves: random-looking keys, no names. Alice signs the id of each envelope she leaves
//! with her pass. A secured mailbox takes mail only under a listed pass, plus a small request
//! inbox for everyone else.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::hex;

/// HKDF salt for pass seeds.
pub const PASS_SALT: &[u8] = b"imcloud-contact-pass-v1";
/// Signature domain for a pass over an envelope id.
pub const PASS_SIG_DOMAIN: &[u8] = b"imcloud-mailbox-pass-v1\0";
/// Hash domain for replaceable control-envelope slot tags (nokor #242 Part B).
pub const SLOT_DOMAIN: &[u8] = b"nokor-slot-v1";

/// The pass seed `owner` gives contact `contact_root` (HKDF-SHA256, salt [`PASS_SALT`],
/// ikm = owner's root seed, info = contact's root key).
pub fn derive_pass_seed(owner_root_seed: &[u8; 32], contact_root: &[u8; 32]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(PASS_SALT), owner_root_seed);
    let mut out = [0u8; 32];
    hk.expand(contact_root, &mut out)
        .expect("32 bytes is a valid HKDF output length");
    out
}

/// The public half the owner registers for a pass seed.
pub fn pass_public(seed: &[u8; 32]) -> [u8; 32] {
    crate::ed::public(seed)
}

/// Derives the 16-byte opaque slot tag (32 lowercase hex chars) for a replaceable control
/// envelope under a contact pass: `SHA-256("nokor-slot-v1" || pass_seed || slot_type)[..16]`.
///
/// The relay sees only opaque bytes keyed by `(mailbox, pass_pub, slot)` — it cannot tell what
/// control type the slot holds or correlate slots across mailboxes.
pub fn derive_slot(pass_seed: &[u8; 32], slot_type: &str) -> String {
    use sha2::Digest;
    let mut h = Sha256::new();
    h.update(SLOT_DOMAIN);
    h.update(pass_seed);
    h.update(slot_type.as_bytes());
    let digest = h.finalize();
    hex::encode(&digest[..16])
}

fn pass_msg(env_id_hex: &str) -> Option<Vec<u8>> {
    let id = hex::decode_array::<32>(env_id_hex)?;
    let mut m = PASS_SIG_DOMAIN.to_vec();
    m.extend_from_slice(&id);
    Some(m)
}

/// The sender's signature with its pass over an envelope id.
pub fn sign_with_pass(seed: &[u8; 32], env_id_hex: &str) -> Option<[u8; 64]> {
    pass_msg(env_id_hex).map(|m| crate::ed::sign(seed, &m))
}

/// Checks a pass signature over an envelope id.
pub fn verify_pass(pass_pub: &[u8; 32], env_id_hex: &str, sig: &[u8; 64]) -> bool {
    pass_msg(env_id_hex).is_some_and(|m| crate::ed::verify(pass_pub, &m, sig))
}

/// A pass signature riding along with one envelope (ImCloud's `RelayPass`, same JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailPass {
    /// The envelope's id.
    pub id: String,
    /// The pass's public key (hex).
    pub pass_pub_hex: String,
    pub sig_hex: String,
    /// Optional 16-byte opaque slot tag (32 lowercase hex chars) for latest-wins replacement
    /// per `(mailbox, pass_pub_hex, slot)` when `new.hlc_ms >= old.hlc_ms` (nokor #242).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub slot: String,
}

impl MailPass {
    pub fn new(seed: &[u8; 32], env_id_hex: &str) -> Option<Self> {
        Self::new_with_slot(seed, env_id_hex, String::new())
    }

    pub fn new_with_slot(seed: &[u8; 32], env_id_hex: &str, slot: String) -> Option<Self> {
        let sig = sign_with_pass(seed, env_id_hex)?;
        Some(MailPass {
            id: env_id_hex.trim().to_lowercase(),
            pass_pub_hex: hex::encode(&pass_public(seed)),
            sig_hex: hex::encode(&sig),
            slot,
        })
    }

    /// Valid 16-byte slot tag (32 lowercase hex chars), or `None` when empty or malformed.
    pub fn valid_slot(&self) -> Option<String> {
        let s = self.slot.trim();
        if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(s.to_ascii_lowercase())
    }

    /// The pass's public key when its signature over `env_id_hex` is valid.
    pub fn valid_for(&self, env_id_hex: &str) -> Option<[u8; 32]> {
        if !self.id.trim().eq_ignore_ascii_case(env_id_hex.trim()) {
            return None;
        }
        let pk = hex::decode_array::<32>(&self.pass_pub_hex)?;
        let sig = hex::decode_array::<64>(&self.sig_hex)?;
        verify_pass(&pk, env_id_hex, &sig).then_some(pk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed vector: ImCloud's core checks it gives the same bytes (`core/src/agent/mailbox_helper.rs`).
    #[test]
    fn pass_vector() {
        let owner = [5u8; 32];
        let alice = crate::ed::public(&[6u8; 32]);
        let seed = derive_pass_seed(&owner, &alice);
        let id = "ab".repeat(32);
        let p = MailPass::new(&seed, &id).unwrap();
        assert_eq!(p.valid_for(&id), Some(pass_public(&seed)));
        assert_eq!(p.valid_for(&"cd".repeat(32)), None);
        assert_ne!(seed, derive_pass_seed(&owner, &crate::ed::public(&[7u8; 32])));
        assert!(MailPass::new(&seed, "zz").is_none());
        assert_eq!(hex::encode(&seed), PASS_VECTOR_SEED, "pass seed vector");
    }

    /// derive_pass_seed([5; 32], ed25519_public([6; 32])).
    pub(crate) const PASS_VECTOR_SEED: &str =
        "d822e9eb11c2af4a1cfbc7f11a1e631d0acc90c364437072db7d1a9ce5c937ed";

    #[test]
    fn slot_derivation_and_json_compat() {
        let owner = [5u8; 32];
        let alice = crate::ed::public(&[6u8; 32]);
        let seed = derive_pass_seed(&owner, &alice);
        let s1 = derive_slot(&seed, "p2p_profile");
        let s2 = derive_slot(&seed, "mailbox_helper");
        assert_eq!(s1.len(), 32);
        assert_ne!(s1, s2);
        let id = "ab".repeat(32);

        // Unslotted pass omits `slot` on the wire.
        let plain = MailPass::new(&seed, &id).unwrap();
        assert_eq!(plain.valid_slot(), None);
        let plain_json = serde_json::to_string(&plain).unwrap();
        assert!(!plain_json.contains("slot"));
        let round: MailPass = serde_json::from_str(&plain_json).unwrap();
        assert_eq!(round, plain);

        // Slotted pass carries 32-hex slot and preserves signature compatibility.
        let slotted = MailPass::new_with_slot(&seed, &id, s1.clone()).unwrap();
        assert_eq!(slotted.valid_slot().as_deref(), Some(s1.as_str()));
        assert_eq!(slotted.valid_for(&id), Some(pass_public(&seed)));
        let slotted_json = serde_json::to_string(&slotted).unwrap();
        assert!(slotted_json.contains("\"slot\""));
        let round2: MailPass = serde_json::from_str(&slotted_json).unwrap();
        assert_eq!(round2, slotted);

        // Malformed slot is ignored (returns None).
        let bad = MailPass::new_with_slot(&seed, &id, "not-32-hex".into()).unwrap();
        assert_eq!(bad.valid_slot(), None);
    }
}
