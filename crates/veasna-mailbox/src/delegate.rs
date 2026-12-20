//! Delegations (`delegate` feature): a device lets one other endpoint watch its mailbox.
//!
//! A person's device that registered a mailbox on a relay can sign a **delegation** naming one
//! other iroh endpoint (for example the LAN agent the person belongs to). That endpoint may then
//! `fetch`, `wait` and `watch` the mailbox on that relay, and acknowledge mail, without being able
//! to register it, change its passes or visibility, announce presence or ask for intro tickets.
//!
//! The delegation is a signed token the delegate shows in its own session; the relay keeps no
//! table of them. It is good for one relay, one mailbox and one delegate, for at most
//! [`MAX_LIFETIME_MS`], and only while the signing device registered the mailbox on this relay
//! within the last 14 days (the rule for beats). A registration with `revoke_delegates` makes
//! every delegation issued before it void.
//!
//! Fetches made by a delegate add no `fetched` transit stamp, so a sender's stamps keep meaning
//! "a device of the person picked it up".

use serde::{Deserialize, Serialize};

use crate::hex;

/// Signature domain of a delegation.
pub const DELEGATE_DOMAIN: &[u8] = b"veasna-relay-delegate-v1\0";
/// Longest a delegation may last after it was issued.
pub const MAX_LIFETIME_MS: i64 = 7 * 24 * 3_600_000;
/// How far in the future `issued_ms` may be (clock skew).
pub const MAX_SKEW_MS: i64 = 2 * 60_000;
/// Most delegations in one `delegate` frame, and most one session may hold.
pub const MAX_PER_FRAME: usize = 64;
pub const MAX_PER_SESSION: usize = 1024;
/// Most mailboxes in one `watch`.
pub const MAX_WATCH: usize = 256;

/// One delegation, as the delegate shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delegation {
    /// Mailbox tag (hex).
    pub mailbox: String,
    /// The signing device's key (hex), one that registered the mailbox here.
    pub device: String,
    /// The delegate's iroh endpoint id (hex).
    pub delegate: String,
    pub issued_ms: i64,
    pub expires_ms: i64,
    /// Ed25519 by the device key over [`delegate_msg`] (hex).
    pub sig: String,
}

/// `DELEGATE_DOMAIN ‖ relay endpoint id (32) ‖ mailbox tag (32) ‖ device (32) ‖ delegate (32) ‖
/// issued_ms (8 BE) ‖ expires_ms (8 BE)`.
pub fn delegate_msg(
    relay_id: &[u8; 32],
    tag: &[u8; 32],
    device: &[u8; 32],
    delegate: &[u8; 32],
    issued_ms: i64,
    expires_ms: i64,
) -> Vec<u8> {
    let mut m = DELEGATE_DOMAIN.to_vec();
    m.extend_from_slice(relay_id);
    m.extend_from_slice(tag);
    m.extend_from_slice(device);
    m.extend_from_slice(delegate);
    m.extend_from_slice(&issued_ms.to_be_bytes());
    m.extend_from_slice(&expires_ms.to_be_bytes());
    m
}

/// Signs a delegation with the device's signing seed.
pub fn sign_delegation(
    device_seed: &[u8; 32],
    relay_id: &[u8; 32],
    tag: &[u8; 32],
    delegate: &[u8; 32],
    issued_ms: i64,
    expires_ms: i64,
) -> Delegation {
    let device = crate::ed::public(device_seed);
    let sig = crate::ed::sign(
        device_seed,
        &delegate_msg(relay_id, tag, &device, delegate, issued_ms, expires_ms),
    );
    Delegation {
        mailbox: hex::encode(tag),
        device: hex::encode(&device),
        delegate: hex::encode(delegate),
        issued_ms,
        expires_ms,
        sig: hex::encode(&sig),
    }
}

/// Why a delegation wasn't taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegateRefusal {
    /// Malformed, a bad signature, or for another relay.
    Invalid,
    /// Not for the endpoint showing it.
    NotYours,
    /// Expired, lasting too long, or issued in the future.
    Expired,
    /// The device didn't register this mailbox here in the last 14 days, or a later registration
    /// revoked it.
    NotRegistered,
}

impl DelegateRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            DelegateRefusal::Invalid => "invalid",
            DelegateRefusal::NotYours => "not_yours",
            DelegateRefusal::Expired => "expired",
            DelegateRefusal::NotRegistered => "not_registered",
        }
    }
}

/// Checks everything that needs no store: format, signature, relay, delegate and times.
/// Returns the mailbox tag (hex) on success.
pub fn check_token(
    d: &Delegation,
    relay_id: &[u8; 32],
    shown_by: &[u8; 32],
    now: i64,
) -> Result<String, DelegateRefusal> {
    let tag = hex::decode_array::<32>(d.mailbox.trim()).ok_or(DelegateRefusal::Invalid)?;
    let device = hex::decode_array::<32>(d.device.trim()).ok_or(DelegateRefusal::Invalid)?;
    let delegate = hex::decode_array::<32>(d.delegate.trim()).ok_or(DelegateRefusal::Invalid)?;
    let sig = hex::decode_array::<64>(d.sig.trim()).ok_or(DelegateRefusal::Invalid)?;
    if !crate::ed::verify(
        &device,
        &delegate_msg(relay_id, &tag, &device, &delegate, d.issued_ms, d.expires_ms),
        &sig,
    ) {
        return Err(DelegateRefusal::Invalid);
    }
    if &delegate != shown_by {
        return Err(DelegateRefusal::NotYours);
    }
    if d.expires_ms <= now || d.issued_ms > now + MAX_SKEW_MS || d.expires_ms - d.issued_ms > MAX_LIFETIME_MS
    {
        return Err(DelegateRefusal::Expired);
    }
    Ok(hex::encode(&tag))
}

/// What became of one delegation of a `delegate` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegateResult {
    pub mailbox: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// One mailbox in a `watch`: mail after `since_seq` makes it ready.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchItem {
    pub mailbox: String,
    #[serde(default)]
    pub since_seq: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: [u8; 32] = [7u8; 32];
    const AGENT: [u8; 32] = [9u8; 32];
    const TAG: [u8; 32] = [3u8; 32];

    #[test]
    fn a_good_token_passes_and_names_the_mailbox() {
        let d = sign_delegation(&[1u8; 32], &RELAY, &TAG, &AGENT, 1_000, 1_000 + MAX_LIFETIME_MS);
        assert_eq!(check_token(&d, &RELAY, &AGENT, 2_000), Ok(hex::encode(&TAG)));
    }

    #[test]
    fn another_relay_another_endpoint_or_a_changed_field_fails() {
        let d = sign_delegation(&[1u8; 32], &RELAY, &TAG, &AGENT, 1_000, 5_000);
        assert_eq!(
            check_token(&d, &[8u8; 32], &AGENT, 2_000),
            Err(DelegateRefusal::Invalid)
        );
        assert_eq!(
            check_token(&d, &RELAY, &[1u8; 32], 2_000),
            Err(DelegateRefusal::NotYours)
        );
        let mut longer = d.clone();
        longer.expires_ms = 9_000;
        assert_eq!(
            check_token(&longer, &RELAY, &AGENT, 2_000),
            Err(DelegateRefusal::Invalid)
        );
        assert_eq!(
            check_token(&d, &RELAY, &AGENT, 5_000),
            Err(DelegateRefusal::Expired)
        );
    }

    #[test]
    fn too_long_or_from_the_future_is_expired() {
        let d = sign_delegation(&[1u8; 32], &RELAY, &TAG, &AGENT, 0, MAX_LIFETIME_MS + 1);
        assert_eq!(check_token(&d, &RELAY, &AGENT, 10), Err(DelegateRefusal::Expired));
        let d = sign_delegation(
            &[1u8; 32],
            &RELAY,
            &TAG,
            &AGENT,
            10 * MAX_SKEW_MS,
            20 * MAX_SKEW_MS,
        );
        assert_eq!(check_token(&d, &RELAY, &AGENT, 0), Err(DelegateRefusal::Expired));
    }
}
