//! P2P sticker packs: the signed pack document and the relay's first-seen claim
//! (veasna-core PROTOCOL.md §5.6.3, PROTOCOL.md `stickers`).
//!
//! A person publishes a pack without any server: one of their devices signs the pack document and
//! hands it, with the sticker files, to a relay that offers `stickers`. Anyone checks the document
//! against the device certificate, and every file against the hash the document lists, so no
//! place that serves the files has to be trusted. The first time a relay sees a sticker file in
//! any pack it records who published it and when, and signs that as a **claim**: proof that this
//! person had the picture first, for when someone copies another person's art.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ed, hex, verify_device_cert};

/// Signed by the creator's device: `DOC_LABEL ‖ SHA-256(document bytes)`.
pub const DOC_LABEL: &[u8] = b"veasna-stpack-v1\0";
/// Signed by the relay: `CLAIM_LABEL ‖ relay (32) ‖ file sha256 (32) ‖ root (32) ‖ first_ms (8 BE)`.
pub const CLAIM_LABEL: &[u8] = b"veasna-stclaim-v1\0";
/// Largest pack document, in bytes.
pub const MAX_DOC: usize = 64 * 1024;
/// Most stickers in one pack.
pub const MAX_STICKERS: usize = 100;
/// Largest sticker file (veasna-core PROTOCOL.md §5.6).
pub const MAX_FILE: u64 = 256 * 1024;
/// The long side of every sticker, in pixels.
pub const SIDE: u32 = 512;
/// Longest title, in characters.
pub const MAX_TITLE: usize = 64;
/// Longest emoji, in bytes.
pub const MAX_EMOJI: usize = 32;
/// Most keywords per sticker, and the longest one in bytes.
pub const MAX_KEYWORDS: usize = 8;
pub const MAX_KEYWORD: usize = 32;
/// Length of a claim: relay, file, root, first_ms, signature.
pub const CLAIM_LEN: usize = 32 + 32 + 32 + 8 + 64;

/// A pack document (§5.6.3): kept and passed on as the exact bytes its creator signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackDoc {
    pub v: u32,
    pub root: String,
    pub pack: String,
    pub version: u64,
    pub title: String,
    #[serde(default)]
    pub icon: String,
    pub made_ms: i64,
    pub stickers: Vec<DocSticker>,
}

/// One sticker of a pack document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocSticker {
    pub id: String,
    pub sha256: String,
    pub size: u64,
    pub w: u32,
    pub h: u32,
    pub emoji: String,
    #[serde(default)]
    pub keywords: Vec<String>,
}

/// A pack or sticker id: 1–64 of `a-z 0-9 _ -`, starting with a letter or digit.
pub fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

fn valid_sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn sides_ok(w: u32, h: u32) -> bool {
    (1..=SIDE).contains(&w) && (1..=SIDE).contains(&h) && w.max(h) == SIDE
}

impl PackDoc {
    /// The document's own rules (not its signature).
    pub fn check(&self) -> Result<[u8; 32], &'static str> {
        let root = hex::decode_array::<32>(&self.root).ok_or("root")?;
        if self.v != 1 {
            return Err("version of the format");
        }
        if !valid_id(&self.pack) {
            return Err("pack id");
        }
        let t = self.title.trim();
        if t.is_empty() || self.title.chars().count() > MAX_TITLE {
            return Err("title");
        }
        if self.version == 0 || self.made_ms <= 0 {
            return Err("version");
        }
        if self.stickers.is_empty() || self.stickers.len() > MAX_STICKERS {
            return Err("number of stickers");
        }
        let mut ids = std::collections::BTreeSet::new();
        for s in &self.stickers {
            if !valid_id(&s.id) || !ids.insert(s.id.as_str()) {
                return Err("sticker id");
            }
            if !valid_sha(&s.sha256) || s.size == 0 || s.size > MAX_FILE || !sides_ok(s.w, s.h) {
                return Err("sticker file");
            }
            if s.emoji.is_empty() || s.emoji.len() > MAX_EMOJI {
                return Err("sticker emoji");
            }
            if s.keywords.len() > MAX_KEYWORDS
                || s.keywords.iter().any(|k| k.is_empty() || k.len() > MAX_KEYWORD)
            {
                return Err("sticker keywords");
            }
        }
        if !self.icon.is_empty() && !ids.contains(self.icon.as_str()) {
            return Err("icon");
        }
        Ok(root)
    }

    /// The sticker that has this file, if any.
    pub fn file(&self, sha256: &str) -> Option<&DocSticker> {
        self.stickers.iter().find(|s| s.sha256 == sha256)
    }
}

/// What signing a document covers.
pub fn doc_message(doc: &[u8]) -> Vec<u8> {
    let mut m = DOC_LABEL.to_vec();
    m.extend_from_slice(&Sha256::digest(doc));
    m
}

/// Signs a pack document with a device's signing seed (apps and tests).
pub fn sign_doc(device_sign_seed: &[u8; 32], doc: &[u8]) -> String {
    hex::encode(&ed::sign(device_sign_seed, &doc_message(doc)))
}

/// Checks a published pack: the document's rules, that `cert` is a valid device certificate of
/// the document's `root`, and that `sig` is that device's signature over the document. Returns the
/// document and its root.
pub fn check_published(
    doc: &str,
    cert_hex: &str,
    sig_hex: &str,
    now_ms: i64,
) -> Result<(PackDoc, [u8; 32]), &'static str> {
    if doc.len() > MAX_DOC {
        return Err("too big");
    }
    let d: PackDoc = serde_json::from_str(doc).map_err(|_| "not a pack document")?;
    let root = d.check()?;
    let cert = hex::decode(cert_hex)
        .and_then(|raw| verify_device_cert(&raw, now_ms))
        .ok_or("device certificate")?;
    if cert.root_pub != root {
        return Err("certificate of another person");
    }
    let sig = hex::decode_array::<64>(sig_hex).ok_or("signature")?;
    if !ed::verify(&cert.device_sign_pub, &doc_message(doc.as_bytes()), &sig) {
        return Err("signature");
    }
    Ok((d, root))
}

/// A relay's first-seen record for one sticker file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub relay: [u8; 32],
    pub file: [u8; 32],
    pub root: [u8; 32],
    pub first_ms: i64,
}

impl Claim {
    fn message(&self) -> Vec<u8> {
        let mut m = CLAIM_LABEL.to_vec();
        m.extend_from_slice(&self.relay);
        m.extend_from_slice(&self.file);
        m.extend_from_slice(&self.root);
        m.extend_from_slice(&self.first_ms.to_be_bytes());
        m
    }

    /// Signs the claim with the relay's endpoint seed (`relay` must be its public key); hex.
    pub fn sign(&self, seed: &[u8; 32]) -> String {
        let mut out = Vec::with_capacity(CLAIM_LEN);
        out.extend_from_slice(&self.relay);
        out.extend_from_slice(&self.file);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.first_ms.to_be_bytes());
        out.extend_from_slice(&ed::sign(seed, &self.message()));
        hex::encode(&out)
    }

    /// Reads and checks a signed claim.
    pub fn verify(hex_claim: &str) -> Option<Self> {
        let raw = hex::decode(hex_claim)?;
        if raw.len() != CLAIM_LEN {
            return None;
        }
        let k = |a: usize| -> [u8; 32] { raw[a..a + 32].try_into().unwrap_or([0; 32]) };
        let c = Claim {
            relay: k(0),
            file: k(32),
            root: k(64),
            first_ms: i64::from_be_bytes(raw[96..104].try_into().ok()?),
        };
        let sig: [u8; 64] = raw[104..].try_into().ok()?;
        ed::verify(&c.relay, &c.message(), &sig).then_some(c)
    }
}

/// A static WebP's size in pixels, from its header; `None` for anything else (animated too).
pub fn webp_size(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 30 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return None;
    }
    let le24 = |b: &[u8]| u32::from(b[0]) | u32::from(b[1]) << 8 | u32::from(b[2]) << 16;
    match &data[12..16] {
        b"VP8 " => {
            // Frame tag (3) then the start code 9d 01 2a, then 14-bit width and height.
            if data[23..26] != [0x9d, 0x01, 0x2a] {
                return None;
            }
            let w = u32::from(u16::from_le_bytes([data[26], data[27]]) & 0x3fff);
            let h = u32::from(u16::from_le_bytes([data[28], data[29]]) & 0x3fff);
            Some((w, h))
        }
        b"VP8L" => {
            if data[20] != 0x2f {
                return None;
            }
            let b = u32::from_le_bytes([data[21], data[22], data[23], data[24]]);
            Some(((b & 0x3fff) + 1, ((b >> 14) & 0x3fff) + 1))
        }
        b"VP8X" => {
            // Animation flag (bit 1 of the flags byte): animated stickers come later.
            if data[20] & 0x02 != 0 {
                return None;
            }
            Some((le24(&data[24..27]) + 1, le24(&data[27..30]) + 1))
        }
        _ => None,
    }
}

/// True when `data` is exactly this sticker's file: length, SHA-256, and a static WebP header of
/// the stated size.
pub fn file_matches(s: &DocSticker, data: &[u8]) -> bool {
    data.len() as u64 == s.size
        && hex::encode(&Sha256::digest(data)) == s.sha256
        && webp_size(data) == Some((s.w, s.h))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::sign_device_cert;

    pub(crate) fn webp(w: u32, h: u32, pad: usize) -> Vec<u8> {
        let mut v = b"RIFF\0\0\0\0WEBPVP8L\0\0\0\0\x2f".to_vec();
        v.extend_from_slice(&((w - 1) | (h - 1) << 14).to_le_bytes());
        v.resize(v.len() + pad, 7);
        v
    }

    fn doc(root: &[u8; 32], file: &[u8]) -> String {
        serde_json::to_string(&PackDoc {
            v: 1,
            root: hex::encode(root),
            pack: "cats".into(),
            version: 1,
            title: "Cats".into(),
            icon: "hi".into(),
            made_ms: 1,
            stickers: vec![DocSticker {
                id: "hi".into(),
                sha256: hex::encode(&Sha256::digest(file)),
                size: file.len() as u64,
                w: 512,
                h: 300,
                emoji: "👋".into(),
                keywords: vec!["hello".into()],
            }],
        })
        .unwrap()
    }

    #[test]
    fn a_signed_pack_checks_and_a_changed_one_does_not() {
        let root_seed = [1u8; 32];
        let dev_seed = [2u8; 32];
        let root = ed::public(&root_seed);
        let cert = sign_device_cert(&root_seed, &ed::public(&dev_seed), &[3; 32], 1, 0, 0);
        let file = webp(512, 300, 40);
        let d = doc(&root, &file);
        let sig = sign_doc(&dev_seed, d.as_bytes());
        let (pd, r) = check_published(&d, &hex::encode(&cert), &sig, 10).unwrap();
        assert_eq!(r, root);
        assert!(file_matches(pd.file(&pd.stickers[0].sha256).unwrap(), &file));
        assert!(!file_matches(&pd.stickers[0], &webp(512, 301, 40)));

        let changed = d.replace("Cats", "Dogs");
        assert_eq!(
            check_published(&changed, &hex::encode(&cert), &sig, 10),
            Err("signature")
        );
        let other = sign_device_cert(&[9; 32], &ed::public(&dev_seed), &[3; 32], 1, 0, 0);
        assert_eq!(
            check_published(&d, &hex::encode(&other), &sig, 10),
            Err("certificate of another person")
        );
    }

    #[test]
    fn document_rules() {
        let root = [5u8; 32];
        let mut d: PackDoc = serde_json::from_str(&doc(&root, &webp(512, 300, 1))).unwrap();
        assert!(d.check().is_ok());
        d.icon = "nope".into();
        assert_eq!(d.check(), Err("icon"));
        d.icon.clear();
        d.stickers[0].w = 511;
        d.stickers[0].h = 300;
        assert_eq!(d.check(), Err("sticker file"));
        d.stickers[0].w = 512;
        d.stickers.push(d.stickers[0].clone());
        assert_eq!(d.check(), Err("sticker id"));
    }

    #[test]
    fn claims_round_trip() {
        let seed = [4u8; 32];
        let c = Claim {
            relay: ed::public(&seed),
            file: [6; 32],
            root: [7; 32],
            first_ms: 1_700_000_000_000,
        };
        let h = c.sign(&seed);
        assert_eq!(Claim::verify(&h), Some(c));
        let mut bad = h.clone();
        bad.replace_range(192..194, if &h[192..194] == "00" { "01" } else { "00" });
        assert!(Claim::verify(&bad).is_none(), "a changed date fails");
    }
}
