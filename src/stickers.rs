//! P2P sticker packs kept for their creators (`stickers`, PROTOCOL.md; veasna-core PROTOCOL.md
//! §5.6.3).
//!
//! A person publishes a signed pack document and its files over a mailbox session (the session
//! must have registered that person's mailbox); anyone reads them back over HTTPS, as a Nokor IM
//! Main Server serves its packs. A pack and its files stay while they are in use: every read of the
//! pack or one of its files keeps it for `keep_days` more. The first time a file shows up in any
//! pack, the relay records who published it and when, and hands out that signed first-seen claim.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;
use veasna_mailbox::{
    hex as mhex,
    stickers::{self, Claim, PackDoc},
};

use crate::config::StickersSection;

const DAY_MS: i64 = 86_400_000;
/// A file uploaded for a pack is kept this long even before anyone reads it.
const UPLOAD_GRACE_MS: i64 = DAY_MS;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn err(code: &str, message: &str) -> serde_json::Value {
    json!({"t": "error", "code": code, "message": message})
}

/// A frame of the `stickers` feature, client → relay.
#[derive(Debug, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum StickerFrame {
    /// Publish (or replace with a newer `version`) a pack.
    StkPut { doc: String, cert: String, sig: String },
    /// One file of a pack published here, hex.
    StkFile { sha256: String, data: String },
    /// Take a pack down.
    StkRemove {
        #[serde(default)]
        root: String,
        pack: String,
    },
    /// The packs this session's people keep here.
    StkMine {},
}

impl StickerFrame {
    pub fn parse(v: &serde_json::Value) -> Option<Self> {
        let t = v.get("t")?.as_str()?;
        if !t.starts_with("stk_") {
            return None;
        }
        serde_json::from_value(v.clone()).ok()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pack {
    doc: String,
    cert: String,
    sig: String,
    version: u64,
    used_ms: i64,
    files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileMeta {
    size: u64,
    used_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct First {
    root: String,
    ms: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    /// `<root hex>/<pack id>` → the pack.
    packs: BTreeMap<String, Pack>,
    /// File sha256 → the file kept on disk.
    files: BTreeMap<String, FileMeta>,
    /// File sha256 → who published it first, and when (kept for good).
    first: BTreeMap<String, First>,
    #[serde(skip)]
    dirty: bool,
}

impl State {
    fn bytes(&self) -> u64 {
        self.files.values().map(|f| f.size).sum()
    }

    fn listed(&self, sha: &str) -> bool {
        self.packs.values().any(|p| p.files.iter().any(|f| f == sha))
    }
}

/// The relay's sticker store.
pub struct StickerService {
    dir: PathBuf,
    seed: [u8; 32],
    relay: [u8; 32],
    keep_ms: i64,
    max_bytes: u64,
    packs_per_root: usize,
    state: Mutex<State>,
}

impl StickerService {
    pub fn open(cfg: &StickersSection, seed: [u8; 32]) -> Self {
        let state = std::fs::read(cfg.dir.join("state.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<State>(&b).ok())
            .unwrap_or_default();
        let _ = std::fs::create_dir_all(cfg.dir.join("f"));
        Self {
            dir: cfg.dir.clone(),
            relay: veasna_mailbox::ed::public(&seed),
            seed,
            keep_ms: i64::from(cfg.keep_days.max(1)) * DAY_MS,
            max_bytes: cfg.max_mib.max(1) * 1024 * 1024,
            packs_per_root: cfg.packs_per_root.max(1),
            state: Mutex::new(state),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn file_path(&self, sha: &str) -> PathBuf {
        self.dir.join("f").join(sha)
    }

    /// Packs and stored bytes (admin stats).
    pub fn counts(&self) -> (usize, u64) {
        let s = self.lock();
        (s.packs.len(), s.bytes())
    }

    fn claim(&self, sha: &str, first: &First) -> Option<String> {
        Some(
            Claim {
                relay: self.relay,
                file: mhex::decode_array::<32>(sha)?,
                root: mhex::decode_array::<32>(&first.root)?,
                first_ms: first.ms,
            }
            .sign(&self.seed),
        )
    }

    /// One `stickers` frame from a session in which `roots` registered their mailboxes.
    pub fn handle(&self, f: StickerFrame, roots: &[[u8; 32]]) -> serde_json::Value {
        let now = now_ms();
        match f {
            StickerFrame::StkPut { doc, cert, sig } => self.put(&doc, &cert, &sig, roots, now),
            StickerFrame::StkFile { sha256, data } => self.put_file(&sha256, &data, roots, now),
            StickerFrame::StkRemove { root, pack } => {
                let Some(root) = pick_root(&root, roots) else {
                    return err(
                        "forbidden",
                        "register this person's mailbox in this session first",
                    );
                };
                let key = format!("{}/{pack}", mhex::encode(&root));
                let gone = self.lock().packs.remove(&key).is_some();
                if gone {
                    self.lock().dirty = true;
                    self.collect(now);
                }
                json!({"t": "stk_ok"})
            }
            StickerFrame::StkMine {} => {
                let s = self.lock();
                let packs: Vec<_> = roots
                    .iter()
                    .flat_map(|r| {
                        let prefix = format!("{}/", mhex::encode(r));
                        s.packs
                            .iter()
                            .filter(move |(k, _)| k.starts_with(&prefix))
                            .map(|(k, p)| json!({"key": k, "version": p.version, "used_ms": p.used_ms}))
                            .collect::<Vec<_>>()
                    })
                    .collect();
                json!({"t": "stk_mine", "packs": packs})
            }
        }
    }

    fn put(&self, doc: &str, cert: &str, sig: &str, roots: &[[u8; 32]], now: i64) -> serde_json::Value {
        let (d, root) = match stickers::check_published(doc, cert, sig, now) {
            Ok(x) => x,
            Err(m) => return err("invalid", m),
        };
        if !roots.contains(&root) {
            return err(
                "forbidden",
                "register this person's mailbox in this session first",
            );
        }
        let root_hex = mhex::encode(&root);
        let key = format!("{root_hex}/{}", d.pack);
        let mut s = self.lock();
        match s.packs.get(&key) {
            Some(old) if old.version > d.version => return err("stale", "a newer version is kept here"),
            Some(old) if old.version == d.version && old.doc != doc => {
                return err("stale", "this version is kept here with other contents");
            }
            Some(_) => {}
            None => {
                let prefix = format!("{root_hex}/");
                if s.packs.keys().filter(|k| k.starts_with(&prefix)).count() >= self.packs_per_root {
                    return err("quota", "this person keeps the most packs this relay allows");
                }
            }
        }
        let files: Vec<String> = d.stickers.iter().map(|x| x.sha256.clone()).collect();
        for sha in &files {
            s.first.entry(sha.clone()).or_insert_with(|| First {
                root: root_hex.clone(),
                ms: now,
            });
        }
        s.packs.insert(
            key,
            Pack {
                doc: doc.to_string(),
                cert: cert.to_string(),
                sig: sig.to_string(),
                version: d.version,
                used_ms: now,
                files: files.clone(),
            },
        );
        s.dirty = true;
        let missing: Vec<&String> = files.iter().filter(|f| !s.files.contains_key(*f)).collect();
        let claims: Vec<String> = files
            .iter()
            .filter_map(|f| {
                s.first
                    .get(f)
                    .filter(|x| x.root == root_hex)
                    .and_then(|x| self.claim(f, x))
            })
            .collect();
        json!({"t": "stk_put_ok", "missing": missing, "claims": claims})
    }

    fn put_file(&self, sha: &str, data_hex: &str, roots: &[[u8; 32]], now: i64) -> serde_json::Value {
        if data_hex.len() as u64 > stickers::MAX_FILE * 2 {
            return err("invalid", "file too big");
        }
        let Some(data) = mhex::decode(data_hex) else {
            return err("invalid", "file hex");
        };
        let owned: BTreeSet<String> = roots.iter().map(|r| format!("{}/", mhex::encode(r))).collect();
        let entry = {
            let s = self.lock();
            if s.files.contains_key(sha) {
                return json!({"t": "stk_ok"});
            }
            s.packs
                .iter()
                .filter(|(k, _)| owned.iter().any(|o| k.starts_with(o.as_str())))
                .find_map(|(_, p)| {
                    let d: PackDoc = serde_json::from_str(&p.doc).ok()?;
                    d.file(sha).cloned()
                })
        };
        let Some(entry) = entry else {
            return err("forbidden", "no pack of this person here lists that file");
        };
        if !stickers::file_matches(&entry, &data) {
            return err("invalid", "the file doesn't match the pack");
        }
        if self.lock().bytes() + data.len() as u64 > self.max_bytes {
            return err("full", "this relay keeps no more stickers");
        }
        let path = self.file_path(sha);
        let tmp = path.with_extension("tmp");
        if let Err(e) = std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, &path)) {
            tracing::warn!("cannot keep sticker file: {e}");
            return err("full", "the relay could not keep the file");
        }
        let mut s = self.lock();
        s.files.insert(
            sha.to_string(),
            FileMeta {
                size: data.len() as u64,
                used_ms: now,
            },
        );
        s.dirty = true;
        json!({"t": "stk_ok"})
    }

    /// `GET /stickers/p/<root>/<pack>`: the document, its signature and the claims of its files.
    pub fn read_pack(&self, root: &str, pack: &str) -> Option<Vec<u8>> {
        let now = now_ms();
        let key = format!("{root}/{pack}");
        let mut s = self.lock();
        let p = s.packs.get_mut(&key)?;
        p.used_ms = now;
        let p = p.clone();
        s.dirty = true;
        let claims: Vec<String> = p
            .files
            .iter()
            .filter_map(|f| s.first.get(f).and_then(|x| self.claim(f, x)))
            .collect();
        let have: Vec<&String> = p.files.iter().filter(|f| s.files.contains_key(*f)).collect();
        serde_json::to_vec(&json!({
            "doc": p.doc, "cert": p.cert, "sig": p.sig, "claims": claims, "files": have.len(),
        }))
        .ok()
    }

    /// `GET /stickers/f/<sha256>`: a file some pack here lists.
    pub fn read_file(&self, sha: &str) -> Option<Vec<u8>> {
        self.read_file_at(sha, now_ms())
    }

    fn read_file_at(&self, sha: &str, now: i64) -> Option<Vec<u8>> {
        if sha.len() != 64 || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        {
            let mut s = self.lock();
            s.files.get_mut(sha)?.used_ms = now;
            // Reading a file keeps the packs that list it too.
            for p in s.packs.values_mut() {
                if p.files.iter().any(|f| f == sha) {
                    p.used_ms = now;
                }
            }
            s.dirty = true;
        }
        std::fs::read(self.file_path(sha)).ok()
    }

    /// Drops packs unused for `keep_days` and files no pack lists any more.
    fn collect(&self, now: i64) {
        let gone: Vec<String> = {
            let mut s = self.lock();
            let keep = self.keep_ms;
            let before = s.packs.len();
            s.packs.retain(|_, p| now - p.used_ms <= keep);
            let mut gone = Vec::new();
            let shas: Vec<String> = s.files.keys().cloned().collect();
            for sha in shas {
                let young = s
                    .files
                    .get(&sha)
                    .is_some_and(|f| now - f.used_ms <= UPLOAD_GRACE_MS);
                if !s.listed(&sha) && !young {
                    s.files.remove(&sha);
                    gone.push(sha);
                }
            }
            if before != s.packs.len() || !gone.is_empty() {
                s.dirty = true;
            }
            gone
        };
        for sha in gone {
            let _ = std::fs::remove_file(self.file_path(&sha));
        }
    }

    pub fn save(&self) {
        let snap = {
            let mut s = self.lock();
            if !s.dirty {
                return;
            }
            s.dirty = false;
            serde_json::to_vec(&*s)
        };
        let Ok(snap) = snap else { return };
        let path = self.dir.join("state.json");
        let tmp = path.with_extension("json.tmp");
        if let Err(e) = std::fs::write(&tmp, &snap).and_then(|_| std::fs::rename(&tmp, &path)) {
            tracing::warn!("cannot save {}: {e}", path.display());
        }
    }

    /// Upkeep every ten minutes: expiry, then a snapshot.
    pub fn spawn(self: &Arc<Self>) -> JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(600));
            loop {
                t.tick().await;
                me.collect(now_ms());
                me.save();
            }
        })
    }

    #[cfg(test)]
    fn expire_for_test(&self, now: i64) {
        self.collect(now);
    }
}

fn pick_root(root: &str, roots: &[[u8; 32]]) -> Option<[u8; 32]> {
    if root.is_empty() {
        return roots.first().copied();
    }
    let r = mhex::decode_array::<32>(root)?;
    roots.contains(&r).then_some(r)
}

/// The SHA-256 of a pack's response, for its `ETag`.
pub fn etag(body: &[u8]) -> String {
    format!("\"{}\"", mhex::encode(&Sha256::digest(body)[..16]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use veasna_mailbox::{cert::sign_device_cert, ed, stickers::DocSticker};

    fn webp(w: u32, h: u32, pad: u8) -> Vec<u8> {
        let mut v = b"RIFF\0\0\0\0WEBPVP8L\0\0\0\0\x2f".to_vec();
        v.extend_from_slice(&((w - 1) | (h - 1) << 14).to_le_bytes());
        v.extend_from_slice(&[pad; 20]);
        v
    }

    struct Person {
        root: [u8; 32],
        cert: String,
        dev: [u8; 32],
    }

    fn person(n: u8) -> Person {
        let root_seed = [n; 32];
        let dev = [n.wrapping_add(100); 32];
        Person {
            root: ed::public(&root_seed),
            cert: mhex::encode(&sign_device_cert(
                &root_seed,
                &ed::public(&dev),
                &[0; 32],
                1,
                0,
                0,
            )),
            dev,
        }
    }

    fn pack(p: &Person, id: &str, version: u64, files: &[Vec<u8>]) -> (String, String) {
        let d = PackDoc {
            v: 1,
            root: mhex::encode(&p.root),
            pack: id.into(),
            version,
            title: "Mine".into(),
            icon: String::new(),
            made_ms: 1,
            stickers: files
                .iter()
                .enumerate()
                .map(|(i, f)| DocSticker {
                    id: format!("s{i}"),
                    sha256: mhex::encode(&Sha256::digest(f)),
                    size: f.len() as u64,
                    w: 512,
                    h: 512,
                    emoji: "😀".into(),
                    keywords: vec![],
                })
                .collect(),
        };
        let doc = serde_json::to_string(&d).unwrap();
        let sig = stickers::sign_doc(&p.dev, doc.as_bytes());
        (doc, sig)
    }

    fn service(dir: &std::path::Path) -> StickerService {
        StickerService::open(
            &StickersSection {
                enabled: true,
                dir: dir.to_path_buf(),
                keep_days: 30,
                max_mib: 1,
                packs_per_root: 2,
            },
            [42; 32],
        )
    }

    fn put(s: &StickerService, p: &Person, doc: &(String, String), roots: &[[u8; 32]]) -> serde_json::Value {
        s.handle(
            StickerFrame::StkPut {
                doc: doc.0.clone(),
                cert: p.cert.clone(),
                sig: doc.1.clone(),
            },
            roots,
        )
    }

    #[test]
    fn publish_upload_read_and_claims() {
        let dir = tempfile::tempdir().unwrap();
        let s = service(dir.path());
        let alice = person(1);
        let bob = person(2);
        let f = webp(512, 512, 1);
        let sha = mhex::encode(&Sha256::digest(&f));
        let doc = pack(&alice, "cats", 1, std::slice::from_ref(&f));

        // Only the person's own session may publish.
        assert_eq!(put(&s, &alice, &doc, &[bob.root])["code"], "forbidden");
        let r = put(&s, &alice, &doc, &[alice.root]);
        assert_eq!(r["t"], "stk_put_ok");
        assert_eq!(r["missing"], json!([sha]));
        let claim = Claim::verify(r["claims"][0].as_str().unwrap()).unwrap();
        assert_eq!((claim.root, claim.relay), (alice.root, ed::public(&[42; 32])));

        // A file that doesn't match is refused; the right one is kept and read back.
        let bad = s.handle(
            StickerFrame::StkFile {
                sha256: sha.clone(),
                data: mhex::encode(&webp(512, 512, 2)),
            },
            &[alice.root],
        );
        assert_eq!(bad["code"], "invalid");
        let ok = s.handle(
            StickerFrame::StkFile {
                sha256: sha.clone(),
                data: mhex::encode(&f),
            },
            &[alice.root],
        );
        assert_eq!(ok["t"], "stk_ok");
        assert_eq!(s.read_file(&sha), Some(f.clone()));
        let body: serde_json::Value =
            serde_json::from_slice(&s.read_pack(&mhex::encode(&alice.root), "cats").unwrap()).unwrap();
        assert_eq!(body["doc"], doc.0);

        // Bob copying Alice's picture gets no claim for it: the relay saw it first from Alice.
        let copy = pack(&bob, "mine", 1, std::slice::from_ref(&f));
        let r = put(&s, &bob, &copy, &[bob.root]);
        assert_eq!(r["claims"], json!([]));
        assert_eq!(r["missing"], json!([]));
        let body: serde_json::Value =
            serde_json::from_slice(&s.read_pack(&mhex::encode(&bob.root), "mine").unwrap()).unwrap();
        let c = Claim::verify(body["claims"][0].as_str().unwrap()).unwrap();
        assert_eq!(c.root, alice.root, "the pack shows who had it first");

        // Older versions are refused; the pack quota holds.
        let v0 = pack(&alice, "cats", 1, &[webp(512, 512, 3)]);
        assert_eq!(put(&s, &alice, &v0, &[alice.root])["code"], "stale");
        assert_eq!(
            put(
                &s,
                &alice,
                &pack(&alice, "dogs", 1, std::slice::from_ref(&f)),
                &[alice.root]
            )["t"],
            "stk_put_ok"
        );
        assert_eq!(
            put(
                &s,
                &alice,
                &pack(&alice, "owls", 1, std::slice::from_ref(&f)),
                &[alice.root]
            )["code"],
            "quota"
        );

        // Saved and opened again.
        s.save();
        let again = service(dir.path());
        assert_eq!(again.read_file(&sha), Some(f));
    }

    #[test]
    fn unused_packs_and_their_files_go() {
        let dir = tempfile::tempdir().unwrap();
        let s = service(dir.path());
        let alice = person(1);
        let f = webp(512, 512, 9);
        let sha = mhex::encode(&Sha256::digest(&f));
        put(
            &s,
            &alice,
            &pack(&alice, "cats", 1, std::slice::from_ref(&f)),
            &[alice.root],
        );
        s.handle(
            StickerFrame::StkFile {
                sha256: sha.clone(),
                data: mhex::encode(&f),
            },
            &[alice.root],
        );
        let now = now_ms();
        s.expire_for_test(now + 29 * DAY_MS);
        assert!(s.read_file_at(&sha, now + 29 * DAY_MS).is_some(), "still in use");
        // The read above kept it for another 30 days.
        s.expire_for_test(now + 58 * DAY_MS);
        assert!(s.read_file_at(&sha, now + 58 * DAY_MS).is_some());
        s.expire_for_test(now + 100 * DAY_MS);
        assert!(s.read_file_at(&sha, now + 100 * DAY_MS).is_none());
        assert!(s.read_pack(&mhex::encode(&alice.root), "cats").is_none());
    }
}
