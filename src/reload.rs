//! Loads the endpoint list from one or more sources (`list_file`, `list_dir`, inline `endpoints`,
//! and optional `list_url`) and reloads them on change or on SIGHUP.
//!
//! Each file / remote source keeps its own last good copy on error, so one broken file never
//! drops the other sources and can neither open the relay up nor lock everyone out.

use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::{Signature, VerifyingKey};
use iroh_base::EndpointId;
use serde::Serialize;
use tokio::task::JoinHandle;

use crate::{
    access::{EndpointList, parse_endpoint_id, parse_list},
    config::AccessSection,
};

/// Domain separation prefix signed by `X-Signature` for `access.list_url` responses.
pub const SIGNATURE_DOMAIN: &[u8] = b"veasna-relay-endpoints-v1\0";

/// HTTP response header carrying the detached 128-hex Ed25519 signature.
pub const SIGNATURE_HEADER: &str = "x-signature";

/// Where the endpoint list comes from.
#[derive(Debug, Clone)]
pub struct ListSource {
    pub file: Option<PathBuf>,
    pub dir: Option<PathBuf>,
    pub inline: Vec<String>,
    pub url: Option<String>,
    pub url_pubkey: Option<String>,
    pub url_timeout: Duration,
    pub url_max_bytes: usize,
}

impl Default for ListSource {
    fn default() -> Self {
        Self {
            file: None,
            dir: None,
            inline: Vec::new(),
            url: None,
            url_pubkey: None,
            url_timeout: Duration::from_secs(crate::config::DEFAULT_LIST_URL_TIMEOUT_SECS),
            url_max_bytes: crate::config::DEFAULT_LIST_URL_MAX_BYTES,
        }
    }
}

impl ListSource {
    /// Builds a [`ListSource`] from `[access]`.
    pub fn from_access(cfg: &AccessSection) -> Self {
        Self {
            file: cfg.list_file.clone(),
            dir: cfg.list_dir.clone(),
            inline: cfg.endpoints.clone(),
            url: cfg.list_url.clone(),
            url_pubkey: cfg.list_url_pubkey.clone(),
            url_timeout: Duration::from_secs(cfg.list_url_timeout_secs),
            url_max_bytes: cfg.list_url_max_bytes,
        }
    }

    /// Reads all local sources (`file`, `dir/*.txt`, `inline`) strictly (used by `check-config`).
    pub fn load(&self) -> Result<HashSet<EndpointId>> {
        let mut cache = ListCache::default();
        cache.initial_load_local(self)?;
        Ok(cache.merged().0)
    }

    /// Whether there are any dynamic sources to poll or reload on SIGHUP.
    pub fn has_watchable_source(&self) -> bool {
        self.file.is_some() || self.dir.is_some() || self.url.is_some()
    }
}

/// Per-source entry counts exposed on `/healthz`. Counts only — never endpoint IDs or paths.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SourceCounts {
    pub inline: usize,
    pub file: usize,
    pub dir: usize,
    pub dir_files: usize,
    pub url: usize,
}

/// Reload counters exposed on `/healthz`.
#[derive(Debug, Default)]
pub struct ReloadStats {
    last_loaded_unix: AtomicU64,
    reloads: AtomicU64,
    failures: AtomicU64,
    sources: RwLock<SourceCounts>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ReloadSnapshot {
    pub last_loaded_unix: u64,
    pub reloads: u64,
    pub reload_failures: u64,
    pub sources: SourceCounts,
}

impl ReloadStats {
    pub fn snapshot(&self) -> ReloadSnapshot {
        ReloadSnapshot {
            last_loaded_unix: self.last_loaded_unix.load(Ordering::Relaxed),
            reloads: self.reloads.load(Ordering::Relaxed),
            reload_failures: self.failures.load(Ordering::Relaxed),
            sources: *self.sources.read().unwrap_or_else(|p| p.into_inner()),
        }
    }

    pub fn set_sources(&self, counts: SourceCounts) {
        *self.sources.write().unwrap_or_else(|p| p.into_inner()) = counts;
    }

    pub fn mark_loaded(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.last_loaded_unix.store(now, Ordering::Relaxed);
    }
}

/// Decodes a fixed-size lowercase/uppercase hex string.
fn decode_hex<const N: usize>(raw: &str) -> Result<[u8; N]> {
    let s = raw.trim();
    if s.len() != N * 2 {
        bail!("expected {} hex characters, got {}", N * 2, s.len());
    }
    let mut out = [0u8; N];
    let (chunks, _) = s.as_bytes().as_chunks::<2>();
    for (i, chunk) in chunks.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex byte {:?}", b as char),
    }
}

/// Parses a 64-character hex Ed25519 verifying key.
pub fn parse_verifying_key(hex: &str) -> Result<VerifyingKey> {
    let bytes = decode_hex::<32>(hex).context("Ed25519 public key")?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| anyhow!("invalid Ed25519 public key: {e}"))
}

/// Verifies a detached 128-hex Ed25519 signature over `"veasna-relay-endpoints-v1\0" || body`.
pub fn verify_url_signature(pubkey: &VerifyingKey, sig_hex: &str, body: &[u8]) -> Result<()> {
    let sig_bytes = decode_hex::<64>(sig_hex).context("X-Signature header")?;
    let sig = Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::with_capacity(SIGNATURE_DOMAIN.len() + body.len());
    msg.extend_from_slice(SIGNATURE_DOMAIN);
    msg.extend_from_slice(body);
    pubkey
        .verify_strict(&msg, &sig)
        .map_err(|_| anyhow!("X-Signature verification failed"))
}

fn fingerprint(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

fn read_list_file(path: &Path) -> Result<HashSet<EndpointId>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read endpoint list {}", path.display()))?;
    parse_list(&text).with_context(|| format!("in {}", path.display()))
}

fn list_dir_txt_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in
        std::fs::read_dir(dir).with_context(|| format!("cannot read endpoint list dir {}", dir.display()))?
    {
        let entry = entry.with_context(|| format!("reading dir {}", dir.display()))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("txt") && path.is_file() {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

type Fingerprint = (SystemTime, u64);

#[derive(Debug)]
struct CachedFile {
    fp: Option<Fingerprint>,
    ids: HashSet<EndpointId>,
}

/// Per-source cache that preserves each file's last good copy independently.
#[derive(Debug, Default)]
pub struct ListCache {
    inline: HashSet<EndpointId>,
    file: Option<HashSet<EndpointId>>,
    file_fp: Option<Fingerprint>,
    dir_files: BTreeMap<PathBuf, CachedFile>,
    url: Option<HashSet<EndpointId>>,
}

impl ListCache {
    /// Strict initial load of all local sources (`inline`, `list_file`, `list_dir/*.txt`).
    pub fn initial_load_local(&mut self, source: &ListSource) -> Result<()> {
        let mut inline = HashSet::new();
        for raw in &source.inline {
            inline.insert(parse_endpoint_id(raw).context("in access.endpoints")?);
        }
        self.inline = inline;

        if let Some(path) = &source.file {
            let ids = read_list_file(path)?;
            self.file_fp = fingerprint(path);
            self.file = Some(ids);
        } else {
            self.file_fp = None;
            self.file = None;
        }

        self.dir_files.clear();
        if let Some(dir) = &source.dir {
            for path in list_dir_txt_files(dir)? {
                let ids = read_list_file(&path)?;
                let fp = fingerprint(&path);
                self.dir_files.insert(path, CachedFile { fp, ids });
            }
        }
        Ok(())
    }

    /// Reloads local sources (`list_file` and `list_dir/*.txt`) with per-file last-good-copy.
    /// Returns `true` if any source changed.
    pub fn reload_local(&mut self, source: &ListSource, stats: &ReloadStats, forced: bool) -> bool {
        let mut changed = false;

        if let Some(path) = &source.file {
            let fp = fingerprint(path);
            if forced || fp != self.file_fp {
                self.file_fp = fp;
                match read_list_file(path) {
                    Ok(ids) => {
                        self.file = Some(ids);
                        changed = true;
                    }
                    Err(e) => {
                        stats.failures.fetch_add(1, Ordering::Relaxed);
                        tracing::error!("endpoint list file not reloaded, keeping previous copy: {e:#}");
                    }
                }
            }
        }

        if let Some(dir) = &source.dir {
            match list_dir_txt_files(dir) {
                Ok(present_paths) => {
                    let present_set: HashSet<&PathBuf> = present_paths.iter().collect();
                    let before_len = self.dir_files.len();
                    self.dir_files.retain(|p, _| present_set.contains(p));
                    if self.dir_files.len() != before_len {
                        changed = true;
                    }

                    for path in present_paths {
                        let fp = fingerprint(&path);
                        let needs_load = match self.dir_files.get(&path) {
                            Some(cached) => forced || cached.fp != fp,
                            None => true,
                        };
                        if !needs_load {
                            continue;
                        }
                        match read_list_file(&path) {
                            Ok(ids) => {
                                self.dir_files.insert(path, CachedFile { fp, ids });
                                changed = true;
                            }
                            Err(e) => {
                                // Update fingerprint so we don't spam errors every tick until it changes.
                                if let Some(cached) = self.dir_files.get_mut(&path) {
                                    cached.fp = fp;
                                }
                                stats.failures.fetch_add(1, Ordering::Relaxed);
                                tracing::error!(
                                    file = %path.display(),
                                    "endpoint list dir file not reloaded, keeping previous copy: {e:#}"
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    stats.failures.fetch_add(1, Ordering::Relaxed);
                    tracing::error!("endpoint list dir not reloaded, keeping previous entries: {e:#}");
                }
            }
        }

        changed
    }

    /// Fetches and validates `list_url`, keeping the previous URL list on any error.
    /// Returns `true` if updated.
    pub async fn reload_url(
        &mut self,
        source: &ListSource,
        client: &reqwest::Client,
        pubkey: Option<&VerifyingKey>,
        stats: &ReloadStats,
    ) -> bool {
        let Some(url) = &source.url else {
            return false;
        };
        match fetch_url_list(client, url, source.url_timeout, source.url_max_bytes, pubkey).await {
            Ok(ids) => {
                self.url = Some(ids);
                true
            }
            Err(e) => {
                stats.failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!("endpoint list URL not reloaded, keeping previous copy: {e:#}");
                false
            }
        }
    }

    /// Merges all sources into one set and returns per-source counts.
    pub fn merged(&self) -> (HashSet<EndpointId>, SourceCounts) {
        let mut all = self.inline.clone();
        let file_count = match &self.file {
            Some(ids) => {
                all.extend(ids.iter().copied());
                ids.len()
            }
            None => 0,
        };
        let mut dir_unique = HashSet::new();
        for cached in self.dir_files.values() {
            dir_unique.extend(cached.ids.iter().copied());
            all.extend(cached.ids.iter().copied());
        }
        let url_count = match &self.url {
            Some(ids) => {
                all.extend(ids.iter().copied());
                ids.len()
            }
            None => 0,
        };
        let counts = SourceCounts {
            inline: self.inline.len(),
            file: file_count,
            dir: dir_unique.len(),
            dir_files: self.dir_files.len(),
            url: url_count,
        };
        (all, counts)
    }
}

async fn fetch_url_list(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    max_bytes: usize,
    pubkey: Option<&VerifyingKey>,
) -> Result<HashSet<EndpointId>> {
    let mut resp = client
        .get(url)
        .timeout(timeout)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("GET {url} returned HTTP {status}");
    }
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        bail!("list_url response ({len} bytes) exceeds list_url_max_bytes ({max_bytes})");
    }

    let sig_header = if pubkey.is_some() {
        let val = resp
            .headers()
            .get(SIGNATURE_HEADER)
            .ok_or_else(|| anyhow!("missing required {SIGNATURE_HEADER} header"))?
            .to_str()
            .context("non-ASCII X-Signature header")?
            .to_string();
        Some(val)
    } else {
        None
    };

    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("reading list_url body")? {
        if body.len() + chunk.len() > max_bytes {
            bail!("list_url response exceeds list_url_max_bytes ({max_bytes})");
        }
        body.extend_from_slice(&chunk);
    }

    if let (Some(vk), Some(sig)) = (pubkey, sig_header.as_deref()) {
        verify_url_signature(vk, sig, &body)?;
    }

    let text = std::str::from_utf8(&body).context("list_url response is not valid UTF-8")?;
    parse_list(text).context("parsing list_url response")
}

/// Applies `cache` to `list` and updates `stats`.
fn apply_cache(cache: &ListCache, list: &EndpointList, stats: &ReloadStats) -> usize {
    let (ids, counts) = cache.merged();
    let n = ids.len();
    list.replace(ids);
    stats.set_sources(counts);
    stats.reloads.fetch_add(1, Ordering::Relaxed);
    stats.mark_loaded();
    n
}

/// Performs the initial load (strict for local sources, best-effort for `list_url`).
pub async fn initial_load(
    source: &ListSource,
    list: &EndpointList,
    stats: &ReloadStats,
) -> Result<(ListCache, usize)> {
    let mut cache = ListCache::default();
    if let Err(e) = cache.initial_load_local(source) {
        stats.failures.fetch_add(1, Ordering::Relaxed);
        return Err(e);
    }
    if source.url.is_some() {
        let client = reqwest::Client::new();
        let pubkey = source
            .url_pubkey
            .as_deref()
            .map(parse_verifying_key)
            .transpose()?;
        cache.reload_url(source, &client, pubkey.as_ref(), stats).await;
    }
    let n = apply_cache(&cache, list, stats);
    Ok((cache, n))
}

/// Reloads `source` into `list` now (local sources only). Keeps the old list on error.
pub fn reload_once(source: &ListSource, list: &EndpointList, stats: &ReloadStats) -> Result<usize> {
    let mut cache = ListCache::default();
    match cache.initial_load_local(source) {
        Ok(()) => Ok(apply_cache(&cache, list, stats)),
        Err(e) => {
            stats.failures.fetch_add(1, Ordering::Relaxed);
            Err(e)
        }
    }
}

/// Spawns the background reloader. Returns `None` when there is nothing to watch.
pub fn spawn_reloader(
    source: ListSource,
    mut cache: ListCache,
    list: Arc<EndpointList>,
    stats: Arc<ReloadStats>,
    interval: Duration,
    force: Arc<tokio::sync::Notify>,
) -> Option<JoinHandle<()>> {
    if !source.has_watchable_source() {
        return None;
    }
    let pubkey = source
        .url_pubkey
        .as_deref()
        .and_then(|k| parse_verifying_key(k).ok());
    let client = reqwest::Client::new();

    Some(tokio::spawn(async move {
        #[cfg(unix)]
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
        let poll = !interval.is_zero();
        let mut ticker = tokio::time::interval(if poll { interval } else { Duration::from_secs(3600) });
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            #[cfg(unix)]
            let forced = {
                let hup_fut = async {
                    match hup.as_mut() {
                        Some(s) => s.recv().await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    _ = ticker.tick() => false,
                    _ = hup_fut => true,
                    _ = force.notified() => true,
                }
            };
            #[cfg(not(unix))]
            let forced = tokio::select! {
                _ = ticker.tick() => false,
                _ = force.notified() => true,
            };
            if !forced && !poll {
                continue;
            }
            let local_changed = cache.reload_local(&source, &stats, forced);
            let url_changed = cache.reload_url(&source, &client, pubkey.as_ref(), &stats).await;
            if local_changed || url_changed {
                let n = apply_cache(&cache, &list, &stats);
                tracing::info!(entries = n, forced, "endpoint list reloaded");
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use iroh_base::SecretKey;

    use super::*;

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn bad_reload_keeps_old_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("endpoints.txt");
        let a = SecretKey::generate().public();
        std::fs::write(&path, format!("{a}\n")).unwrap();
        let source = ListSource {
            file: Some(path.clone()),
            ..Default::default()
        };
        let list = EndpointList::default();
        let stats = ReloadStats::default();
        assert_eq!(reload_once(&source, &list, &stats).unwrap(), 1);
        std::fs::write(&path, "garbage\n").unwrap();
        assert!(reload_once(&source, &list, &stats).is_err());
        assert!(list.contains(&a));
        let s = stats.snapshot();
        assert_eq!((s.reloads, s.reload_failures), (1, 1));
    }

    #[test]
    fn inline_file_and_dir_merge_with_per_file_fallback_and_removal() {
        let dir = tempfile::tempdir().unwrap();
        let main_file = dir.path().join("main.txt");
        let list_dir = dir.path().join("agents.d");
        std::fs::create_dir(&list_dir).unwrap();
        let agent1 = list_dir.join("agent1.txt");
        let agent2 = list_dir.join("agent2.txt");
        let ignored = list_dir.join("README.md");

        let id_inline = SecretKey::generate().public();
        let id_file = SecretKey::generate().public();
        let id_a1 = SecretKey::generate().public();
        let id_a2 = SecretKey::generate().public();

        std::fs::write(&main_file, format!("{id_file}\n")).unwrap();
        std::fs::write(&agent1, format!("{id_a1}\n")).unwrap();
        std::fs::write(&agent2, format!("{id_a2}\n")).unwrap();
        std::fs::write(&ignored, "not an endpoint id\n").unwrap();

        let source = ListSource {
            file: Some(main_file),
            dir: Some(list_dir),
            inline: vec![id_inline.to_string()],
            ..Default::default()
        };

        let mut cache = ListCache::default();
        let stats = ReloadStats::default();
        cache.initial_load_local(&source).unwrap();
        let (merged, counts) = cache.merged();
        assert_eq!(merged.len(), 4);
        assert_eq!(counts.inline, 1);
        assert_eq!(counts.file, 1);
        assert_eq!(counts.dir, 2);
        assert_eq!(counts.dir_files, 2);

        // Break agent1.txt: its last good copy stays AND agent2/file/inline stay untouched.
        std::fs::write(&agent1, "corrupted line\n").unwrap();
        cache.reload_local(&source, &stats, true);
        let (merged, _) = cache.merged();
        assert!(merged.contains(&id_a1));
        assert!(merged.contains(&id_a2));
        assert!(merged.contains(&id_file));
        assert!(merged.contains(&id_inline));
        assert_eq!(stats.snapshot().reload_failures, 1);

        // Remove agent2.txt: its IDs are dropped, while others stay.
        std::fs::remove_file(&agent2).unwrap();
        assert!(cache.reload_local(&source, &stats, false));
        let (merged, counts) = cache.merged();
        assert!(!merged.contains(&id_a2));
        assert!(merged.contains(&id_a1));
        assert_eq!(counts.dir_files, 1);
    }

    #[test]
    fn url_signature_accepted_wrong_key_and_tampered_body_refused() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let wrong = SigningKey::from_bytes(&[9u8; 32]);
        let pubkey_hex = hex_encode(signing.verifying_key().as_bytes());
        let wrong_hex = hex_encode(wrong.verifying_key().as_bytes());

        let vk = parse_verifying_key(&pubkey_hex).unwrap();
        let wrong_vk = parse_verifying_key(&wrong_hex).unwrap();

        let body = b"# agents\n";
        let mut msg = Vec::from(SIGNATURE_DOMAIN);
        msg.extend_from_slice(body);
        let sig = signing.sign(&msg);
        let sig_hex = hex_encode(&sig.to_bytes());

        // Valid signature accepted.
        verify_url_signature(&vk, &sig_hex, body).unwrap();
        // Wrong key refused.
        assert!(verify_url_signature(&wrong_vk, &sig_hex, body).is_err());
        // Tampered body refused.
        assert!(verify_url_signature(&vk, &sig_hex, b"# tampered\n").is_err());
    }
}
