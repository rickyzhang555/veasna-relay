//! In-memory store and hot-reloader for ImCloud discovery JSON files
//! (`/relays.json`, `/announcements.json`, `/imcloud/v1/caps`).
//!
//! Files are served as opaque UTF-8 JSON bytes without modifying them or verifying signatures.
//! A file that fails to parse or exceeds `max_file_bytes` is ignored and the last good copy is
//! kept. Missing files return 404.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, bail};
use http_body_util::Full;
use hyper::{Method, Request, Response, StatusCode, body::Bytes, header};
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;

use crate::config::FilesSection;

pub const RELAYS_PATH: &str = "/relays.json";
pub const ANNOUNCEMENTS_PATH: &str = "/announcements.json";
pub const CAPS_PATH: &str = "/imcloud/v1/caps";

/// Returns `true` if `path` is one of the fixed ImCloud discovery file routes.
pub fn is_discovery_path(path: &str) -> bool {
    matches!(path, RELAYS_PATH | ANNOUNCEMENTS_PATH | CAPS_PATH)
}

/// One validated JSON file cached in memory.
#[derive(Debug, Clone)]
pub struct FileEntry {
    pub body: Bytes,
    pub etag: String,
}

/// Thread-safe cache of the configured discovery files.
#[derive(Debug, Default)]
pub struct FileStore {
    entries: RwLock<HashMap<&'static str, FileEntry>>,
}

impl FileStore {
    pub fn get(&self, path: &str) -> Option<FileEntry> {
        self.entries
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(path)
            .cloned()
    }

    /// Serves `body` (JSON) at `route` unless a configured file already provides it.
    pub fn set_generated(&self, route: &'static str, body: Vec<u8>) {
        if self.get(route).is_some() {
            return;
        }
        let etag = sha256_etag(&body);
        self.set(
            route,
            Some(FileEntry {
                body: Bytes::from(body),
                etag,
            }),
        );
    }

    fn set(&self, route: &'static str, entry: Option<FileEntry>) {
        let mut guard = self.entries.write().unwrap_or_else(|p| p.into_inner());
        match entry {
            Some(e) => {
                guard.insert(route, e);
            }
            None => {
                guard.remove(route);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct Slot {
    route: &'static str,
    path: PathBuf,
    last_fingerprint: Option<(SystemTime, u64)>,
}

fn fingerprint(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

fn sha256_etag(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(2 + 64);
    out.push('"');
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out.push('"');
    out
}

/// Reads and validates one JSON file. Returns `Ok(None)` when the file does not exist.
pub fn load_json_file(path: &Path, max_bytes: usize) -> Result<Option<FileEntry>> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot stat {}", path.display())),
    };
    if meta.len() > max_bytes as u64 {
        bail!(
            "{} is {} bytes, exceeding max_file_bytes ({max_bytes})",
            path.display(),
            meta.len()
        );
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    if bytes.len() > max_bytes {
        bail!(
            "{} is {} bytes, exceeding max_file_bytes ({max_bytes})",
            path.display(),
            bytes.len()
        );
    }
    serde_json::from_slice::<serde::de::IgnoredAny>(&bytes)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    let etag = sha256_etag(&bytes);
    Ok(Some(FileEntry {
        body: Bytes::from(bytes),
        etag,
    }))
}

fn configured_slots(cfg: &FilesSection) -> Vec<Slot> {
    let mut slots = Vec::new();
    for (route, opt) in [
        (RELAYS_PATH, &cfg.relays_json),
        (ANNOUNCEMENTS_PATH, &cfg.announcements_json),
        (CAPS_PATH, &cfg.caps_json),
    ] {
        if let Some(path) = opt {
            slots.push(Slot {
                route,
                path: path.clone(),
                last_fingerprint: None,
            });
        }
    }
    slots
}

fn reload_slots(slots: &mut [Slot], store: &FileStore, max_bytes: usize, forced: bool) {
    for slot in slots.iter_mut() {
        let fp = fingerprint(&slot.path);
        if !forced && fp == slot.last_fingerprint {
            continue;
        }
        slot.last_fingerprint = fp;
        match load_json_file(&slot.path, max_bytes) {
            Ok(Some(entry)) => {
                let len = entry.body.len();
                store.set(slot.route, Some(entry));
                tracing::info!(route = slot.route, bytes = len, "discovery file loaded");
            }
            Ok(None) => {
                store.set(slot.route, None);
                tracing::debug!(route = slot.route, "discovery file absent");
            }
            Err(e) => {
                tracing::warn!(
                    route = slot.route,
                    "discovery file not reloaded, keeping previous copy: {e:#}"
                );
            }
        }
    }
}

/// Validates any configured discovery files that currently exist on disk (used by `check-config`).
pub fn check_config_files(cfg: &FilesSection) -> Result<()> {
    if !cfg.enabled {
        return Ok(());
    }
    for slot in configured_slots(cfg) {
        let _ = load_json_file(&slot.path, cfg.max_file_bytes)?;
    }
    Ok(())
}

/// Loads discovery files once immediately and spawns a background reloader task (polling + SIGHUP).
pub fn init_and_spawn(
    cfg: &FilesSection,
    force: Arc<tokio::sync::Notify>,
) -> (Arc<FileStore>, Option<JoinHandle<()>>) {
    let store = Arc::new(FileStore::default());
    let mut slots = configured_slots(cfg);
    let max_bytes = cfg.max_file_bytes;

    // Initial load (forced=true so existing files are loaded immediately).
    reload_slots(&mut slots, &store, max_bytes, true);

    if slots.is_empty() {
        return (store, None);
    }

    let interval = Duration::from_secs(cfg.reload_interval_secs);
    let store_bg = store.clone();
    let handle = tokio::spawn(async move {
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
            reload_slots(&mut slots, &store_bg, max_bytes, forced);
        }
    });

    (store, Some(handle))
}

/// Checks an `If-None-Match` header value against a strong quoted ETag (RFC 9110 §13.1.2).
fn etag_matches(header_value: &str, etag: &str) -> bool {
    let trimmed = header_value.trim();
    if trimmed == "*" {
        return true;
    }
    trimmed.split(',').any(|candidate| {
        let c = candidate.trim();
        let c = c.strip_prefix("W/").unwrap_or(c);
        c == etag
    })
}

/// Serves a request for one of the discovery file routes.
pub fn respond<B>(store: &FileStore, req: &Request<B>) -> Response<Full<Bytes>> {
    let method = req.method();
    if method != Method::GET && method != Method::HEAD {
        let mut resp = Response::new(Full::new(Bytes::from_static(b"method not allowed\n")));
        *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        resp.headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("GET, HEAD"));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("text/plain"),
        );
        return resp;
    }

    let Some(entry) = store.get(req.uri().path()) else {
        let body = if method == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from_static(b"not found\n")
        };
        let mut resp = Response::new(Full::new(body));
        *resp.status_mut() = StatusCode::NOT_FOUND;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("text/plain"),
        );
        return resp;
    };

    let etag_val = header::HeaderValue::from_str(&entry.etag).expect("hex ETag is valid ASCII");

    if let Some(inm) = req.headers().get(header::IF_NONE_MATCH)
        && let Ok(inm_str) = inm.to_str()
        && etag_matches(inm_str, &entry.etag)
    {
        let mut resp = Response::new(Full::new(Bytes::new()));
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        let h = resp.headers_mut();
        h.insert(header::ETAG, etag_val);
        h.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("max-age=300"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            header::HeaderValue::from_static("*"),
        );
        return resp;
    }

    let len_val = header::HeaderValue::from_str(&entry.body.len().to_string()).expect("decimal length");
    let body = if method == Method::HEAD {
        Bytes::new()
    } else {
        entry.body
    };
    let mut resp = Response::new(Full::new(body));
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::HeaderValue::from_static("*"),
    );
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("max-age=300"),
    );
    h.insert(header::ETAG, etag_val);
    h.insert(header::CONTENT_LENGTH, len_val);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_matching_handles_exact_weak_list_and_star() {
        let etag = "\"abcd\"";
        assert!(etag_matches("\"abcd\"", etag));
        assert!(etag_matches("W/\"abcd\"", etag));
        assert!(etag_matches("\"1111\", \"abcd\", \"2222\"", etag));
        assert!(etag_matches("*", etag));
        assert!(!etag_matches("\"other\"", etag));
    }

    #[test]
    fn broken_file_keeps_last_good_copy_and_preserves_exact_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relays.json");
        let raw = b"{\"v\": 1,  \"relays\": []}\n";
        std::fs::write(&path, raw).unwrap();

        let store = FileStore::default();
        let mut slots = vec![Slot {
            route: RELAYS_PATH,
            path: path.clone(),
            last_fingerprint: None,
        }];
        reload_slots(&mut slots, &store, 1024, true);
        let entry = store.get(RELAYS_PATH).unwrap();
        assert_eq!(entry.body.as_ref(), raw);

        // Overwrite with invalid JSON: last good copy must remain intact.
        std::fs::write(&path, b"{not json").unwrap();
        reload_slots(&mut slots, &store, 1024, true);
        assert_eq!(store.get(RELAYS_PATH).unwrap().body.as_ref(), raw);

        // Overwrite with oversized JSON: last good copy must remain intact.
        let huge = format!("\"{}\"", "a".repeat(2000));
        std::fs::write(&path, huge).unwrap();
        reload_slots(&mut slots, &store, 1024, true);
        assert_eq!(store.get(RELAYS_PATH).unwrap().body.as_ref(), raw);

        // Removing the file clears it so the route returns 404.
        std::fs::remove_file(&path).unwrap();
        reload_slots(&mut slots, &store, 1024, true);
        assert!(store.get(RELAYS_PATH).is_none());
    }
}
