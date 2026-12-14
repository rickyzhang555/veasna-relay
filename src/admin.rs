//! Relay admin (`[endpoint.admin]`, PROTOCOL.md `admin`).
//!
//! The host makes a one-time invite (`veasna-relay admin invite`); a messenger app redeems it
//! on an `imcloud/relay/1` session, and the relay pins that app's endpoint key as an admin. The
//! key, proven by the QUIC handshake, is the credential from then on: no bearer secret is kept
//! or sent again. Admin access lasts until revoked (`veasna-relay admin revoke`, or from an app).
//!
//! Admins see stats, each account's mail usage (counts, sizes and ages: never envelopes,
//! senders or passes) and run maintenance actions. Every redeem and action is appended to
//! `audit.log`.
//!
//! Everything lives in files under `[endpoint.admin] dir`, so the CLI and the running relay
//! never write the same file:
//! - `invites/<sha256 of the code>.json`: written by the CLI (or an admin), removed on redeem;
//! - `admins/<endpoint id>.json`: one per admin, removed on revoke;
//! - `blocks.json`: endpoints and accounts admins blocked (written by the relay only);
//! - `audit.log`: one JSON line per event (appended by both).

use std::{
    collections::{HashMap, HashSet},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use veasna_mailbox::admin::{
    AdminAction, AdminFrame, AdminInfo, AuditEntry, Block, Blocks, MAX_AUDIT_PAGE, invite_link, page_usage,
};

use crate::{access::RelayAccess, endpoint::MailboxService, stats::StatsHub};

const MINUTE: i64 = 60_000;
/// Redeem attempts per endpoint and per IP, per 10 minutes.
const REDEEMS_PER_CLIENT: u32 = 5;
/// Redeem attempts from everyone, per 10 minutes.
const REDEEMS_ALL: u32 = 30;
/// Requests per admin, per 10 seconds.
const REQUESTS_PER_ADMIN: u32 = 50;
/// Invites one admin may make per hour (the `invite` action; the host's CLI is not limited).
const INVITES_PER_ADMIN_HOUR: u32 = 6;
/// Unused, unexpired invites one admin may hold at a time.
const LIVE_INVITES_PER_ADMIN: usize = 3;
/// Unused, unexpired invites the relay holds at a time, whoever made them.
const LIVE_INVITES_ALL: usize = 32;
/// `last_used_ms` is written to an admin's file at most this often.
const TOUCH_EVERY_MS: i64 = 60 * MINUTE;
/// The audit log is rotated (to `audit.log.1`) past this size.
const AUDIT_MAX_BYTES: u64 = 8 * 1024 * 1024;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn clean_label(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect::<String>()
        .trim()
        .to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InviteFile {
    #[serde(default)]
    label: String,
    /// The admin (endpoint id hex) that made it; empty for the host's CLI.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    by: String,
    created_ms: i64,
    expires_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdminFile {
    id: String,
    #[serde(default)]
    label: String,
    added_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_ms: Option<i64>,
}

/// The admin files of one relay.
#[derive(Debug, Clone)]
pub struct AdminStore {
    dir: PathBuf,
    invite_ttl_ms: i64,
}

impl AdminStore {
    pub fn new(dir: &Path, invite_minutes: u64) -> Self {
        Self {
            dir: dir.to_path_buf(),
            invite_ttl_ms: (invite_minutes.clamp(1, 24 * 60) as i64) * MINUTE,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Creates the directories (mode 0700) when missing.
    pub fn ensure(&self) -> Result<()> {
        for d in [
            self.dir.clone(),
            self.dir.join("invites"),
            self.dir.join("admins"),
        ] {
            if !d.exists() {
                std::fs::create_dir_all(&d).with_context(|| format!("cannot create {}", d.display()))?;
                set_private(&d, true);
                self.own(&d);
            }
        }
        Ok(())
    }

    /// Files the CLI makes as root belong to the relay's user (the admin directory's owner),
    /// so the relay can read and remove them.
    fn own(&self, path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(m) = std::fs::metadata(&self.dir)
                && let Ok(p) = std::fs::metadata(path)
                && (p.uid() != m.uid() || p.gid() != m.gid())
            {
                let _ = std::os::unix::fs::chown(path, Some(m.uid()), Some(m.gid()));
            }
        }
        #[cfg(not(unix))]
        let _ = path;
    }

    fn write_new(&self, path: &Path, body: &[u8]) -> Result<()> {
        let mut f = open_private(path, true)?;
        f.write_all(body)?;
        drop(f);
        self.own(path);
        Ok(())
    }

    fn replace(&self, path: &Path, body: &[u8]) -> Result<()> {
        let tmp = path.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp);
        self.write_new(&tmp, body)?;
        std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))?;
        Ok(())
    }

    fn invite_path(&self, code: &[u8; 32]) -> PathBuf {
        self.dir
            .join("invites")
            .join(format!("{}.json", hex(&Sha256::digest(code))))
    }

    fn admin_path(&self, id_hex: &str) -> Option<PathBuf> {
        veasna_mailbox::hex::key32(id_hex).map(|id| self.dir.join("admins").join(format!("{id}.json")))
    }

    /// Makes a one-time invite: (code hex, expires_ms). Only a hash of the code is stored.
    pub fn create_invite(&self, label: &str) -> Result<(String, i64)> {
        self.create_invite_by(label, "")
    }

    /// [`create_invite`](Self::create_invite), noting the admin that asked (empty: the CLI).
    pub fn create_invite_by(&self, label: &str, by: &str) -> Result<(String, i64)> {
        self.ensure()?;
        self.prune_invites();
        let code: [u8; 32] = iroh::SecretKey::generate().to_bytes();
        let now = now_ms();
        let f = InviteFile {
            label: clean_label(label),
            by: by.to_string(),
            created_ms: now,
            expires_ms: now + self.invite_ttl_ms,
        };
        self.write_new(&self.invite_path(&code), &serde_json::to_vec(&f)?)?;
        Ok((hex(&code), f.expires_ms))
    }

    /// Unused, unexpired invites: (all, made by `by`). Expired ones are removed first.
    pub fn live_invites(&self, by: &str) -> (usize, usize) {
        self.prune_invites();
        let Ok(rd) = std::fs::read_dir(self.dir.join("invites")) else {
            return (0, 0);
        };
        let (mut all, mut mine) = (0, 0);
        for e in rd.flatten() {
            if let Some(f) = std::fs::read(e.path())
                .ok()
                .and_then(|b| serde_json::from_slice::<InviteFile>(&b).ok())
            {
                all += 1;
                mine += (!by.is_empty() && f.by == by) as usize;
            }
        }
        (all, mine)
    }

    /// Removes expired invites.
    pub fn prune_invites(&self) {
        let now = now_ms();
        let Ok(rd) = std::fs::read_dir(self.dir.join("invites")) else {
            return;
        };
        for e in rd.flatten() {
            let keep = std::fs::read(e.path())
                .ok()
                .and_then(|b| serde_json::from_slice::<InviteFile>(&b).ok())
                .is_some_and(|f| f.expires_ms > now);
            if !keep {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    /// Redeems an invite for `endpoint` (hex). `None`: no such invite, used or expired.
    pub fn redeem(&self, code_hex: &str, endpoint: &str, label: &str) -> Option<AdminInfo> {
        let code = veasna_mailbox::hex::decode_array::<32>(code_hex.trim())?;
        let path = self.invite_path(&code);
        let invite: InviteFile = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
        // Removing it is what makes it ours: of two racing redeems only one succeeds.
        std::fs::remove_file(&path).ok()?;
        let now = now_ms();
        if invite.expires_ms <= now {
            return None;
        }
        let label = if invite.label.is_empty() {
            clean_label(label)
        } else {
            invite.label
        };
        let a = AdminFile {
            id: veasna_mailbox::hex::key32(endpoint)?,
            label,
            added_ms: now,
            last_used_ms: Some(now),
        };
        let p = self.admin_path(&a.id)?;
        self.replace(&p, &serde_json::to_vec(&a).ok()?).ok()?;
        Some(info(&a, false))
    }

    pub fn is_admin(&self, endpoint: &str) -> bool {
        self.admin_path(endpoint).is_some_and(|p| p.is_file())
    }

    fn read_admin(&self, id: &str) -> Option<AdminFile> {
        serde_json::from_slice(&std::fs::read(self.admin_path(id)?).ok()?).ok()
    }

    /// Notes that an admin used the relay (written at most hourly).
    pub fn touch(&self, id: &str, last_written: &mut HashMap<String, i64>) {
        let now = now_ms();
        if last_written.get(id).is_some_and(|t| now - t < TOUCH_EVERY_MS) {
            return;
        }
        last_written.insert(id.to_string(), now);
        if let (Some(mut a), Some(p)) = (self.read_admin(id), self.admin_path(id)) {
            a.last_used_ms = Some(now);
            if let Ok(b) = serde_json::to_vec(&a) {
                let _ = self.replace(&p, &b);
            }
        }
    }

    /// Every admin, oldest first.
    pub fn admins(&self) -> Vec<AdminInfo> {
        let Ok(rd) = std::fs::read_dir(self.dir.join("admins")) else {
            return Vec::new();
        };
        let mut v: Vec<AdminInfo> = rd
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| std::fs::read(e.path()).ok())
            .filter_map(|b| serde_json::from_slice::<AdminFile>(&b).ok())
            .map(|a| info(&a, false))
            .collect();
        v.sort_by(|a, b| a.added_ms.cmp(&b.added_ms).then_with(|| a.id.cmp(&b.id)));
        v
    }

    /// Removes the admins whose id starts with `prefix` (at least 8 hex characters, or the
    /// whole id). Refuses a prefix that matches more than one.
    pub fn revoke(&self, prefix: &str) -> Result<String> {
        let p = prefix.trim().to_lowercase();
        if p.len() < 8 || !p.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("give at least 8 hex characters of the admin's id");
        }
        let hits: Vec<AdminInfo> = self
            .admins()
            .into_iter()
            .filter(|a| a.id.starts_with(&p))
            .collect();
        match hits.as_slice() {
            [] => bail!("no admin {p}"),
            [a] => {
                let path = self.admin_path(&a.id).ok_or_else(|| anyhow!("bad id"))?;
                std::fs::remove_file(&path).with_context(|| format!("cannot remove {}", path.display()))?;
                Ok(a.id.clone())
            }
            _ => bail!("{p} matches {} admins; give more of the id", hits.len()),
        }
    }

    pub fn blocks(&self) -> Blocks {
        std::fs::read(self.dir.join("blocks.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save_blocks(&self, b: &Blocks) -> Result<()> {
        self.ensure()?;
        self.replace(&self.dir.join("blocks.json"), &serde_json::to_vec_pretty(b)?)
    }

    /// Appends one audit entry (and rotates a large log).
    pub fn audit(&self, admin: &str, action: &str, target: &str, detail: &str) {
        let e = AuditEntry {
            at_ms: now_ms(),
            admin: admin.into(),
            action: action.into(),
            target: target.into(),
            detail: detail.into(),
        };
        let path = self.dir.join("audit.log");
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > AUDIT_MAX_BYTES) {
            let _ = std::fs::rename(&path, self.dir.join("audit.log.1"));
        }
        let fresh = !path.exists();
        let r = (|| -> Result<()> {
            let mut f = open_private(&path, false)?;
            let mut line = serde_json::to_vec(&e)?;
            line.push(b'\n');
            f.write_all(&line)?;
            Ok(())
        })();
        if fresh {
            self.own(&path);
        }
        if let Err(err) = r {
            tracing::warn!("cannot write the admin audit log: {err:#}");
        }
        tracing::info!(admin = %short(admin), action, target = %short(target), "relay admin");
    }

    /// The newest audit entries (before `before_ms` when set), newest first.
    pub fn audit_tail(&self, limit: usize, before_ms: Option<i64>) -> Vec<AuditEntry> {
        let limit = limit.clamp(1, MAX_AUDIT_PAGE);
        let mut out = Vec::new();
        for name in ["audit.log", "audit.log.1"] {
            let Ok(text) = std::fs::read_to_string(self.dir.join(name)) else {
                continue;
            };
            for line in text.lines().rev() {
                let Ok(e) = serde_json::from_str::<AuditEntry>(line) else {
                    continue;
                };
                if before_ms.is_some_and(|b| e.at_ms >= b) {
                    continue;
                }
                out.push(e);
                if out.len() >= limit {
                    return out;
                }
            }
        }
        out
    }
}

fn short(s: &str) -> &str {
    &s[..s.len().min(12)]
}

fn info(a: &AdminFile, you: bool) -> AdminInfo {
    AdminInfo {
        id: a.id.clone(),
        label: a.label.clone(),
        added_ms: a.added_ms,
        last_used_ms: a.last_used_ms,
        you,
    }
}

fn open_private(path: &Path, create_new: bool) -> Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    if create_new {
        o.write(true).create_new(true);
    } else {
        o.append(true).create(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
        .with_context(|| format!("cannot write {}", path.display()))
}

fn set_private(path: &Path, dir: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(if dir { 0o700 } else { 0o600 }),
        );
    }
    #[cfg(not(unix))]
    let _ = (path, dir);
}

/// Re-reads the endpoint lists and served files when notified.
#[derive(Debug, Default, Clone)]
pub struct ReloadTriggers {
    pub lists: Arc<Notify>,
    pub files: Arc<Notify>,
}

/// Fixed-window counters (in memory).
#[derive(Debug, Default)]
struct Limiter {
    windows: HashMap<String, (i64, u32)>,
}

impl Limiter {
    fn allow(&mut self, key: &str, window_ms: i64, max: u32, now: i64) -> bool {
        if self.windows.len() > 50_000 {
            self.windows.retain(|_, (start, _)| now - *start < window_ms);
        }
        let w = self.windows.entry(key.to_string()).or_insert((now, 0));
        if now - w.0 >= window_ms {
            *w = (now, 0);
        }
        if w.1 >= max {
            return false;
        }
        w.1 += 1;
        true
    }
}

/// Answers admin frames.
pub struct AdminService {
    pub store: AdminStore,
    access: Arc<RelayAccess>,
    mailbox: Option<Arc<MailboxService>>,
    hub: Arc<StatsHub>,
    reload: ReloadTriggers,
    endpoint_id: String,
    public_url: String,
    limiter: Mutex<Limiter>,
    touched: Mutex<HashMap<String, i64>>,
}

fn err(code: &str, message: &str) -> serde_json::Value {
    serde_json::json!({ "t": "error", "code": code, "message": message })
}

fn forbidden() -> serde_json::Value {
    err("forbidden", "not an admin of this relay")
}

impl AdminService {
    /// Opens the admin store and applies the saved endpoint blocks.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        cfg: &crate::config::AdminSection,
        access: Arc<RelayAccess>,
        mailbox: Option<Arc<MailboxService>>,
        hub: Arc<StatsHub>,
        reload: ReloadTriggers,
        endpoint_id: String,
        public_url: String,
    ) -> Result<Self> {
        let store = AdminStore::new(&cfg.dir, cfg.invite_minutes);
        store.ensure()?;
        let s = Self {
            store,
            access,
            mailbox,
            hub,
            reload,
            endpoint_id,
            public_url,
            limiter: Mutex::new(Limiter::default()),
            touched: Mutex::new(HashMap::new()),
        };
        s.apply_blocks();
        tracing::info!(admins = s.store.admins().len(), dir = %cfg.dir.display(), "relay admin on");
        Ok(s)
    }

    fn apply_blocks(&self) {
        let ids: HashSet<iroh_base::EndpointId> = self
            .store
            .blocks()
            .endpoints
            .iter()
            .filter_map(|b| crate::access::parse_endpoint_id(&b.id).ok())
            .collect();
        self.access.set_blocked(ids);
    }

    fn allow(&self, key: &str, window_ms: i64, max: u32) -> bool {
        self.limiter
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .allow(key, window_ms, max, now_ms())
    }

    /// Answers one admin frame from `sender` (endpoint id hex).
    pub fn handle(
        &self,
        v: &serde_json::Value,
        sender: &str,
        ip: Option<std::net::IpAddr>,
    ) -> serde_json::Value {
        let f = match serde_json::from_value::<AdminFrame>(v.clone()) {
            Ok(f) => f,
            // A non-admin learns nothing, not even which frames exist.
            Err(_) if !self.store.is_admin(sender) => return forbidden(),
            Err(_) => return err("invalid", "bad admin frame"),
        };
        if let AdminFrame::AdminRedeem { code, label } = &f {
            return self.redeem(code, label, sender, ip);
        }
        if !self.store.is_admin(sender) {
            return forbidden();
        }
        if !self.allow(&format!("admin:{sender}"), 10_000, REQUESTS_PER_ADMIN) {
            return err("rate_limited", "too many admin requests; slow down");
        }
        self.hub
            .admin_requests
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.store.touch(
            sender,
            &mut self.touched.lock().unwrap_or_else(|p| p.into_inner()),
        );
        let out = match f {
            AdminFrame::AdminStats { history } => match self.hub.now() {
                Some(now) => AdminFrame::AdminStatsOk {
                    stats: serde_json::to_value(now).unwrap_or_default(),
                    history: self.hub.history(history),
                },
                None => return err("unavailable", "stats are not ready yet"),
            },
            AdminFrame::AdminUsage { sort, offset, limit } => {
                let Some(mb) = &self.mailbox else {
                    return err("unavailable", "this relay has no mailbox");
                };
                let rows = mb.usage();
                AdminFrame::AdminUsageOk {
                    total: rows.len(),
                    offset,
                    items: page_usage(rows, sort, offset, limit),
                }
            }
            AdminFrame::AdminAudit { limit, before_ms } => AdminFrame::AdminAuditOk {
                entries: self.store.audit_tail(limit, before_ms),
            },
            AdminFrame::AdminAdmins {} => AdminFrame::AdminAdminsOk {
                admins: self
                    .store
                    .admins()
                    .into_iter()
                    .map(|mut a| {
                        a.you = a.id == sender;
                        a
                    })
                    .collect(),
                blocks: self.store.blocks(),
            },
            AdminFrame::AdminAction {
                action,
                target,
                label,
            } => match self.action(action, target.trim().to_lowercase(), &label, sender) {
                Ok(f) => f,
                Err((code, m)) => return err(code, &m),
            },
            _ => return err("unexpected", "not a client frame"),
        };
        serde_json::to_value(out).unwrap_or_default()
    }

    fn redeem(
        &self,
        code: &str,
        label: &str,
        sender: &str,
        ip: Option<std::net::IpAddr>,
    ) -> serde_json::Value {
        let window = 10 * MINUTE;
        let mut ok = self.allow("redeem:all", window, REDEEMS_ALL)
            && self.allow(&format!("redeem:ep:{sender}"), window, REDEEMS_PER_CLIENT);
        if let Some(ip) = ip {
            ok &= self.allow(&format!("redeem:ip:{ip}"), window, REDEEMS_PER_CLIENT);
        }
        if !ok {
            return err("rate_limited", "too many tries; wait ten minutes");
        }
        match self.store.redeem(code, sender, label) {
            Some(admin) => {
                self.store.audit(sender, "redeem", "", &admin.label);
                serde_json::to_value(AdminFrame::AdminLinked {
                    admin: AdminInfo { you: true, ..admin },
                    endpoint_id: self.endpoint_id.clone(),
                    public_url: self.public_url.clone(),
                    version: env!("CARGO_PKG_VERSION").into(),
                })
                .unwrap_or_default()
            }
            None => forbidden(),
        }
    }

    fn mailbox(&self) -> std::result::Result<&MailboxService, (&'static str, String)> {
        self.mailbox
            .as_deref()
            .ok_or(("unavailable", "this relay has no mailbox".into()))
    }

    fn action(
        &self,
        action: AdminAction,
        target: String,
        label: &str,
        sender: &str,
    ) -> std::result::Result<AdminFrame, (&'static str, String)> {
        let bad = |m: &str| ("invalid", m.to_string());
        let key =
            |t: &str| veasna_mailbox::hex::key32(t).ok_or_else(|| bad("target must be 64 hex characters"));
        let mut changed = 0u64;
        let mut bytes = 0u64;
        let mut invite = String::new();
        let mut detail = String::new();
        match action {
            AdminAction::ClearMailbox => {
                let tag = key(&target)?;
                let (n, b) = self.mailbox()?.admin_clear(&tag);
                (changed, bytes) = (n as u64, b as u64);
                detail = format!("{n} envelopes, {b} bytes");
            }
            AdminAction::DropMailbox => {
                let tag = key(&target)?;
                let (gone, n, b) = self.mailbox()?.admin_drop(&tag);
                if !gone {
                    return Err(("not_found", "no such mailbox".into()));
                }
                (changed, bytes) = (1, b as u64);
                detail = format!("{n} envelopes, {b} bytes");
            }
            AdminAction::BlockEndpoint | AdminAction::UnblockEndpoint => {
                let id = key(&target)?;
                if crate::access::parse_endpoint_id(&id).is_err() {
                    return Err(bad("not an endpoint id"));
                }
                let mut blocks = self.store.blocks();
                if action == AdminAction::BlockEndpoint {
                    if id == self.endpoint_id {
                        return Err(bad("that is this relay"));
                    }
                    if self.store.is_admin(&id) {
                        return Err(bad("that endpoint is an admin; revoke it first"));
                    }
                    if !blocks.endpoints.iter().any(|b| b.id == id) {
                        blocks.endpoints.push(Block {
                            id: id.clone(),
                            at_ms: now_ms(),
                            by: sender.into(),
                        });
                        changed = 1;
                    }
                } else {
                    let before = blocks.endpoints.len();
                    blocks.endpoints.retain(|b| b.id != id);
                    changed = (before - blocks.endpoints.len()) as u64;
                }
                self.store
                    .save_blocks(&blocks)
                    .map_err(|e| ("failed", format!("{e:#}")))?;
                self.apply_blocks();
            }
            AdminAction::BlockRoot | AdminAction::UnblockRoot => {
                let root = key(&target)?;
                let mb = self.mailbox()?;
                let mut blocks = self.store.blocks();
                if action == AdminAction::BlockRoot {
                    mb.admin_block_root(&root);
                    if !blocks.roots.iter().any(|b| b.id == root) {
                        blocks.roots.push(Block {
                            id: root.clone(),
                            at_ms: now_ms(),
                            by: sender.into(),
                        });
                        changed = 1;
                    }
                } else {
                    changed = mb.admin_unblock_root(&root) as u64;
                    blocks.roots.retain(|b| b.id != root);
                }
                self.store
                    .save_blocks(&blocks)
                    .map_err(|e| ("failed", format!("{e:#}")))?;
            }
            AdminAction::Reload => {
                self.reload.lists.notify_one();
                self.reload.files.notify_one();
                changed = 1;
            }
            AdminAction::Prune => {
                let (boxes, mail) = self.mailbox()?.admin_prune();
                changed = (boxes + mail) as u64;
                detail = format!("{boxes} registrations, {mail} envelopes");
            }
            AdminAction::Invite => {
                // A client that keeps asking (say, for own devices that never redeem) gets a few
                // invites, then `rate_limited`; nothing is written or audited for a refusal.
                let (all, mine) = self.store.live_invites(sender);
                if mine >= LIVE_INVITES_PER_ADMIN || all >= LIVE_INVITES_ALL {
                    tracing::debug!(admin = %sender, mine, all, "admin invite refused: too many unused invites");
                    return Err((
                        "rate_limited",
                        "too many unused invites; wait until they are used or expire".into(),
                    ));
                }
                if !self.allow(&format!("invite:{sender}"), 60 * MINUTE, INVITES_PER_ADMIN_HOUR) {
                    tracing::debug!(admin = %sender, "admin invite refused: hourly limit");
                    return Err(("rate_limited", "too many invites this hour".into()));
                }
                let (code, _) = self
                    .store
                    .create_invite_by(label, sender)
                    .map_err(|e| ("failed", format!("{e:#}")))?;
                invite = invite_link(&self.public_url, &self.endpoint_id, &code);
                detail = clean_label(label);
                changed = 1;
            }
            AdminAction::Revoke => {
                let id = key(&target)?;
                let gone = self
                    .store
                    .revoke(&id)
                    .map_err(|e| ("not_found", format!("{e:#}")))?;
                changed = (!gone.is_empty()) as u64;
            }
        }
        self.store.audit(sender, action.as_str(), &target, &detail);
        Ok(AdminFrame::AdminActionOk {
            action,
            target,
            changed,
            bytes,
            invite,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invites_are_one_time_and_expire() {
        let dir = tempfile::tempdir().unwrap();
        let s = AdminStore::new(&dir.path().join("admin"), 15);
        let (code, exp) = s.create_invite("Phone").unwrap();
        assert!(exp > now_ms());
        // Only the code's hash is on disk.
        let names: Vec<String> = std::fs::read_dir(dir.path().join("admin/invites"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1);
        assert!(!names[0].contains(&code));
        let me = "ab".repeat(32);
        assert!(!s.is_admin(&me));
        assert!(s.redeem(&"00".repeat(32), &me, "x").is_none());
        let a = s.redeem(&code, &me, "ignored").unwrap();
        assert_eq!((a.id.as_str(), a.label.as_str()), (me.as_str(), "Phone"));
        assert!(s.is_admin(&me));
        assert!(s.redeem(&code, &"cd".repeat(32), "x").is_none(), "used once");

        // An expired invite can't be redeemed.
        let (code, _) = s.create_invite("").unwrap();
        let path = s.invite_path(&veasna_mailbox::hex::decode_array::<32>(&code).unwrap());
        let mut f: InviteFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        f.expires_ms = now_ms() - 1;
        std::fs::write(&path, serde_json::to_vec(&f).unwrap()).unwrap();
        assert!(s.redeem(&code, &"ef".repeat(32), "x").is_none());

        assert!(s.revoke("ab").is_err(), "prefix too short");
        assert_eq!(s.revoke("abababab").unwrap(), me);
        assert!(!s.is_admin(&me));
        assert!(s.admins().is_empty());
    }

    #[test]
    fn audit_log_reads_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let s = AdminStore::new(dir.path(), 15);
        s.ensure().unwrap();
        for i in 0..5 {
            s.audit("cli", "invite", "", &format!("n{i}"));
        }
        let t = s.audit_tail(3, None);
        assert_eq!(
            t.iter().map(|e| e.detail.as_str()).collect::<Vec<_>>(),
            ["n4", "n3", "n2"]
        );
        assert_eq!(s.audit_tail(100, Some(0)).len(), 0);
    }

    #[test]
    fn live_invites_count_per_admin() {
        let dir = tempfile::tempdir().unwrap();
        let s = AdminStore::new(dir.path(), 15);
        let a = "ab".repeat(32);
        s.create_invite("").unwrap();
        s.create_invite_by("", &a).unwrap();
        let (code, _) = s.create_invite_by("", &a).unwrap();
        assert_eq!(s.live_invites(&a), (3, 2));
        assert_eq!(s.live_invites(""), (3, 0), "CLI invites belong to nobody");
        s.redeem(&code, &"cd".repeat(32), "x").unwrap();
        assert_eq!(s.live_invites(&a), (2, 1), "a redeemed invite no longer counts");
    }

    #[test]
    fn limiter_windows() {
        let mut l = Limiter::default();
        assert!(l.allow("k", 1000, 2, 0));
        assert!(l.allow("k", 1000, 2, 1));
        assert!(!l.allow("k", 1000, 2, 2));
        assert!(l.allow("k", 1000, 2, 1000));
    }
}
