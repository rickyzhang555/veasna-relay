//! The reputation service of a listed relay (`[endpoint.reputation]`, veasna-core PROTOCOL.md
//! §2.7, ImCloud Issue #444): the ledger, score stamps, the `@@username` registrar and
//! witnesses, the member directory, reports and task leases, synced with the other listed relays.
//!
//! Flood protection, cheapest check first:
//! 1. size caps on every field before anything is decoded or verified;
//! 2. requests per minute per IP and per endpoint (writes, reads, searches);
//! 3. clients that keep sending invalid records are blocked for an hour;
//! 4. a proof of work before a New identity (or one without a mailbox here) writes;
//! 5. load shedding: above `ops_per_second` searches and resubmissions get `busy`;
//! 6. idempotency: a record already held answers `duplicate` without more work;
//! 7. sync only with relays in the configured list (`relays`), authenticated by endpoint id;
//! 8. per-person limits inside the ledger (quotas, reports, witnesses, recalculation once a day).

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use iroh::{
    Endpoint, EndpointAddr, PublicKey, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr,
    endpoint::presets,
};
use tokio::task::JoinHandle;
use veasna_mailbox::{
    hex as mhex,
    ledger::{Applied, Ledger, NO_RANK, Reject, SYNC_MAX, Source},
    proto::{self, RepFrame},
    reputation as rep,
};

use crate::config::ReputationSection;

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;
/// Invalid records one client may send per hour before it is blocked for an hour.
const INVALID_PER_HOUR: u32 = 20;
/// Largest record (hex) and thumbnail (hex) taken; records per submit.
const MAX_REC_HEX: usize = 2 * 1024;
const MAX_THUMB_HEX: usize = 2 * rep::MAX_THUMB_BYTES;
const MAX_RECS: usize = 64;
/// A sync answer stays well under the 1 MiB frame.
const SYNC_MAX_BYTES: usize = 700 * 1024;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn err(code: &str, message: &str) -> serde_json::Value {
    serde_json::json!({"t": "error", "code": code, "message": message})
}

fn ok(f: RepFrame) -> serde_json::Value {
    serde_json::to_value(f).unwrap_or_default()
}

/// What one session proved: its registered identities and its proof of work.
#[derive(Default)]
pub struct RepSession {
    /// Registered identities: root → device signing key.
    pub own: Vec<([u8; 32], [u8; 32])>,
    pub pow_done: bool,
    /// The session's remote endpoint (hex) and IP, for the limits.
    pub peer: String,
    pub ip: Option<std::net::IpAddr>,
    pub challenge: [u8; 32],
}

impl RepSession {
    fn root(&self, asked: &str) -> Option<([u8; 32], [u8; 32])> {
        let asked = asked.trim().to_lowercase();
        if asked.is_empty() {
            return self.own.first().copied();
        }
        let k = mhex::decode_array::<32>(&asked)?;
        self.own.iter().find(|(r, _)| *r == k).copied()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Write,
    Read,
    Search,
}

/// Per-client counters and blocks.
#[derive(Default)]
struct Guard {
    /// key → (window start, count).
    windows: HashMap<String, (i64, u32)>,
    blocked: HashMap<String, i64>,
    /// person → last recalculation.
    recalcs: HashMap<String, i64>,
}

impl Guard {
    fn hit(&mut self, key: String, window: i64, max: u32, now: i64) -> bool {
        let w = self.windows.entry(key).or_insert((now, 0));
        if now - w.0 >= window {
            *w = (now, 0);
        }
        if w.1 >= max {
            return false;
        }
        w.1 += 1;
        true
    }

    fn prune(&mut self, now: i64) {
        self.windows.retain(|_, w| now - w.0 < HOUR_MS);
        self.blocked.retain(|_, u| *u > now);
        self.recalcs.retain(|_, t| now - *t < DAY_MS);
    }
}

/// The ledger of this relay and everything around it.
pub struct RepService {
    ledger: Mutex<Ledger>,
    seed: [u8; 32],
    me: [u8; 32],
    cfg: ReputationSection,
    guard: Mutex<Guard>,
    /// Operations in the current second (load shedding).
    ops: AtomicU32,
    ops_second: AtomicU64,
    state_file: PathBuf,
}

impl RepService {
    /// Opens the ledger from its snapshot (or empty). Stamps and names are signed with the
    /// endpoint's key.
    pub fn open(cfg: &ReputationSection, key: &SecretKey) -> Self {
        let mut l = std::fs::read(&cfg.state_file)
            .ok()
            .and_then(|b| Ledger::restore(&b))
            .unwrap_or_default();
        l.issuers = cfg
            .issuers
            .iter()
            .filter_map(|k| mhex::decode_array::<32>(k))
            .collect();
        l.relays = cfg
            .relays
            .iter()
            .filter_map(|k| mhex::decode_array::<32>(k))
            .collect();
        let me = *key.public().as_bytes();
        let (people, records) = l.counts();
        tracing::info!(
            people,
            records,
            listed = l.relays.contains(&me),
            registrar = l.is_registrar(&me),
            "reputation on"
        );
        RepService {
            ledger: Mutex::new(l),
            seed: key.to_bytes(),
            me,
            cfg: cfg.clone(),
            guard: Mutex::new(Guard::default()),
            ops: AtomicU32::new(0),
            ops_second: AtomicU64::new(0),
            state_file: cfg.state_file.clone(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, Guard> {
        self.guard.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// People known and records held.
    pub fn counts(&self) -> (usize, usize) {
        self.lock().counts()
    }

    /// A member registered their mailbox here: remember them; returns their level.
    pub fn on_register(&self, root: &[u8; 32]) -> u8 {
        let mut l = self.lock();
        l.touch(root, now_ms());
        l.level_byte(root)
    }

    /// Whether this identity holds a badge (an owner-signed badge certificate this relay
    /// checked, or an issuer key): its mailbox gets the badge storage limits.
    pub fn has_badge(&self, root: &[u8; 32]) -> bool {
        self.lock().has_badge(&mhex::encode(root))
    }

    /// The highest level among these identities (for the mailbox's limits).
    pub fn level(&self, roots: &[[u8; 32]]) -> Option<u8> {
        let l = self.lock();
        roots.iter().map(|r| l.level_byte(r)).max()
    }

    pub fn save(&self) {
        let snap = {
            let mut l = self.lock();
            if !l.is_dirty() {
                return;
            }
            l.snapshot()
        };
        let tmp = self.state_file.with_extension("json.tmp");
        if let Some(dir) = self.state_file.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = std::fs::write(&tmp, &snap).and_then(|_| std::fs::rename(&tmp, &self.state_file)) {
            tracing::warn!("cannot save {}: {e}", self.state_file.display());
        }
    }

    /// Upkeep: automatic names due here, expiries, then a snapshot.
    pub fn tick(&self) {
        let now = now_ms();
        {
            let mut l = self.lock();
            let n = l.issue_auto_names(&self.seed, now);
            if n > 0 {
                tracing::info!(names = n, "automatic @@usernames issued");
            }
            l.prune(now);
        }
        self.guard().prune(now);
        self.save();
    }

    fn is_listed_relay(&self, peer: &str) -> bool {
        mhex::decode_array::<32>(peer).is_some_and(|k| self.lock().relays.contains(&k))
    }

    /// Checks a client's limits; `Err` is the error frame to send.
    fn admit(&self, s: &RepSession, kind: Kind, now: i64) -> Result<(), serde_json::Value> {
        let mut keys = vec![format!("id:{}", s.peer)];
        if let Some(ip) = s.ip {
            keys.push(format!("ip:{ip}"));
        }
        let mut g = self.guard();
        if keys.iter().any(|k| g.blocked.get(k).is_some_and(|u| *u > now)) {
            return Err(err("blocked", "too many invalid records: try again in an hour"));
        }
        // Load shedding.
        let sec = (now / 1000) as u64;
        if self.ops_second.swap(sec, Ordering::Relaxed) != sec {
            self.ops.store(0, Ordering::Relaxed);
        }
        let ops = self.ops.fetch_add(1, Ordering::Relaxed);
        if kind == Kind::Search && ops >= self.cfg.ops_per_second {
            return Err(err("busy", "the relay is busy: try again shortly"));
        }
        let (name, max) = match kind {
            Kind::Write => ("w", self.cfg.writes_per_minute),
            Kind::Read => ("r", self.cfg.reads_per_minute),
            Kind::Search => ("s", self.cfg.searches_per_minute),
        };
        for k in &keys {
            if !g.hit(format!("{name}:{k}"), MINUTE_MS, max.max(1), now) {
                return Err(err("rate_limited", "too many requests: slow down"));
            }
        }
        Ok(())
    }

    /// Counts an invalid record against the client; blocks it after too many.
    fn invalid(&self, s: &RepSession, now: i64) {
        let mut keys = vec![format!("id:{}", s.peer)];
        if let Some(ip) = s.ip {
            keys.push(format!("ip:{ip}"));
        }
        let mut g = self.guard();
        for k in keys {
            if !g.hit(format!("bad:{k}"), HOUR_MS, INVALID_PER_HOUR, now) {
                tracing::info!(client = %k, "blocked for an hour: invalid reputation records");
                g.blocked.insert(k, now + HOUR_MS);
            }
        }
    }

    /// Whether this session may write without (more) proof of work.
    fn needs_pow(&self, s: &RepSession) -> bool {
        if self.cfg.pow_bits == 0 || s.pow_done || self.is_listed_relay(&s.peer) {
            return false;
        }
        let roots: Vec<[u8; 32]> = s.own.iter().map(|(r, _)| *r).collect();
        self.level(&roots).is_none_or(|l| l == 0)
    }

    fn result(&self, s: &RepSession, r: Result<Applied, Reject>, now: i64) -> String {
        match r {
            Ok(Applied::New) => "new".into(),
            Ok(Applied::Duplicate) => "duplicate".into(),
            Err(e) => {
                if e == Reject::Invalid {
                    self.invalid(s, now);
                }
                e.code().into()
            }
        }
    }

    /// Answers one reputation frame.
    pub fn handle(&self, f: RepFrame, s: &mut RepSession) -> serde_json::Value {
        let now = now_ms();
        let kind = match &f {
            RepFrame::RepSearch { .. } => Kind::Search,
            RepFrame::RepEndorse { .. }
            | RepFrame::RepSubmit { .. }
            | RepFrame::RepName { .. }
            | RepFrame::RepReport { .. }
            | RepFrame::RepLease { .. }
            | RepFrame::RepPow { .. } => Kind::Write,
            RepFrame::RepSync { .. } => {
                return self.sync_answer(f, s);
            }
            _ => Kind::Read,
        };
        if let Err(e) = self.admit(s, kind, now) {
            return e;
        }
        let writes = matches!(
            f,
            RepFrame::RepEndorse { .. }
                | RepFrame::RepSubmit { .. }
                | RepFrame::RepName { .. }
                | RepFrame::RepReport { .. }
        );
        if writes && self.needs_pow(s) {
            return err(
                "pow_required",
                &format!(
                    "send rep_pow first ({} bits over the welcome challenge)",
                    self.cfg.pow_bits
                ),
            );
        }
        let need_root = |root: &str| s.root(root).ok_or(());
        let no_root = || err("forbidden", "register your mailbox in this session first");
        match f {
            RepFrame::RepPow { nonce } => {
                let n = mhex::decode(nonce.trim()).unwrap_or_default();
                if proto::pow_ok(&s.challenge, &n, self.cfg.pow_bits) {
                    s.pow_done = true;
                    ok(RepFrame::RepOk {})
                } else {
                    self.invalid(s, now);
                    err("invalid", "the proof of work doesn't meet the target")
                }
            }
            RepFrame::RepStamp { root } => {
                let Some(k) = mhex::decode_array::<32>(root.trim()) else {
                    return err("invalid", "root must be 64 hex");
                };
                let mut l = self.lock();
                if s.own.iter().any(|(r, _)| *r == k) {
                    l.mark_active(&k, now);
                }
                l.touch(&k, now);
                ok(RepFrame::RepStampOk {
                    stamp: mhex::encode(&l.stamp(&self.seed, &k, now)),
                })
            }
            RepFrame::RepStanding { root } => match need_root(&root) {
                Ok((r, _)) => ok(RepFrame::RepStandingOk {
                    standing: self.lock().standing(&r, now),
                }),
                Err(_) => no_root(),
            },
            RepFrame::RepEndorse { e, stamp, badges } => {
                if e.len() > MAX_REC_HEX || stamp.len() > MAX_REC_HEX || badges.len() > 8 {
                    self.invalid(s, now);
                    return err("invalid", "too large");
                }
                let (Some(e), stamp) = (mhex::decode(e.trim()), mhex::decode(stamp.trim())) else {
                    self.invalid(s, now);
                    return err("invalid", "not hex");
                };
                let badges: Vec<Vec<u8>> = badges
                    .iter()
                    .filter(|b| b.len() <= MAX_REC_HEX)
                    .filter_map(|b| mhex::decode(b.trim()))
                    .collect();
                let r = self.lock().endorse(
                    &e,
                    stamp.as_deref().filter(|s| !s.is_empty()),
                    &badges,
                    Source::Member,
                    None,
                    now,
                );
                ok(RepFrame::RepResults {
                    results: vec![self.result(s, r, now)],
                })
            }
            RepFrame::RepSubmit { recs, recalc } => {
                if recalc {
                    let Some((r, _)) = s.root("") else {
                        return no_root();
                    };
                    let k = mhex::encode(&r);
                    let mut g = self.guard();
                    if g.recalcs.get(&k).is_some_and(|t| now - *t < DAY_MS) {
                        return err("limit", "recalculate once a day");
                    }
                    g.recalcs.insert(k, now);
                }
                let src = if recalc { Source::Recalc } else { Source::Member };
                let mut results = Vec::new();
                for x in recs.iter().take(if recalc { 500 } else { MAX_RECS }) {
                    if x.rec.len() > MAX_REC_HEX || x.extra.len() > MAX_THUMB_HEX {
                        self.invalid(s, now);
                        results.push("invalid".into());
                        continue;
                    }
                    let (Some(rec), extra) = (mhex::decode(x.rec.trim()), mhex::decode(x.extra.trim()))
                    else {
                        self.invalid(s, now);
                        results.push("invalid".into());
                        continue;
                    };
                    let extra = extra.filter(|e| !e.is_empty());
                    let r = self
                        .lock()
                        .submit(&rec, extra.as_deref(), src, now, Some(&self.seed));
                    results.push(self.result(s, r, now));
                }
                ok(RepFrame::RepResults { results })
            }
            RepFrame::RepName {
                name,
                seq,
                kind,
                sig,
                root,
            } => {
                let Ok((r, _)) = need_root(&root) else {
                    return no_root();
                };
                let Some(sig) = mhex::decode_array::<64>(sig.trim()) else {
                    return err("invalid", "sig must be 128 hex");
                };
                if name.len() > rep::MAX_NAME_CHARS + 2 {
                    return err("name_rules", "too long");
                }
                match self
                    .lock()
                    .issue_name(&self.seed, &r, &name, seq, kind, &sig, now)
                {
                    Ok(c) => ok(RepFrame::RepNameOk {
                        cert: mhex::encode(&c),
                    }),
                    Err(e) => err(e.code(), "the name wasn't issued"),
                }
            }
            RepFrame::RepCert { root } => match self.lock().certificate(&root) {
                Some((cert, witnesses)) => ok(RepFrame::RepCertOk { cert, witnesses }),
                None => err("not_found", "no name for this person"),
            },
            RepFrame::RepLookup { name } => ok(RepFrame::RepDir {
                results: self.lock().lookup(&name).into_iter().collect(),
            }),
            RepFrame::RepSearch { q } => {
                if q.len() > 64 {
                    return err("invalid", "query too long");
                }
                ok(RepFrame::RepDir {
                    results: self.lock().search(&q),
                })
            }
            RepFrame::RepThumb { sha } => match self.lock().thumbnail(&sha) {
                Some(b) => ok(RepFrame::RepThumbOk {
                    data: mhex::encode(&b),
                }),
                None => err("not_found", "no such thumbnail"),
            },
            RepFrame::RepBadges { root } => match mhex::decode_array::<32>(root.trim()) {
                Some(r) => ok(RepFrame::RepBadgesOk {
                    certs: self.lock().honours_of(&mhex::encode(&r)),
                }),
                None => err("invalid", "root must be 64 hex"),
            },
            RepFrame::RepWitnessQueue { root } => match need_root(&root) {
                Ok((r, _)) => match self.lock().witness_queue(&r, now) {
                    Ok(certs) => ok(RepFrame::RepWitnessQueueOk { certs }),
                    Err(e) => err(e.code(), "only Verified members witness names"),
                },
                Err(_) => no_root(),
            },
            RepFrame::RepReport {
                subject,
                reason,
                root,
            } => {
                let Ok((r, _)) = need_root(&root) else {
                    return no_root();
                };
                let Some(subj) = mhex::decode_array::<32>(subject.trim()) else {
                    return err("invalid", "subject must be 64 hex");
                };
                match self.lock().report(&r, &subj, &reason, now) {
                    Ok(()) => ok(RepFrame::RepOk {}),
                    Err(e) => err(e.code(), "report not taken"),
                }
            }
            RepFrame::RepReports { root } => match need_root(&root) {
                Ok((r, _)) => match self.lock().reports(&r) {
                    Ok(reports) => ok(RepFrame::RepReportsOk { reports }),
                    Err(e) => err(e.code(), "issuer keys only"),
                },
                Err(_) => no_root(),
            },
            RepFrame::RepLease { root, rank } => match need_root(&root) {
                Ok((r, d)) => {
                    let l = self.lock().lease_ranked(&r, &d, rank.unwrap_or(NO_RANK), now);
                    ok(RepFrame::RepLeaseOk {
                        mine: l.device == mhex::encode(&d),
                        device: l.device,
                        until: l.until,
                        rank: Some(l.rank),
                    })
                }
                Err(_) => no_root(),
            },
            _ => err("unexpected", "not a client frame"),
        }
    }

    /// Relay to relay: the ledger after `since`, for listed relays only.
    fn sync_answer(&self, f: RepFrame, s: &RepSession) -> serde_json::Value {
        let RepFrame::RepSync { since, max } = f else {
            return err("unexpected", "not a sync frame");
        };
        if !self.is_listed_relay(&s.peer) {
            return err("forbidden", "only relays in the signed list sync");
        }
        let l = self.lock();
        // Keep the answer under the frame size.
        let mut items = Vec::new();
        let mut next = since;
        let mut bytes = 0;
        for (seq, it) in l.since_seq(since, if max == 0 { SYNC_MAX } else { max }) {
            let n = serde_json::to_vec(&it).map(|v| v.len()).unwrap_or(0);
            if bytes + n > SYNC_MAX_BYTES && !items.is_empty() {
                break;
            }
            bytes += n;
            next = seq;
            items.push(it);
        }
        ok(RepFrame::RepSyncOk {
            items,
            next,
            last: l.last_seq(),
        })
    }

    /// Pulls the ledger from one peer relay (`"<id>@<url>"`), applying every record.
    async fn pull(&self, client: &Endpoint, peer: &str) -> Result<usize> {
        let (id, url) = peer.split_once('@').ok_or_else(|| anyhow!("bad peer {peer}"))?;
        let key = mhex::decode_array::<32>(id).ok_or_else(|| anyhow!("bad peer id"))?;
        let url: RelayUrl = crate::endpoint::peer_relay_url(url).ok_or_else(|| anyhow!("bad peer url"))?;
        let target = EndpointAddr {
            id: PublicKey::from_bytes(&key)?,
            addrs: [TransportAddr::Relay(url)].into(),
        };
        let conn = tokio::time::timeout(
            Duration::from_secs(15),
            client.connect(target, crate::endpoint::ALPN),
        )
        .await
        .context("connect timed out")??;
        let mut s = crate::endpoint::KeepAlive::open_v(conn, proto::MAILBOX_VERSION).await?;
        let mut applied = 0;
        for _ in 0..200 {
            let since = self.lock().cursor(id);
            let v = s
                .request(&serde_json::to_value(RepFrame::RepSync { since, max: SYNC_MAX })?)
                .await?;
            let f: RepFrame = serde_json::from_value(v.clone()).map_err(|_| anyhow!("{v}"))?;
            let RepFrame::RepSyncOk { items, next, last } = f else {
                return Err(anyhow!("unexpected answer"));
            };
            let now = now_ms();
            {
                let mut l = self.lock();
                for it in &items {
                    if matches!(l.apply_peer(it, now, Some(&self.seed)), Ok(Applied::New)) {
                        applied += 1;
                    }
                }
                l.set_cursor(id, next);
            }
            if items.is_empty() || next >= last {
                break;
            }
        }
        s.conn.close(0u32.into(), b"bye");
        Ok(applied)
    }

    /// Starts the background work: sync with the peers and upkeep.
    pub fn spawn(self: &Arc<Self>, key: SecretKey) -> Vec<JoinHandle<()>> {
        let mut tasks = Vec::new();
        let me = self.clone();
        tasks.push(tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(30));
            loop {
                t.tick().await;
                me.tick();
            }
        }));
        let peers: Vec<String> = self
            .cfg
            .peers
            .iter()
            .filter(|p| !p.starts_with(&mhex::encode(&self.me)))
            .cloned()
            .collect();
        if peers.is_empty() {
            return tasks;
        }
        let me = self.clone();
        let every = Duration::from_secs(self.cfg.sync_secs.max(10));
        tasks.push(tokio::spawn(async move {
            let map = RelayMap::empty();
            for p in &peers {
                if let Some(u) = p
                    .split_once('@')
                    .and_then(|(_, u)| crate::endpoint::peer_relay_url(u))
                {
                    map.insert(u.clone(), Arc::new(iroh_relay::RelayConfig::new(u, None)));
                }
            }
            let client = match Endpoint::builder(presets::Minimal)
                .secret_key(key)
                .relay_mode(RelayMode::Custom(map))
                .clear_ip_transports()
                .bind()
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("reputation sync off: cannot start a client endpoint: {e}");
                    return;
                }
            };
            let mut t = tokio::time::interval(every);
            loop {
                t.tick().await;
                for p in &peers {
                    match me.pull(&client, p).await {
                        Ok(n) if n > 0 => {
                            tracing::info!(peer = %&p[..8.min(p.len())], records = n, "reputation synced")
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::debug!(peer = %&p[..8.min(p.len())], "reputation sync failed: {e:#}")
                        }
                    }
                }
            }
        }));
        tasks
    }

    /// Answers a frame this module knows, or `None`.
    pub fn parse(v: &serde_json::Value) -> Option<RepFrame> {
        v.get("t")
            .and_then(|t| t.as_str())
            .filter(|t| t.starts_with("rep_"))?;
        serde_json::from_value(v.clone()).ok()
    }

    /// Writes the snapshot (on shutdown).
    pub fn shutdown(&self) {
        self.save();
    }
}
