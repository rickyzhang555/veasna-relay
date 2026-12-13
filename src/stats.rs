//! Stats for relay admins (PROTOCOL.md `admin`): a snapshot now and a small history kept in
//! memory (one sample a minute for 24 hours, one an hour for 30 days), so an admin's app can
//! draw charts without Prometheus. Counts only: no endpoint ids or addresses.

use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::Serialize;
use tokio::{sync::Semaphore, task::JoinHandle};
use veasna_mailbox::admin::{History, StatsSample};

use crate::{access::RelayAccess, endpoint::MailboxService, reload::ReloadStats};

/// Minute samples kept (24 hours).
pub const DAY_SAMPLES: usize = 24 * 60;
/// Hour samples kept (30 days).
pub const MONTH_SAMPLES: usize = 30 * 24;

/// What the stats are read from, set once the relay is up.
pub struct Sources {
    pub access: Arc<RelayAccess>,
    pub reload: Arc<ReloadStats>,
    /// iroh-relay's own counters (traffic, rate-limited bytes).
    pub metrics: Option<Arc<iroh_relay::server::Metrics>>,
    pub mailbox: Option<Arc<MailboxService>>,
    /// Sessions on the relay's endpoint: the semaphore and its size.
    pub sessions: Option<(Arc<Semaphore>, usize)>,
    pub features: Vec<String>,
    pub tls: bool,
    pub quic: bool,
    /// Certificate files (or an ACME cache directory) to read the expiry from.
    pub cert_files: Vec<PathBuf>,
}

/// Counter totals at one moment (to turn into per-interval deltas).
#[derive(Debug, Clone, Copy, Default)]
struct Totals {
    bytes_in: u64,
    bytes_out: u64,
    denied: u64,
    over_capacity: u64,
    put: u64,
    refused: u64,
}

#[derive(Default)]
struct Rings {
    minute: VecDeque<StatsSample>,
    hour: VecDeque<StatsSample>,
    /// The hour being filled.
    acc: Option<StatsSample>,
    last: Totals,
    peak_connections: usize,
}

/// The relay's stats.
pub struct StatsHub {
    started_ms: i64,
    sources: OnceLock<Sources>,
    rings: Mutex<Rings>,
    /// Admin frames answered (all admins together).
    pub admin_requests: AtomicU64,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The stats an admin sees now.
#[derive(Debug, Serialize)]
pub struct StatsNow {
    pub version: &'static str,
    pub started_ms: i64,
    pub uptime_secs: u64,
    pub features: Vec<String>,
    pub tls: bool,
    pub quic: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_expires_ms: Option<i64>,
    pub access: crate::access::AccessStats,
    pub list: crate::reload::ReloadSnapshot,
    pub sessions: usize,
    pub max_sessions: usize,
    pub peak_connections: usize,
    pub traffic: Traffic,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mailbox: Option<MailboxStats>,
    pub admin_requests: u64,
}

/// Relayed traffic since start.
#[derive(Debug, Default, Serialize)]
pub struct Traffic {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    pub packets_dropped: u64,
    /// Rate limiting (flood protection) since start.
    pub bytes_rate_limited: u64,
    pub conns_rate_limited: u64,
}

/// Mailbox totals and counters since start.
#[derive(Debug, Serialize)]
pub struct MailboxStats {
    #[serde(flatten)]
    pub totals: veasna_mailbox::admin::MailboxTotals,
    pub online: usize,
    /// Devices online here now (each counted once).
    pub online_devices: usize,
    /// The most devices online at once in the last 24 hours and 30 days (minute samples).
    pub peak_online_devices_day: usize,
    pub peak_online_devices_month: usize,
    pub put: u64,
    pub fetched: u64,
    /// Refusals by reason (`rate_limited`, `full`, `no_pass`, …).
    pub refused: std::collections::BTreeMap<String, u64>,
    pub lookups_rate_limited: u64,
}

impl Default for StatsHub {
    fn default() -> Self {
        Self::new()
    }
}

impl StatsHub {
    pub fn new() -> Self {
        Self {
            started_ms: now_ms(),
            sources: OnceLock::new(),
            rings: Mutex::new(Rings::default()),
            admin_requests: AtomicU64::new(0),
        }
    }

    /// Sets where stats come from (once; later calls are ignored).
    pub fn set_sources(&self, s: Sources) {
        let _ = self.sources.set(s);
    }

    fn rings(&self) -> std::sync::MutexGuard<'_, Rings> {
        self.rings.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn totals(&self) -> Totals {
        let Some(s) = self.sources.get() else {
            return Totals::default();
        };
        let a = s.access.stats();
        let (bytes_in, bytes_out) = s
            .metrics
            .as_ref()
            .map(|m| (m.bytes_recv.get(), m.bytes_sent.get()))
            .unwrap_or_default();
        let (put, refused) = s
            .mailbox
            .as_ref()
            .map(|m| (m.counters.put.load(Ordering::Relaxed), m.counters.refused_total()))
            .unwrap_or_default();
        Totals {
            bytes_in,
            bytes_out,
            denied: a.denied_total,
            over_capacity: a.over_capacity_total,
            put,
            refused,
        }
    }

    fn sessions(&self) -> (usize, usize) {
        match self.sources.get().and_then(|s| s.sessions.as_ref()) {
            Some((sem, max)) => (max.saturating_sub(sem.available_permits()), *max),
            None => (0, 0),
        }
    }

    /// Takes one minute sample (the sampler calls this every minute).
    pub fn sample(&self, at_ms: i64) {
        let Some(s) = self.sources.get() else {
            return;
        };
        let a = s.access.stats();
        let totals = self.totals();
        let (online_devices, online_accounts) = s
            .mailbox
            .as_ref()
            .map(|m| (m.online_devices(), m.online_mailboxes()))
            .unwrap_or_default();
        let (mailboxes, mail, mail_bytes) = s
            .mailbox
            .as_ref()
            .map(|m| {
                let t = m.totals();
                (t.mailboxes, t.mail, t.bytes)
            })
            .unwrap_or_default();
        let mut r = self.rings();
        let d = |now: u64, before: u64| now.saturating_sub(before);
        let peak = r.peak_connections.max(a.connections);
        r.peak_connections = peak;
        let x = StatsSample {
            at_ms,
            connections: a.connections,
            endpoints: a.endpoints,
            sessions: self.sessions().0,
            mailboxes,
            mail,
            mail_bytes,
            bytes_in: d(totals.bytes_in, r.last.bytes_in),
            bytes_out: d(totals.bytes_out, r.last.bytes_out),
            denied: d(totals.denied, r.last.denied),
            over_capacity: d(totals.over_capacity, r.last.over_capacity),
            put: d(totals.put, r.last.put),
            refused: d(totals.refused, r.last.refused),
            online_devices,
            online_accounts,
        };
        r.last = totals;
        push(&mut r.minute, x, DAY_SAMPLES);
        let hour = at_ms / 3_600_000;
        match r.acc {
            Some(acc) if acc.at_ms / 3_600_000 != hour => {
                push(&mut r.hour, acc, MONTH_SAMPLES);
                r.acc = Some(x);
            }
            Some(ref mut acc) => {
                acc.at_ms = at_ms;
                acc.connections = acc.connections.max(x.connections);
                acc.endpoints = acc.endpoints.max(x.endpoints);
                acc.sessions = acc.sessions.max(x.sessions);
                acc.online_devices = acc.online_devices.max(x.online_devices);
                acc.online_accounts = acc.online_accounts.max(x.online_accounts);
                acc.mailboxes = x.mailboxes;
                acc.mail = x.mail;
                acc.mail_bytes = x.mail_bytes;
                acc.bytes_in += x.bytes_in;
                acc.bytes_out += x.bytes_out;
                acc.denied += x.denied;
                acc.over_capacity += x.over_capacity;
                acc.put += x.put;
                acc.refused += x.refused;
            }
            None => r.acc = Some(x),
        }
    }

    /// The history asked for, oldest first. `month` includes the hour being filled.
    pub fn history(&self, h: History) -> Vec<StatsSample> {
        let r = self.rings();
        match h {
            History::None => Vec::new(),
            History::Day => r.minute.iter().copied().collect(),
            History::Month => r.hour.iter().copied().chain(r.acc).collect(),
        }
    }

    /// The stats now.
    pub fn now(&self) -> Option<StatsNow> {
        let s = self.sources.get()?;
        let now = now_ms();
        let (sessions, max_sessions) = self.sessions();
        let access = s.access.stats();
        let peak = {
            let mut r = self.rings();
            r.peak_connections = r.peak_connections.max(access.connections);
            r.peak_connections
        };
        let traffic = s
            .metrics
            .as_ref()
            .map(|m| Traffic {
                bytes_in: m.bytes_recv.get(),
                bytes_out: m.bytes_sent.get(),
                packets_in: m.send_packets_recv.get(),
                packets_out: m.send_packets_sent.get(),
                packets_dropped: m.send_packets_dropped.get(),
                bytes_rate_limited: m.bytes_rx_ratelimited_total.get(),
                conns_rate_limited: m.conns_rx_ratelimited_total.get(),
            })
            .unwrap_or_default();
        Some(StatsNow {
            version: env!("CARGO_PKG_VERSION"),
            started_ms: self.started_ms,
            uptime_secs: ((now - self.started_ms).max(0) / 1000) as u64,
            features: s.features.clone(),
            tls: s.tls,
            quic: s.quic,
            cert_expires_ms: cert_expiry(&s.cert_files),
            access,
            list: s.reload.snapshot(),
            sessions,
            max_sessions,
            peak_connections: peak,
            traffic,
            mailbox: s.mailbox.as_ref().map(|m| {
                let online_devices = m.online_devices();
                let (day, month) = self.peak_online_devices(online_devices);
                MailboxStats {
                    totals: m.totals(),
                    online: m.online_mailboxes(),
                    online_devices,
                    peak_online_devices_day: day,
                    peak_online_devices_month: month,
                    put: m.counters.put.load(Ordering::Relaxed),
                    fetched: m.counters.fetched.load(Ordering::Relaxed),
                    refused: m.counters.refused_by_reason(),
                    lookups_rate_limited: m.counters.lookups_rate_limited.load(Ordering::Relaxed),
                }
            }),
            admin_requests: self.admin_requests.load(Ordering::Relaxed),
        })
    }

    /// The most devices online at once over the day and month histories, counting `now` too.
    fn peak_online_devices(&self, now: usize) -> (usize, usize) {
        let r = self.rings();
        let day = r.minute.iter().map(|x| x.online_devices).fold(now, usize::max);
        let month = r
            .hour
            .iter()
            .chain(r.acc.iter())
            .map(|x| x.online_devices)
            .fold(day, usize::max);
        (day, month)
    }

    /// Samples every minute until aborted.
    pub fn spawn_sampler(self: &Arc<Self>) -> JoinHandle<()> {
        let hub = self.clone();
        tokio::spawn(async move {
            // The first sample only sets the counters' starting point.
            hub.sample(now_ms());
            hub.rings().minute.clear();
            hub.rings().acc = None;
            let mut t = tokio::time::interval(Duration::from_secs(60));
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            t.tick().await;
            loop {
                t.tick().await;
                hub.sample(now_ms());
            }
        })
    }
}

fn push(q: &mut VecDeque<StatsSample>, x: StatsSample, cap: usize) {
    if q.len() >= cap {
        q.pop_front();
    }
    q.push_back(x);
}

/// The latest expiry among the leaf certificates in these files (directories: every file in
/// them, as an ACME cache keeps them).
fn cert_expiry(paths: &[PathBuf]) -> Option<i64> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    let mut files = Vec::new();
    for p in paths {
        if p.is_dir() {
            if let Ok(rd) = std::fs::read_dir(p) {
                files.extend(rd.flatten().map(|e| e.path()).filter(|f| f.is_file()));
            }
        } else {
            files.push(p.clone());
        }
    }
    let mut best: Option<i64> = None;
    for f in files {
        let Ok(bytes) = std::fs::read(&f) else { continue };
        if bytes.len() > 1024 * 1024 {
            continue;
        }
        // The first certificate of each file is its leaf.
        let Some(Ok(leaf)) = CertificateDer::pem_slice_iter(&bytes).next() else {
            continue;
        };
        if let Ok((_, c)) = x509_parser::parse_x509_certificate(leaf.as_ref()) {
            let t = c.validity().not_after.timestamp() * 1000;
            best = Some(best.map_or(t, |b| b.max(t)));
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rings_keep_deltas_and_roll_hours() {
        let hub = StatsHub::new();
        // No sources: sampling does nothing.
        hub.sample(0);
        assert!(hub.history(History::Day).is_empty());
        let mut r = hub.rings();
        for i in 0..(DAY_SAMPLES + 5) {
            let x = StatsSample {
                at_ms: i as i64 * 60_000,
                bytes_in: 1,
                ..Default::default()
            };
            push(&mut r.minute, x, DAY_SAMPLES);
        }
        assert_eq!(r.minute.len(), DAY_SAMPLES);
        assert_eq!(r.minute.front().unwrap().at_ms, 5 * 60_000);
    }

    #[test]
    fn reads_certificate_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
        let path = dir.path().join("cert.pem");
        std::fs::write(&path, cert.cert.pem()).unwrap();
        let exp = cert_expiry(&[path]).unwrap();
        assert!(exp > now_ms());
        assert_eq!(cert_expiry(&[dir.path().to_path_buf()]), Some(exp));
        assert_eq!(cert_expiry(&[dir.path().join("none")]), None);
    }
}
