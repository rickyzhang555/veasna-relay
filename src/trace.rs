//! `[endpoint.trace]`: what this relay did with each envelope, for finding lost or looping mail
//! during a test period. **Off by default**, and never on after [`END_MS`].
//!
//! One JSON line per event in `trace.log` (mode 0600), rotated to `trace.log.1`: the envelope id,
//! what happened, when, and the first 8 hex digits of the endpoint that asked, **only for sessions
//! whose client asked for it** (`hello` with `trace: true`); everyone else's are never written. Never an
//! envelope's content, a mailbox, a contact pass or an address. Nothing is sent anywhere and
//! clients can't see or ask for it: whoever runs the relay reads the files on the host.
//!
//! Recording never waits: lines go through a bounded queue to one writer thread and are dropped
//! when it is full, so a flood of mail can't slow a session down.

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
};

use serde::Serialize;

use crate::config::TraceSection;

/// 2027-07-01T00:00Z: nothing is recorded from then on, whatever the config says.
pub const END_MS: i64 = 1_814_400_000_000;
const QUEUE: usize = 10_000;
/// Refusals recorded a minute, so a sender that is refused in a loop can't push the rest out.
const REFUSED_PER_MINUTE: u32 = 600;
const FILE: &str = "trace.log";
const OLD: &str = "trace.log.1";

/// One line. The names are those of the apps' own trace, so the two can be read side by side.
#[derive(Debug, Serialize)]
struct Line<'a> {
    t: i64,
    comp: &'static str,
    dev: &'a str,
    key: &'a str,
    ev: &'static str,
    route: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    n: Option<usize>,
    #[serde(skip_serializing_if = "str::is_empty")]
    err: &'a str,
}

/// The trace while it is on.
#[derive(Debug)]
pub struct Trace {
    /// First 8 hex digits of this relay's endpoint id.
    dev: String,
    queue: SyncSender<String>,
    /// (minute, refusals recorded in it)
    refused: Mutex<(i64, u32)>,
}

/// An envelope id as every hop knows it: 64 lowercase hex digits. Senders choose what they put
/// there, so anything else is not written down.
fn is_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn short(hex: &str) -> &str {
    hex.get(..8).unwrap_or(hex)
}

impl Trace {
    /// Starts the trace, or deletes what an earlier one left when it is off.
    pub fn open(cfg: &TraceSection, relay_id_hex: &str) -> Option<Self> {
        let now = crate::endpoint::now_ms();
        if !cfg.enabled || now >= END_MS {
            for f in [FILE, OLD] {
                let _ = std::fs::remove_file(cfg.dir.join(f));
            }
            return None;
        }
        let mut writer = match Writer::open(cfg, now) {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!("trace off: cannot write in {}: {e}", cfg.dir.display());
                return None;
            }
        };
        let (queue, lines) = sync_channel(QUEUE);
        let started = std::thread::Builder::new()
            .name("trace".into())
            .spawn(move || writer.run(&lines));
        if let Err(e) = started {
            tracing::warn!("trace off: {e}");
            return None;
        }
        tracing::warn!(dir = %cfg.dir.display(), "trace on: envelope ids and times are written down (no content)");
        Some(Self {
            dev: short(relay_id_hex).into(),
            queue,
            refused: Mutex::new((0, 0)),
        })
    }

    fn write(&self, key: &str, ev: &'static str, route: String, n: Option<usize>, err: &str) {
        let t = crate::endpoint::now_ms();
        if t >= END_MS {
            return;
        }
        let line = Line {
            t,
            comp: "relay",
            dev: &self.dev,
            key,
            ev,
            route,
            n,
            err,
        };
        if let Ok(mut s) = serde_json::to_string(&line) {
            s.push('\n');
            let _ = self.queue.try_send(s);
        }
    }

    /// `sender` handed the envelope over; `refused` is why it was not taken, or empty.
    pub fn put(&self, id: &str, sender: &str, refused: &str) {
        if !is_id(id) || (!refused.is_empty() && !self.may_note_refusal()) {
            return;
        }
        let ev = if refused.is_empty() { "put" } else { "refused" };
        self.write(id, ev, format!("from:{}", short(sender)), None, refused);
    }

    fn may_note_refusal(&self) -> bool {
        let minute = crate::endpoint::now_ms() / 60_000;
        let mut r = self.refused.lock().unwrap_or_else(|p| p.into_inner());
        if r.0 != minute {
            *r = (minute, 0);
        }
        r.1 += 1;
        r.1 <= REFUSED_PER_MINUTE
    }

    /// `ev` is `fetch` (given to `reader`) or `acked` (`reader` has it; deleted here).
    pub fn mail<'a>(&self, ev: &'static str, ids: impl Iterator<Item = &'a str>, reader: &str) {
        for id in ids.filter(|id| is_id(id)) {
            self.write(id, ev, format!("to:{}", short(reader)), None, "");
        }
    }

    /// A waiting `watch` was told of new mail in `n` mailboxes.
    pub fn watch_wake(&self, reader: &str, n: usize) {
        self.write(
            "watch",
            "watch_wake",
            format!("to:{}", short(reader)),
            Some(n),
            "",
        );
    }
}

/// The two files: at most half of `max_mib` and half of `keep_hours` each.
struct Writer {
    path: PathBuf,
    old: PathBuf,
    file: std::fs::File,
    bytes: u64,
    since_ms: i64,
    max_bytes: u64,
    max_age_ms: i64,
}

impl Writer {
    fn open(cfg: &TraceSection, now: i64) -> std::io::Result<Self> {
        std::fs::create_dir_all(&cfg.dir)?;
        let path = cfg.dir.join(FILE);
        let file = append_private(&path)?;
        let bytes = file.metadata()?.len();
        Ok(Self {
            since_ms: first_time(&path).unwrap_or(now),
            old: cfg.dir.join(OLD),
            path,
            file,
            bytes,
            max_bytes: (cfg.max_mib.max(2) << 20) / 2,
            max_age_ms: i64::from(cfg.keep_hours.max(2)) * 3_600_000 / 2,
        })
    }

    fn run(&mut self, lines: &Receiver<String>) {
        // Wakes once a minute without mail too, so old lines go on a quiet relay.
        loop {
            let line = lines.recv_timeout(std::time::Duration::from_secs(60));
            if matches!(line, Err(std::sync::mpsc::RecvTimeoutError::Disconnected)) {
                return;
            }
            if let Err(e) = self.take(line.ok().as_deref(), crate::endpoint::now_ms()) {
                tracing::debug!("trace: {e}");
            }
        }
    }

    fn take(&mut self, line: Option<&str>, now: i64) -> std::io::Result<()> {
        let more = line.map_or(0, str::len) as u64;
        if now - self.since_ms >= self.max_age_ms || (self.bytes > 0 && self.bytes + more > self.max_bytes) {
            std::fs::rename(&self.path, &self.old)?;
            self.file = append_private(&self.path)?;
            self.bytes = 0;
            self.since_ms = now;
        }
        if let Some(l) = line {
            self.file.write_all(l.as_bytes())?;
            self.bytes += more;
        }
        Ok(())
    }
}

/// The time of a file's first line.
fn first_time(path: &Path) -> Option<i64> {
    use std::io::BufRead;
    let mut line = String::new();
    std::io::BufReader::new(std::fs::File::open(path).ok()?)
        .read_line(&mut line)
        .ok()?;
    serde_json::from_str::<serde_json::Value>(&line).ok()?["t"].as_i64()
}

fn append_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(dir: &Path) -> TraceSection {
        TraceSection {
            enabled: true,
            dir: dir.into(),
            keep_hours: 48,
            max_mib: 50,
        }
    }

    #[test]
    fn files_rotate_by_age_and_size_and_go_when_it_is_off() {
        let d = tempfile::tempdir().unwrap();
        let mut c = cfg(d.path());
        let mut w = Writer::open(&c, 0).unwrap();
        w.take(Some("{\"t\":5}\n"), 5).unwrap();
        w.take(None, 24 * 3_600_000).unwrap();
        assert_eq!(
            std::fs::read_to_string(d.path().join(OLD)).unwrap(),
            "{\"t\":5}\n"
        );
        assert_eq!(std::fs::read_to_string(d.path().join(FILE)).unwrap(), "");
        w.max_bytes = 10;
        w.take(Some("12345678\n"), 24 * 3_600_000 + 1).unwrap();
        w.take(Some("abcdefgh\n"), 24 * 3_600_000 + 2).unwrap();
        assert_eq!(std::fs::read_to_string(d.path().join(OLD)).unwrap(), "12345678\n");
        // A restart goes on with the file's own age.
        std::fs::write(d.path().join(FILE), "{\"t\":77}\n").unwrap();
        assert_eq!(Writer::open(&c, 999).unwrap().since_ms, 77);

        c.enabled = false;
        assert!(Trace::open(&c, "ab").is_none());
        assert!(!d.path().join(FILE).exists() && !d.path().join(OLD).exists());
    }

    #[test]
    fn only_envelope_ids_are_written_and_refusals_have_a_budget() {
        let (queue, lines) = sync_channel(QUEUE);
        let t = Trace {
            dev: "0885a3d1".into(),
            queue,
            refused: Mutex::new((0, 0)),
        };
        t.put("a message a sender put in the id", &"5".repeat(64), "");
        t.put(&"a".repeat(64), &"5".repeat(64), "");
        let l = lines.try_recv().unwrap();
        assert!(l.contains("\"ev\":\"put\",\"route\":\"from:55555555\""), "{l}");
        assert!(lines.try_recv().is_err());
        for _ in 0..REFUSED_PER_MINUTE * 3 {
            t.put(&"b".repeat(64), "x", "full");
        }
        // Twice the budget when the minute turns over during the test.
        assert!(lines.try_iter().count() <= 2 * REFUSED_PER_MINUTE as usize);
    }
}
