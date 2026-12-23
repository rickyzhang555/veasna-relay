//! TOML configuration for `veasna-relay`.
//!
//! Every section is optional; see `config.example.toml` for a documented example.

use std::{
    net::{Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::access::AccessMode;

/// Default plain-HTTP port (relay without TLS, captive-portal probe, ACME HTTP challenge).
pub const DEFAULT_HTTP_PORT: u16 = 80;
/// Default HTTPS port.
pub const DEFAULT_HTTPS_PORT: u16 = 443;
/// Default QUIC address-discovery port (same as iroh's default).
pub const DEFAULT_QUIC_PORT: u16 = 7842;
/// Port used by `--dev`.
pub const DEV_HTTP_PORT: u16 = 3340;
/// Default per-connection receive rate limit: 2 MiB/s.
pub const DEFAULT_RX_BYTES_PER_SECOND: u32 = 2 * 1024 * 1024;
/// Default per-connection receive burst: 4 MiB.
pub const DEFAULT_RX_BURST_BYTES: u32 = 4 * 1024 * 1024;
/// Default maximum size for a served discovery JSON file: 256 KiB.
pub const DEFAULT_MAX_FILE_BYTES: usize = 256 * 1024;
/// Default timeout for fetching `access.list_url`: 10 seconds.
pub const DEFAULT_LIST_URL_TIMEOUT_SECS: u64 = 10;
/// Default maximum size for `access.list_url` response body: 1 MiB.
pub const DEFAULT_LIST_URL_MAX_BYTES: usize = 1024 * 1024;

/// Whole configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub relay: RelaySection,
    pub tls: Option<TlsSection>,
    pub quic: Option<QuicSection>,
    #[serde(default)]
    pub files: FilesSection,
    #[serde(default)]
    pub endpoint: EndpointSection,
    #[serde(default)]
    pub access: AccessSection,
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub status: StatusSection,
}

/// `[relay]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaySection {
    /// Plain HTTP listen address. Without `[tls]` the relay itself is served here.
    #[serde(default = "default_http_bind")]
    pub http_bind: SocketAddr,
}

impl Default for RelaySection {
    fn default() -> Self {
        Self {
            http_bind: default_http_bind(),
        }
    }
}

fn default_http_bind() -> SocketAddr {
    (Ipv6Addr::UNSPECIFIED, DEFAULT_HTTP_PORT).into()
}

/// How the TLS certificate is obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertMode {
    /// Let's Encrypt (or another ACME directory) via TLS-ALPN-01.
    Acme,
    /// A PEM certificate chain and key loaded once at start.
    Manual,
    /// A PEM certificate chain and key re-read periodically (for external renewers such as certbot).
    Reloading,
}

/// `[tls]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSection {
    pub cert_mode: CertMode,
    /// HTTPS listen address. Defaults to port 443 on the same IP as `relay.http_bind`.
    pub https_bind: Option<SocketAddr>,
    /// Host names the certificate is for (ACME needs at least one).
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// Optional ACME account contact e-mail (Let's Encrypt no longer requires one).
    pub contact: Option<String>,
    /// Use the production ACME directory (`false` = staging).
    #[serde(default = "yes")]
    pub acme_production: bool,
    /// Custom ACME directory URL (overrides `acme_production`).
    pub acme_directory: Option<String>,
    /// Directory holding the ACME cache, or `cert.pem` / `key.pem` for manual modes.
    #[serde(default = "default_cert_dir")]
    pub cert_dir: PathBuf,
    /// Explicit certificate chain path (manual / reloading). Defaults to `<cert_dir>/cert.pem`.
    pub cert_path: Option<PathBuf>,
    /// Explicit private key path (manual / reloading). Defaults to `<cert_dir>/key.pem`.
    pub key_path: Option<PathBuf>,
    /// Run the QUIC address-discovery service (helps clients learn their public address).
    #[serde(default = "yes")]
    pub quic_addr_discovery: bool,
    /// QUIC listen address. Defaults to port 7842 on the same IP as `relay.http_bind`.
    pub quic_bind: Option<SocketAddr>,
}

fn yes() -> bool {
    true
}

fn default_cert_dir() -> PathBuf {
    PathBuf::from("/var/lib/veasna-relay/certs")
}

impl TlsSection {
    pub fn cert_path(&self) -> PathBuf {
        self.cert_path
            .clone()
            .unwrap_or_else(|| self.cert_dir.join("cert.pem"))
    }

    pub fn key_path(&self) -> PathBuf {
        self.key_path
            .clone()
            .unwrap_or_else(|| self.cert_dir.join("key.pem"))
    }

    pub fn https_bind(&self, relay: &RelaySection) -> SocketAddr {
        self.https_bind
            .unwrap_or_else(|| SocketAddr::new(relay.http_bind.ip(), DEFAULT_HTTPS_PORT))
    }

    pub fn quic_bind(&self, relay: &RelaySection) -> SocketAddr {
        self.quic_bind
            .unwrap_or_else(|| SocketAddr::new(relay.http_bind.ip(), DEFAULT_QUIC_PORT))
    }
}

/// `[quic]` — QUIC address discovery (UDP 7842), usable with or without `[tls]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicSection {
    /// Enable the QUIC address-discovery server.
    #[serde(default)]
    pub enabled: bool,
    /// UDP listen address. Defaults to `[::]:7842`.
    #[serde(default = "default_quic_bind")]
    pub bind: SocketAddr,
    /// PEM certificate chain path (used when `[tls]` is absent).
    pub cert_path: Option<PathBuf>,
    /// PEM private key path (used when `[tls]` is absent).
    pub key_path: Option<PathBuf>,
    /// Optional hostnames the certificate must cover (checked by `check-config`).
    #[serde(default)]
    pub hostnames: Vec<String>,
}

impl Default for QuicSection {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: default_quic_bind(),
            cert_path: None,
            key_path: None,
            hostnames: Vec::new(),
        }
    }
}

fn default_quic_bind() -> SocketAddr {
    (Ipv6Addr::UNSPECIFIED, DEFAULT_QUIC_PORT).into()
}

/// `[files]` — optional static JSON discovery files served by the relay itself.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesSection {
    /// Enable serving discovery files (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Served at `GET /relays.json` if the file exists and is valid JSON.
    pub relays_json: Option<PathBuf>,
    /// Served at `GET /announcements.json` if the file exists and is valid JSON.
    pub announcements_json: Option<PathBuf>,
    /// Served at `GET /imcloud/v1/caps` if the file exists and is valid JSON.
    pub caps_json: Option<PathBuf>,
    /// `host:port` of an address server's HTTP listener (iroh-dns-server); when set,
    /// `/pkarr/*` is reverse-proxied to it (4 KiB body cap, client IP in `X-Forwarded-For`).
    pub pkarr_upstream: Option<String>,
    /// How often to check files for changes, in seconds (0 = only on SIGHUP).
    #[serde(default = "default_reload_secs")]
    pub reload_interval_secs: u64,
    /// Maximum allowed size of each file in bytes.
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: usize,
}

impl Default for FilesSection {
    fn default() -> Self {
        Self {
            enabled: false,
            relays_json: None,
            announcements_json: None,
            caps_json: None,
            pkarr_upstream: None,
            reload_interval_secs: default_reload_secs(),
            max_file_bytes: default_max_file_bytes(),
        }
    }
}

fn default_max_file_bytes() -> usize {
    DEFAULT_MAX_FILE_BYTES
}

/// `[endpoint]` — the relay's own iroh endpoint speaking the open ImCloud relay protocol
/// (`imcloud/relay/1`: keep-alive sessions; see `PROTOCOL.md`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointSection {
    /// Run the endpoint (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// The endpoint's secret key (64 hex characters), created on first start when missing.
    #[serde(default = "default_endpoint_key")]
    pub secret_key_file: PathBuf,
    /// The relay URL clients use to reach this relay (`https://relay.example.com/relay`), announced
    /// in the generated `/imcloud/v1/caps`.
    pub public_url: Option<String>,
    /// Most sessions at once.
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    /// A session without a frame for this long is closed (seconds, at least 30).
    #[serde(default = "default_idle_secs")]
    pub idle_timeout_secs: u64,
    /// `[endpoint.mailbox]`: the secured mailbox (protocol version 2, see `PROTOCOL.md`).
    #[serde(default)]
    pub mailbox: MailboxSection,
    /// `[endpoint.rendezvous]`: short-lived meeting slots for pairing codes (protocol version 3).
    #[serde(default)]
    pub rendezvous: RendezvousSection,
    /// `[endpoint.shake]`: ephemeral cross-network shake matching (PROTOCOL §9.9). Off by default.
    #[serde(default)]
    pub shake: ShakeSection,
    /// `[endpoint.reputation]`: the reputation ledger, score stamps, `@@usernames` and the
    /// member directory (veasna-core PROTOCOL.md §2.7). Needs the mailbox.
    #[serde(default)]
    pub reputation: ReputationSection,
    /// `[endpoint.presence]`: the presence mesh (nokor #36): relays that answer each other's
    /// presence lookups. Needs the mailbox.
    #[serde(default)]
    pub presence: PresenceSection,
    /// `[endpoint.admin]`: admins linked from a messenger app (stats, mail usage, maintenance;
    /// PROTOCOL.md `admin`). On by default; nobody is an admin until the host makes an invite.
    #[serde(default)]
    pub admin: AdminSection,
    /// `[endpoint.stickers]`: P2P sticker packs kept for their creators (PROTOCOL.md `stickers`).
    /// On by default with the mailbox; a relay short of disk turns it off.
    #[serde(default)]
    pub stickers: StickersSection,
    /// `[endpoint.trace]`: writes down what happened to each envelope, for a test period. Off by
    /// default.
    #[serde(default)]
    pub trace: TraceSection,
}

/// `[endpoint.shake]` — ephemeral cross-network shake matching (PROTOCOL §9.9).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShakeSection {
    /// Enable ephemeral shake matching (default `false`).
    #[serde(default)]
    pub enabled: bool,
}

/// `[endpoint.trace]` — what this relay did with each envelope (see `trace.rs`): ids and times in
/// two private files on this host, never content. For finding lost mail while testing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceSection {
    /// Record (default `false`). Off at start deletes what was recorded.
    #[serde(default)]
    pub enabled: bool,
    /// Where `trace.log` and `trace.log.1` live.
    #[serde(default = "default_trace_dir")]
    pub dir: PathBuf,
    /// Lines older than this go (hours, at least 2; default 48).
    #[serde(default = "default_trace_hours")]
    pub keep_hours: u32,
    /// Most MiB both files take (at least 2; default 50).
    #[serde(default = "default_trace_mib")]
    pub max_mib: u64,
}

impl Default for TraceSection {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: default_trace_dir(),
            keep_hours: default_trace_hours(),
            max_mib: default_trace_mib(),
        }
    }
}

fn default_trace_dir() -> PathBuf {
    PathBuf::from("/var/lib/veasna-relay/trace")
}

fn default_trace_hours() -> u32 {
    48
}

fn default_trace_mib() -> u64 {
    50
}

/// `[endpoint.stickers]` — P2P sticker packs (veasna-core PROTOCOL.md §5.6.3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StickersSection {
    /// Keep packs (default `true`; needs the mailbox). Off: no `stickers` feature, and
    /// `/stickers/` answers 404.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Where packs and files live.
    #[serde(default = "default_stickers_dir")]
    pub dir: PathBuf,
    /// A pack nobody used (published, or read it or one of its files) for this many days is
    /// dropped with its files (default 30).
    #[serde(default = "default_stickers_keep_days")]
    pub keep_days: u32,
    /// Most bytes of sticker files kept, in MiB (default 2048).
    #[serde(default = "default_stickers_max_mib")]
    pub max_mib: u64,
    /// Most packs one person keeps here (default 5).
    #[serde(default = "default_stickers_packs")]
    pub packs_per_root: usize,
}

impl Default for StickersSection {
    fn default() -> Self {
        Self {
            enabled: true,
            dir: default_stickers_dir(),
            keep_days: default_stickers_keep_days(),
            max_mib: default_stickers_max_mib(),
            packs_per_root: default_stickers_packs(),
        }
    }
}

fn default_stickers_dir() -> PathBuf {
    PathBuf::from("/var/lib/veasna-relay/stickers")
}

fn default_stickers_keep_days() -> u32 {
    30
}

fn default_stickers_max_mib() -> u64 {
    2048
}

fn default_stickers_packs() -> usize {
    5
}

/// `[endpoint.admin]` — relay admins: devices linked with a one-time invite made on the host
/// (`veasna-relay admin invite`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSection {
    /// Answer admin frames (default `true`). Off: every admin frame is `unknown`.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Where admins, invites, blocks and the audit log live (written by the relay and by
    /// `veasna-relay admin`).
    #[serde(default = "default_admin_dir")]
    pub dir: PathBuf,
    /// How long an invite can be redeemed (minutes).
    #[serde(default = "default_invite_minutes")]
    pub invite_minutes: u64,
}

impl Default for AdminSection {
    fn default() -> Self {
        Self {
            enabled: true,
            dir: default_admin_dir(),
            invite_minutes: default_invite_minutes(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_admin_dir() -> PathBuf {
    PathBuf::from("/var/lib/veasna-relay/admin")
}

fn default_invite_minutes() -> u64 {
    15
}

/// `[endpoint.presence]` — the presence mesh between relays (`presence_mesh`, PROTOCOL.md).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceSection {
    /// Relays that forward contacts' lookups to this one and take this one's:
    /// `"<endpoint id>@<relay url>"`. This relay may be listed too (it is skipped).
    #[serde(default)]
    pub peers: Vec<String>,
}

/// `[endpoint.reputation]` — what a relay in the signed relay list keeps for reputation.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReputationSection {
    /// Keep the ledger (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Where the ledger is kept between restarts (a JSON snapshot).
    #[serde(default = "default_rep_state")]
    pub state_file: PathBuf,
    /// The relays of the signed relay list (endpoint ids, hex), **in the list's order**: the
    /// first two are the `@@username` registrars (primary, backup). Their stamps and witnesses
    /// count, and only they may sync with this relay. Include this relay.
    #[serde(default)]
    pub relays: Vec<String>,
    /// Relays to pull the ledger from: `"<endpoint id>@<relay url>"`.
    #[serde(default)]
    pub peers: Vec<String>,
    /// Trusted issuer keys (hex). Default: the project owner's two keys.
    #[serde(default = "default_rep_issuers")]
    pub issuers: Vec<String>,
    /// How often to pull from peers, in seconds (default 60).
    #[serde(default = "default_rep_sync_secs")]
    pub sync_secs: u64,
    /// Proof of work a New identity (or one with no mailbox here) makes before writing, in
    /// leading zero bits (default 16; 0 = off).
    #[serde(default = "default_rep_pow_bits")]
    pub pow_bits: u32,
    /// Requests per minute per client (IP and endpoint): writes, reads and searches.
    #[serde(default = "default_rep_writes")]
    pub writes_per_minute: u32,
    #[serde(default = "default_rep_reads")]
    pub reads_per_minute: u32,
    #[serde(default = "default_rep_searches")]
    pub searches_per_minute: u32,
    /// Everyone together, per second; above it searches and resubmissions are answered `busy`.
    #[serde(default = "default_rep_ops")]
    pub ops_per_second: u32,
}

impl Default for ReputationSection {
    fn default() -> Self {
        Self {
            enabled: false,
            state_file: default_rep_state(),
            relays: Vec::new(),
            peers: Vec::new(),
            issuers: default_rep_issuers(),
            sync_secs: default_rep_sync_secs(),
            pow_bits: default_rep_pow_bits(),
            writes_per_minute: default_rep_writes(),
            reads_per_minute: default_rep_reads(),
            searches_per_minute: default_rep_searches(),
            ops_per_second: default_rep_ops(),
        }
    }
}

fn default_rep_state() -> PathBuf {
    PathBuf::from("/var/lib/veasna-relay/reputation.json")
}

fn default_rep_issuers() -> Vec<String> {
    veasna_mailbox::reputation::OWNER_ISSUERS
        .iter()
        .map(|s| s.to_string())
        .collect()
}

fn default_rep_sync_secs() -> u64 {
    60
}

fn default_rep_pow_bits() -> u32 {
    16
}

fn default_rep_writes() -> u32 {
    30
}

fn default_rep_reads() -> u32 {
    120
}

fn default_rep_searches() -> u32 {
    30
}

fn default_rep_ops() -> u32 {
    500
}

/// `[endpoint.rendezvous]` — slots where two apps sharing a short code meet (see `PROTOCOL.md`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousSection {
    /// Offer rendezvous slots (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// The slot numbers this relay hands out, `"first-last"` within 0–999 (default `"0-999"`).
    /// Give each relay its own range; the signed relay list names it (`rdv_slots`).
    #[serde(default = "default_rdv_slots")]
    pub slots: String,
    /// How long a slot lasts, in seconds (30–600, default 180).
    #[serde(default = "default_rdv_ttl")]
    pub ttl_secs: u64,
    /// The window for the per-client limits, in seconds (default 600).
    #[serde(default = "default_rdv_window")]
    pub limit_window_secs: u64,
    /// Slots one client (IP or endpoint) may open per window (default 5).
    #[serde(default = "default_rdv_opens")]
    pub opens_per_client: u32,
    /// Joins one client (IP or endpoint) may try per window (default 10).
    #[serde(default = "default_rdv_joins")]
    pub joins_per_client: u32,
    /// Joins per minute from everyone together (default 120).
    #[serde(default = "default_rdv_joins_all")]
    pub joins_per_minute: u32,
}

impl Default for RendezvousSection {
    fn default() -> Self {
        Self {
            enabled: false,
            slots: default_rdv_slots(),
            ttl_secs: default_rdv_ttl(),
            limit_window_secs: default_rdv_window(),
            opens_per_client: default_rdv_opens(),
            joins_per_client: default_rdv_joins(),
            joins_per_minute: default_rdv_joins_all(),
        }
    }
}

impl RendezvousSection {
    /// The slot range as (first, last), or `None` when `slots` isn't `"a-b"` with a <= b <= 999.
    pub fn slot_range(&self) -> Option<(u32, u32)> {
        let (a, b) = self.slots.trim().split_once('-')?;
        let (a, b) = (a.trim().parse::<u32>().ok()?, b.trim().parse::<u32>().ok()?);
        (a <= b && b <= 999).then_some((a, b))
    }
}

fn default_rdv_slots() -> String {
    "0-999".into()
}

fn default_rdv_ttl() -> u64 {
    180
}

fn default_rdv_window() -> u64 {
    600
}

fn default_rdv_opens() -> u32 {
    5
}

fn default_rdv_joins() -> u32 {
    10
}

fn default_rdv_joins_all() -> u32 {
    120
}

/// `[endpoint.mailbox]` — offline mail for people whose devices are away. Secured: only their
/// contacts (holding a contact pass) can leave mail, plus a small request inbox.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxSection {
    /// Offer the mailbox (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Where mail and registrations are kept between restarts (a JSON snapshot).
    #[serde(default = "default_mailbox_state")]
    pub state_file: PathBuf,
    /// Local assist (a relay on a shop's or office's LAN): every registration is a visitor's and
    /// expires an hour after its last use.
    #[serde(default)]
    pub assist: bool,
    /// Most registered mailboxes.
    #[serde(default = "default_max_mailboxes")]
    pub max_mailboxes: usize,
    /// Days a mailbox that was never used after its first hour (and holds no mail) is kept. One
    /// that was used stays 30 days after its last use.
    #[serde(default = "default_unused_days")]
    pub unused_expiry_days: u32,
    /// All mail held, in MiB (on disk: envelopes live in `mail_dir`, only their index in memory).
    #[serde(default = "default_mailbox_total_mib")]
    pub max_total_mib: usize,
    /// Where envelopes are kept, one file each (default: `mail` next to `state_file`).
    #[serde(default)]
    pub mail_dir: Option<PathBuf>,
    /// One mailbox holds up to this much mail, in MiB, and this many envelopes (badge holders:
    /// `badge_max_mib` / `badge_max_mail`). Defaults 32 MiB and 2000.
    #[serde(default = "default_box_mib")]
    pub max_mib_per_mailbox: usize,
    #[serde(default = "default_box_mail")]
    pub max_mail_per_mailbox: usize,
    /// Longest time mail is kept, in days.
    #[serde(default = "default_mail_days")]
    pub mail_ttl_days: u32,
    /// Other relays whose intro tickets this mailbox honours (their endpoint ids, hex): the
    /// relays in ImCloud's signed relay list. This relay's own tickets always count.
    #[serde(default)]
    pub intro_issuers: Vec<String>,
    /// A badge holder's mailbox (an owner-signed badge certificate checked by
    /// `[endpoint.reputation]`, or an issuer key) holds up to this much mail, in MiB, and this
    /// many envelopes, instead of 32 MiB and 2000. A safety ceiling: the per-hour limits stay.
    #[serde(default = "default_badge_mib")]
    pub badge_max_mib: usize,
    #[serde(default = "default_badge_mail")]
    pub badge_max_mail: usize,
}

impl Default for MailboxSection {
    fn default() -> Self {
        Self {
            enabled: false,
            state_file: default_mailbox_state(),
            assist: false,
            max_mailboxes: default_max_mailboxes(),
            unused_expiry_days: default_unused_days(),
            max_total_mib: default_mailbox_total_mib(),
            mail_dir: None,
            max_mib_per_mailbox: default_box_mib(),
            max_mail_per_mailbox: default_box_mail(),
            mail_ttl_days: default_mail_days(),
            intro_issuers: Vec::new(),
            badge_max_mib: default_badge_mib(),
            badge_max_mail: default_badge_mail(),
        }
    }
}

impl MailboxSection {
    /// The store limits this section asks for.
    pub fn limits(&self) -> veasna_mailbox::Limits {
        veasna_mailbox::Limits {
            max_mailboxes: self.max_mailboxes.max(1),
            unused_expiry_ms: i64::from(self.unused_expiry_days.clamp(1, 30)) * 86_400_000,
            max_total_bytes: self.max_total_mib.max(1).saturating_mul(1024 * 1024),
            mail_ttl_ms: i64::from(self.mail_ttl_days.clamp(1, 30)) * 86_400_000,
            badge_max_bytes_per_mailbox: self.badge_max_mib.clamp(32, 1024).saturating_mul(1024 * 1024),
            badge_max_mail_per_mailbox: self.badge_max_mail.clamp(2_000, 200_000),
            max_bytes_per_mailbox: self
                .max_mib_per_mailbox
                .clamp(1, 1024)
                .saturating_mul(1024 * 1024),
            max_mail_per_mailbox: self.max_mail_per_mailbox.clamp(100, 200_000),
            ..Default::default()
        }
    }
}

impl MailboxSection {
    /// Where envelope files go.
    pub fn mail_dir(&self) -> PathBuf {
        self.mail_dir.clone().unwrap_or_else(|| {
            self.state_file
                .parent()
                .map(|p| p.join("mail"))
                .unwrap_or_else(|| PathBuf::from("mail"))
        })
    }
}

fn default_box_mib() -> usize {
    32
}

fn default_box_mail() -> usize {
    2_000
}

fn default_mailbox_state() -> PathBuf {
    PathBuf::from("/var/lib/veasna-relay/mailbox.json")
}

fn default_unused_days() -> u32 {
    7
}

fn default_max_mailboxes() -> usize {
    20_000
}

fn default_mailbox_total_mib() -> usize {
    512
}

fn default_badge_mib() -> usize {
    128
}

fn default_badge_mail() -> usize {
    20_000
}

fn default_mail_days() -> u32 {
    7
}

impl Default for EndpointSection {
    fn default() -> Self {
        Self {
            enabled: false,
            secret_key_file: default_endpoint_key(),
            public_url: None,
            max_sessions: default_max_sessions(),
            idle_timeout_secs: default_idle_secs(),
            mailbox: MailboxSection::default(),
            rendezvous: RendezvousSection::default(),
            shake: ShakeSection::default(),
            reputation: ReputationSection::default(),
            presence: PresenceSection::default(),
            admin: AdminSection::default(),
            stickers: StickersSection::default(),
            trace: TraceSection::default(),
        }
    }
}

fn default_endpoint_key() -> PathBuf {
    PathBuf::from("/var/lib/veasna-relay/endpoint.key")
}

fn default_max_sessions() -> usize {
    20_000
}

fn default_idle_secs() -> u64 {
    90
}

/// `[access]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessSection {
    /// `allowlist` (default), `denylist` or `open`.
    #[serde(default)]
    pub mode: AccessMode,
    /// File with one endpoint ID per line; reloaded on change and on SIGHUP.
    pub list_file: Option<PathBuf>,
    /// Directory of `*.txt` endpoint list files, merged with `list_file` and `endpoints`.
    pub list_dir: Option<PathBuf>,
    /// Optional HTTPS URL returning an endpoint list in the same text format.
    pub list_url: Option<String>,
    /// Optional 64-hex Ed25519 public key used to verify `X-Signature` on `list_url` responses.
    pub list_url_pubkey: Option<String>,
    /// Timeout for `list_url` requests, in seconds.
    #[serde(default = "default_list_url_timeout_secs")]
    pub list_url_timeout_secs: u64,
    /// Maximum response size for `list_url`, in bytes.
    #[serde(default = "default_list_url_max_bytes")]
    pub list_url_max_bytes: usize,
    /// Endpoint IDs listed inline (merged with `list_file`, `list_dir`, and `list_url`).
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// How often to check list sources for changes, in seconds (0 = only on SIGHUP).
    #[serde(default = "default_reload_secs")]
    pub reload_interval_secs: u64,
    /// Maximum concurrent relay connections in total (0 = unlimited).
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Maximum concurrent relay connections per endpoint ID (0 = unlimited).
    #[serde(default = "default_max_per_endpoint")]
    pub max_connections_per_endpoint: usize,
    /// Trust `X-Forwarded-For` for the client address (per-client limits such as rendezvous).
    /// Set it only when the relay's HTTP listener is reached through a proxy that replaces that
    /// header (nginx `proxy_set_header X-Forwarded-For $remote_addr;`). The built-in front
    /// (`[files] enabled`) always replaces it and turns this on by itself.
    #[serde(default)]
    pub trust_forwarded_for: bool,
}

impl Default for AccessSection {
    fn default() -> Self {
        Self {
            mode: AccessMode::default(),
            list_file: None,
            list_dir: None,
            list_url: None,
            list_url_pubkey: None,
            list_url_timeout_secs: default_list_url_timeout_secs(),
            list_url_max_bytes: default_list_url_max_bytes(),
            endpoints: Vec::new(),
            reload_interval_secs: default_reload_secs(),
            max_connections: default_max_connections(),
            max_connections_per_endpoint: default_max_per_endpoint(),
            trust_forwarded_for: false,
        }
    }
}

fn default_list_url_timeout_secs() -> u64 {
    DEFAULT_LIST_URL_TIMEOUT_SECS
}
fn default_list_url_max_bytes() -> usize {
    DEFAULT_LIST_URL_MAX_BYTES
}

fn default_reload_secs() -> u64 {
    10
}
fn default_max_connections() -> usize {
    10_000
}
fn default_max_per_endpoint() -> usize {
    4
}

/// `[limits]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    /// Bytes per second accepted from each client connection (0 = unlimited; not allowed in `open` mode).
    #[serde(default = "default_rx_bps")]
    pub client_rx_bytes_per_second: u32,
    /// Burst size for the limit above (0 = iroh-relay's default).
    #[serde(default = "default_rx_burst")]
    pub client_rx_max_burst_bytes: u32,
    /// Size of the endpoint-key cache.
    #[serde(default = "default_key_cache")]
    pub key_cache_capacity: usize,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            client_rx_bytes_per_second: default_rx_bps(),
            client_rx_max_burst_bytes: default_rx_burst(),
            key_cache_capacity: default_key_cache(),
        }
    }
}

fn default_rx_bps() -> u32 {
    DEFAULT_RX_BYTES_PER_SECOND
}
fn default_rx_burst() -> u32 {
    DEFAULT_RX_BURST_BYTES
}
fn default_key_cache() -> usize {
    4096
}

/// `[status]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusSection {
    /// `/healthz` listen address (`""` or omitted = default; set `enabled = false` to turn off).
    #[serde(default = "default_status_bind")]
    pub bind: SocketAddr,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Prometheus metrics listen address (off when omitted).
    pub metrics_bind: Option<SocketAddr>,
}

impl Default for StatusSection {
    fn default() -> Self {
        Self {
            bind: default_status_bind(),
            enabled: true,
            metrics_bind: None,
        }
    }
}

fn default_status_bind() -> SocketAddr {
    ([127, 0, 0, 1], 9091).into()
}

impl Config {
    /// Parses a config from TOML text and validates it.
    pub fn from_toml(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text).context("invalid config file")?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Reads and validates a config file.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read config file {}", path.display()))?;
        Self::from_toml(&text)
    }

    /// Local development settings: plain HTTP on localhost, open access, rate limited.
    pub fn dev() -> Self {
        let mut cfg = Config::default();
        cfg.relay.http_bind = ([127, 0, 0, 1], DEV_HTTP_PORT).into();
        cfg.access.mode = AccessMode::Open;
        cfg
    }

    /// Whether QUIC address discovery is enabled (combining `[quic]` and `[tls].quic_addr_discovery`).
    pub fn quic_enabled(&self) -> bool {
        match (&self.quic, &self.tls) {
            (Some(q), _) => q.enabled,
            (None, Some(t)) => t.quic_addr_discovery,
            (None, None) => false,
        }
    }

    /// Effective QUIC bind address when QUIC address discovery is enabled.
    pub fn quic_bind(&self) -> Option<SocketAddr> {
        if !self.quic_enabled() {
            return None;
        }
        match (&self.quic, &self.tls) {
            (Some(q), _) => Some(q.bind),
            (None, Some(t)) => Some(t.quic_bind(&self.relay)),
            (None, None) => None,
        }
    }

    /// Checks settings that serde cannot.
    pub fn validate(&self) -> Result<()> {
        if self.access.mode == AccessMode::Open && self.limits.client_rx_bytes_per_second == 0 {
            bail!("access.mode = \"open\" needs a client rate limit (limits.client_rx_bytes_per_second > 0)");
        }
        if self.access.mode == AccessMode::Allowlist
            && self.access.list_file.is_none()
            && self.access.list_dir.is_none()
            && self.access.list_url.is_none()
            && self.access.endpoints.is_empty()
        {
            bail!(
                "access.mode = \"allowlist\" needs access.list_file, access.list_dir, access.list_url, or access.endpoints (or use mode = \"open\")"
            );
        }
        if let Some(url) = &self.access.list_url {
            validate_list_url(url)?;
        }
        if let Some(pk) = &self.access.list_url_pubkey {
            crate::reload::parse_verifying_key(pk).context("invalid access.list_url_pubkey")?;
        }
        if self.endpoint.enabled
            && self.endpoint.rendezvous.enabled
            && self.endpoint.rendezvous.slot_range().is_none()
        {
            bail!("endpoint.rendezvous.slots must be \"first-last\" within 0-999, e.g. \"0-449\"");
        }
        for p in &self.endpoint.presence.peers {
            let ok = p.split_once('@').is_some_and(|(id, url)| {
                id.len() == 64
                    && id.bytes().all(|b| b.is_ascii_hexdigit())
                    && url.parse::<iroh::RelayUrl>().is_ok()
            });
            if !ok {
                bail!("endpoint.presence.peers: {p:?} must be \"<endpoint id>@<relay url>\"");
            }
        }
        if !self.endpoint.presence.peers.is_empty() && !self.endpoint.mailbox.enabled {
            bail!("[endpoint.presence] peers need [endpoint.mailbox] enabled");
        }
        let rep = &self.endpoint.reputation;
        if self.endpoint.enabled && rep.enabled {
            if !self.endpoint.mailbox.enabled {
                bail!(
                    "[endpoint.reputation] needs [endpoint.mailbox] enabled (members prove who they are by registering)"
                );
            }
            for k in rep.relays.iter().chain(rep.issuers.iter()) {
                if veasna_mailbox::hex::decode_array::<32>(k).is_none() {
                    bail!("endpoint.reputation: {k:?} is not a 64-hex key");
                }
            }
            for p in &rep.peers {
                let ok = p.split_once('@').is_some_and(|(id, url)| {
                    veasna_mailbox::hex::decode_array::<32>(id).is_some() && reqwest::Url::parse(url).is_ok()
                });
                if !ok {
                    bail!("endpoint.reputation.peers: {p:?} must be \"<endpoint id>@<relay url>\"");
                }
            }
            if rep.pow_bits > 24 {
                bail!("endpoint.reputation.pow_bits is at most 24");
            }
        }
        if self.endpoint.enabled {
            if self.tls.is_some() && !self.files.enabled {
                bail!(
                    "[endpoint] with [tls] needs [files] enabled (the endpoint reaches the relay over its loopback listener)"
                );
            }
            if let Some(u) = &self.endpoint.public_url {
                let parsed =
                    reqwest::Url::parse(u).with_context(|| format!("invalid endpoint.public_url {u:?}"))?;
                if !matches!(parsed.scheme(), "https" | "http") {
                    bail!("endpoint.public_url must be http(s)");
                }
            }
        }
        if self.limits.client_rx_bytes_per_second == 0 && self.limits.client_rx_max_burst_bytes != 0 {
            bail!("limits.client_rx_max_burst_bytes needs limits.client_rx_bytes_per_second");
        }
        if let Some(tls) = &self.tls {
            match tls.cert_mode {
                CertMode::Acme => {
                    if tls.hostnames.is_empty() {
                        bail!("tls.cert_mode = \"acme\" needs at least one entry in tls.hostnames");
                    }
                }
                CertMode::Manual | CertMode::Reloading => {}
            }
            if tls.https_bind(&self.relay) == self.relay.http_bind && self.relay.http_bind.port() != 0 {
                bail!("tls.https_bind must differ from relay.http_bind");
            }
        }
        if self.quic_enabled() && self.tls.is_none() {
            let q = self
                .quic
                .as_ref()
                .expect("quic_enabled without tls requires [quic]");
            if q.cert_path.is_none() || q.key_path.is_none() {
                bail!("quic.enabled = true without [tls] needs quic.cert_path and quic.key_path");
            }
        }
        Ok(())
    }
}

fn validate_list_url(raw: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(raw).with_context(|| format!("invalid access.list_url {raw:?}"))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let is_loopback = matches!(
                parsed.host_str(),
                Some("127.0.0.1" | "::1" | "[::1]" | "localhost")
            );
            if is_loopback {
                Ok(())
            } else {
                bail!("access.list_url must use https:// (plain http:// is only allowed for loopback)");
            }
        }
        other => bail!("access.list_url has unsupported scheme {other:?} (use https://)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_needs_an_allowlist() {
        let err = Config::from_toml("").unwrap_err().to_string();
        assert!(err.contains("allowlist"), "{err}");
    }

    #[test]
    fn open_mode_uses_defaults() {
        let cfg = Config::from_toml("[access]\nmode = \"open\"\n").unwrap();
        assert_eq!(cfg.access.mode, AccessMode::Open);
        assert_eq!(cfg.limits.client_rx_bytes_per_second, DEFAULT_RX_BYTES_PER_SECOND);
        assert_eq!(cfg.relay.http_bind.port(), DEFAULT_HTTP_PORT);
        assert!(cfg.tls.is_none());
    }

    #[test]
    fn open_mode_without_rate_limit_is_rejected() {
        let err = Config::from_toml(
            "[access]\nmode = \"open\"\n[limits]\nclient_rx_bytes_per_second = 0\nclient_rx_max_burst_bytes = 0\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("rate limit"), "{err}");
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(Config::from_toml("[access]\nmode = \"open\"\nmodee = 1\n").is_err());
    }

    #[test]
    fn acme_needs_a_hostname_but_no_contact() {
        let base = "[access]\nmode = \"open\"\n[tls]\ncert_mode = \"acme\"\n";
        assert!(Config::from_toml(base).is_err());
        let ok = format!("{base}hostnames = [\"relay.example.com\"]\n");
        let cfg = Config::from_toml(&ok).unwrap();
        let tls = cfg.tls.unwrap();
        assert_eq!(tls.https_bind(&cfg.relay).port(), DEFAULT_HTTPS_PORT);
        assert_eq!(tls.quic_bind(&cfg.relay).port(), DEFAULT_QUIC_PORT);
    }

    #[test]
    fn example_config_parses() {
        let text = include_str!("../config.example.toml");
        Config::from_toml(text).unwrap();
    }

    #[test]
    fn dev_config_is_valid() {
        Config::dev().validate().unwrap();
    }

    #[test]
    fn standalone_quic_requires_cert_and_key() {
        let missing = "[access]\nmode = \"open\"\n[quic]\nenabled = true\n";
        let err = Config::from_toml(missing).unwrap_err().to_string();
        assert!(err.contains("cert_path"), "{err}");

        let ok = "[access]\nmode = \"open\"\n[quic]\nenabled = true\ncert_path = \"/tmp/c.pem\"\nkey_path = \"/tmp/k.pem\"\n";
        let cfg = Config::from_toml(ok).unwrap();
        assert!(cfg.quic_enabled());
        assert_eq!(cfg.quic_bind().unwrap().port(), DEFAULT_QUIC_PORT);
    }

    #[test]
    fn tls_quic_addr_discovery_alias_still_works() {
        let on = "[access]\nmode = \"open\"\n[tls]\ncert_mode = \"manual\"\n";
        let cfg = Config::from_toml(on).unwrap();
        assert!(cfg.quic_enabled());

        let off = "[access]\nmode = \"open\"\n[tls]\ncert_mode = \"manual\"\nquic_addr_discovery = false\n";
        let cfg = Config::from_toml(off).unwrap();
        assert!(!cfg.quic_enabled());

        // Top-level [quic] overrides [tls].quic_addr_discovery.
        let override_off =
            "[access]\nmode = \"open\"\n[tls]\ncert_mode = \"manual\"\n[quic]\nenabled = false\n";
        let cfg = Config::from_toml(override_off).unwrap();
        assert!(!cfg.quic_enabled());
    }
}
