use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tracing_subscriber::{EnvFilter, prelude::*};
use veasna_relay::{Config, access::parse_endpoint_id, server};

/// A small, access-controlled iroh relay for Veasna apps and agents.
#[derive(Parser, Debug)]
#[command(version, about)]
struct Cli {
    /// Path to the TOML config file.
    #[arg(long, short, env = "VEASNA_RELAY_CONFIG", global = true)]
    config: Option<PathBuf>,
    /// Local development mode: plain HTTP on 127.0.0.1:3340, open access (ignores --config).
    #[arg(long)]
    dev: bool,
    /// Log as JSON lines.
    #[arg(long, env = "VEASNA_RELAY_LOG_JSON")]
    log_json: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the relay (the default).
    Run,
    /// Check the config file and endpoint list, then exit.
    CheckConfig,
    /// Normalize an endpoint ID (hex or base32) and print both forms.
    EndpointId { id: String },
    /// Query a running relay's /healthz and exit 0 when it answers (for container health checks).
    Healthcheck {
        #[arg(long, default_value = "127.0.0.1:9091")]
        addr: SocketAddr,
    },
    /// Relay admins: link a messenger app to see stats and mail usage and run maintenance.
    #[command(subcommand)]
    Admin(AdminCommand),
}

#[derive(Subcommand, Debug)]
enum AdminCommand {
    /// Make a one-time invite: open the link (or scan the QR code) in your messenger app.
    Invite {
        /// A name for the device, shown in the admin list.
        #[arg(long, default_value = "")]
        label: String,
        /// Print the link only (no QR code).
        #[arg(long)]
        no_qr: bool,
    },
    /// List admins and pending invites.
    List,
    /// Remove an admin (at least 8 hex characters of its id).
    Revoke { id: String },
    /// Show the newest audit log entries.
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(cli.log_json);
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Lifts the soft open-files limit to the hard limit. Containers often start with a soft limit
/// of 1024, which a busy relay (one socket per client, plus state files) can reach; systemd
/// units set `LimitNOFILE` instead.
#[cfg(unix)]
fn raise_open_files_limit() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit/setrlimit only read and write the struct we pass.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return;
    }
    let before = lim.rlim_cur;
    // macOS refuses values above OPEN_MAX (10240) even when the hard limit is unlimited.
    #[cfg(target_os = "macos")]
    let target = lim.rlim_max.min(10240);
    #[cfg(not(target_os = "macos"))]
    let target = lim.rlim_max;
    if target <= before {
        return;
    }
    lim.rlim_cur = target;
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } == 0 {
        tracing::info!("open files limit raised from {before} to {target}");
    } else {
        tracing::warn!("cannot raise the open files limit from {before}");
    }
}

#[cfg(not(unix))]
fn raise_open_files_limit() {}

fn init_logging(json: bool) {
    let filter = EnvFilter::try_from_env("VEASNA_RELAY_LOG")
        .unwrap_or_else(|_| EnvFilter::new("info,iroh_relay=warn"));
    let registry = tracing_subscriber::registry().with(filter);
    if json {
        registry
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(std::io::stderr),
            )
            .init();
    } else {
        registry
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
                    .with_writer(std::io::stderr),
            )
            .init();
    }
}

fn load_config(cli: &Cli) -> Result<Config> {
    if cli.dev {
        tracing::warn!("--dev: open relay on 127.0.0.1:3340 over plain HTTP; do not expose this");
        return Ok(Config::dev());
    }
    match &cli.config {
        Some(path) => Config::load(path),
        None => bail!("no config file: pass --config <file> (or --dev for local testing)"),
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Some(Command::EndpointId { ref id }) => {
            let id = parse_endpoint_id(id)?;
            let hex: String = id.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
            println!("{id}\n{hex}");
            Ok(())
        }
        Some(Command::Healthcheck { addr }) => healthcheck(addr),
        Some(Command::Admin(ref c)) => {
            let cfg = load_config(&cli)?;
            admin(&cfg, c)
        }
        Some(Command::CheckConfig) => {
            let cfg = load_config(&cli)?;
            veasna_relay::cert::check_config_certs(&cfg)?;
            veasna_relay::files::check_config_files(&cfg.files)?;
            let source = veasna_relay::reload::ListSource::from_access(&cfg.access);
            let n = source.load()?.len();
            println!(
                "config OK: access mode {}, {n} local listed endpoint(s), quic {}",
                cfg.access.mode,
                if cfg.quic_enabled() { "on" } else { "off" }
            );
            Ok(())
        }
        Some(Command::Run) | None => {
            let cfg = load_config(&cli)?;
            raise_open_files_limit();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("tokio runtime")?;
            rt.block_on(async {
                let relay = server::start(&cfg).await?;
                relay.run_until_shutdown().await
            })
        }
    }
}

fn admin(cfg: &Config, c: &AdminCommand) -> Result<()> {
    use veasna_relay::admin::AdminStore;
    let a = &cfg.endpoint.admin;
    if !cfg.endpoint.enabled || !a.enabled {
        bail!("relay admin needs [endpoint] enabled and [endpoint.admin] enabled (the default)");
    }
    let store = AdminStore::new(&a.dir, a.invite_minutes);
    match c {
        AdminCommand::Invite { label, no_qr } => {
            let url = cfg
                .endpoint
                .public_url
                .clone()
                .context("[endpoint] public_url is not set: apps need it to reach this relay")?;
            let key_file = &cfg.endpoint.secret_key_file;
            if !key_file.exists() {
                bail!(
                    "{} is missing: start the relay once to create it",
                    key_file.display()
                );
            }
            let id = veasna_relay::endpoint::load_or_create_key(key_file)
                .map(|k| k.public())
                .with_context(|| format!("bad key in {}", key_file.display()))?;
            let id_hex: String = id.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
            let (code, expires) = store.create_invite(label)?;
            store.audit("cli", "invite", "", label);
            let link = veasna_mailbox::admin::invite_link(&url, &id_hex, &code);
            if !no_qr {
                print_qr(&link);
            }
            let mins = ((expires - now_ms()).max(0) + 59_999) / 60_000;
            println!(
                "{link}\n\nIn your messenger app, tap Add (next to the pen beside search) and paste this"
            );
            println!("link or scan the code. It works once and expires in {mins} minutes.");
            println!("Admins see stats and each account's mail usage, never message content.");
            Ok(())
        }
        AdminCommand::List => {
            let admins = store.admins();
            if admins.is_empty() {
                println!("no admins yet: run `veasna-relay admin invite`");
            }
            for x in admins {
                println!(
                    "{}  {:<24} added {}  last used {}",
                    x.id,
                    if x.label.is_empty() { "-" } else { &x.label },
                    when(Some(x.added_ms)),
                    when(x.last_used_ms)
                );
            }
            store.prune_invites();
            let pending = std::fs::read_dir(a.dir.join("invites"))
                .map(|r| r.count())
                .unwrap_or(0);
            if pending > 0 {
                println!("{pending} invite(s) waiting to be redeemed");
            }
            Ok(())
        }
        AdminCommand::Revoke { id } => {
            let gone = store.revoke(id)?;
            store.audit("cli", "revoke", &gone, "");
            println!("revoked {gone}");
            Ok(())
        }
        AdminCommand::Audit { limit } => {
            let mut v = store.audit_tail(*limit, None);
            v.reverse();
            for e in v {
                println!(
                    "{}  {:<12} {:<16} {} {}",
                    when(Some(e.at_ms)),
                    &e.admin[..e.admin.len().min(12)],
                    e.action,
                    e.target,
                    e.detail
                );
            }
            Ok(())
        }
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// A time as UTC `YYYY-MM-DD HH:MM`.
fn when(ms: Option<i64>) -> String {
    let Some(ms) = ms else { return "never".into() };
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

fn print_qr(text: &str) {
    use qrcode::{EcLevel, QrCode, render::unicode::Dense1x2};
    match QrCode::with_error_correction_level(text, EcLevel::L) {
        Ok(code) => println!(
            "{}",
            code.render::<Dense1x2>()
                .dark_color(Dense1x2::Light)
                .light_color(Dense1x2::Dark)
                .quiet_zone(true)
                .build()
        ),
        Err(e) => eprintln!("(no QR code: {e})"),
    }
}

/// Minimal HTTP/1.1 GET so distroless images need no curl.
fn healthcheck(addr: SocketAddr) -> Result<()> {
    let timeout = Duration::from_secs(3);
    let mut s = TcpStream::connect_timeout(&addr, timeout).with_context(|| format!("connect {addr}"))?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.write_all(format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes())?;
    let mut buf = Vec::new();
    s.take(64 * 1024).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    if text.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        bail!("unhealthy: {}", text.lines().next().unwrap_or("no response"))
    }
}
