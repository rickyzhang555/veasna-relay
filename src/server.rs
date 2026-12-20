//! Builds and runs the iroh relay from a [`Config`].
//!
//! TLS setup follows the `iroh-relay` server binary (MIT OR Apache-2.0, n0-computer/iroh).

use std::{net::SocketAddr, num::NonZeroU32, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow};
use iroh_relay::server::{
    self as relay, AcmeConfig, CertConfig, ClientRateLimit, DEFAULT_CERT_RELOAD_INTERVAL, Limits, QuicConfig,
    RelayConfig, Server, ServerConfig, reloading_resolver,
};
use tokio::task::JoinHandle;

use crate::{
    access::{ConnectionCaps, EndpointList, RelayAccess},
    cert::{load_certs, load_key},
    config::{CertMode, Config, TlsSection},
    files,
    front::{self, FrontHandle},
    health::{self, HealthState},
    reload::{ListSource, ReloadStats, initial_load, spawn_reloader},
};

/// A running relay plus its helpers.
pub struct RunningRelay {
    server: Server,
    front: Option<FrontHandle>,
    file_reloader: Option<JoinHandle<()>>,
    pub access: Arc<RelayAccess>,
    pub reload_stats: Arc<ReloadStats>,
    reloader: Option<JoinHandle<()>>,
    health: Option<(SocketAddr, JoinHandle<()>)>,
    endpoint: Option<crate::endpoint::EndpointHandle>,
    /// Stats for relay admins (and their one-minute sampler).
    pub stats: Arc<crate::stats::StatsHub>,
    sampler: Option<JoinHandle<()>>,
}

impl RunningRelay {
    /// Plain HTTP address the relay listens on.
    pub fn http_addr(&self) -> Option<SocketAddr> {
        match &self.front {
            Some(f) => f.http_addr(),
            None => self.server.http_addr(),
        }
    }

    /// HTTPS address, when TLS is on.
    pub fn https_addr(&self) -> Option<SocketAddr> {
        match &self.front {
            Some(f) => f.https_addr(),
            None => self.server.https_addr(),
        }
    }

    /// QUIC address-discovery address, when on.
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.server.quic_addr()
    }

    /// The relay's own endpoint (`[endpoint]`), when on.
    pub fn endpoint(&self) -> Option<&crate::endpoint::EndpointHandle> {
        self.endpoint.as_ref()
    }

    /// `/healthz` address, when on.
    pub fn health_addr(&self) -> Option<SocketAddr> {
        self.health.as_ref().map(|(a, _)| *a)
    }

    /// Number of QUIC address-discovery connections accepted by this relay.
    pub fn qad_connections(&self) -> u64 {
        self.server.metrics().server.qad_connections.get()
    }

    /// Waits until the relay stops by itself (an error) or Ctrl-C / SIGTERM arrives.
    pub async fn run_until_shutdown(mut self) -> Result<()> {
        let result = tokio::select! {
            biased;
            _ = shutdown_signal() => {
                tracing::info!("shutting down");
                Ok(())
            }
            res = self.server.join() => match res {
                Ok(Ok(())) => Err(anyhow!("relay server stopped unexpectedly")),
                Ok(Err(e)) => Err(anyhow!("relay server failed: {e}")),
                Err(e) => Err(anyhow!("relay server task panicked: {e}")),
            },
        };
        self.shutdown().await;
        result
    }

    /// Stops the relay and its helpers.
    pub async fn shutdown(mut self) {
        if let Some(f) = self.front.take() {
            f.shutdown();
        }
        if let Some(h) = self.file_reloader.take() {
            h.abort();
        }
        if let Some(h) = self.reloader.take() {
            h.abort();
        }
        if let Some((_, h)) = self.health.take() {
            h.abort();
        }
        if let Some(h) = self.sampler.take() {
            h.abort();
        }
        if let Some(e) = self.endpoint.take() {
            e.shutdown().await;
        }
        if let Err(e) = self.server.shutdown().await {
            tracing::warn!("relay shutdown: {e}");
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Installs `ring` as rustls' process-wide crypto provider (idempotent).
pub fn install_crypto_provider() {
    let _ = crate::cert::tls_provider().install_default();
}

/// Starts the relay described by `cfg`.
pub async fn start(cfg: &Config) -> Result<RunningRelay> {
    install_crypto_provider();
    cfg.validate()?;

    // Access list: a bad local list at start is fatal (unlike a bad reload, which keeps the old one).
    let source = ListSource::from_access(&cfg.access);
    let list = Arc::new(EndpointList::default());
    let reload_stats = Arc::new(ReloadStats::default());
    let (list_cache, n) = initial_load(&source, &list, &reload_stats).await?;
    tracing::info!(mode = %cfg.access.mode, entries = n, "access list loaded");

    let access = Arc::new(RelayAccess::new(
        cfg.access.mode,
        list.clone(),
        ConnectionCaps {
            max_total: cfg.access.max_connections,
            max_per_endpoint: cfg.access.max_connections_per_endpoint,
        },
    ));
    access.set_trust_forwarded(cfg.access.trust_forwarded_for || cfg.files.enabled);

    let stats = Arc::new(crate::stats::StatsHub::new());
    let triggers = crate::admin::ReloadTriggers::default();

    // P2P sticker packs: written over the endpoint's mailbox sessions, read over the front's HTTPS.
    let stickers = if cfg.endpoint.enabled && cfg.endpoint.mailbox.enabled && cfg.endpoint.stickers.enabled {
        let key = crate::endpoint::load_or_create_key(&cfg.endpoint.secret_key_file)?;
        Some(Arc::new(crate::stickers::StickerService::open(
            &cfg.endpoint.stickers,
            key.to_bytes(),
        )))
    } else {
        None
    };

    let mut file_store = None;
    let (server, front, file_reloader) = if cfg.files.enabled {
        let (store, file_reloader) = files::init_and_spawn(&cfg.files, triggers.files.clone());
        file_store = Some(store.clone());
        let front_tls = match &cfg.tls {
            Some(t) => Some(front::build_front_tls(t).await?),
            None => None,
        };
        let quic_tls_from_front = front_tls.as_ref().map(|(ft, _)| (*ft.server_config).clone());
        let server_config = build_inner_server_config(cfg, access.clone(), quic_tls_from_front).await?;
        let server = Server::spawn(server_config)
            .await
            .map_err(|e| anyhow!("failed to start inner relay: {e}"))?;
        let upstream = server
            .http_addr()
            .ok_or_else(|| anyhow!("inner relay did not bind an HTTP address"))?;
        let front = front::spawn(cfg, upstream, store, front_tls, stickers.clone()).await?;
        (server, Some(front), file_reloader)
    } else {
        let server_config = build_server_config(cfg, access.clone()).await?;
        let server = Server::spawn(server_config)
            .await
            .map_err(|e| anyhow!("failed to start relay: {e}"))?;
        (server, None, None)
    };

    let http_addr = front
        .as_ref()
        .map_or_else(|| server.http_addr(), FrontHandle::http_addr);
    let https_addr = front
        .as_ref()
        .map_or_else(|| server.https_addr(), FrontHandle::https_addr);

    if let Some(a) = http_addr {
        tracing::info!("relay HTTP listening on {a}");
    }
    if let Some(a) = https_addr {
        tracing::info!("relay HTTPS listening on {a}");
    }
    if let Some(a) = server.quic_addr() {
        tracing::info!("QUIC address discovery on {a}");
    }

    // The relay's own endpoint reaches the relay over the plain loopback listener.
    let endpoint = if cfg.endpoint.enabled {
        let port = server
            .http_addr()
            .ok_or_else(|| anyhow!("[endpoint] needs the relay's plain HTTP listener"))?
            .port();
        let local: iroh::RelayUrl = format!("http://127.0.0.1:{port}")
            .parse()
            .map_err(|e| anyhow!("loopback relay URL: {e}"))?;
        let handle = crate::endpoint::spawn(
            &cfg.endpoint,
            local,
            access.clone(),
            stats.clone(),
            triggers.clone(),
            stickers.clone(),
        )
        .await?;
        if let (Some(store), Some(url)) = (&file_store, &cfg.endpoint.public_url) {
            store.set_generated(
                files::CAPS_PATH,
                crate::endpoint::caps_json(&handle.id_hex(), url, &handle.features()),
            );
        }
        Some(handle)
    } else {
        None
    };

    let reloader = spawn_reloader(
        source,
        list_cache,
        list,
        reload_stats.clone(),
        Duration::from_secs(cfg.access.reload_interval_secs),
        triggers.lists.clone(),
    );

    let health = if cfg.status.enabled {
        let state = HealthState {
            access: access.clone(),
            reload: reload_stats.clone(),
            tls: cfg.tls.is_some(),
            quic: server.quic_addr().is_some(),
        };
        let (addr, handle) = health::spawn(cfg.status.bind, state)
            .await
            .with_context(|| format!("cannot start /healthz on {}", cfg.status.bind))?;
        tracing::info!("health endpoint on http://{addr}/healthz");
        Some((addr, handle))
    } else {
        None
    };

    let mut cert_files = Vec::new();
    if let Some(t) = &cfg.tls {
        match t.cert_mode {
            CertMode::Acme => cert_files.push(t.cert_dir.clone()),
            _ => cert_files.push(t.cert_path()),
        }
    }
    if let Some(p) = cfg.quic.as_ref().and_then(|q| q.cert_path.clone()) {
        cert_files.push(p);
    }
    stats.set_sources(crate::stats::Sources {
        access: access.clone(),
        reload: reload_stats.clone(),
        metrics: Some(server.metrics().server.clone()),
        mailbox: endpoint.as_ref().and_then(|e| e.mailbox.clone()),
        sessions: endpoint.as_ref().map(|e| (e.sessions.clone(), e.max_sessions)),
        features: endpoint.as_ref().map(|e| e.features()).unwrap_or_default(),
        tls: cfg.tls.is_some(),
        quic: server.quic_addr().is_some(),
        cert_files,
    });
    let sampler = endpoint
        .as_ref()
        .is_some_and(|e| e.admin.is_some())
        .then(|| stats.spawn_sampler());

    Ok(RunningRelay {
        server,
        front,
        file_reloader,
        access,
        reload_stats,
        reloader,
        health,
        endpoint,
        stats,
        sampler,
    })
}

async fn build_inner_server_config(
    cfg: &Config,
    access: Arc<RelayAccess>,
    front_tls_config: Option<rustls::ServerConfig>,
) -> Result<ServerConfig> {
    let quic = match cfg.quic_bind() {
        Some(bind) => {
            let mut q = QuicConfig::new(bind);
            q.server_config = match front_tls_config {
                Some(sc) => Some(sc),
                None => {
                    let qcfg = cfg
                        .quic
                        .as_ref()
                        .ok_or_else(|| anyhow!("QUIC enabled without [tls] requires [quic]"))?;
                    let cert_path = qcfg
                        .cert_path
                        .clone()
                        .ok_or_else(|| anyhow!("quic.cert_path is required without [tls]"))?;
                    let key_path = qcfg
                        .key_path
                        .clone()
                        .ok_or_else(|| anyhow!("quic.key_path is required without [tls]"))?;
                    Some(load_quic_tls_config(cert_path, key_path).await?)
                }
            };
            Some(q)
        }
        None => None,
    };

    let mut limits = Limits::default();
    if let Some(bps) = NonZeroU32::new(cfg.limits.client_rx_bytes_per_second) {
        let mut rx = ClientRateLimit::new(bps);
        rx.max_burst_bytes = NonZeroU32::new(cfg.limits.client_rx_max_burst_bytes);
        limits.client_rx = Some(rx);
    }

    let mut relay_cfg = RelayConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    relay_cfg.tls = None;
    relay_cfg.limits = limits;
    relay_cfg.key_cache_capacity = Some(cfg.limits.key_cache_capacity);
    relay_cfg.access = access;

    let mut server_cfg = ServerConfig::default();
    server_cfg.relay = Some(relay_cfg);
    server_cfg.quic = quic;
    server_cfg.metrics_addr = cfg.status.metrics_bind;
    Ok(server_cfg)
}

async fn build_server_config(cfg: &Config, access: Arc<RelayAccess>) -> Result<ServerConfig> {
    let tls = match &cfg.tls {
        Some(t) => {
            let cert = load_cert_config(t).await?;
            Some(relay::TlsConfig::new(t.https_bind(&cfg.relay), cert))
        }
        None => None,
    };

    let quic = match cfg.quic_bind() {
        Some(bind) => {
            let mut q = QuicConfig::new(bind);
            if cfg.tls.is_none() {
                let qcfg = cfg
                    .quic
                    .as_ref()
                    .ok_or_else(|| anyhow!("QUIC enabled without [tls] requires [quic]"))?;
                let cert_path = qcfg
                    .cert_path
                    .clone()
                    .ok_or_else(|| anyhow!("quic.cert_path is required without [tls]"))?;
                let key_path = qcfg
                    .key_path
                    .clone()
                    .ok_or_else(|| anyhow!("quic.key_path is required without [tls]"))?;
                q.server_config = Some(load_quic_tls_config(cert_path, key_path).await?);
            }
            Some(q)
        }
        None => None,
    };

    let mut limits = Limits::default();
    if let Some(bps) = NonZeroU32::new(cfg.limits.client_rx_bytes_per_second) {
        let mut rx = ClientRateLimit::new(bps);
        rx.max_burst_bytes = NonZeroU32::new(cfg.limits.client_rx_max_burst_bytes);
        limits.client_rx = Some(rx);
    }

    let mut relay_cfg = RelayConfig::new(cfg.relay.http_bind);
    relay_cfg.tls = tls;
    relay_cfg.limits = limits;
    relay_cfg.key_cache_capacity = Some(cfg.limits.key_cache_capacity);
    relay_cfg.access = access;

    let mut server_cfg = ServerConfig::default();
    server_cfg.relay = Some(relay_cfg);
    server_cfg.quic = quic;
    server_cfg.metrics_addr = cfg.status.metrics_bind;
    Ok(server_cfg)
}

async fn load_quic_tls_config(cert_path: PathBuf, key_path: PathBuf) -> Result<rustls::ServerConfig> {
    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(crate::cert::tls_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS 1.3 protocol version")?
        .with_no_client_auth();
    let resolver = reloading_resolver(
        builder.crypto_provider(),
        cert_path,
        key_path,
        DEFAULT_CERT_RELOAD_INTERVAL,
    )
    .await
    .map_err(|e| anyhow!("cannot load QUIC TLS certificate: {e}"))?;
    Ok(builder.with_cert_resolver(resolver))
}

async fn load_cert_config(tls: &TlsSection) -> Result<CertConfig> {
    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(crate::cert::tls_provider()))
        .with_safe_default_protocol_versions()
        .context("TLS protocol versions")?
        .with_no_client_auth();
    Ok(match tls.cert_mode {
        CertMode::Manual => {
            let (cert_path, key_path): (PathBuf, PathBuf) = (tls.cert_path(), tls.key_path());
            let (certs, key) = tokio::task::spawn_blocking(move || -> Result<_> {
                Ok((load_certs(&cert_path)?, load_key(&key_path)?))
            })
            .await
            .context("join")??;
            CertConfig::Manual {
                server_config: builder.with_single_cert(certs, key).context("TLS certificate")?,
            }
        }
        CertMode::Reloading => {
            let resolver = reloading_resolver(
                builder.crypto_provider(),
                tls.cert_path(),
                tls.key_path(),
                DEFAULT_CERT_RELOAD_INTERVAL,
            )
            .await
            .map_err(|e| anyhow!("cannot load TLS certificate: {e}"))?;
            CertConfig::Manual {
                server_config: builder.with_cert_resolver(resolver),
            }
        }
        CertMode::Acme => {
            let acme = match &tls.acme_directory {
                Some(url) => AcmeConfig::new(url.clone()),
                None => AcmeConfig::letsencrypt(tls.acme_production),
            };
            let contact: Vec<String> = tls
                .contact
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(|c| format!("mailto:{c}"))
                .into_iter()
                .collect();
            let acme = acme
                .domains(tls.hostnames.clone())
                .contact(contact)
                .cache_path(tls.cert_dir.clone());
            CertConfig::LetsEncrypt {
                acme_config: acme,
                server_config_builder: builder,
            }
        }
    })
}
