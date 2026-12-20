//! Front HTTP/HTTPS router used when `[files]` is enabled.
//!
//! Serves ImCloud's discovery JSON files (`/relays.json`, `/announcements.json`,
//! `/imcloud/v1/caps`) from memory, reverse-proxies `/pkarr/*` to an address server when
//! `[files] pkarr_upstream` is set, and reverse-proxies all other requests — including
//! `/relay` WebSocket upgrades, `/ping`, and `/generate_204` — to the inner `iroh-relay`
//! listening on loopback.

use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use iroh_relay::server::{DEFAULT_CERT_RELOAD_INTERVAL, reloading_resolver};
use n0_future::StreamExt;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls_acme::{
    AcmeAcceptor,
    acme::{LETS_ENCRYPT_PRODUCTION_DIRECTORY, LETS_ENCRYPT_STAGING_DIRECTORY},
    caches::DirCache,
};

use crate::{
    cert::{load_certs, load_key},
    config::{CertMode, Config, TlsSection},
    files::{self, FileStore},
};

type RespBody = BoxBody<Bytes, hyper::Error>;

/// Largest pkarr request body passed on (a signed packet is at most 1104 bytes).
pub const PKARR_MAX_BODY: u64 = 4096;

/// How long a client may take to finish the TLS handshake on the HTTPS listener.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Once one side of an upgraded (`/relay`) tunnel has closed, how long the other side may keep
/// sending before the tunnel is dropped.
pub const TUNNEL_HALF_CLOSE_GRACE: Duration = Duration::from_secs(30);

/// What the HTTPS (or plain-mode) listener routes requests to.
#[derive(Clone)]
struct Routes {
    store: Arc<FileStore>,
    upstream: SocketAddr,
    pkarr: Option<Arc<str>>,
    stickers: Option<Arc<crate::stickers::StickerService>>,
}

/// `/pkarr` and everything below it.
fn is_pkarr_path(path: &str) -> bool {
    path == "/pkarr" || path.starts_with("/pkarr/")
}

fn full_body(resp: Response<Full<Bytes>>) -> Response<RespBody> {
    resp.map(|b| b.map_err(|never: Infallible| match never {}).boxed())
}

fn plain_response(status: StatusCode, msg: &'static str) -> Response<RespBody> {
    let mut resp = Response::new(Full::new(Bytes::from_static(msg.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain"),
    );
    full_body(resp)
}

/// TLS acceptor + shared `rustls::ServerConfig` for the front router (and QUIC).
#[derive(Clone)]
pub struct FrontTls {
    acceptor: FrontTlsAcceptor,
    pub server_config: Arc<rustls::ServerConfig>,
}

#[derive(Clone)]
enum FrontTlsAcceptor {
    Manual(tokio_rustls::TlsAcceptor),
    Acme(AcmeAcceptor),
}

/// Builds the front router's TLS state (and optional ACME background task).
pub async fn build_front_tls(tls: &TlsSection) -> Result<(FrontTls, Option<JoinHandle<()>>)> {
    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(crate::cert::tls_provider()))
        .with_safe_default_protocol_versions()
        .context("TLS protocol versions")?
        .with_no_client_auth();

    match tls.cert_mode {
        CertMode::Manual => {
            let (cert_path, key_path) = (tls.cert_path(), tls.key_path());
            let (certs, key) = tokio::task::spawn_blocking(move || -> Result<_> {
                Ok((load_certs(&cert_path)?, load_key(&key_path)?))
            })
            .await
            .context("join")??;
            let server_config = Arc::new(builder.with_single_cert(certs, key).context("TLS certificate")?);
            let acceptor = FrontTlsAcceptor::Manual(tokio_rustls::TlsAcceptor::from(server_config.clone()));
            Ok((
                FrontTls {
                    acceptor,
                    server_config,
                },
                None,
            ))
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
            let server_config = Arc::new(builder.with_cert_resolver(resolver));
            let acceptor = FrontTlsAcceptor::Manual(tokio_rustls::TlsAcceptor::from(server_config.clone()));
            Ok((
                FrontTls {
                    acceptor,
                    server_config,
                },
                None,
            ))
        }
        CertMode::Acme => {
            let directory = match &tls.acme_directory {
                Some(url) => url.clone(),
                None if tls.acme_production => LETS_ENCRYPT_PRODUCTION_DIRECTORY.to_string(),
                None => LETS_ENCRYPT_STAGING_DIRECTORY.to_string(),
            };
            let contact: Vec<String> = tls
                .contact
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(|c| format!("mailto:{c}"))
                .into_iter()
                .collect();
            let crypto_provider = builder.crypto_provider().clone();
            let client_tls_config = iroh_relay::tls::CaTlsConfig::default()
                .client_config(crypto_provider)
                .map_err(|e| anyhow!("ACME client TLS config: {e}"))?;
            let acme_cfg = tokio_rustls_acme::AcmeConfig::new_with_client_tls_config(
                tls.hostnames.clone(),
                Arc::new(client_tls_config),
            )
            .contact(contact)
            .directory(directory)
            .cache(DirCache::new(tls.cert_dir.clone()));

            let mut state = acme_cfg.state();
            let resolver = state.resolver().clone();
            let server_config = Arc::new(builder.with_cert_resolver(resolver));
            let acceptor = FrontTlsAcceptor::Acme(state.acceptor());
            let acme_task = tokio::spawn(async move {
                while let Some(event) = state.next().await {
                    match event {
                        Ok(ok) => tracing::debug!("acme event: {ok:?}"),
                        Err(err) => tracing::error!("acme error: {err:?}"),
                    }
                }
            });
            Ok((
                FrontTls {
                    acceptor,
                    server_config,
                },
                Some(acme_task),
            ))
        }
    }
}

/// Running front router listeners.
pub struct FrontHandle {
    http_addr: Option<SocketAddr>,
    https_addr: Option<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl FrontHandle {
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http_addr
    }

    pub fn https_addr(&self) -> Option<SocketAddr> {
        self.https_addr
    }

    pub fn shutdown(self) {
        for task in self.tasks {
            task.abort();
        }
    }
}

/// Spawns the front router forwarding non-file traffic to `upstream` (the inner iroh-relay).
pub async fn spawn(
    cfg: &Config,
    upstream: SocketAddr,
    store: Arc<FileStore>,
    tls: Option<(FrontTls, Option<JoinHandle<()>>)>,
    stickers: Option<Arc<crate::stickers::StickerService>>,
) -> Result<FrontHandle> {
    let mut tasks = Vec::new();
    let routes = Routes {
        store,
        upstream,
        pkarr: cfg.files.pkarr_upstream.as_deref().map(Arc::from),
        stickers,
    };

    match (&cfg.tls, tls) {
        (Some(tls_cfg), Some((front_tls, acme_task))) => {
            if let Some(t) = acme_task {
                tasks.push(t);
            }
            let https_bind = tls_cfg.https_bind(&cfg.relay);
            let https_listener = TcpListener::bind(https_bind)
                .await
                .with_context(|| format!("cannot bind front HTTPS listener on {https_bind}"))?;
            let https_addr = https_listener.local_addr()?;

            let http_listener = TcpListener::bind(cfg.relay.http_bind)
                .await
                .with_context(|| format!("cannot bind front HTTP listener on {}", cfg.relay.http_bind))?;
            let http_addr = http_listener.local_addr()?;

            // HTTPS listener: serves discovery files + proxies everything else to inner relay.
            tasks.push(tokio::spawn(run_tls_loop(https_listener, front_tls, routes)));

            // Plain HTTP listener: captive-portal probe (/generate_204) only, matching iroh-relay.
            tasks.push(tokio::spawn(run_captive_portal_loop(http_listener, upstream)));

            Ok(FrontHandle {
                http_addr: Some(http_addr),
                https_addr: Some(https_addr),
                tasks,
            })
        }
        _ => {
            // Plain HTTP mode: serve discovery files + proxy everything else on relay.http_bind.
            let listener = TcpListener::bind(cfg.relay.http_bind)
                .await
                .with_context(|| format!("cannot bind front HTTP listener on {}", cfg.relay.http_bind))?;
            let http_addr = listener.local_addr()?;
            tasks.push(tokio::spawn(run_plain_loop(listener, routes)));
            Ok(FrontHandle {
                http_addr: Some(http_addr),
                https_addr: None,
                tasks,
            })
        }
    }
}

async fn run_plain_loop(listener: TcpListener, routes: Routes) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("front HTTP accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let routes = routes.clone();
        tokio::spawn(async move {
            serve_io(stream, routes, peer).await;
        });
    }
}

async fn run_captive_portal_loop(listener: TcpListener, upstream: SocketAddr) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("front captive-portal accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<Incoming>| async move {
                if req.uri().path() == "/generate_204" {
                    Ok::<_, Infallible>(proxy_request(upstream, req).await)
                } else {
                    Ok::<_, Infallible>(plain_response(StatusCode::NOT_FOUND, "not found\n"))
                }
            });
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(TokioIo::new(stream), svc);
            if let Err(e) = conn.await {
                tracing::debug!("front captive-portal connection: {e}");
            }
        });
    }
}

async fn run_tls_loop(listener: TcpListener, tls: FrontTls, routes: Routes) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("front HTTPS accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let tls = tls.clone();
        let routes = routes.clone();
        tokio::spawn(async move {
            // A client that connects and then says nothing (or stops mid-handshake) must not hold
            // its socket for ever (veasna-relay#43): give up after TLS_HANDSHAKE_TIMEOUT.
            let tls_stream = match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, accept_tls(&tls, stream)).await
            {
                Ok(Some(s)) => s,
                Ok(None) => return,
                Err(_) => {
                    tracing::debug!("front TLS handshake timed out");
                    return;
                }
            };
            serve_io(tls_stream, routes, peer).await;
        });
    }
}

/// Runs the TLS handshake (or answers an ACME TLS-ALPN-01 check); `None` when there is no
/// stream to serve.
async fn accept_tls(tls: &FrontTls, stream: TcpStream) -> Option<tokio_rustls::server::TlsStream<TcpStream>> {
    match &tls.acceptor {
        FrontTlsAcceptor::Manual(a) => match a.accept(stream).await {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::debug!("front TLS accept: {e}");
                None
            }
        },
        FrontTlsAcceptor::Acme(a) => match a.accept(stream).await {
            Ok(None) => {
                tracing::info!("front TLS[acme]: handled TLS-ALPN-01 validation");
                None
            }
            Ok(Some(start)) => match start.into_stream(tls.server_config.clone()).await {
                Ok(s) => Some(s),
                Err(e) => {
                    tracing::debug!("front TLS[acme] handshake: {e}");
                    None
                }
            },
            Err(e) => {
                tracing::debug!("front TLS[acme] accept: {e}");
                None
            }
        },
    }
}

async fn serve_io<I>(io: I, routes: Routes, peer: SocketAddr)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req: Request<Incoming>| {
        let routes = routes.clone();
        async move {
            let path = req.uri().path();
            if files::is_discovery_path(path) {
                Ok::<_, Infallible>(full_body(files::respond(&routes.store, &req)))
            } else if path.starts_with("/stickers/") {
                Ok::<_, Infallible>(with_cors(full_body(sticker_response(
                    routes.stickers.as_deref(),
                    &req,
                ))))
            } else if let (Some(pkarr), true) = (&routes.pkarr, is_pkarr_path(path)) {
                Ok::<_, Infallible>(proxy_pkarr(pkarr, peer, req).await)
            } else {
                // The relay counts clients by address (rendezvous limits): tell it the real one,
                // replacing whatever the client sent.
                let mut req = req;
                if let Ok(ip) = header::HeaderValue::from_str(&peer.ip().to_canonical().to_string()) {
                    req.headers_mut().insert("x-forwarded-for", ip.clone());
                    req.headers_mut().insert("x-real-ip", ip);
                }
                Ok::<_, Infallible>(proxy_request(routes.upstream, req).await)
            }
        }
    });

    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .serve_connection(TokioIo::new(io), svc)
        .with_upgrades();

    if let Err(e) = conn.await {
        tracing::debug!("front connection: {e}");
    }
}

/// `GET /stickers/p/<root>/<pack>` and `GET /stickers/f/<sha256>` (PROTOCOL.md `stickers`).
fn sticker_response<B>(
    st: Option<&crate::stickers::StickerService>,
    req: &Request<B>,
) -> Response<Full<Bytes>> {
    let not_found = || {
        let mut r = Response::new(Full::new(Bytes::from_static(b"not found")));
        *r.status_mut() = StatusCode::NOT_FOUND;
        r
    };
    let Some(st) = st else { return not_found() };
    if req.method() != hyper::Method::GET && req.method() != hyper::Method::HEAD {
        let mut r = Response::new(Full::new(Bytes::new()));
        *r.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        return r;
    }
    let parts: Vec<&str> = req
        .uri()
        .path()
        .trim_start_matches("/stickers/")
        .split('/')
        .collect();
    let (body, ctype, cache, etag) = match parts.as_slice() {
        ["f", sha] => match st.read_file(&sha.to_ascii_lowercase()) {
            Some(b) => (b, "image/webp", "public, max-age=31536000, immutable", None),
            None => return not_found(),
        },
        ["p", root, pack] => match st.read_pack(&root.to_ascii_lowercase(), pack) {
            Some(b) => {
                let tag = crate::stickers::etag(&b);
                (b, "application/json", "public, max-age=300", Some(tag))
            }
            None => return not_found(),
        },
        _ => return not_found(),
    };
    if let Some(tag) = &etag
        && req
            .headers()
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            == Some(tag.as_str())
    {
        let mut r = Response::new(Full::new(Bytes::new()));
        *r.status_mut() = StatusCode::NOT_MODIFIED;
        return r;
    }
    let mut r = Response::new(Full::new(Bytes::from(body)));
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, header::HeaderValue::from_static(ctype));
    h.insert(header::CACHE_CONTROL, header::HeaderValue::from_static(cache));
    if let Some(tag) = etag.and_then(|t| header::HeaderValue::from_str(&t).ok()) {
        h.insert(header::ETAG, tag);
    }
    r
}

/// Passes a `/pkarr` request to the address server: bodies over [`PKARR_MAX_BODY`] are refused,
/// `X-Forwarded-For` / `X-Real-IP` are replaced (not appended) with the client's address so the
/// server's per-client rate limit can't be dodged, and responses allow any origin (web apps).
async fn proxy_pkarr(upstream: &str, peer: SocketAddr, mut req: Request<Incoming>) -> Response<RespBody> {
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let too_big = match declared {
        Some(n) => n > PKARR_MAX_BODY,
        // No length: only bodiless methods are passed on.
        None => !matches!(
            *req.method(),
            hyper::Method::GET | hyper::Method::HEAD | hyper::Method::OPTIONS
        ),
    };
    if too_big {
        return with_cors(plain_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload too large\n",
        ));
    }
    let ip = header::HeaderValue::from_str(&peer.ip().to_canonical().to_string())
        .unwrap_or_else(|_| header::HeaderValue::from_static("unknown"));
    let headers = req.headers_mut();
    headers.remove(header::UPGRADE);
    headers.insert("x-forwarded-for", ip.clone());
    headers.insert("x-real-ip", ip);
    let addr = match tokio::net::lookup_host(upstream).await.map(|mut a| a.next()) {
        Ok(Some(a)) => a,
        Ok(None) | Err(_) => {
            tracing::warn!("front pkarr upstream {upstream}: cannot resolve");
            return with_cors(plain_response(StatusCode::BAD_GATEWAY, "bad gateway\n"));
        }
    };
    with_cors(proxy_request(addr, req).await)
}

fn with_cors(mut resp: Response<RespBody>) -> Response<RespBody> {
    resp.headers_mut()
        .entry(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .or_insert(header::HeaderValue::from_static("*"));
    resp
}

async fn proxy_request(upstream: SocketAddr, mut req: Request<Incoming>) -> Response<RespBody> {
    let is_upgrade = req.headers().contains_key(header::UPGRADE);
    let client_upgrade = if is_upgrade {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    let stream = match TcpStream::connect(upstream).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("front proxy connect {upstream}: {e}");
            return plain_response(StatusCode::BAD_GATEWAY, "bad gateway\n");
        }
    };

    let (mut sender, conn) = match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await {
        Ok(pair) => pair,
        Err(e) => {
            tracing::warn!("front proxy handshake {upstream}: {e}");
            return plain_response(StatusCode::BAD_GATEWAY, "bad gateway\n");
        }
    };

    tokio::spawn(async move {
        if let Err(e) = conn.with_upgrades().await {
            tracing::debug!("front proxy upstream conn: {e}");
        }
    });

    let mut upstream_resp = match sender.send_request(req).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("front proxy send {upstream}: {e}");
            return plain_response(StatusCode::BAD_GATEWAY, "bad gateway\n");
        }
    };

    if upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS
        && let Some(client_upgrade) = client_upgrade
    {
        let server_upgrade = hyper::upgrade::on(&mut upstream_resp);
        tokio::spawn(async move {
            match tokio::try_join!(client_upgrade, server_upgrade) {
                Ok((client_upgraded, server_upgraded)) => {
                    tunnel(
                        TokioIo::new(client_upgraded),
                        TokioIo::new(server_upgraded),
                        TUNNEL_HALF_CLOSE_GRACE,
                    )
                    .await;
                }
                Err(e) => {
                    tracing::debug!("front upgrade failed: {e}");
                }
            }
        });
    }

    upstream_resp.map(|body| body.boxed())
}

/// Copies both ways between the client and the inner relay. `copy_bidirectional` waits until
/// *both* sides have closed, so a client that vanished without a FIN kept its tunnel (and its
/// socket) for ever after the relay had already dropped the session (veasna-relay#43). Here,
/// once one direction ends, the other gets `grace` to finish and is then dropped.
pub async fn tunnel<A, B>(client: A, server: B, grace: Duration)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut server_r, mut server_w) = tokio::io::split(server);
    let up = async {
        let r = tokio::io::copy(&mut client_r, &mut server_w).await;
        let _ = server_w.shutdown().await;
        r
    };
    let down = async {
        let r = tokio::io::copy(&mut server_r, &mut client_w).await;
        let _ = client_w.shutdown().await;
        r
    };
    tokio::pin!(up, down);
    let rest = tokio::select! {
        r = &mut up => {
            if let Err(e) = r {
                tracing::debug!("front tunnel client side ended: {e}");
            }
            tokio::time::timeout(grace, &mut down).await
        }
        r = &mut down => {
            if let Err(e) = r {
                tracing::debug!("front tunnel relay side ended: {e}");
            }
            tokio::time::timeout(grace, &mut up).await
        }
    };
    if rest.is_err() {
        tracing::debug!("front tunnel: other side still open {grace:?} after close, dropped");
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::tunnel;

    /// Data flows both ways, and when both sides close the tunnel ends at once.
    #[tokio::test]
    async fn tunnel_copies_both_ways_and_ends_when_both_close() {
        let (client, mut client_peer) = duplex(1024);
        let (server, mut server_peer) = duplex(1024);
        let t = tokio::spawn(tunnel(client, server, Duration::from_secs(30)));

        client_peer.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        server_peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server_peer.write_all(b"pong").await.unwrap();
        client_peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");

        client_peer.shutdown().await.unwrap();
        server_peer.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), t)
            .await
            .expect("tunnel ended")
            .unwrap();
    }

    /// veasna-relay#43: the relay closed the session but the client never closes its side
    /// (gone without a FIN). The tunnel is dropped after the grace instead of living for ever.
    #[tokio::test(start_paused = true)]
    async fn tunnel_drops_a_client_that_never_closes_after_the_relay_did() {
        let (client, mut client_peer) = duplex(1024);
        let (server, server_peer) = duplex(1024);
        let grace = Duration::from_secs(30);
        let t = tokio::spawn(tunnel(client, server, grace));

        drop(server_peer); // the inner relay ends the session
        // The client sees end-of-stream at once...
        let mut buf = [0u8; 1];
        assert_eq!(client_peer.read(&mut buf).await.unwrap(), 0);
        // ...and the tunnel gives up on the silent client after the grace.
        tokio::time::timeout(grace + Duration::from_secs(1), t)
            .await
            .expect("tunnel dropped after the grace")
            .unwrap();
        drop(client_peer);
    }
}
