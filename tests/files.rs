//! End-to-end tests for `[files]` discovery serving and the front HTTP/HTTPS router.

use std::{sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, endpoint::presets,
};
use veasna_relay::{
    AccessMode, Config,
    config::{CertMode, FilesSection, TlsSection},
};

const ALPN: &[u8] = b"veasna-relay-files-test/1";

fn write_test_cert(
    dir: &std::path::Path,
    sans: Vec<String>,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    rustls_pki_types::CertificateDer<'static>,
) {
    let cert = rcgen::generate_simple_self_signed(sans).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    (cert_path, key_path, cert.cert.der().clone())
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_files_headers_etag_reload_and_missing() {
    let dir = tempfile::tempdir().unwrap();
    let relays_path = dir.path().join("relays.json");
    let announcements_path = dir.path().join("announcements.json");
    let caps_path = dir.path().join("caps.json");

    let relays_body = r#"{"v":1,"relays":[{"url":"https://n0.example.com/relay"}]}"#;
    let caps_body = r#"{"v":1,"features":["mailbox","dns","announcements"]}"#;
    std::fs::write(&relays_path, relays_body).unwrap();
    std::fs::write(&caps_path, caps_body).unwrap();
    // announcements.json intentionally absent at start.

    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.access.mode = AccessMode::Open;
    cfg.files = FilesSection {
        enabled: true,
        relays_json: Some(relays_path.clone()),
        announcements_json: Some(announcements_path.clone()),
        caps_json: Some(caps_path),
        pkarr_upstream: None,
        reload_interval_secs: 1,
        max_file_bytes: 262_144,
    };

    let relay = veasna_relay::start(&cfg).await.unwrap();
    let addr = relay.http_addr().unwrap();
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. /relays.json returns exact bytes + required headers.
    let resp = client.get(format!("{base}/relays.json")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "application/json");
    assert_eq!(resp.headers()["access-control-allow-origin"], "*");
    assert_eq!(resp.headers()["cache-control"], "max-age=300");
    let etag = resp.headers()["etag"].to_str().unwrap().to_string();
    assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");
    assert_eq!(resp.text().await.unwrap(), relays_body);

    // 2. If-None-Match matching ETag returns 304 Not Modified with empty body.
    let resp304 = client
        .get(format!("{base}/relays.json"))
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(resp304.status(), 304);
    assert_eq!(resp304.headers()["etag"], etag.as_str());
    assert_eq!(resp304.headers()["access-control-allow-origin"], "*");
    assert!(resp304.bytes().await.unwrap().is_empty());

    // 3. HEAD returns 200 with headers and empty body; POST returns 405.
    let head = client
        .head(format!("{base}/imcloud/v1/caps"))
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), 200);
    assert_eq!(head.headers()["content-type"], "application/json");
    assert!(head.bytes().await.unwrap().is_empty());

    let post = client.post(format!("{base}/relays.json")).send().await.unwrap();
    assert_eq!(post.status(), 405);

    // 4. /imcloud/v1/caps returns exact bytes.
    let caps = client
        .get(format!("{base}/imcloud/v1/caps"))
        .send()
        .await
        .unwrap();
    assert_eq!(caps.status(), 200);
    assert_eq!(caps.text().await.unwrap(), caps_body);

    // 5. Missing file (/announcements.json) returns 404.
    let missing = client
        .get(format!("{base}/announcements.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);

    // 6. Writing a valid announcements.json makes it appear on reload.
    let ann_body = r#"{"v":1,"items":[{"id":"a1"}]}"#;
    std::fs::write(&announcements_path, ann_body).unwrap();
    let mut found = false;
    for _ in 0..40 {
        let r = client
            .get(format!("{base}/announcements.json"))
            .send()
            .await
            .unwrap();
        if r.status() == 200 {
            assert_eq!(r.text().await.unwrap(), ann_body);
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(found, "announcements.json was not picked up after creation");

    // 7. Breaking relays.json keeps the last good copy.
    std::fs::write(&relays_path, "{broken json").unwrap();
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let still_ok = client.get(format!("{base}/relays.json")).send().await.unwrap();
    assert_eq!(still_ok.status(), 200);
    assert_eq!(still_ok.text().await.unwrap(), relays_body);

    // 8. /ping works through the front router, and /relay/relay is 404.
    let ping = client.get(format!("{base}/ping")).send().await.unwrap();
    assert_eq!(ping.status(), 200);

    let double_relay = client.get(format!("{base}/relay/relay")).send().await.unwrap();
    assert_eq!(double_relay.status(), 404);

    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn iroh_endpoints_connect_through_https_front_router() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, cert_der) =
        write_test_cert(dir.path(), vec!["127.0.0.1".into(), "localhost".into()]);
    let relays_path = dir.path().join("relays.json");
    std::fs::write(&relays_path, r#"{"v":1,"relays":[]}"#).unwrap();

    let s_key = SecretKey::generate();
    let c_key = SecretKey::generate();

    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.access.mode = AccessMode::Allowlist;
    cfg.access.endpoints = vec![s_key.public().to_string(), c_key.public().to_string()];
    cfg.tls = Some(TlsSection {
        cert_mode: CertMode::Manual,
        https_bind: Some(([127, 0, 0, 1], 0).into()),
        hostnames: vec!["127.0.0.1".into()],
        contact: None,
        acme_production: false,
        acme_directory: None,
        cert_dir: dir.path().to_path_buf(),
        cert_path: Some(cert_path),
        key_path: Some(key_path),
        quic_addr_discovery: true,
        quic_bind: Some(([127, 0, 0, 1], 0).into()),
    });
    cfg.files = FilesSection {
        enabled: true,
        relays_json: Some(relays_path),
        announcements_json: None,
        caps_json: None,
        pkarr_upstream: None,
        reload_interval_secs: 0,
        max_file_bytes: 262_144,
    };

    let relay = veasna_relay::start(&cfg).await.unwrap();
    let https_addr = relay.https_addr().expect("HTTPS front router listening");
    let quic_addr = relay.quic_addr().expect("QUIC listening alongside front router");

    // Verify HTTPS /relays.json works using reqwest with our test CA cert.
    let http_client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_der(cert_der.as_ref()).unwrap())
        .build()
        .unwrap();
    let r = http_client
        .get(format!("https://{https_addr}/relays.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), r#"{"v":1,"relays":[]}"#);

    // Connect two real iroh 1.5 endpoints through https://127.0.0.1:<port>/relay (via RelayUrl).
    let url: RelayUrl = format!("https://{https_addr}").parse().unwrap();
    let make_ep = |key: SecretKey, accept: bool| {
        let url = url.clone();
        let cert_der = cert_der.clone();
        async move {
            let map = RelayMap::empty();
            map.insert(
                url.clone(),
                Arc::new(iroh_relay::RelayConfig::new(
                    url,
                    Some(iroh_relay::RelayQuicConfig::new(quic_addr.port())),
                )),
            );
            let mut b = Endpoint::builder(presets::Minimal)
                .secret_key(key)
                .relay_mode(RelayMode::Custom(map))
                .ca_tls_config(iroh_relay::tls::CaTlsConfig::custom_roots([cert_der]))
                .clear_ip_transports();
            if accept {
                b = b.alpns(vec![ALPN.to_vec()]);
            }
            b.bind().await.unwrap()
        }
    };

    let server = make_ep(s_key, true).await;
    tokio::time::timeout(Duration::from_secs(10), server.online())
        .await
        .expect("server reached HTTPS front-router relay");

    let srv_clone = server.clone();
    tokio::spawn(async move {
        while let Some(inc) = srv_clone.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let data = recv.read_to_end(64).await.unwrap_or_default();
                    let _ = send.write_all(&[b"ok:".as_slice(), &data].concat()).await;
                    let _ = send.finish();
                }
                conn.closed().await;
            });
        }
    });

    let client = make_ep(c_key, false).await;
    let target = EndpointAddr {
        id: server.id(),
        addrs: [TransportAddr::Relay(url.clone())].into(),
    };
    let conn = tokio::time::timeout(Duration::from_secs(15), client.connect(target, ALPN))
        .await
        .unwrap()
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    send.finish().unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(64))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"ok:hello");
    conn.close(0u32.into(), b"done");

    client.close().await;
    server.close().await;
    relay.shutdown().await;
}

/// A one-request-per-connection HTTP stand-in for iroh-dns-server: records each request's head and
/// body and answers 200 with `ok`.
async fn fake_pkarr_server() -> (std::net::SocketAddr, tokio::sync::mpsc::UnboundedReceiver<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            break;
                        }
                    }
                }
                tx.send(String::from_utf8_lossy(&buf).to_string()).ok();
                s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                    .await
                    .ok();
            });
        }
    });
    (addr, rx)
}

#[tokio::test(flavor = "multi_thread")]
async fn pkarr_is_proxied_with_client_ip_cors_and_a_body_cap() {
    let (upstream, mut seen) = fake_pkarr_server().await;

    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.access.mode = AccessMode::Open;
    cfg.files = FilesSection {
        enabled: true,
        pkarr_upstream: Some(upstream.to_string()),
        ..FilesSection::default()
    };
    let relay = veasna_relay::start(&cfg).await.unwrap();
    let base = format!("http://{}", relay.http_addr().unwrap());
    let client = reqwest::Client::new();

    // A PUT reaches the address server with its body; a spoofed X-Forwarded-For is replaced.
    let put = client
        .put(format!("{base}/pkarr/abc"))
        .header("x-forwarded-for", "6.6.6.6")
        .body(vec![7u8; 200])
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 200);
    assert_eq!(put.headers()["access-control-allow-origin"], "*");
    assert_eq!(put.text().await.unwrap(), "ok");
    let req = seen.recv().await.unwrap().to_ascii_lowercase();
    assert!(req.starts_with("put /pkarr/abc http/1.1"), "{req}");
    assert!(req.contains("x-forwarded-for: 127.0.0.1"), "{req}");
    assert!(req.contains("x-real-ip: 127.0.0.1"), "{req}");
    assert!(!req.contains("6.6.6.6"), "{req}");

    // GET passes through too.
    let get = client.get(format!("{base}/pkarr/abc")).send().await.unwrap();
    assert_eq!(get.status(), 200);
    assert!(seen.recv().await.unwrap().starts_with("GET /pkarr/abc"));

    // Bodies over 4 KiB never reach it.
    let big = client
        .put(format!("{base}/pkarr/abc"))
        .body(vec![0u8; 5000])
        .send()
        .await
        .unwrap();
    assert_eq!(big.status(), 413);
    assert_eq!(big.headers()["access-control-allow-origin"], "*");

    // Other paths still go to the relay, not the address server.
    let ping = client.get(format!("{base}/ping")).send().await.unwrap();
    assert_eq!(ping.status(), 200);
    let _ = tokio::time::timeout(Duration::from_millis(200), seen.recv())
        .await
        .expect_err("only /pkarr goes to the address server");

    relay.shutdown().await;
}

/// veasna-relay#43: a client that opens a TCP connection to the HTTPS listener and never sends
/// a ClientHello is disconnected after the handshake timeout instead of holding the socket.
#[tokio::test(flavor = "multi_thread")]
async fn https_listener_drops_a_silent_client_after_the_handshake_timeout() {
    use tokio::io::AsyncReadExt;

    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path, _) = write_test_cert(dir.path(), vec!["127.0.0.1".into()]);
    let relays_path = dir.path().join("relays.json");
    std::fs::write(&relays_path, r#"{"v":1,"relays":[]}"#).unwrap();

    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.access.mode = AccessMode::Open;
    cfg.tls = Some(TlsSection {
        cert_mode: CertMode::Manual,
        https_bind: Some(([127, 0, 0, 1], 0).into()),
        hostnames: vec!["127.0.0.1".into()],
        contact: None,
        acme_production: false,
        acme_directory: None,
        cert_dir: dir.path().to_path_buf(),
        cert_path: Some(cert_path),
        key_path: Some(key_path),
        quic_addr_discovery: false,
        quic_bind: Some(([127, 0, 0, 1], 0).into()),
    });
    cfg.files = FilesSection {
        enabled: true,
        relays_json: Some(relays_path),
        announcements_json: None,
        caps_json: None,
        pkarr_upstream: None,
        reload_interval_secs: 0,
        max_file_bytes: 262_144,
    };

    let relay = veasna_relay::start(&cfg).await.unwrap();
    let https_addr = relay.https_addr().expect("HTTPS front router listening");

    let mut silent = tokio::net::TcpStream::connect(https_addr).await.unwrap();
    let started = std::time::Instant::now();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(
        veasna_relay::front::TLS_HANDSHAKE_TIMEOUT + Duration::from_secs(5),
        silent.read(&mut buf),
    )
    .await
    .expect("the relay closed the silent connection")
    .unwrap_or(0);
    assert_eq!(n, 0, "nothing is sent to a client that never said hello");
    assert!(started.elapsed() >= veasna_relay::front::TLS_HANDSHAKE_TIMEOUT - Duration::from_secs(1));
}
