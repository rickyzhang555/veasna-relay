//! Ephemeral cross-network shake matching over a real relay connection (PROTOCOL §9.9).

use std::{sync::Arc, time::Duration};

use ed25519_dalek::{Signer, SigningKey};
use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, endpoint::presets,
};
use serde_json::json;
use veasna_relay::{
    AccessMode, Config,
    endpoint::{ALPN, Frame, KeepAlive},
    shake::ownership_message,
};

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn unhex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex32");
    }
    out
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

async fn client(relay: &RelayUrl, sk: SecretKey) -> Endpoint {
    let map = RelayMap::empty();
    map.insert(
        relay.clone(),
        Arc::new(iroh_relay::RelayConfig::new(relay.clone(), None)),
    );
    Endpoint::builder(presets::Minimal)
        .secret_key(sk)
        .relay_mode(RelayMode::Custom(map))
        .clear_ip_transports()
        .bind()
        .await
        .unwrap()
}

fn config(dir: &std::path::Path, shake: bool) -> Config {
    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.access.mode = AccessMode::Open;
    cfg.limits.client_rx_bytes_per_second = 10_000_000;
    cfg.endpoint.enabled = true;
    cfg.endpoint.secret_key_file = dir.join("endpoint.key");
    cfg.endpoint.shake.enabled = shake;
    cfg
}

async fn session(relay: &veasna_relay::RunningRelay, url: &RelayUrl, sk: SecretKey) -> (Endpoint, KeepAlive) {
    let own = relay.endpoint().unwrap();
    tokio::time::timeout(Duration::from_secs(10), own.endpoint.online())
        .await
        .expect("online");
    let c = client(url, sk).await;
    let target = EndpointAddr {
        id: own.endpoint.id(),
        addrs: [TransportAddr::Relay(url.clone())].into(),
    };
    let conn = tokio::time::timeout(Duration::from_secs(15), c.connect(target, ALPN))
        .await
        .unwrap()
        .unwrap();
    let s = KeepAlive::open_v(conn, 2).await.unwrap();
    (c, s)
}

fn signed_shake_frame(
    sk: &SecretKey,
    challenge_hex: &str,
    session_pub: [u8; 32],
    name: &str,
    area: &str,
    at_ms: i64,
) -> serde_json::Value {
    let ch = unhex32(challenge_hex);
    let msg = ownership_message(&ch, &session_pub, at_ms, area).expect("msg");
    let signer = SigningKey::from_bytes(&sk.to_bytes());
    let sig = signer.sign(&msg).to_bytes();
    json!({
        "t": "shake",
        "v": 1,
        "at_ms": at_ms,
        "session_pub": hex(&session_pub),
        "name": name,
        "emoji": "👋",
        "area": area,
        "sig": hex(&sig),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn two_clients_match_when_first_waits() {
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path(), true)).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();

    let sk_a = SecretKey::generate();
    let sk_b = SecretKey::generate();
    let (_ea, mut alice) = session(&relay, &url, sk_a.clone()).await;
    let (_eb, mut bob) = session(&relay, &url, sk_b.clone()).await;

    let ch_a = match &alice.welcome {
        Frame::Welcome {
            v,
            features,
            challenge,
            ..
        } => {
            assert_eq!(*v, 2);
            assert!(features.contains(&"shake".to_string()));
            assert!(!features.contains(&"mailbox".to_string()));
            challenge.clone().expect("challenge")
        }
        other => panic!("unexpected welcome: {other:?}"),
    };
    let ch_b = match &bob.welcome {
        Frame::Welcome { challenge, .. } => challenge.clone().expect("challenge"),
        other => panic!("unexpected welcome: {other:?}"),
    };

    let t = now_ms();
    let req_a = signed_shake_frame(&sk_a, &ch_a, [0xaa; 32], "Alice", "w281z", t);
    let r_a = alice.request(&req_a).await.unwrap();
    assert_eq!(r_a["t"], "shake_matches");
    assert_eq!(r_a["peers"], json!([]));

    let waiter = tokio::spawn(async move {
        let r = alice
            .request(&json!({"t": "shake_wait", "wait_ms": 5_000}))
            .await
            .unwrap();
        (alice, r)
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let req_b = signed_shake_frame(&sk_b, &ch_b, [0xbb; 32], "Bob", "w281z", now_ms());
    let r_b = bob.request(&req_b).await.unwrap();
    assert_eq!(r_b["t"], "shake_matches");
    assert_eq!(r_b["peers"].as_array().unwrap().len(), 1);
    assert_eq!(r_b["peers"][0]["name"], "Alice");

    let (mut alice, woke) = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(woke["t"], "shake_matches");
    assert_eq!(woke["peers"].as_array().unwrap().len(), 1);
    assert_eq!(woke["peers"][0]["name"], "Bob");

    // Repeated wait on the same shake is refused.
    let again = alice
        .request(&json!({"t": "shake_wait", "wait_ms": 100}))
        .await
        .unwrap();
    assert_eq!(again["t"], "error");
    assert_eq!(again["code"], "already_waited");

    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_with_shake_off_omits_feature_and_answers_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path(), false)).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();

    let (_ea, mut s) = session(&relay, &url, SecretKey::generate()).await;
    match &s.welcome {
        Frame::Welcome {
            v,
            features,
            challenge,
            ..
        } => {
            assert_eq!(*v, 1);
            assert!(!features.contains(&"shake".to_string()));
            assert!(challenge.is_none());
        }
        other => panic!("unexpected welcome: {other:?}"),
    }

    let r = s.request(&json!({"t": "shake"})).await.unwrap();
    assert_eq!(r["t"], "error");
    assert_eq!(r["code"], "unknown");

    let r2 = s
        .request(&json!({"t": "shake_wait", "wait_ms": 100}))
        .await
        .unwrap();
    assert_eq!(r2["t"], "error");
    assert_eq!(r2["code"], "unknown");

    relay.shutdown().await;
}
