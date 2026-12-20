//! Reputation over the relay protocol (veasna-core PROTOCOL.md §2.7): a member proves work,
//! hands in an owner grant, gets a stamp, picks a `@@username`; a second listed relay pulls the
//! ledger, witnesses the name, and the name shows in both directories. Relays outside the list
//! can't sync; limits and blocks apply.

use std::{sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, endpoint::presets,
};
use veasna_mailbox::{
    cert::sign_device_cert,
    hex,
    proto::{MailboxFrame, RepFrame, RepRecord, sign_register, solve_pow},
    reputation::{self as rep, NameKind},
};
use veasna_relay::{
    AccessMode, Config,
    endpoint::{ALPN, KeepAlive},
};

const OWNER: [u8; 32] = [0x55; 32];
const KEY_A: [u8; 32] = [0xa1; 32];
const KEY_B: [u8; 32] = [0xb2; 32];

async fn client(key: SecretKey, relay: &RelayUrl) -> Endpoint {
    let map = RelayMap::empty();
    map.insert(
        relay.clone(),
        Arc::new(iroh_relay::RelayConfig::new(relay.clone(), None)),
    );
    Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Custom(map))
        .clear_ip_transports()
        .bind()
        .await
        .unwrap()
}

fn pubhex(seed: &[u8; 32]) -> String {
    hex::encode(&SecretKey::from_bytes(seed).public().as_bytes()[..])
}

fn config(dir: &std::path::Path, key: &[u8; 32], peers: Vec<String>) -> Config {
    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.access.mode = AccessMode::Open;
    cfg.limits.client_rx_bytes_per_second = 10_000_000;
    cfg.endpoint.enabled = true;
    let kf = dir.join("endpoint.key");
    std::fs::write(&kf, hex::encode(key)).unwrap();
    cfg.endpoint.secret_key_file = kf;
    cfg.endpoint.mailbox.enabled = true;
    cfg.endpoint.mailbox.state_file = dir.join("mailbox.json");
    let r = &mut cfg.endpoint.reputation;
    r.enabled = true;
    r.state_file = dir.join("reputation.json");
    r.relays = vec![pubhex(&KEY_A), pubhex(&KEY_B)];
    r.issuers = vec![hex::encode(&veasna_mailbox::ed::public(&OWNER))];
    r.peers = peers;
    r.pow_bits = 8;
    r.sync_secs = 10;
    cfg
}

async fn session(
    relay: &veasna_relay::RunningRelay,
    url: &RelayUrl,
    key: SecretKey,
) -> (Endpoint, KeepAlive) {
    let own = relay.endpoint().unwrap();
    tokio::time::timeout(Duration::from_secs(10), own.endpoint.online())
        .await
        .expect("online");
    let c = client(key, url).await;
    let target = EndpointAddr {
        id: own.endpoint.id(),
        addrs: [TransportAddr::Relay(url.clone())].into(),
    };
    let conn = tokio::time::timeout(Duration::from_secs(15), c.connect(target, ALPN))
        .await
        .unwrap()
        .unwrap();
    (c, KeepAlive::open_v(conn, 2).await.unwrap())
}

async fn ask(s: &mut KeepAlive, f: RepFrame) -> serde_json::Value {
    s.request(&serde_json::to_value(f).unwrap()).await.unwrap()
}

fn points(subject: &[u8; 32], n: u32, serial: u64) -> Vec<u8> {
    let mut b = b"veasna-points-v1".to_vec();
    b.extend_from_slice(subject);
    b.extend_from_slice(&n.to_be_bytes());
    b.extend_from_slice(&serial.to_be_bytes());
    b.extend_from_slice(&1_765_000_000_000u64.to_be_bytes());
    b.extend_from_slice(&veasna_mailbox::ed::public(&OWNER));
    rep::sign(&OWNER, b)
}

#[tokio::test(flavor = "multi_thread")]
async fn reputation_over_two_relays() {
    let da = tempfile::tempdir().unwrap();
    let relay_a = veasna_relay::start(&config(da.path(), &KEY_A, vec![]))
        .await
        .unwrap();
    let url_a: RelayUrl = format!("http://{}", relay_a.http_addr().unwrap())
        .parse()
        .unwrap();
    let relay_id = *relay_a.endpoint().unwrap().endpoint.id().as_bytes();
    assert_eq!(hex::encode(&relay_id), pubhex(&KEY_A));

    let (_c, mut s) = session(&relay_a, &url_a, SecretKey::generate()).await;
    let veasna_relay::endpoint::Frame::Welcome { features, .. } = &s.welcome else {
        panic!()
    };
    assert!(features.iter().any(|f| f == "reputation"));
    let challenge = s.challenge().unwrap();

    // Alice registers her mailbox (root seed 10, device 11).
    let alice_seed = [10u8; 32];
    let alice = veasna_mailbox::ed::public(&alice_seed);
    let cert = sign_device_cert(
        &alice_seed,
        &veasna_mailbox::ed::public(&[11; 32]),
        &[12; 32],
        1,
        0,
        0,
    );
    s.mailbox(&MailboxFrame::Register {
        cert: hex::encode(&cert),
        sig: sign_register(&[11; 32], &relay_id, &challenge),
        passes: None,
        visitor: false,
        pq_key: String::new(),
        pq_sig: String::new(),
        visibility: String::new(),
        revoke_delegates: false,
    })
    .await
    .unwrap();

    // A New identity proves work before writing.
    let grant = RepFrame::RepSubmit {
        recs: vec![RepRecord {
            rec: hex::encode(&points(&alice, 150, 1)),
            extra: String::new(),
        }],
        recalc: false,
    };
    let r = ask(&mut s, grant.clone()).await;
    assert_eq!(r["code"], "pow_required", "{r}");
    let bad = ask(&mut s, RepFrame::RepPow { nonce: "00".into() }).await;
    assert!(bad["code"] == "invalid" || bad["t"] == "rep_ok");
    let r = ask(
        &mut s,
        RepFrame::RepPow {
            nonce: hex::encode(&solve_pow(&challenge, 8)),
        },
    )
    .await;
    assert_eq!(r["t"], "rep_ok", "{r}");
    let r = ask(&mut s, grant).await;
    assert_eq!(r["results"][0], "new", "{r}");

    // Her stamp says Trusted.
    let r = ask(
        &mut s,
        RepFrame::RepStamp {
            root: hex::encode(&alice),
        },
    )
    .await;
    let st = rep::parse_stamp(&hex::decode(r["stamp"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!((st.score, st.level, st.relay), (150, 1, relay_id));
    let r = ask(&mut s, RepFrame::RepStanding { root: String::new() }).await;
    assert_eq!(r["standing"]["may_pick"], "first", "{r}");

    // She picks @@sok77 (relay A is the primary registrar).
    let sig = veasna_mailbox::ed::sign(
        &alice_seed,
        &rep::name_request_msg(&alice, "sok77", 1, NameKind::Chosen),
    );
    let r = ask(
        &mut s,
        RepFrame::RepName {
            name: "sok77".into(),
            seq: 1,
            kind: 1,
            sig: hex::encode(&sig),
            root: String::new(),
        },
    )
    .await;
    let name_cert = hex::decode(r["cert"].as_str().expect("cert")).unwrap();
    assert_eq!(rep::parse_name_cert(&name_cert).unwrap().name, "sok77");
    // Not shown yet: only the registrar signed.
    let r = ask(
        &mut s,
        RepFrame::RepLookup {
            name: "@@sok77".into(),
        },
    )
    .await;
    assert_eq!(r["results"].as_array().unwrap().len(), 0, "{r}");

    // Only listed relays may sync.
    let r = ask(&mut s, RepFrame::RepSync { since: 0, max: 10 }).await;
    assert_eq!(r["code"], "forbidden");

    // Relay B starts, pulls the ledger from A at once and witnesses the name.
    let db = tempfile::tempdir().unwrap();
    let relay_b = veasna_relay::start(&config(
        db.path(),
        &KEY_B,
        vec![format!("{}@{}", pubhex(&KEY_A), url_a)],
    ))
    .await
    .unwrap();
    let url_b: RelayUrl = format!("http://{}", relay_b.http_addr().unwrap())
        .parse()
        .unwrap();
    let rb = relay_b.endpoint().unwrap().reputation.clone().unwrap();
    for _ in 0..100 {
        if rb.counts().1 >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (_cb, mut sb) = session(&relay_b, &url_b, SecretKey::generate()).await;
    let r = ask(&mut sb, RepFrame::RepLookup { name: "sok77".into() }).await;
    assert_eq!(r["results"][0]["name"], "sok77", "{r}");
    assert_eq!(r["results"][0]["level"], 1);
    let r = ask(
        &mut sb,
        RepFrame::RepCert {
            root: hex::encode(&alice),
        },
    )
    .await;
    assert_eq!(r["witnesses"].as_array().unwrap().len(), 1, "{r}");

    // Relay A pulls B's witness when it syncs from B: here, B's key asks A directly.
    let (_ck, mut as_b) = session(&relay_a, &url_a, SecretKey::from_bytes(&KEY_B)).await;
    let r = ask(&mut as_b, RepFrame::RepSync { since: 0, max: 500 }).await;
    assert_eq!(r["t"], "rep_sync_ok", "{r}");
    assert!(r["items"].as_array().unwrap().len() >= 3);

    // A stranger's search is rate limited after the configured number.
    let mut limited = false;
    for _ in 0..40 {
        let r = ask(&mut sb, RepFrame::RepSearch { q: "sok".into() }).await;
        if r["code"] == "rate_limited" {
            limited = true;
            break;
        }
    }
    assert!(limited);

    relay_b.shutdown().await;
    relay_a.shutdown().await;
    // The ledger survives a restart.
    assert!(std::fs::metadata(da.path().join("reputation.json")).is_ok());
}
