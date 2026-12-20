//! Relay admin over the ImCloud relay protocol: a device redeems a one-time invite and becomes
//! an admin; it sees stats and each account's mail usage (never mail content), runs maintenance
//! actions that land in the audit log, and loses access when revoked. Everyone else gets
//! `forbidden`, and a relay with admin off answers `unknown`.

use std::{sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, endpoint::presets,
};
use serde_json::{Value, json};
use veasna_mailbox::{
    admin::parse_invite_link,
    cert::sign_device_cert,
    hex, mailbox_tag,
    proto::{MailboxFrame, sign_register},
};
use veasna_relay::{
    AccessMode, Config,
    admin::AdminStore,
    endpoint::{ALPN, KeepAlive},
};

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

fn config(dir: &std::path::Path) -> Config {
    let mut cfg = Config::default();
    cfg.relay.http_bind = ([127, 0, 0, 1], 0).into();
    cfg.status.enabled = false;
    cfg.access.mode = AccessMode::Open;
    cfg.limits.client_rx_bytes_per_second = 10_000_000;
    cfg.endpoint.enabled = true;
    cfg.endpoint.public_url = Some("https://relay.test/relay".into());
    cfg.endpoint.secret_key_file = dir.join("endpoint.key");
    cfg.endpoint.mailbox.enabled = true;
    cfg.endpoint.mailbox.state_file = dir.join("mailbox.json");
    cfg.endpoint.admin.dir = dir.join("admin");
    cfg
}

async fn session(
    relay: &veasna_relay::RunningRelay,
    url: &RelayUrl,
    key: SecretKey,
    v: u32,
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
    let s = KeepAlive::open_v(conn, v).await.unwrap();
    (c, s)
}

async fn ask(s: &mut KeepAlive, v: Value) -> Value {
    s.request(&v).await.unwrap()
}

fn envelope(id: u8, tag: &str) -> Value {
    json!({"v": 1, "id": hex::encode(&[id; 32]), "mailbox_tag": tag, "ciphertext": "secret-bytes"})
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_link_stats_usage_actions_revoke() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let relay = veasna_relay::start(&cfg).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let relay_id = *relay.endpoint().unwrap().endpoint.id().as_bytes();

    // Bob registers his mailbox; a stranger leaves two contact requests in it.
    let bob_root_seed = [10u8; 32];
    let bob_root = veasna_mailbox::ed::public(&bob_root_seed);
    let cert = sign_device_cert(
        &bob_root_seed,
        &veasna_mailbox::ed::public(&[11; 32]),
        &[12; 32],
        1,
        0,
        0,
    );
    let tag = hex::encode(&mailbox_tag(&bob_root));
    let register = |challenge: [u8; 32]| MailboxFrame::Register {
        cert: hex::encode(&cert),
        sig: sign_register(&[11; 32], &relay_id, &challenge),
        passes: None,
        visitor: false,
        pq_key: String::new(),
        pq_sig: String::new(),
        visibility: String::new(),
        revoke_delegates: false,
    };
    let (_cb, mut bob) = session(&relay, &url, SecretKey::generate(), 2).await;
    let ch = bob.challenge().unwrap();
    bob.mailbox(&register(ch)).await.unwrap();
    let stranger_key = SecretKey::generate();
    let stranger_id = hex::encode(stranger_key.public().as_bytes());
    let (_cs, mut stranger) = session(&relay, &url, stranger_key, 2).await;
    let r = stranger
        .mailbox(&MailboxFrame::Put {
            envelopes: vec![envelope(1, &tag), envelope(2, &tag)],
            passes: vec![],
            intros: vec![],
        })
        .await
        .unwrap();
    let MailboxFrame::PutResult { items } = r else {
        panic!()
    };
    assert!(items.iter().all(|i| i.ok), "{items:?}");

    // Not an admin yet: every admin frame, known or not, is forbidden.
    let admin_key = SecretKey::generate();
    let admin_id = hex::encode(admin_key.public().as_bytes());
    let (_ca, mut admin) = session(&relay, &url, admin_key, 2).await;
    for f in [
        json!({"t":"admin_stats"}),
        json!({"t":"admin_nonsense"}),
        json!({"t":"admin_usage"}),
    ] {
        assert_eq!(ask(&mut admin, f).await["code"], "forbidden");
    }
    assert_eq!(
        ask(&mut admin, json!({"t":"admin_redeem","code":"00".repeat(32)})).await["code"],
        "forbidden"
    );

    // The host makes an invite (as `veasna-relay admin invite` does); the app redeems it.
    let store = AdminStore::new(&cfg.endpoint.admin.dir, 15);
    let (code, _) = store.create_invite("Owner's phone").unwrap();
    let linked = ask(
        &mut admin,
        json!({"t":"admin_redeem","code":code,"label":"Pixel"}),
    )
    .await;
    assert_eq!(linked["t"], "admin_linked", "{linked}");
    assert_eq!(linked["admin"]["id"], admin_id);
    assert_eq!(linked["admin"]["label"], "Owner's phone");
    assert_eq!(linked["endpoint_id"], hex::encode(&relay_id));
    assert_eq!(linked["public_url"], "https://relay.test/relay");
    // An invite works once, for anyone.
    let (_c2, mut other) = session(&relay, &url, SecretKey::generate(), 1).await;
    assert_eq!(
        ask(&mut other, json!({"t":"admin_redeem","code":code})).await["code"],
        "forbidden"
    );

    // Stats.
    let stats = ask(&mut admin, json!({"t":"admin_stats","history":"day"})).await;
    assert_eq!(stats["t"], "admin_stats_ok", "{stats}");
    let s = &stats["stats"];
    assert_eq!(s["mailbox"]["mail"], 2);
    assert_eq!(s["mailbox"]["mailboxes"], 1);
    assert_eq!(s["mailbox"]["put"], 2);
    assert!(s["uptime_secs"].is_u64() && s["version"].is_string());
    assert!(s["sessions"].as_u64().unwrap() >= 3);
    assert!(s["features"].as_array().unwrap().iter().any(|f| f == "mailbox"));
    assert!(
        !s["features"].as_array().unwrap().iter().any(|f| f == "admin"),
        "not advertised"
    );

    // Usage: who keeps how much, never the mail.
    let usage = ask(&mut admin, json!({"t":"admin_usage","sort":"bytes"})).await;
    assert_eq!(usage["t"], "admin_usage_ok", "{usage}");
    assert_eq!(usage["total"], 1);
    let row = &usage["items"][0];
    assert_eq!(row["mailbox"], tag);
    assert_eq!(row["root"], hex::encode(&bob_root));
    assert_eq!(row["mail"], 2);
    assert!(row["bytes"].as_u64().unwrap() > 0);
    let text = usage.to_string();
    assert!(!text.contains("secret-bytes") && !text.contains(&hex::encode(&[1u8; 32])));

    // Actions.
    let act = |action: &str, target: &str| json!({"t":"admin_action","action":action,"target":target});
    let r = ask(&mut admin, act("clear_mailbox", &tag)).await;
    assert_eq!(
        (r["t"].as_str(), r["changed"].as_u64()),
        (Some("admin_action_ok"), Some(2)),
        "{r}"
    );
    let usage = ask(&mut admin, json!({"t":"admin_usage"})).await;
    assert_eq!(usage["items"][0]["mail"], 0);

    assert_eq!(
        ask(&mut admin, act("block_endpoint", &admin_id)).await["code"],
        "invalid",
        "an admin"
    );
    let r = ask(&mut admin, act("block_endpoint", &stranger_id)).await;
    assert_eq!(r["changed"], 1, "{r}");
    let stranger_ep = veasna_relay::access::parse_endpoint_id(&stranger_id).unwrap();
    assert!(relay.access.is_blocked(&stranger_ep));
    assert!(!relay.access.is_listed_ok(&stranger_ep));

    let r = ask(&mut admin, act("block_root", &hex::encode(&bob_root))).await;
    assert_eq!(r["changed"], 1, "{r}");
    let refused = bob.mailbox(&register(ch)).await.unwrap_err().to_string();
    assert!(refused.contains("may not use"), "{refused}");
    let admins = ask(&mut admin, json!({"t":"admin_admins"})).await;
    assert_eq!(admins["admins"][0]["you"], true);
    assert_eq!(admins["blocks"]["endpoints"][0]["id"], stranger_id);
    assert_eq!(admins["blocks"]["roots"][0]["id"], hex::encode(&bob_root));
    ask(&mut admin, act("unblock_root", &hex::encode(&bob_root))).await;
    bob.mailbox(&register(ch)).await.unwrap();
    ask(&mut admin, act("unblock_endpoint", &stranger_id)).await;
    assert!(!relay.access.is_blocked(&stranger_ep));

    assert_eq!(ask(&mut admin, act("reload", "")).await["t"], "admin_action_ok");
    assert_eq!(ask(&mut admin, act("prune", "")).await["t"], "admin_action_ok");
    let inv = ask(
        &mut admin,
        json!({"t":"admin_action","action":"invite","label":"Laptop"}),
    )
    .await;
    let (relay_url, id, _code) = parse_invite_link(inv["invite"].as_str().unwrap()).unwrap();
    assert_eq!(
        (relay_url.as_str(), id),
        ("https://relay.test/relay", hex::encode(&relay_id))
    );
    // An admin holds at most 3 unused invites; more are refused and not audited (anti-flood).
    for _ in 0..2 {
        let more = ask(&mut admin, json!({"t":"admin_action","action":"invite"})).await;
        assert_eq!(more["t"], "admin_action_ok");
    }
    let refused = ask(&mut admin, json!({"t":"admin_action","action":"invite"})).await;
    assert_eq!(refused["code"], "rate_limited");
    assert_eq!(
        ask(&mut admin, act("clear_mailbox", "zz")).await["code"],
        "invalid"
    );
    let audit = ask(&mut admin, json!({"t":"admin_audit","limit":50})).await;
    let invites = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "invite")
        .count();
    assert_eq!(invites, 3, "refused invites are not in the audit log");

    // Every action is in the audit log, newest first.
    let audit = ask(&mut admin, json!({"t":"admin_audit","limit":50})).await;
    let actions: Vec<&str> = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions.first(), Some(&"invite"));
    for a in [
        "redeem",
        "clear_mailbox",
        "block_endpoint",
        "block_root",
        "reload",
        "prune",
    ] {
        assert!(actions.contains(&a), "{a} in {actions:?}");
    }
    assert!(!audit.to_string().contains("secret-bytes"));

    // Revoked (here by the app itself): forbidden from then on.
    let r = ask(&mut admin, act("revoke", &admin_id)).await;
    assert_eq!(r["changed"], 1, "{r}");
    assert_eq!(
        ask(&mut admin, json!({"t":"admin_stats"})).await["code"],
        "forbidden"
    );

    // An old client's keep-alive never noticed any of this.
    other.ping().await.unwrap();
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_off_answers_unknown_and_redeems_are_limited() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.endpoint.admin.enabled = false;
    let relay = veasna_relay::start(&cfg).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let (_c, mut s) = session(&relay, &url, SecretKey::generate(), 2).await;
    assert_eq!(ask(&mut s, json!({"t":"admin_stats"})).await["code"], "unknown");
    relay.shutdown().await;

    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path())).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let (_c, mut s) = session(&relay, &url, SecretKey::generate(), 1).await;
    let mut codes = Vec::new();
    for _ in 0..6 {
        let r = ask(&mut s, json!({"t":"admin_redeem","code":"11".repeat(32)})).await;
        codes.push(r["code"].as_str().unwrap().to_string());
    }
    assert_eq!(codes[..5], ["forbidden"; 5]);
    assert_eq!(codes[5], "rate_limited", "guessing is limited");
    relay.shutdown().await;
}
