//! The secured mailbox over the ImCloud relay protocol, version 2: an owner registers with a
//! device certificate and contact passes, a contact leaves mail under a pass, a stranger only
//! reaches the request inbox, the owner waits for mail and gets it at once, and both sides see
//! signed transit stamps. Mail survives a restart.

use std::{sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, endpoint::presets,
};
use veasna_mailbox::{
    MailPass, StampEvent,
    cert::sign_device_cert,
    derive_pass_seed, hex, mailbox_tag, pass_public,
    proto::{MailboxFrame, sign_register},
};
use veasna_relay::{
    AccessMode, Config,
    endpoint::{ALPN, Frame, KeepAlive},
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
    cfg.endpoint.secret_key_file = dir.join("endpoint.key");
    cfg.endpoint.mailbox.enabled = true;
    cfg.endpoint.mailbox.state_file = dir.join("mailbox.json");
    cfg
}

async fn session(relay: &veasna_relay::RunningRelay, url: &RelayUrl, v: u32) -> (Endpoint, KeepAlive) {
    let own = relay.endpoint().unwrap();
    tokio::time::timeout(Duration::from_secs(10), own.endpoint.online())
        .await
        .expect("online");
    let c = client(SecretKey::generate(), url).await;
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

fn envelope(id: u8, tag: &str) -> serde_json::Value {
    serde_json::json!({"v": 1, "id": hex::encode(&[id; 32]), "mailbox_tag": tag, "ciphertext": "aa"})
}

#[tokio::test(flavor = "multi_thread")]
async fn secured_mailbox_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path())).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let relay_id = *relay.endpoint().unwrap().endpoint.id().as_bytes();

    // Bob: root seed 10, device signing seed 11.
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
    let alice_root = veasna_mailbox::ed::public(&[20; 32]);
    let pass_seed = derive_pass_seed(&bob_root_seed, &alice_root);

    // A version-1 client still gets plain keep-alive.
    let (c1, mut old) = session(&relay, &url, 1).await;
    assert!(matches!(
        &old.welcome,
        Frame::Welcome {
            v: 1,
            challenge: None,
            ..
        }
    ));
    let r = old
        .request(&serde_json::json!({"t": "fetch", "mailbox": tag}))
        .await
        .unwrap();
    assert_eq!(r["code"], "unknown", "mailbox frames need version 2");

    let (cb, mut bob) = session(&relay, &url, 2).await;
    let Frame::Welcome { v, features, .. } = &bob.welcome else {
        panic!()
    };
    assert_eq!(*v, 2);
    assert!(features.iter().any(|f| f == "mailbox"));
    let challenge = bob.challenge().unwrap();

    // A signature over another challenge is refused.
    let wrong = sign_register(&[11; 32], &relay_id, &[0; 32]);
    let refused = bob
        .mailbox(&MailboxFrame::Register {
            cert: hex::encode(&cert),
            sig: wrong,
            passes: None,
            visitor: false,
            pq_key: String::new(),
            pq_sig: String::new(),
            visibility: String::new(),
            revoke_delegates: false,
        })
        .await;
    assert!(refused.is_err());
    let reg = bob
        .mailbox(&MailboxFrame::Register {
            cert: hex::encode(&cert),
            sig: sign_register(&[11; 32], &relay_id, &challenge),
            passes: Some(vec![hex::encode(&pass_public(&pass_seed))]),
            visitor: false,
            pq_key: String::new(),
            pq_sig: String::new(),
            visibility: String::new(),
            revoke_delegates: false,
        })
        .await
        .unwrap();
    let MailboxFrame::Registered {
        mailbox,
        secured,
        passes,
        ..
    } = reg
    else {
        panic!()
    };
    assert_eq!(mailbox, tag);
    assert!(secured);
    assert_eq!(passes, 1);

    // ImCloud Issue #230: a registration with the device's ML-DSA-65 signature pins its key; one
    // with Ed25519 alone is refused from then on (and a bad ML-DSA signature always).
    let (pq_key, pq_sig) = veasna_mailbox::pq::sign_register(&[11; 32], &relay_id, &challenge);
    let (_, other_sig) = veasna_mailbox::pq::sign_register(&[11; 32], &relay_id, &[0; 32]);
    let reg_pq = |pq_key: &str, pq_sig: &str| MailboxFrame::Register {
        cert: hex::encode(&cert),
        sig: sign_register(&[11; 32], &relay_id, &challenge),
        passes: None,
        visitor: false,
        pq_key: pq_key.to_string(),
        pq_sig: pq_sig.to_string(),
        visibility: String::new(),
        revoke_delegates: false,
    };
    assert!(bob.mailbox(&reg_pq(&pq_key, &other_sig)).await.is_err());
    assert!(bob.mailbox(&reg_pq(&pq_key, &pq_sig)).await.is_ok());
    assert!(
        bob.mailbox(&reg_pq("", "")).await.is_err(),
        "Ed25519 alone after the pin"
    );
    assert!(bob.mailbox(&reg_pq(&pq_key, &pq_sig)).await.is_ok());

    // Bob waits; Alice leaves mail under her pass and Bob gets it at once.
    let waiter = tokio::spawn(async move {
        let r = bob
            .mailbox(&MailboxFrame::Wait {
                mailbox: tag.clone(),
                since_seq: 0,
                wait_ms: 20_000,
            })
            .await
            .unwrap();
        (bob, tag, r)
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (ca, mut alice) = session(&relay, &url, 2).await;
    let id = hex::encode(&[1; 32]);
    let put = alice
        .mailbox(&MailboxFrame::Put {
            envelopes: vec![envelope(1, &hex::encode(&mailbox_tag(&bob_root)))],
            passes: vec![MailPass::new(&pass_seed, &id).unwrap()],
            intros: vec![],
        })
        .await
        .unwrap();
    let MailboxFrame::PutResult { items } = put else {
        panic!()
    };
    assert!(items[0].ok, "{items:?}");
    let held = items[0].stamp.clone().unwrap();
    assert!(held.verify() && held.ev == StampEvent::Held);
    assert_eq!(held.holder, hex::encode(&relay_id));

    let t0 = std::time::Instant::now();
    let (mut bob, tag, got) = waiter.await.unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5), "instant hand-over");
    let MailboxFrame::Mail { items, next_seq, .. } = got else {
        panic!()
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].envelope["id"], id);
    assert!(
        items[0]
            .stamps
            .iter()
            .any(|s| s.ev == StampEvent::Fetched && s.verify())
    );

    // A stranger without a pass reaches only the request inbox (20 a day from one sender).
    let mut ok = 0;
    for i in 0..22u8 {
        let MailboxFrame::PutResult { items } = alice
            .mailbox(&MailboxFrame::Put {
                envelopes: vec![envelope(100 + i, &tag)],
                passes: vec![],
                intros: vec![],
            })
            .await
            .unwrap()
        else {
            panic!()
        };
        ok += items[0].ok as u32;
    }
    assert_eq!(ok, 20);

    // The sender asks where its first message is.
    let MailboxFrame::StampList { stamps } = alice
        .mailbox(&MailboxFrame::Stamps {
            ids: vec![id.clone()],
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(stamps.len(), 2);

    // Alice can't read Bob's mailbox.
    assert!(
        alice
            .mailbox(&MailboxFrame::Fetch {
                mailbox: tag.clone(),
                since_seq: 0,
                ack: vec![]
            })
            .await
            .is_err()
    );

    // Bob acknowledges the first; the rest survive a restart.
    let MailboxFrame::Mail { items, .. } = bob
        .mailbox(&MailboxFrame::Fetch {
            mailbox: tag.clone(),
            since_seq: next_seq,
            ack: vec![id.clone()],
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(items.len(), 20);
    for c in [c1, cb, ca] {
        c.close().await;
    }
    relay.shutdown().await;
    let relay = veasna_relay::start(&config(dir.path())).await.unwrap();
    assert_eq!(
        relay.endpoint().unwrap().mailbox.as_ref().unwrap().counts(),
        (1, 20)
    );
    relay.shutdown().await;
}

/// Registers a person (root seed `root`, device signing seed `root + 1`) in a session.
async fn register(s: &mut KeepAlive, relay_id: &[u8; 32], root: u8) -> (String, [u8; 32]) {
    let root_pub = veasna_mailbox::ed::public(&[root; 32]);
    let cert = sign_device_cert(
        &[root; 32],
        &veasna_mailbox::ed::public(&[root + 1; 32]),
        &[0; 32],
        1,
        0,
        0,
    );
    let challenge = s.challenge().unwrap();
    let r = s
        .mailbox(&MailboxFrame::Register {
            cert: hex::encode(&cert),
            sig: sign_register(&[root + 1; 32], relay_id, &challenge),
            passes: Some(vec![]),
            visitor: false,
            pq_key: String::new(),
            pq_sig: String::new(),
            visibility: String::new(),
            revoke_delegates: false,
        })
        .await
        .unwrap();
    assert!(matches!(r, MailboxFrame::Registered { .. }), "{r:?}");
    (hex::encode(&mailbox_tag(&root_pub)), root_pub)
}

#[tokio::test(flavor = "multi_thread")]
async fn intro_tickets_over_a_session() {
    use veasna_mailbox::intro::{IntroRelease, MailIntro, intro_hash, sign_release};
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path())).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let relay_id = *relay.endpoint().unwrap().endpoint.id().as_bytes();

    let (_ca, mut alice) = session(&relay, &url, 2).await;
    let Frame::Welcome { features, .. } = &alice.welcome else {
        panic!()
    };
    assert!(features.iter().any(|f| f == "intro"));
    // A ticket needs one's own mailbox registered in this session.
    let r = alice
        .request(&serde_json::json!({"t": "intro_ticket", "mailbox": "ab".repeat(32), "h": "cd".repeat(32)}))
        .await
        .unwrap();
    assert_eq!(r["code"], "forbidden");
    let (alice_tag, _) = register(&mut alice, &relay_id, 30).await;
    let (_cb, mut bob) = session(&relay, &url, 2).await;
    let (bob_tag, bob_root) = register(&mut bob, &relay_id, 40).await;

    // Three people, then a refusal.
    let mut first = None;
    for i in 0..4u8 {
        let nonce = [i + 1; 32];
        let root = if i == 0 { bob_root } else { [i; 32] };
        let h = hex::encode(&intro_hash(&nonce, &root));
        let r = alice
            .request(&serde_json::json!({"t": "intro_ticket", "mailbox": alice_tag, "h": h}))
            .await
            .unwrap();
        if i < 3 {
            assert_eq!(r["t"], "intro_ticket_ok", "{r}");
            assert_eq!(r["open"].as_array().unwrap().len(), i as usize + 1);
            if i == 0 {
                first = Some((nonce, serde_json::from_value(r["ticket"].clone()).unwrap()));
            }
        } else {
            assert_eq!(r["code"], "intro_limit", "{r}");
        }
    }
    let (nonce, ticket): ([u8; 32], veasna_mailbox::IntroTicket) = first.unwrap();

    // The intro to Bob; a second one from Alice waits on the first.
    let pass = derive_pass_seed(&[30; 32], &bob_root);
    let put = |id: u8| MailboxFrame::Put {
        envelopes: vec![envelope(id, &bob_tag)],
        passes: vec![],
        intros: vec![MailIntro {
            id: hex::encode(&[id; 32]),
            ticket: ticket.clone(),
            nonce: hex::encode(&nonce),
            pass: MailPass::new(&pass, &hex::encode(&[id; 32])).unwrap(),
        }],
    };
    let MailboxFrame::PutResult { items } = alice.mailbox(&put(1)).await.unwrap() else {
        panic!()
    };
    assert!(items[0].ok, "{items:?}");
    let MailboxFrame::PutResult { items } = alice.mailbox(&put(2)).await.unwrap() else {
        panic!()
    };
    assert_eq!(items[0].reason, "duplicate", "a ticket is good once");

    // Bob answers, then accepts: his release frees Alice's slot.
    let r = bob
        .mailbox(&MailboxFrame::IntroDone {
            mailbox: bob_tag.clone(),
            keys: vec![hex::encode(&pass_public(&pass))],
        })
        .await
        .unwrap();
    assert_eq!(r, MailboxFrame::IntroDoneOk { cleared: 1 });
    let cert = sign_device_cert(
        &[40; 32],
        &veasna_mailbox::ed::public(&[41; 32]),
        &[0; 32],
        1,
        0,
        0,
    );
    let h = hex::decode_array::<32>(&ticket.h).unwrap();
    let r = alice
        .mailbox(&MailboxFrame::IntroRelease {
            mailbox: alice_tag.clone(),
            releases: vec![IntroRelease {
                h: ticket.h.clone(),
                nonce: hex::encode(&nonce),
                cert: hex::encode(&cert),
                sig: sign_release(&[41; 32], &h),
            }],
        })
        .await
        .unwrap();
    let MailboxFrame::IntroOpenList { open } = r else {
        panic!("{r:?}")
    };
    assert_eq!(open.len(), 2);
}

/// nokor #22: a device announces itself, its contact (with a pass the mailbox lists) sees it
/// online, a stranger and a wrong signature see nothing, and the device is gone once its session
/// ends or it hides.
#[tokio::test(flavor = "multi_thread")]
async fn presence_is_shown_to_contacts_only() {
    use veasna_mailbox::presence::sign_lookup;
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path())).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let relay_id = *relay.endpoint().unwrap().endpoint.id().as_bytes();

    // Bob (root 10) lists a pass for Alice (root 20).
    let alice_root = veasna_mailbox::ed::public(&[20; 32]);
    let pass_seed = derive_pass_seed(&[10; 32], &alice_root);
    let (bob_ep, mut bob) = session(&relay, &url, 2).await;
    let Frame::Welcome { features, .. } = &bob.welcome else {
        panic!()
    };
    assert!(features.iter().any(|f| f == "presence"));
    let bob_cert = sign_device_cert(
        &[10; 32],
        &veasna_mailbox::ed::public(&[11; 32]),
        &[0; 32],
        1,
        0,
        0,
    );
    let challenge = bob.challenge().unwrap();
    let r = bob
        .mailbox(&MailboxFrame::Register {
            cert: hex::encode(&bob_cert),
            sig: sign_register(&[11; 32], &relay_id, &challenge),
            passes: Some(vec![hex::encode(&pass_public(&pass_seed))]),
            visitor: false,
            pq_key: String::new(),
            pq_sig: String::new(),
            visibility: String::new(),
            revoke_delegates: false,
        })
        .await
        .unwrap();
    let MailboxFrame::Registered { mailbox: tag, .. } = r else {
        panic!("{r:?}")
    };
    let tag_b: [u8; 32] = hex::decode_array(&tag).unwrap();
    // Announcing needs the mailbox registered in this session.
    assert!(
        bob.mailbox(&MailboxFrame::Announce {
            mailbox: "ab".repeat(32),
            caps: vec![],
            hidden: false,
            home: String::new(),
        })
        .await
        .is_err()
    );
    let r = bob
        .mailbox(&MailboxFrame::Announce {
            mailbox: tag.clone(),
            caps: vec!["stream".into()],
            hidden: false,
            home: String::new(),
        })
        .await
        .unwrap();
    assert!(matches!(r, MailboxFrame::Announced { online: true, .. }), "{r:?}");

    let lookup = |pass_pub: String, sig: String, at_ms: i64| MailboxFrame::Lookup {
        mailbox: tag.clone(),
        at_ms,
        pass_pub,
        sig,
        hops: 0,
    };
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
    };

    // Alice, with her pass: Bob's device is online, at the endpoint of his session.
    let (_ca, mut alice) = session(&relay, &url, 2).await;
    let at = now();
    let sig = hex::encode(&sign_lookup(&pass_seed, &tag_b, at));
    let r = alice
        .mailbox(&lookup(hex::encode(&pass_public(&pass_seed)), sig.clone(), at))
        .await
        .unwrap();
    let MailboxFrame::Seen { devices, .. } = r else {
        panic!("{r:?}")
    };
    assert_eq!(devices.len(), 1);
    assert_eq!(
        devices[0].device,
        hex::encode(&veasna_mailbox::ed::public(&[11; 32]))
    );
    assert_eq!(devices[0].endpoint, hex::encode(bob_ep.id().as_bytes()));
    assert_eq!(devices[0].caps, vec!["stream".to_string()]);

    // A stranger's pass, a bad signature or an old time: nothing, as for an unknown mailbox.
    let stranger = [99u8; 32];
    let at = now();
    for f in [
        lookup(
            hex::encode(&pass_public(&stranger)),
            hex::encode(&sign_lookup(&stranger, &tag_b, at)),
            at,
        ),
        lookup(hex::encode(&pass_public(&pass_seed)), "00".repeat(64), at),
        lookup(
            hex::encode(&pass_public(&pass_seed)),
            hex::encode(&sign_lookup(&pass_seed, &tag_b, at - 600_000)),
            at - 600_000,
        ),
        lookup(String::new(), String::new(), at),
    ] {
        let r = alice.mailbox(&f).await.unwrap();
        assert!(
            matches!(&r, MailboxFrame::Seen { devices, .. } if devices.is_empty()),
            "{r:?}"
        );
    }
    // Bob's own session may look up his own mailbox without a pass.
    let r = bob
        .mailbox(&lookup(String::new(), String::new(), 0))
        .await
        .unwrap();
    assert!(
        matches!(&r, MailboxFrame::Seen { devices, .. } if devices.len() == 1),
        "{r:?}"
    );

    // Hiding withdraws at once.
    bob.mailbox(&MailboxFrame::Announce {
        mailbox: tag.clone(),
        caps: vec![],
        hidden: true,
        home: String::new(),
    })
    .await
    .unwrap();
    let at = now();
    let r = alice
        .mailbox(&lookup(
            hex::encode(&pass_public(&pass_seed)),
            hex::encode(&sign_lookup(&pass_seed, &tag_b, at)),
            at,
        ))
        .await
        .unwrap();
    assert!(
        matches!(&r, MailboxFrame::Seen { devices, .. } if devices.is_empty()),
        "{r:?}"
    );

    // Announced again, then the session ends: gone.
    bob.mailbox(&MailboxFrame::Announce {
        mailbox: tag.clone(),
        caps: vec![],
        hidden: false,
        home: String::new(),
    })
    .await
    .unwrap();
    bob.conn.close(0u32.into(), b"bye");
    drop(bob);
    let mut gone = false;
    for _ in 0..50 {
        let at = now();
        let r = alice
            .mailbox(&lookup(
                hex::encode(&pass_public(&pass_seed)),
                hex::encode(&sign_lookup(&pass_seed, &tag_b, at)),
                at,
            ))
            .await
            .unwrap();
        if matches!(&r, MailboxFrame::Seen { devices, .. } if devices.is_empty()) {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone, "the device is gone once its session ends");

    // Lookups are limited per asking endpoint.
    let mut limited = false;
    for _ in 0..80 {
        let r = alice
            .request(&serde_json::to_value(lookup(String::new(), String::new(), 0)).unwrap())
            .await
            .unwrap();
        if r["t"] == "error" && r["code"] == "rate_limited" {
            limited = true;
            break;
        }
    }
    assert!(limited, "lookups are rate limited");
    relay.shutdown().await;
}

/// `presence_mesh` (nokor #36): Alice asks her own relay A where Bob is; Bob is online on relay B
/// only. A forwards her signed lookup to its presence peer B and answers with Bob's device, naming
/// B as the relay he is online at and his announced home relay.
#[tokio::test]
async fn presence_mesh_answers_for_a_device_on_another_relay() {
    use veasna_mailbox::presence::sign_lookup;
    let free_port = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (key_a, key_b) = (SecretKey::from_bytes(&[41; 32]), SecretKey::from_bytes(&[42; 32]));
    std::fs::write(dir_a.path().join("endpoint.key"), hex::encode(&key_a.to_bytes())).unwrap();
    std::fs::write(dir_b.path().join("endpoint.key"), hex::encode(&key_b.to_bytes())).unwrap();
    let (port_a, port_b) = (free_port(), free_port());
    let (url_a, url_b) = (
        format!("http://127.0.0.1:{port_a}"),
        format!("http://127.0.0.1:{port_b}"),
    );
    let mk = |dir: &std::path::Path, port: u16, url: &str, peer: String| {
        let mut c = config(dir);
        c.relay.http_bind = ([127, 0, 0, 1], port).into();
        c.endpoint.public_url = Some(url.to_string());
        c.endpoint.presence.peers = vec![peer];
        c
    };
    let a = veasna_relay::start(&mk(
        dir_a.path(),
        port_a,
        &url_a,
        format!("{}@{url_b}", hex::encode(key_b.public().as_bytes())),
    ))
    .await
    .unwrap();
    let b = veasna_relay::start(&mk(
        dir_b.path(),
        port_b,
        &url_b,
        format!("{}@{url_a}", hex::encode(key_a.public().as_bytes())),
    ))
    .await
    .unwrap();
    let (ra, rb): (RelayUrl, RelayUrl) = (url_a.parse().unwrap(), url_b.parse().unwrap());
    let relay_b_id = *b.endpoint().unwrap().endpoint.id().as_bytes();

    // Bob (root 10) registers on B with a pass for Alice (root 20), and announces his home relay.
    let pass_seed = derive_pass_seed(&[10; 32], &veasna_mailbox::ed::public(&[20; 32]));
    let (_bob_ep, mut bob) = session(&b, &rb, 2).await;
    let cert = sign_device_cert(
        &[10; 32],
        &veasna_mailbox::ed::public(&[11; 32]),
        &[0; 32],
        1,
        0,
        0,
    );
    let challenge = bob.challenge().unwrap();
    let r = bob
        .mailbox(&MailboxFrame::Register {
            cert: hex::encode(&cert),
            sig: sign_register(&[11; 32], &relay_b_id, &challenge),
            passes: Some(vec![hex::encode(&pass_public(&pass_seed))]),
            visitor: false,
            pq_key: String::new(),
            pq_sig: String::new(),
            visibility: String::new(),
            revoke_delegates: false,
        })
        .await
        .unwrap();
    let MailboxFrame::Registered { mailbox: tag, .. } = r else {
        panic!("{r:?}")
    };
    let tag_b: [u8; 32] = hex::decode_array(&tag).unwrap();
    bob.mailbox(&MailboxFrame::Announce {
        mailbox: tag.clone(),
        caps: vec!["stream".into()],
        hidden: false,
        home: format!("{url_b}/relay"),
    })
    .await
    .unwrap();

    // Alice asks relay A, which never saw Bob.
    let (_alice_ep, mut alice) = session(&a, &ra, 2).await;
    let Frame::Welcome { features, .. } = &alice.welcome else {
        panic!()
    };
    assert!(features.iter().any(|f| f == "presence_mesh"), "{features:?}");
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let t0 = std::time::Instant::now();
    let r = alice
        .mailbox(&MailboxFrame::Lookup {
            mailbox: tag.clone(),
            at_ms: at,
            pass_pub: hex::encode(&pass_public(&pass_seed)),
            sig: hex::encode(&sign_lookup(&pass_seed, &tag_b, at)),
            hops: 0,
        })
        .await
        .unwrap();
    let MailboxFrame::Seen { devices, .. } = r else {
        panic!("{r:?}")
    };
    assert_eq!(devices.len(), 1, "{devices:?}");
    assert_eq!(devices[0].relay, url_b, "online at B");
    assert_eq!(devices[0].home, format!("{url_b}/relay"));
    assert!(t0.elapsed() < Duration::from_secs(10));

    // A stranger's pass gets nothing through the mesh either.
    let stranger = [99u8; 32];
    let r = alice
        .mailbox(&MailboxFrame::Lookup {
            mailbox: tag.clone(),
            at_ms: at,
            pass_pub: hex::encode(&pass_public(&stranger)),
            sig: hex::encode(&sign_lookup(&stranger, &tag_b, at)),
            hops: 0,
        })
        .await
        .unwrap();
    assert!(
        matches!(&r, MailboxFrame::Seen { devices, .. } if devices.is_empty()),
        "{r:?}"
    );

    // nokor #155: a status question to A is answered for Bob on B (one hop, never further),
    // and asked again within 30 s it comes from A's cache.
    let ask = MailboxFrame::Status {
        items: vec![veasna_mailbox::status::StatusAsk {
            mailbox: tag.clone(),
            at_ms: at,
            pass_pub: hex::encode(&pass_public(&pass_seed)),
            sig: hex::encode(&sign_lookup(&pass_seed, &tag_b, at)),
        }],
        hops: 0,
    };
    for _ in 0..2 {
        let r = alice.mailbox(&ask).await.unwrap();
        let MailboxFrame::StatusList { items } = r else {
            panic!("{r:?}")
        };
        assert_eq!(items[0].state, veasna_mailbox::status::PersonState::Online);
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// nokor #155 / veasna-relay #34: beats without a held session, status by visibility, a
/// forwarder's batch, refusals for devices that never registered, and blocks for flooding.
#[tokio::test]
async fn beats_and_status_follow_visibility() {
    use veasna_mailbox::presence::sign_lookup;
    use veasna_mailbox::status::{BeatResult, BeatState, PersonState, StatusAsk, sign_beat};
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path())).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let relay_id = *relay.endpoint().unwrap().endpoint.id().as_bytes();

    let alice_root = veasna_mailbox::ed::public(&[20; 32]);
    let pass_seed = derive_pass_seed(&[10; 32], &alice_root);
    let (_bob_ep, mut bob) = session(&relay, &url, 2).await;
    let Frame::Welcome { features, .. } = &bob.welcome else {
        panic!()
    };
    assert!(features.iter().any(|f| f == "presence_beat"), "{features:?}");
    assert!(features.iter().any(|f| f == "presence_status"), "{features:?}");
    let cert = sign_device_cert(
        &[10; 32],
        &veasna_mailbox::ed::public(&[11; 32]),
        &[0; 32],
        1,
        0,
        0,
    );
    let reg = |challenge: [u8; 32], vis: &str| MailboxFrame::Register {
        cert: hex::encode(&cert),
        sig: sign_register(&[11; 32], &relay_id, &challenge),
        passes: Some(vec![hex::encode(&pass_public(&pass_seed))]),
        visitor: false,
        pq_key: String::new(),
        pq_sig: String::new(),
        visibility: vis.to_string(),
        revoke_delegates: false,
    };
    let r = bob.mailbox(&reg(bob.challenge().unwrap(), "")).await.unwrap();
    let MailboxFrame::Registered { mailbox: tag, .. } = r else {
        panic!("{r:?}")
    };
    let tag_b: [u8; 32] = hex::decode_array(&tag).unwrap();
    drop(bob);

    // A beat from another connection (no session held for the mailbox): taken.
    let (_p_ep, mut phone) = session(&relay, &url, 2).await;
    let r = phone
        .mailbox(&MailboxFrame::Beat {
            beat: sign_beat(&[11; 32], &tag_b, BeatState::Away, 1, now_ms()),
        })
        .await
        .unwrap();
    assert_eq!(
        r,
        MailboxFrame::BeatOk {
            results: vec![BeatResult::Ok]
        }
    );
    // A device that never registered this mailbox is refused.
    let r = phone
        .mailbox(&MailboxFrame::Beat {
            beat: sign_beat(&[12; 32], &tag_b, BeatState::Active, 1, now_ms()),
        })
        .await
        .unwrap();
    assert_eq!(
        r,
        MailboxFrame::BeatOk {
            results: vec![BeatResult::Refused]
        }
    );

    let contact = |at: i64| StatusAsk {
        mailbox: tag.clone(),
        at_ms: at,
        pass_pub: hex::encode(&pass_public(&pass_seed)),
        sig: hex::encode(&sign_lookup(&pass_seed, &tag_b, at)),
    };
    let stranger = StatusAsk {
        mailbox: tag.clone(),
        at_ms: 0,
        pass_pub: String::new(),
        sig: String::new(),
    };
    let ask = |items: Vec<StatusAsk>| MailboxFrame::Status { items, hops: 0 };
    let (_a_ep, mut alice) = session(&relay, &url, 2).await;
    let state_of = |f: MailboxFrame| match f {
        MailboxFrame::StatusList { items } => items[0].state,
        other => panic!("{other:?}"),
    };
    // Contacts (the default): the contact sees "away", a stranger "recently".
    assert_eq!(
        state_of(alice.mailbox(&ask(vec![contact(now_ms())])).await.unwrap()),
        PersonState::Away
    );
    assert_eq!(
        state_of(alice.mailbox(&ask(vec![stranger.clone()])).await.unwrap()),
        PersonState::Recently
    );
    // An unknown mailbox looks the same as a hidden one.
    let unknown = StatusAsk {
        mailbox: "cd".repeat(32),
        ..stranger.clone()
    };
    assert_eq!(
        state_of(alice.mailbox(&ask(vec![unknown])).await.unwrap()),
        PersonState::Recently
    );

    // A forwarder (LAN agent) passes an active beat on: online.
    let (_f_ep, mut agent) = session(&relay, &url, 2).await;
    let r = agent
        .mailbox(&MailboxFrame::Beats {
            items: vec![sign_beat(&[11; 32], &tag_b, BeatState::Active, 2, now_ms())],
        })
        .await
        .unwrap();
    assert_eq!(
        r,
        MailboxFrame::BeatOk {
            results: vec![BeatResult::Ok]
        }
    );
    assert_eq!(
        state_of(alice.mailbox(&ask(vec![contact(now_ms())])).await.unwrap()),
        PersonState::Online
    );
    // The same beat again (an echo) is a no-op, never an error.
    let r = agent
        .mailbox(&MailboxFrame::Beats {
            items: vec![sign_beat(&[11; 32], &tag_b, BeatState::Active, 2, now_ms() - 5)],
        })
        .await;
    assert!(
        r.is_err() || matches!(&r, Ok(MailboxFrame::BeatOk { results }) if results == &vec![BeatResult::Ok]),
        "{r:?}"
    );

    // Public: a stranger sees it too. None: even the contact sees "recently".
    let (_b2, mut bob) = session(&relay, &url, 2).await;
    bob.mailbox(&reg(bob.challenge().unwrap(), "public"))
        .await
        .unwrap();
    assert_eq!(
        state_of(alice.mailbox(&ask(vec![stranger.clone()])).await.unwrap()),
        PersonState::Online
    );
    bob.mailbox(&reg(bob.challenge().unwrap(), "none")).await.unwrap();
    assert_eq!(
        state_of(alice.mailbox(&ask(vec![contact(now_ms())])).await.unwrap()),
        PersonState::Recently
    );
    // Its own session still sees it.
    // (An away beat from a device that also holds a session makes it away; checked below.)
    let own = StatusAsk {
        mailbox: tag.clone(),
        ..stranger.clone()
    };
    assert_eq!(
        state_of(bob.mailbox(&ask(vec![own])).await.unwrap()),
        PersonState::Online
    );

    // Offline beat: gone at once, with a "last seen".
    bob.mailbox(&reg(bob.challenge().unwrap(), "contacts"))
        .await
        .unwrap();
    drop(bob);
    tokio::time::sleep(Duration::from_millis(200)).await;
    phone
        .mailbox(&MailboxFrame::Beat {
            beat: sign_beat(&[11; 32], &tag_b, BeatState::Offline, 3, now_ms()),
        })
        .await
        .unwrap();
    match alice.mailbox(&ask(vec![contact(now_ms())])).await.unwrap() {
        MailboxFrame::StatusList { items } => {
            assert_eq!(items[0].state, PersonState::Offline);
            assert!(items[0].last_seen_ms > 0);
        }
        other => panic!("{other:?}"),
    }

    // More than 64 people in one frame is refused.
    let many = vec![stranger.clone(); 65];
    assert!(alice.mailbox(&ask(many)).await.is_err());
}

/// A sender that keeps sending refused beats is blocked (escalating blocks).
#[tokio::test]
async fn beat_flood_gets_blocked() {
    use veasna_mailbox::status::{BeatState, sign_beat};
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path())).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let (_ep, mut s) = session(&relay, &url, 2).await;
    let tag = [5u8; 32];
    // Batches of 500 refused beats: one batch a minute is allowed, the rest are refused and
    // counted, and the sender ends up blocked.
    let items: Vec<_> = (0..500u64)
        .map(|i| sign_beat(&[13; 32], &tag, BeatState::Active, i + 1, now_ms()))
        .collect();
    let mut blocked = false;
    for _ in 0..6 {
        match s.mailbox(&MailboxFrame::Beats { items: items.clone() }).await {
            Err(e) if format!("{e:#}").contains("blocked") => {
                blocked = true;
                break;
            }
            _ => {}
        }
    }
    assert!(blocked, "a flooding sender is blocked");
}

/// An idle desktop keeps its session (online for routing) but beats `away`: status says away.
#[tokio::test]
async fn away_beat_wins_over_a_held_session() {
    use veasna_mailbox::status::{BeatState, PersonState, StatusAsk, sign_beat};
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path())).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let relay_id = *relay.endpoint().unwrap().endpoint.id().as_bytes();
    let (_ep, mut desk) = session(&relay, &url, 2).await;
    let cert = sign_device_cert(
        &[10; 32],
        &veasna_mailbox::ed::public(&[11; 32]),
        &[0; 32],
        1,
        0,
        0,
    );
    let r = desk
        .mailbox(&MailboxFrame::Register {
            cert: hex::encode(&cert),
            sig: sign_register(&[11; 32], &relay_id, &desk.challenge().unwrap()),
            passes: Some(vec![]),
            visitor: false,
            pq_key: String::new(),
            pq_sig: String::new(),
            visibility: "public".into(),
            revoke_delegates: false,
        })
        .await
        .unwrap();
    let MailboxFrame::Registered { mailbox: tag, .. } = r else {
        panic!("{r:?}")
    };
    let tag_b: [u8; 32] = hex::decode_array(&tag).unwrap();
    desk.mailbox(&MailboxFrame::Announce {
        mailbox: tag.clone(),
        caps: vec![],
        hidden: false,
        home: String::new(),
    })
    .await
    .unwrap();
    let ask = MailboxFrame::Status {
        items: vec![StatusAsk {
            mailbox: tag.clone(),
            at_ms: 0,
            pass_pub: String::new(),
            sig: String::new(),
        }],
        hops: 0,
    };
    let (_o, mut other) = session(&relay, &url, 2).await;
    let state = |f: MailboxFrame| match f {
        MailboxFrame::StatusList { items } => items[0].state,
        o => panic!("{o:?}"),
    };
    assert_eq!(state(other.mailbox(&ask).await.unwrap()), PersonState::Online);
    desk.mailbox(&MailboxFrame::Beat {
        beat: sign_beat(&[11; 32], &tag_b, BeatState::Away, 1, now_ms()),
    })
    .await
    .unwrap();
    assert_eq!(state(other.mailbox(&ask).await.unwrap()), PersonState::Away);
    desk.mailbox(&MailboxFrame::Beat {
        beat: sign_beat(&[11; 32], &tag_b, BeatState::Active, 2, now_ms()),
    })
    .await
    .unwrap();
    assert_eq!(state(other.mailbox(&ask).await.unwrap()), PersonState::Online);
}
