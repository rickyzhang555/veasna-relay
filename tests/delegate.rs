//! Delegations (`delegate`): a person's device lets another endpoint (their LAN agent) watch
//! their mailbox. The delegate may `watch`, `wait`, `fetch` and acknowledge, adds no `fetched`
//! stamp, and can do nothing else; tokens for another endpoint, from a device that never
//! registered, past their time or revoked are refused. A client that never heard of delegations
//! (Veasna Messenger Lite's frames, sent and read exactly as Lite does) keeps working alongside.

use std::{sync::Arc, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, endpoint::presets,
};
use serde::{Deserialize, Serialize};
use veasna_mailbox::{
    MailPass, StampEvent,
    cert::sign_device_cert,
    delegate::{DelegateResult, Delegation, WatchItem, sign_delegation},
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

async fn session(
    relay: &veasna_relay::RunningRelay,
    url: &RelayUrl,
    key: SecretKey,
) -> (Endpoint, KeepAlive) {
    session_traced(relay, url, key, false).await
}

async fn session_traced(
    relay: &veasna_relay::RunningRelay,
    url: &RelayUrl,
    key: SecretKey,
    trace: bool,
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
    let s = KeepAlive::open_hello(conn, Frame::Hello { v: 2, trace })
        .await
        .unwrap();
    (c, s)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn envelope(id: u8, tag: &str) -> serde_json::Value {
    serde_json::json!({"v": 1, "id": hex::encode(&[id; 32]), "mailbox_tag": tag, "ciphertext": "aa"})
}

/// Bob: root seed 10, device signing seed 11. Alice (root seed 20) holds a pass of his.
struct Bob {
    cert: Vec<u8>,
    tag: String,
    tag_b: [u8; 32],
    pass_seed: [u8; 32],
}

fn bob() -> Bob {
    let root_seed = [10u8; 32];
    let root = veasna_mailbox::ed::public(&root_seed);
    let cert = sign_device_cert(
        &root_seed,
        &veasna_mailbox::ed::public(&[11; 32]),
        &[12; 32],
        1,
        0,
        0,
    );
    let tag_b = mailbox_tag(&root);
    Bob {
        cert,
        tag: hex::encode(&tag_b),
        tag_b,
        pass_seed: derive_pass_seed(&root_seed, &veasna_mailbox::ed::public(&[20; 32])),
    }
}

fn register(b: &Bob, relay_id: &[u8; 32], challenge: [u8; 32], revoke: bool) -> MailboxFrame {
    MailboxFrame::Register {
        cert: hex::encode(&b.cert),
        sig: sign_register(&[11; 32], relay_id, &challenge),
        passes: Some(vec![hex::encode(&pass_public(&b.pass_seed))]),
        visitor: false,
        pq_key: String::new(),
        pq_sig: String::new(),
        visibility: String::new(),
        revoke_delegates: revoke,
    }
}

async fn put(alice: &mut KeepAlive, b: &Bob, id: u8) {
    let env = envelope(id, &b.tag);
    let pass = MailPass::new(&b.pass_seed, &hex::encode(&[id; 32])).unwrap();
    let r = alice
        .mailbox(&MailboxFrame::Put {
            envelopes: vec![env],
            passes: vec![pass],
            intros: vec![],
        })
        .await
        .unwrap();
    let MailboxFrame::PutResult { items } = r else {
        panic!("{r:?}")
    };
    assert!(items[0].ok, "{items:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_watches_and_fetches_a_delegated_mailbox() {
    let dir = tempfile::tempdir().unwrap();
    let relay = {
        let mut cfg = config(dir.path());
        cfg.endpoint.trace.enabled = true;
        cfg.endpoint.trace.dir = dir.path().join("trace");
        veasna_relay::start(&cfg).await.unwrap()
    };
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let relay_id = *relay.endpoint().unwrap().endpoint.id().as_bytes();
    let b = bob();

    // Bob's phone registers, then goes away.
    let (_p, mut phone) = session(&relay, &url, SecretKey::generate()).await;
    let veasna_relay::endpoint::Frame::Welcome { features, .. } = &phone.welcome else {
        panic!()
    };
    assert!(features.iter().any(|f| f == "delegate"), "{features:?}");
    let r = phone
        .mailbox(&register(&b, &relay_id, phone.challenge().unwrap(), false))
        .await
        .unwrap();
    assert!(matches!(r, MailboxFrame::Registered { .. }), "{r:?}");
    drop(phone);

    let agent_key = SecretKey::generate();
    let agent_id = *agent_key.public().as_bytes();
    let (_a, mut agent) = session_traced(&relay, &url, agent_key.clone(), true).await;
    let now = now_ms();
    let token = sign_delegation(&[11; 32], &relay_id, &b.tag_b, &agent_id, now, now + 86_400_000);

    // Before a delegation the agent may not fetch.
    let r = agent
        .mailbox(&MailboxFrame::Fetch {
            mailbox: b.tag.clone(),
            since_seq: 0,
            ack: vec![],
        })
        .await;
    assert!(
        r.as_ref().is_err_and(|e| e.to_string().contains("forbidden")),
        "{r:?}"
    );

    // Refused: for another endpoint, signed by a device that never registered, from another relay.
    let other = sign_delegation(&[11; 32], &relay_id, &b.tag_b, &[5; 32], now, now + 60_000);
    let stranger = sign_delegation(&[13; 32], &relay_id, &b.tag_b, &agent_id, now, now + 60_000);
    let elsewhere = sign_delegation(&[11; 32], &[6; 32], &b.tag_b, &agent_id, now, now + 60_000);
    let r = agent
        .mailbox(&MailboxFrame::Delegate {
            delegations: vec![other, stranger, elsewhere, token.clone()],
        })
        .await
        .unwrap();
    let MailboxFrame::Delegated { results } = r else {
        panic!("{r:?}")
    };
    let reasons: Vec<&str> = results
        .iter()
        .map(|r: &DelegateResult| r.reason.as_str())
        .collect();
    assert_eq!(reasons, vec!["not_yours", "not_registered", "invalid", ""]);
    assert!(results[3].ok);

    // A watch with nothing waiting runs out empty.
    let watch = |since: u64| MailboxFrame::Watch {
        items: vec![WatchItem {
            mailbox: b.tag.clone(),
            since_seq: since,
        }],
        wait_ms: 300,
    };
    assert_eq!(
        agent.mailbox(&watch(0)).await.unwrap(),
        MailboxFrame::Ready { mailboxes: vec![] }
    );

    // Alice leaves mail while the agent watches: it hears at once.
    let (_al, mut alice) = session(&relay, &url, SecretKey::generate()).await;
    let waiting = tokio::spawn(async move {
        let r = agent
            .mailbox(&MailboxFrame::Watch {
                items: vec![WatchItem {
                    mailbox: bob().tag,
                    since_seq: 0,
                }],
                wait_ms: 20_000,
            })
            .await
            .unwrap();
        (agent, r)
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    put(&mut alice, &b, 1).await;
    let (mut agent, r) = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        r,
        MailboxFrame::Ready {
            mailboxes: vec![b.tag.clone()]
        }
    );

    // The agent fetches: no `fetched` stamp, so Alice still sees it only as held.
    let r = agent
        .mailbox(&MailboxFrame::Fetch {
            mailbox: b.tag.clone(),
            since_seq: 0,
            ack: vec![],
        })
        .await
        .unwrap();
    let MailboxFrame::Mail { items, next_seq, .. } = r else {
        panic!("{r:?}")
    };
    assert_eq!(items.len(), 1);
    assert!(
        items[0].stamps.iter().all(|s| s.ev != StampEvent::Fetched),
        "{:?}",
        items[0].stamps
    );
    let r = alice
        .mailbox(&MailboxFrame::Stamps {
            ids: vec![hex::encode(&[1; 32])],
        })
        .await
        .unwrap();
    let MailboxFrame::StampList { stamps } = r else {
        panic!("{r:?}")
    };
    assert!(stamps.iter().all(|s| s.ev != StampEvent::Fetched), "{stamps:?}");

    // The delegate can't do the owner's things.
    let r = agent
        .mailbox(&MailboxFrame::Announce {
            mailbox: b.tag.clone(),
            caps: vec![],
            hidden: false,
            home: String::new(),
        })
        .await;
    assert!(
        r.as_ref().is_err_and(|e| e.to_string().contains("forbidden")),
        "{r:?}"
    );
    let r = agent
        .mailbox(&MailboxFrame::IntroOpen {
            mailbox: b.tag.clone(),
        })
        .await;
    assert!(
        r.as_ref().is_err_and(|e| e.to_string().contains("forbidden")),
        "{r:?}"
    );

    // It acknowledges once Bob's device got it from the agent: the mail is gone, and a late copy
    // of it (a hand-off coming back) is a duplicate, so nothing goes round.
    let r = agent
        .mailbox(&MailboxFrame::Fetch {
            mailbox: b.tag.clone(),
            since_seq: next_seq,
            ack: vec![hex::encode(&[1; 32])],
        })
        .await
        .unwrap();
    let MailboxFrame::Mail { items, .. } = r else {
        panic!("{r:?}")
    };
    assert!(items.is_empty());
    let env = envelope(1, &b.tag);
    let pass = MailPass::new(&b.pass_seed, &hex::encode(&[1; 32])).unwrap();
    let r = alice
        .mailbox(&MailboxFrame::Put {
            envelopes: vec![env],
            passes: vec![pass],
            intros: vec![],
        })
        .await
        .unwrap();
    let MailboxFrame::PutResult { items } = r else {
        panic!("{r:?}")
    };
    assert_eq!(items[0].reason, "duplicate", "{items:?}");
    // A sender that takes part is written down.
    let (_c, mut carol) = session_traced(&relay, &url, SecretKey::generate(), true).await;
    put(&mut carol, &b, 2).await;
    trace_tells_the_whole_way(&dir.path().join("trace/trace.log"), &["fetch", "acked", "put"]).await;
}

/// `[endpoint.trace]`: the steps above, in order, and nothing of the envelope but its id.
async fn trace_tells_the_whole_way(file: &std::path::Path, want: &[&str]) {
    let mut text = String::new();
    for _ in 0..50 {
        text = std::fs::read_to_string(file).unwrap_or_default();
        if text.contains(want[want.len() - 1]) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let lines: Vec<serde_json::Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let steps: Vec<_> = lines.iter().map(|l| l["ev"].as_str().unwrap()).collect();
    assert!(steps.contains(&"watch_wake"), "{text}");
    // Alice never asked to be traced, so her `put` and her refused copy are not there.
    let mail: Vec<_> = steps.into_iter().filter(|e| *e != "watch_wake").collect();
    assert_eq!(mail, want, "{text}");
    assert!(!text.contains(&bob().tag), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_or_expired_token_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path())).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let relay_id = *relay.endpoint().unwrap().endpoint.id().as_bytes();
    let b = bob();
    let (_p, mut phone) = session(&relay, &url, SecretKey::generate()).await;
    phone
        .mailbox(&register(&b, &relay_id, phone.challenge().unwrap(), false))
        .await
        .unwrap();

    let agent_key = SecretKey::generate();
    let agent_id = *agent_key.public().as_bytes();
    let now = now_ms();
    let old = sign_delegation(
        &[11; 32],
        &relay_id,
        &b.tag_b,
        &agent_id,
        now - 10_000,
        now + 60_000,
    );
    let expired = sign_delegation(
        &[11; 32],
        &relay_id,
        &b.tag_b,
        &agent_id,
        now - 120_000,
        now - 60_000,
    );
    // Revoke: tokens issued before this registration stop counting.
    tokio::time::sleep(Duration::from_millis(5)).await;
    phone
        .mailbox(&register(&b, &relay_id, phone.challenge().unwrap(), true))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let fresh_now = now_ms();
    let fresh = sign_delegation(
        &[11; 32],
        &relay_id,
        &b.tag_b,
        &agent_id,
        fresh_now,
        fresh_now + 60_000,
    );

    let (_a, mut agent) = session(&relay, &url, agent_key).await;
    let r = agent
        .mailbox(&MailboxFrame::Delegate {
            delegations: vec![old, expired, fresh],
        })
        .await
        .unwrap();
    let MailboxFrame::Delegated { results } = r else {
        panic!("{r:?}")
    };
    let got: Vec<(bool, &str)> = results.iter().map(|r| (r.ok, r.reason.as_str())).collect();
    assert_eq!(
        got,
        vec![(false, "not_registered"), (false, "expired"), (true, "")]
    );
}

// ---- Veasna Messenger Lite, as it speaks today -------------------------------------------------
//
// A mirror of the relay frames in veasna-core `crates/veasna-proto/src/mailbox.rs` (main
// cf7882a): internally tagged by `t`, unknown fields ignored, an unknown `t` is a parse error.
// Lite sends these frames and must be able to read every answer the relay gives it, with a
// delegate watching the same mailbox at the same time.

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct LiteBeat {
    mailbox: String,
    device: String,
    state: String,
    seq: u64,
    at_ms: u64,
    sig: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct LitePutPass {
    id: String,
    pass_pub_hex: String,
    sig_hex: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct LiteMailItem {
    seq: u64,
    envelope: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct LiteStatusAsk {
    mailbox: String,
    at_ms: u64,
    pass_pub: String,
    sig: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum LiteFrame {
    Register {
        cert: String,
        sig: String,
        passes: Vec<String>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        visibility: String,
    },
    Registered {
        mailbox: String,
        #[serde(default)]
        expires_after_ms: i64,
    },
    Put {
        envelopes: Vec<serde_json::Value>,
        passes: Vec<LitePutPass>,
    },
    PutResult {
        #[serde(default)]
        items: Vec<serde_json::Value>,
    },
    Fetch {
        mailbox: String,
        since_seq: u64,
        ack: Vec<String>,
    },
    Wait {
        mailbox: String,
        since_seq: u64,
        wait_ms: u64,
    },
    Mail {
        #[serde(default)]
        mailbox: String,
        #[serde(default)]
        items: Vec<LiteMailItem>,
        #[serde(default)]
        next_seq: u64,
    },
    Beat {
        beat: LiteBeat,
    },
    BeatOk {
        #[serde(default)]
        results: Vec<String>,
    },
    Status {
        items: Vec<LiteStatusAsk>,
    },
    StatusList {
        #[serde(default)]
        items: Vec<serde_json::Value>,
    },
    Error {
        #[serde(default)]
        code: String,
        #[serde(default)]
        message: String,
    },
}

async fn lite(s: &mut KeepAlive, f: LiteFrame) -> LiteFrame {
    let v = serde_json::to_value(&f).unwrap();
    let answer = s.request(&v).await.unwrap();
    serde_json::from_value(answer.clone()).unwrap_or_else(|e| panic!("Lite can't read {answer}: {e}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn lite_keeps_working_with_a_delegate_on_the_same_mailbox() {
    use veasna_mailbox::presence::sign_lookup;
    use veasna_mailbox::status::{BeatState, sign_beat};
    let dir = tempfile::tempdir().unwrap();
    let relay = veasna_relay::start(&config(dir.path())).await.unwrap();
    let url: RelayUrl = format!("http://{}", relay.http_addr().unwrap()).parse().unwrap();
    let relay_id = *relay.endpoint().unwrap().endpoint.id().as_bytes();
    let b = bob();

    // Bob on Lite registers with Lite's frame.
    let (_p, mut bob_lite) = session(&relay, &url, SecretKey::generate()).await;
    let challenge = bob_lite.challenge().unwrap();
    let r = lite(
        &mut bob_lite,
        LiteFrame::Register {
            cert: hex::encode(&b.cert),
            sig: sign_register(&[11; 32], &relay_id, &challenge),
            passes: vec![hex::encode(&pass_public(&b.pass_seed))],
            visibility: String::new(),
        },
    )
    .await;
    assert!(
        matches!(&r, LiteFrame::Registered { mailbox, .. } if *mailbox == b.tag),
        "{r:?}"
    );

    // An agent holds a delegation for the same mailbox (a Nokor device of the same person).
    let agent_key = SecretKey::generate();
    let agent_id = *agent_key.public().as_bytes();
    let (_a, mut agent) = session(&relay, &url, agent_key).await;
    let now = now_ms();
    let token: Delegation = sign_delegation(&[11; 32], &relay_id, &b.tag_b, &agent_id, now, now + 60_000);
    let r = agent
        .mailbox(&MailboxFrame::Delegate {
            delegations: vec![token],
        })
        .await
        .unwrap();
    assert!(
        matches!(&r, MailboxFrame::Delegated { results } if results[0].ok),
        "{r:?}"
    );

    // Alice on Lite puts mail with Lite's frame; Bob on Lite waits and gets it.
    let (_al, mut alice_lite) = session(&relay, &url, SecretKey::generate()).await;
    let pass = MailPass::new(&b.pass_seed, &hex::encode(&[7; 32])).unwrap();
    let r = lite(
        &mut alice_lite,
        LiteFrame::Put {
            envelopes: vec![envelope(7, &b.tag)],
            passes: vec![LitePutPass {
                id: pass.id.clone(),
                pass_pub_hex: pass.pass_pub_hex.clone(),
                sig_hex: pass.sig_hex.clone(),
            }],
        },
    )
    .await;
    assert!(
        matches!(&r, LiteFrame::PutResult { items } if items[0]["ok"] == true),
        "{r:?}"
    );
    let r = lite(
        &mut bob_lite,
        LiteFrame::Wait {
            mailbox: b.tag.clone(),
            since_seq: 0,
            wait_ms: 2_000,
        },
    )
    .await;
    let LiteFrame::Mail { items, .. } = r else {
        panic!("{r:?}")
    };
    assert_eq!(items.len(), 1);

    // The agent sees the same mail; Lite's own fetch keeps its `fetched` stamp.
    let r = agent
        .mailbox(&MailboxFrame::Fetch {
            mailbox: b.tag.clone(),
            since_seq: 0,
            ack: vec![],
        })
        .await
        .unwrap();
    let MailboxFrame::Mail { items, .. } = r else {
        panic!("{r:?}")
    };
    assert_eq!(items.len(), 1);
    assert!(
        items[0].stamps.iter().any(|s| s.ev == StampEvent::Fetched),
        "Lite's own fetch stamps it"
    );

    // Beats and status read as before.
    let beat = sign_beat(&[11; 32], &b.tag_b, BeatState::Active, 1, now_ms());
    let beat: LiteBeat = serde_json::from_value(serde_json::to_value(&beat).unwrap()).unwrap();
    let r = lite(&mut bob_lite, LiteFrame::Beat { beat }).await;
    assert!(
        matches!(&r, LiteFrame::BeatOk { results } if results == &vec!["ok".to_string()]),
        "{r:?}"
    );
    let at = now_ms();
    let r = lite(
        &mut alice_lite,
        LiteFrame::Status {
            items: vec![LiteStatusAsk {
                mailbox: b.tag.clone(),
                at_ms: at as u64,
                pass_pub: hex::encode(&pass_public(&b.pass_seed)),
                sig: hex::encode(&sign_lookup(&b.pass_seed, &b.tag_b, at)),
            }],
        },
    )
    .await;
    assert!(
        matches!(&r, LiteFrame::StatusList { items } if items[0]["state"] == "online"),
        "{r:?}"
    );

    // Lite acknowledges; the mail is gone for the delegate too.
    let r = lite(
        &mut bob_lite,
        LiteFrame::Fetch {
            mailbox: b.tag.clone(),
            since_seq: 0,
            ack: vec![hex::encode(&[7; 32])],
        },
    )
    .await;
    assert!(
        matches!(&r, LiteFrame::Mail { items, .. } if items.is_empty()),
        "{r:?}"
    );
    let r = agent
        .mailbox(&MailboxFrame::Fetch {
            mailbox: b.tag.clone(),
            since_seq: 0,
            ack: vec![],
        })
        .await
        .unwrap();
    assert!(
        matches!(&r, MailboxFrame::Mail { items, .. } if items.is_empty()),
        "{r:?}"
    );
}
