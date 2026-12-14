//! The presence mesh (`presence_mesh`, PROTOCOL.md; ImCloud nokor #36): a relay forwards a
//! contact's presence `lookup` to its presence peers and merges their answers, so an app asks one
//! relay (its own home relay) where a person's devices are online anywhere in the mesh.
//!
//! Only lookups travel between relays, never mail. The lookup is forwarded unchanged (`hops: 1`):
//! each peer checks the contact pass against its own registration of the mailbox, as for any
//! client. A peer session is kept open (pinged every 25 s), so a forwarded lookup costs one round
//! trip between relays.

use std::{collections::HashSet, sync::Arc, time::Duration};

use anyhow::{Result, anyhow};
use iroh::{
    Endpoint, EndpointAddr, PublicKey, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr,
    endpoint::presets,
};
use tokio::sync::{Mutex, OnceCell};
use veasna_mailbox::{
    hex as mhex,
    presence::SeenDevice,
    proto::{self, MailboxFrame},
};

use crate::endpoint::{ALPN, KeepAlive};

/// How long a forwarding relay waits for its peers.
pub const PEER_WAIT: Duration = Duration::from_millis(1_500);
/// How often peer sessions are pinged (kept open).
const PEER_PING: Duration = Duration::from_secs(25);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

struct Peer {
    id_hex: String,
    id: PublicKey,
    url: RelayUrl,
    /// The URL as configured (what answers name as `relay`).
    url_text: String,
    session: Mutex<Option<KeepAlive>>,
}

/// The presence peers of one relay and the sessions to them.
pub struct PresenceMesh {
    peers: Vec<Peer>,
    key: SecretKey,
    client: OnceCell<Endpoint>,
}

impl PresenceMesh {
    /// The mesh from `"<endpoint id>@<relay url>"` entries, without this relay (`me`). `None`
    /// when no other relay is listed.
    pub fn new(peers: &[String], key: &SecretKey) -> Option<Arc<Self>> {
        let me = mhex::encode(key.public().as_bytes());
        let peers: Vec<Peer> = peers
            .iter()
            .filter_map(|p| {
                let (id, url) = p.split_once('@')?;
                let id_hex = id.trim().to_lowercase();
                if id_hex == me {
                    return None;
                }
                let key = mhex::decode_array::<32>(&id_hex)?;
                Some(Peer {
                    id: PublicKey::from_bytes(&key).ok()?,
                    id_hex,
                    url: crate::endpoint::peer_relay_url(url)?,
                    url_text: url.trim().to_string(),
                    session: Mutex::new(None),
                })
            })
            .collect();
        (!peers.is_empty()).then(|| {
            Arc::new(Self {
                peers,
                key: key.clone(),
                client: OnceCell::new(),
            })
        })
    }

    /// The peers' endpoint ids (hex), whose forwarded lookups don't count against an endpoint's
    /// lookup budget.
    pub fn peer_ids(&self) -> HashSet<String> {
        self.peers.iter().map(|p| p.id_hex.clone()).collect()
    }

    async fn client(&self) -> Result<&Endpoint> {
        self.client
            .get_or_try_init(|| async {
                let map = RelayMap::empty();
                for p in &self.peers {
                    map.insert(
                        p.url.clone(),
                        Arc::new(iroh_relay::RelayConfig::new(p.url.clone(), None)),
                    );
                }
                Endpoint::builder(presets::Minimal)
                    .secret_key(self.key.clone())
                    .relay_mode(RelayMode::Custom(map))
                    .clear_ip_transports()
                    .bind()
                    .await
                    .map_err(|e| anyhow!("presence mesh: cannot start a client endpoint: {e}"))
            })
            .await
    }

    async fn open(&self, p: &Peer) -> Result<KeepAlive> {
        let client = self.client().await?;
        let target = EndpointAddr {
            id: p.id,
            addrs: [TransportAddr::Relay(p.url.clone())].into(),
        };
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, client.connect(target, ALPN))
            .await
            .map_err(|_| anyhow!("connect timed out"))??;
        KeepAlive::open_v(conn, proto::MAILBOX_VERSION).await
    }

    /// One request to a peer on its kept session (opened when needed, once again on failure).
    async fn ask(&self, p: &Peer, frame: &serde_json::Value) -> Result<serde_json::Value> {
        let mut slot = p.session.lock().await;
        for attempt in 0..2 {
            if slot.is_none() {
                *slot = Some(self.open(p).await?);
            }
            let s = slot.as_mut().expect("just opened");
            match s.request(frame).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    *slot = None;
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Err(anyhow!("unreachable"))
    }

    /// Forwards a `status` question (`hops: 1`, never forwarded again) to every peer at once and
    /// gathers their answers within [`PEER_WAIT`]. Each peer checks the asker's passes against its
    /// own registrations, so this relay learns nothing it couldn't ask itself.
    pub async fn status(
        self: &Arc<Self>,
        items: &[veasna_mailbox::status::StatusAsk],
    ) -> Vec<veasna_mailbox::status::StatusAnswer> {
        let frame = match serde_json::to_value(MailboxFrame::Status {
            items: items.to_vec(),
            hops: 1,
        }) {
            Ok(f) => f,
            Err(_) => return Vec::new(),
        };
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..self.peers.len() {
            let me = self.clone();
            let frame = frame.clone();
            tasks.spawn(async move {
                let p = &me.peers[i];
                match tokio::time::timeout(PEER_WAIT, me.ask(p, &frame)).await {
                    Ok(Ok(v)) => match serde_json::from_value::<MailboxFrame>(v) {
                        Ok(MailboxFrame::StatusList { items }) => items,
                        _ => Vec::new(),
                    },
                    _ => Vec::new(),
                }
            });
        }
        let mut out = Vec::new();
        while let Some(r) = tasks.join_next().await {
            if let Ok(items) = r {
                out.extend(items);
            }
        }
        out
    }

    /// Forwards a contact's lookup (`hops: 1`) to every peer at once and gathers what they have
    /// online within [`PEER_WAIT`]. Each device names the peer it is online at (`relay`).
    pub async fn lookup(
        self: &Arc<Self>,
        mailbox: &str,
        at_ms: i64,
        pass_pub: &str,
        sig: &str,
    ) -> Vec<SeenDevice> {
        let frame = match serde_json::to_value(MailboxFrame::Lookup {
            mailbox: mailbox.to_string(),
            at_ms,
            pass_pub: pass_pub.to_string(),
            sig: sig.to_string(),
            hops: 1,
        }) {
            Ok(f) => f,
            Err(_) => return Vec::new(),
        };
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..self.peers.len() {
            let me = self.clone();
            let frame = frame.clone();
            tasks.spawn(async move {
                let p = &me.peers[i];
                let v = tokio::time::timeout(PEER_WAIT, me.ask(p, &frame)).await;
                let devices = match v {
                    Ok(Ok(v)) => match serde_json::from_value::<MailboxFrame>(v) {
                        Ok(MailboxFrame::Seen { devices, .. }) => devices,
                        _ => Vec::new(),
                    },
                    Ok(Err(e)) => {
                        tracing::debug!(peer = %&p.id_hex[..8], "presence peer: {e:#}");
                        Vec::new()
                    }
                    Err(_) => {
                        tracing::debug!(peer = %&p.id_hex[..8], "presence peer: no answer in time");
                        Vec::new()
                    }
                };
                (p.url_text.clone(), devices)
            });
        }
        let t0 = std::time::Instant::now();
        let mut out = Vec::new();
        let mut answered = 0usize;
        while let Some(r) = tasks.join_next().await {
            if let Ok((url, devices)) = r {
                answered += 1;
                tracing::debug!(mailbox = %&mailbox[..8.min(mailbox.len())], peer = %url, online = devices.len(), "presence lookup forwarded");
                out.extend(devices.into_iter().map(|mut d| {
                    d.relay = url.clone();
                    d
                }));
            }
        }
        tracing::debug!(
            mailbox = %&mailbox[..8.min(mailbox.len())],
            peers = self.peers.len(),
            answered,
            online = out.len(),
            ms = t0.elapsed().as_millis() as u64,
            "presence lookup through the mesh"
        );
        out
    }

    /// Keeps the peer sessions open: a ping every 25 s (a closed one opens again on the next
    /// lookup).
    pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(PEER_PING);
            loop {
                t.tick().await;
                for p in &me.peers {
                    let mut slot = p.session.lock().await;
                    if slot.is_none() {
                        match me.open(p).await {
                            Ok(s) => *slot = Some(s),
                            Err(e) => {
                                tracing::debug!(peer = %&p.id_hex[..8], "presence peer down: {e:#}");
                                continue;
                            }
                        }
                    }
                    if let Some(s) = slot.as_mut()
                        && s.ping().await.is_err()
                    {
                        *slot = None;
                    }
                }
            }
        })
    }
}

/// Merges answers: one entry per device, the most recently heard first.
pub fn merge(mut all: Vec<SeenDevice>) -> Vec<SeenDevice> {
    all.sort_by_key(|d| std::cmp::Reverse(d.last_seen_ms));
    let mut seen = HashSet::new();
    all.retain(|d| seen.insert(d.device.clone()));
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(d: &str, at: i64, relay: &str) -> SeenDevice {
        SeenDevice {
            device: d.into(),
            endpoint: "e".into(),
            last_seen_ms: at,
            caps: Vec::new(),
            home: String::new(),
            relay: relay.into(),
        }
    }

    #[test]
    fn merge_keeps_the_freshest_entry_of_each_device() {
        let m = merge(vec![dev("a", 10, "n0"), dev("b", 30, "n0"), dev("a", 20, "n1")]);
        assert_eq!(m.len(), 2);
        assert_eq!((m[0].device.as_str(), m[0].relay.as_str()), ("b", "n0"));
        assert_eq!((m[1].device.as_str(), m[1].relay.as_str()), ("a", "n1"));
    }

    #[test]
    fn peer_urls_drop_the_relay_path_iroh_adds_itself() {
        use crate::endpoint::peer_relay_url;
        assert_eq!(
            peer_relay_url("https://n1.example.com/relay")
                .unwrap()
                .to_string(),
            "https://n1.example.com/"
        );
        assert_eq!(
            peer_relay_url("https://n1.example.com/relay/")
                .unwrap()
                .to_string(),
            "https://n1.example.com/"
        );
        assert_eq!(
            peer_relay_url("https://n1.example.com/").unwrap().to_string(),
            "https://n1.example.com/"
        );
        assert_eq!(
            peer_relay_url("http://127.0.0.1:3340").unwrap().to_string(),
            "http://127.0.0.1:3340/"
        );
        assert_eq!(
            peer_relay_url("https://x.example/a/relay").unwrap().to_string(),
            "https://x.example/a/"
        );
    }

    #[test]
    fn this_relay_is_left_out_of_its_own_peers() {
        let key = SecretKey::from_bytes(&[7; 32]);
        let me = mhex::encode(key.public().as_bytes());
        let other = mhex::encode(SecretKey::from_bytes(&[8; 32]).public().as_bytes());
        assert!(PresenceMesh::new(&[format!("{me}@https://n0.example/relay")], &key).is_none());
        let m = PresenceMesh::new(
            &[
                format!("{me}@https://n0.example/relay"),
                format!("{other}@https://n1.example/relay"),
            ],
            &key,
        )
        .unwrap();
        assert_eq!(m.peer_ids(), HashSet::from([other]));
    }
}
