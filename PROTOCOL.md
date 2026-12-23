# The ImCloud relay protocol (`imcloud/relay/1`)

`veasna-relay` speaks two protocols:

1. **The standard iroh relay protocol**, unchanged. Any iroh 1.5 client can use the relay like
   any other iroh relay, and access control decides who may connect.
2. **The ImCloud relay protocol**, described here. It is optional (`[endpoint] enabled = true`)
   and open, so ImCloud apps, Veasna Messenger Lite and any other client can use it. A relay
   without it is still a plain relay.

This document is the reference for client authors. The server side is in
[`src/endpoint.rs`](src/endpoint.rs), with a small client (`KeepAlive`) that the tests use.

## Finding the endpoint

The relay runs an iroh endpoint of its own, reached **through the relay itself**. A client
learns about it in two ways:

- `GET https://HOST/imcloud/v1/caps` (with `[files] enabled`). When no `caps_json` file is
  configured, the relay serves:

  ```json
  {
    "v": 1,
    "features": ["keepalive"],
    "endpoint_id": "64 hex characters",
    "alpn": "imcloud/relay/1",
    "relay_url": "https://HOST/relay"
  }
  ```

- ImCloud's signed relay list (`/relays.json`), whose entries may carry `features`. Apps trust
  that list's signature, not the relay.

The client then connects with ALPN `imcloud/relay/1` to
`EndpointAddr { id: endpoint_id, addrs: [Relay(relay_url)] }`. iroh's TLS handshake proves the
endpoint id, so a client knows it reached this relay's endpoint and nothing else.

## Access

The endpoint admits exactly the clients the relay admits (`[access]`: allowlist, denylist or
open). A refused client can't reach it at all, since it can't use the relay. The relay's own
endpoint is always admitted to its relay. The relay closes:

- a connection it doesn't admit, with code `1`;
- a connection over `[endpoint] max_sessions`, with code `2`;
- a session that sends no frame for `idle_secs` (default 90 s).

## Framing

The client opens **one bidirectional stream** per session. Each frame is a 4-byte big-endian
length followed by a JSON object of at most 16 KiB (1 MiB once version 2 is agreed) with a string field `t`. Unknown fields are
ignored. A frame whose `t` the relay doesn't know is answered with
`{"t":"error","code":"unknown","message":"…"}` and the session goes on, so a newer client can
probe a relay for features.

## Version 1: keep-alive

iroh closes a connection to a relay that isn't the client's home relay after 60 s without
outgoing traffic (`RELAY_INACTIVE_CLEANUP_TIME` in iroh 1.5). Incoming traffic does not reset
that timer. A client that relies on this relay alone (no other server or agent to reach it)
keeps the relay connection alive by keeping a session open and pinging it.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"hello","v":1}` | First frame: the highest version the client speaks |
| | `"trace":true` (optional) | This device takes part in a test period: a relay with `[endpoint.trace]` on may write down envelope ids and times of this session. Left out, nothing is written; older relays ignore it |
| relay → client | `{"t":"welcome","v":1,"features":["keepalive"],"ping_secs":25,"idle_secs":90}` | The version used, the features on, how often to ping, when an idle session closes |
| client → relay | `{"t":"ping","n":7}` | Keep-alive; send one every `ping_secs` |
| relay → client | `{"t":"pong","n":7}` | Echo of `n`; the client can time the round trip |
| relay → client | `{"t":"error","code":"…","message":"…"}` | A frame the relay didn't take; the session stays open |

A phone in the background still depends on its operating system: when the OS suspends the app,
the session ends and the relay closes it after `idle_secs`.

## Version 2: the secured mailbox (`mailbox`)

Offered when the relay runs with `[endpoint.mailbox] enabled`. A client asks for it with
`{"t":"hello","v":2}`; the relay answers `v: 2` with `"mailbox"` in `features` and a
`challenge` (32 random bytes, hex), or `v: 1` when the mailbox is off. Once version 2 is agreed,
frames may be up to **1 MiB** (mail carries whole envelopes). The rules, passes, stamps and
frames are the open crate `veasna-mailbox` in this repository.

Formats are those of ImCloud (its SPEC §6.23.2, §6.23.8.5, §6.23.17). Hex is lowercase.

- **Device certificate (200 bytes):** `"imcloud-dcert-v1" ‖ root_pub (32) ‖ device_sign_pub (32) ‖
  device_enc_pub (32) ‖ seq (8 BE) ‖ issued_at_ms (8 BE) ‖ expires_at_ms (8 BE) ‖ root_sig (64)`,
  the root's Ed25519 signature over the first 136 bytes.
- **Mailbox tag:** `SHA-256("imcloud-mailbox-v1\0" ‖ root_pub)`.
- **Contact pass:** the owner derives `seed = HKDF-SHA256(salt = "imcloud-contact-pass-v1",
  ikm = owner's root seed, info = contact's root_pub)` (32 bytes) and gives it to the contact;
  the pass key is the Ed25519 key of that seed. A pass signature over an envelope is
  `Ed25519(seed, "imcloud-mailbox-pass-v1\0" ‖ envelope id (32))`.
- **Registration signature:** `Ed25519(device signing key, "imcloud-relay-register-v1\0" ‖
  relay endpoint id (32) ‖ challenge (32))`, so it is good for one relay and one session only.
- **Post-quantum registration signature (optional):** `pq_key` is the device's ML-DSA-65 key
  (FIPS 204; `ξ = HKDF-SHA256(salt = "imcloud-mldsa-device-v1", ikm = device signing seed,
  info = device signing public key)`, `KeyGen_internal(ξ)`) and `pq_sig` its signature over the
  same bytes with `ctx = "imcloud-relay-register-pq-v1"`, both hex. The relay pins a device's key at
  its first registration that carries one and refuses that device's registrations without it (or
  with another key) from then on, so a forger who broke only Ed25519 can't take over the mailbox.
  Clients that send no `pq_key` keep working until they do.
- **Transit stamp:** `{holder, env, ev, at_ms, sig}` with `ev` one of `held`, `fetched`,
  `forwarded` and `sig = Ed25519(holder key, "imcloud-transit-stamp-v1\0" ‖ holder (32) ‖
  env id (32) ‖ ev byte (held 1, fetched 2, forwarded 3) ‖ at_ms (8 BE))`. The relay's holder key
  is its endpoint id.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"register","cert":"…","sig":"…","passes":["…"],"visitor":false,"pq_key":"…","pq_sig":"…"}` | Register the caller's own mailbox. `pq_key`, `pq_sig` (optional): see above. `passes` (optional): the public halves of the passes it accepts; absent keeps the earlier list. A new mailbox is secured from the start. `visitor`: a visitor on a local assist relay |
| relay → client | `{"t":"registered","mailbox":"…","root":"…","expires_after_ms":…,"secured":true,"passes":12}` | The tag, and how long the registration lasts without use (30 days; 7 days while it was never used after its first hour and holds no mail; 1 hour for visitors) |
| client → relay | `{"t":"put","envelopes":[{…}],"passes":[{"id":"…","pass_pub_hex":"…","sig_hex":"…","slot":"…"}]}` | Leave mail (at most 64 envelopes). Each envelope is a JSON object with at least `id` and `mailbox_tag` (64 hex each); `expires_at_ms`, when set, shortens how long it is kept. Optional `slot` on a listed contact pass (32 lowercase hex chars, derived by the sender as `SHA-256("nokor-slot-v1" ‖ pass_seed ‖ type)[..16]`) enables latest-wins replacement per `(mailbox, pass_pub_hex, slot)`: a newer or equal `hlc_ms` replaces the held envelope (and deletes its disk file), while a strictly older `hlc_ms` is refused as `duplicate`. Anything else is opaque to the relay |
| relay → client | `{"t":"put_result","items":[{"id":"…","ok":true,"stamp":{…}}]}` | Per envelope: taken (with the `held` stamp) or refused with a `reason`: `full`, `not_registered`, `no_pass`, `rate_limited`, `invalid`, `intro_pending`, `duplicate` (held now, or fetched by its owner within the last 7 days while the relay signs stamps) |
| client → relay | `{"t":"fetch","mailbox":"…","since_seq":0,"ack":["id",…]}` | Mail after `since_seq` of a mailbox **this session registered**, after deleting the acknowledged ids |
| client → relay | `{"t":"wait","mailbox":"…","since_seq":0,"wait_ms":25000}` | Like `fetch`, but waits up to 25 s for mail when there is none; answered as soon as mail arrives |
| relay → client | `{"t":"mail","mailbox":"…","items":[{"seq":…,"envelope":{…},"stamps":[…]}],"next_seq":…}` | Oldest first, at most 200 and at most 768 KiB of envelopes (always at least one; ask again from `next_seq` for the rest); each fetched envelope gets a `fetched` stamp. A client reads a `mail` frame of up to the largest envelope a sender may leave plus 64 KiB |
| client → relay | `{"t":"stamps","ids":["…"]}` | A sender asking where its mail is |
| relay → client | `{"t":"stamp_list","stamps":[…]}` | The stamps held for those ids (kept 7 days after the mail is gone) |

Rules and limits (defaults):

- Mail is taken only for registered mailboxes. A secured mailbox takes mail under a listed pass
  (300 an hour per pass), and otherwise only through its **request inbox**: 20 a day per sending
  endpoint, 60 a day in all.
- 300 envelopes an hour per mailbox, 2,000 and 32 MiB held per mailbox, 256 KiB per envelope,
  512 MiB in all, mail kept at most 7 days, 20,000 mailboxes.
- **Badge holders** hold more: on a relay that keeps the reputation ledger (§ Reputation), a
  mailbox whose owner has a badge (the newest owner-signed `veasna-honour-v1` certificate the
  ledger took names any badge, or the owner is an issuer key) holds up to 20,000 envelopes and
  128 MiB (`badge_max_mail`, `badge_max_mib`), still within the relay's total. The relay
  checks this itself at each `register`: the certificate was verified against the issuer keys
  when a client handed it in with `rep_submit`, so no new frame is needed. Storage only: the
  per-hour, per-pass and request-inbox limits are the same for everyone. A badge taken back
  takes the larger quota back at the next registration.
- A registration unused (registered again or fetched) for 30 days is dropped with its mail; one never used after its first hour that holds no mail goes after 7 days (`unused_expiry_days`), and its owner's next registration makes it again. On a
  **local assist** relay (`assist = true`, features include `"assist"`), every registration is a
  visitor's and lasts one hour after its last use.
- A client that isn't registered can still `put` and ask for `stamps`; only the owner's session
  can `fetch` and `wait`.

### Intros (`intro`)

Offered with the mailbox (features include `"intro"`). A **contact request** may carry one short
**intro message** (≤ 2,000 characters; the relay never sees the text), shown to the recipient as a
chat with Accept / Decline / Block. **One identity may have intros waiting with at most 3 people at
a time.** A contact request without an intro message is exempt and falls under the request inbox
as before.

The **sender's home relay** keeps the rule, since it sees all of that person's intros: before
sending one, the sender's app asks it for a **ticket**. A ticket names neither side:

- **Intro hash:** `h = SHA-256("imcloud-intro-v1\0" ‖ nonce (32 random bytes) ‖ recipient root_pub (32))`.
  The nonce travels inside the sealed contact request, so only the recipient (and the relay that
  holds the recipient's mailbox) can check that a ticket is for them; a ticket is good for one
  recipient only.
- **Ticket:** `{issuer, h, issued_ms, expires_ms, sig}`, `sig = Ed25519(issuer key,
  "imcloud-intro-ticket-v1\0" ‖ issuer (32) ‖ h (32) ‖ issued_ms (8 BE) ‖ expires_ms (8 BE))`, the
  issuer being the relay's endpoint id. It lasts 7 days.
- **Release:** on accepting, the recipient's app gives the sender `{h, nonce, cert, sig}`: its device
  certificate and `sig = Ed25519(device signing key, "imcloud-intro-release-v1\0" ‖ h)`. The relay
  checks the certificate, that `h` names its root, and the signature, then frees the slot. A
  decline frees the slot only when the ticket expires, so a sender can't tell a decline from no
  answer.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"intro_ticket","mailbox":"…","h":"…"}` | A ticket for one intro of the owner of `mailbox` (registered in this session). The same `h` again gives the same ticket |
| relay → client | `{"t":"intro_ticket_ok","ticket":{…},"open":[{"h":"…","issued_ms":…,"expires_ms":…}]}` | The ticket and the tickets now open. Refused with `{"t":"error","code":"intro_limit"}` while 3 are open |
| client → relay | `{"t":"intro_open","mailbox":"…"}` | The open tickets |
| client → relay | `{"t":"intro_release","mailbox":"…","releases":[{…}]}` | Free tickets with recipients' releases (at most 16) |
| relay → client | `{"t":"intro_open_list","open":[…]}` | The open tickets |
| client → relay | `"intros":[{"id":"…","ticket":{…},"nonce":"…","pass":{"id":"…","pass_pub_hex":"…","sig_hex":"…"}}]` in `put` | The intro of an envelope: `pass` is the sender's own contact pass for this recipient (`derive_pass_seed(sender root seed, recipient root_pub)`) over the envelope id |
| client → relay | `{"t":"intro_done","mailbox":"…","keys":["…"]}` | The owner answered intros from these pass keys, so each may send a new one |
| relay → client | `{"t":"intro_done_ok","cleared":1}` | How many were cleared |

The recipient's relay counts an intro only with a valid ticket from itself or a relay in its
`[endpoint.mailbox] intro_issuers` (ImCloud: the relays of its signed relay list) for this
mailbox's owner. It then keeps **one waiting intro per sender** in each mailbox (by the pass key;
`intro_pending` refuses another) until the owner's `intro_done` or 7 days, and takes each ticket
once (`duplicate`). Anything else, including an intro on a relay without this feature, is an
ordinary request under the request-inbox limits (which still apply to intros too: 60 a day per
mailbox). Apps show an intro's text only with a valid ticket, and keep one waiting intro per
sender themselves.

### Reputation (`reputation`)

Offered with the mailbox when `[endpoint.reputation] enabled = true` (features include
`"reputation"`). Only relays in the signed relay list turn it on. The records, the score formula,
the levels and the `@@username` rules are in veasna-core PROTOCOL.md §2.7 (ImCloud Issue #444);
this section covers only the frames.

A member proves who they are by registering their mailbox in the session (`register`). Frames
that act for a person take an optional `root` (one of the identities registered in this session;
the first by default). Records travel as hex.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"rep_pow","nonce":"…"}` | Proof of work for this session: `SHA-256("veasna-rep-pow-v1" ‖ welcome challenge ‖ nonce)` starts with `pow_bits` zero bits (default 16; nonce ≤ 32 bytes). Needed before writing unless an identity registered here is Trusted or higher |
| client → relay | `{"t":"rep_stamp","root":"…"}` | A person's score stamp (anyone may ask). Asking for your own keeps your `@@username` active |
| relay → client | `{"t":"rep_stamp_ok","stamp":"…"}` | `veasna-score-v1`, signed by this relay's endpoint key, valid 30 days, re-signed after 7 or on any change |
| client → relay | `{"t":"rep_standing"}` | What the holder may see: score, level, badges, endorsements received with weights, grants, endorsements left, `may_pick` (`first`, `change`, `repick` or empty), `next_name_seq` (the `seq` the next `rep_name` must carry), name cert and witnesses |
| client → relay | `{"t":"rep_endorse","e":"…","stamp":"…","badges":["…"]}` | An endorsement with its evidence: the endorser's own stamp (a normal user's, ≥ 100) and their badge certificates |
| client → relay | `{"t":"rep_submit","recs":[{"rec":"…","extra":"…"}],"recalc":false}` | Other signed records: badges, owner grants, flags, revokes, moves and owner names, name witnesses, directory profiles (`extra` = the thumbnail). At most 64. `recalc: true`: the holder resubmits all their evidence (once a day, up to 500 records; dates may be old) |
| relay → client | `{"t":"rep_results","results":["new","duplicate","quota",…]}` | One result per record |
| client → relay | `{"t":"rep_name","name":"sok77","seq":1,"kind":1,"sig":"…"}` | Ask the registrar for a name. `sig` is the holder's signature over `veasna-name-req-v1 ‖ holder ‖ name ‖ seq ‖ kind`; `seq` is one more than the holder's last; `kind` 1 chosen, 3 re-pick |
| relay → client | `{"t":"rep_name_ok","cert":"…"}` | The name certificate. Errors: `not_registrar`, `name_rules`, `name_taken`, `no_change` |
| client → relay | `{"t":"rep_cert","root":"…"}` | A person's name certificate and witnesses (the certificate view) |
| relay → client | `{"t":"rep_cert_ok","cert":"…","witnesses":["…"]}` | |
| client → relay | `{"t":"rep_lookup","name":"@@sok77"}` / `{"t":"rep_search","q":"sok"}` | Directory: an exact name (every level), or a search (Trusted and above; names by prefix, display names that allow it by contains; ≥ 3 characters; a leading `@@` searches names only) |
| relay → client | `{"t":"rep_dir","results":[{"root","name","level","display","thumb"}]}` | At most 20, by level then match |
| client → relay | `{"t":"rep_thumb","sha":"…"}` | A public thumbnail by its SHA-256 → `{"t":"rep_thumb_ok","data":"…"}` |
| client → relay | `{"t":"rep_badges","root":"…"}` | A person's badge certificates → `{"t":"rep_badges_ok","certs":[…]}` (hex, oldest first). The relay keeps every certificate from a trusted issuer key (at most 32 a person) and syncs them; the newest (issued time, then serial, then the bytes) decides the badges, and one with no badges takes them all back. Apps ask here so a person can't hide a badge being taken back |
| client → relay | `{"t":"rep_witness_queue"}` | Retired: always `{"t":"rep_witness_queue_ok","certs":[]}`. The owner's keys and Verified members confirm a name peer-to-peer, the first time they and the holder have both written in a chat, and the holder hands the `veasna-name-witness-v1` record in with `rep_submit` |
| client → relay | `{"t":"rep_report","subject":"…","reason":"…"}` | Report a person to the owner's review queue (10 a day); `rep_ok` |
| client → relay | `{"t":"rep_reports"}` | The review queue, for issuer keys only → `{"t":"rep_reports_ok","reports":[…]}` |
| client → relay | `{"t":"rep_lease","rank":2}` | The device vote: the registering device takes (or keeps) its identity's task lease for an hour → `{"t":"rep_lease_ok","device":"…","until":…,"mine":true,"rank":2}`. `rank` (optional, lower is better: 0 pinned, 1 always-on desktop or agent, 2 desktop, 3 phone on Wi-Fi and charging, 4 other phone) lets a better device take a live lease over; without it a device takes only a free lease. The holder renews with its current rank |
| relay → relay | `{"t":"rep_sync","since":0,"max":500}` | The ledger after `since` → `{"t":"rep_sync_ok","items":[…],"next":…,"last":…}`. Only from relays in `[endpoint.reputation] relays` |

**What a relay keeps and checks.** Every record is checked again on every relay. An endorsement
counts only:
- from someone allowed to endorse: a badge holder, an issuer key, or a normal user with a score of
  at least 100 (by this relay's ledger or their attached stamp from a listed relay)
- within their 30-day quota
- for a person known to the relays for 7 days
- dated within the last day (a recalculation may be older)

Flags, quotas, ages and the clock are the relays' own. Grants, flags, revokes, moves and owner
names need an issuer key (`issuers`, default the owner's two keys).

**Registrars.** The first two relays in `relays` issue names: the primary at once, the backup for
automatic names after 60 s. Every listed relay witnesses the certificates it didn't issue.

**Sync.** Each relay pulls the others listed in `peers` every `sync_secs` (60), passing each record
on as it is. Endorsements carry their weight, and `seen` (first seen) and `report` entries come
from relays only.

**Limits by level.** Registering ties the session to a level, which sets:
- the largest envelope a sender may `put`: the level's relay file size, about twice that as JSON
- request-inbox messages a sender leaves per day across mailboxes: 20 / 50 / 100 / 150 / 200
- people with an intro waiting: 3 / 10 / 20 / 30 / 50

Senders that registered nothing keep the plain limits.

**Flood protection, cheapest check first:**
1. size caps before decoding
2. per-client limits per minute (`writes_per_minute` 30, `reads_per_minute` 120,
   `searches_per_minute` 30, by IP and by endpoint)
3. a block for an hour after 20 invalid records
4. proof of work for New identities
5. `busy` for searches above `ops_per_second` (500)
6. `duplicate` for records already held
7. sync only between listed relays
8. the per-person limits above

### Presence (`presence`)

Offered with the mailbox (features include `"presence"`; ImCloud nokor #22, "Pathfinder 2").
A sender asks **which devices of a person are online right now, and where**, then dials one of
them through this relay. The relay never carries the message for it.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"announce","mailbox":"…","caps":["stream"]}` | This device (the one that registered `mailbox` in this session) is online here while the session lasts. `caps` (optional, ≤ 8 short names): what it can do; `stream` = it passes mail on to the account's other online devices at once. `"hidden": true` withdraws it |
| relay → client | `{"t":"announced","mailbox":"…","online":true,"ttl_ms":90000}` | Taken |
| client → relay | `{"t":"lookup","mailbox":"…","at_ms":…,"pass_pub":"…","sig":"…"}` | Which devices of `mailbox` are online here. `sig` = Ed25519 with a **contact pass** seed over `"imcloud-presence-lookup-v1\0" ‖ mailbox tag (32) ‖ at_ms (8 BE)`. Not needed for a mailbox this session registered. `hops`: reserved (0) |
| relay → client | `{"t":"seen","mailbox":"…","devices":[{"device":"…","endpoint":"…","last_seen_ms":…,"caps":["stream"]}]}` | Most recently heard first. `device`: the signing key of its certificate; `endpoint`: the iroh endpoint its session came from |

Rules (defaults):

- A device is online from its `announce` until **90 s** after its session's last frame (sessions
  ping or `wait` every 25 s), and gone at once when the session ends or it sends `hidden`. Nothing
  is written to disk: a restart forgets presence, and devices announce again.
- A lookup is answered only for a mailbox registered in the asking session, or with a pass the
  mailbox listed at registration, and an `at_ms` within 2 minutes of the relay's clock. A
  stranger, a bad signature, an old time and an unknown mailbox all get the same empty `seen`.
- **60 lookups a minute per asking endpoint and per pass**; more get `rate_limited`.
- At most 16 devices per mailbox are kept (the newest).
- A device that doesn't want to be seen doesn't announce. Clients that don't know presence are
  never listed.

### Presence mesh (`presence_mesh`)

Offered with presence when the relay has presence peers (`[endpoint.presence] peers`; features
include `"presence_mesh"`; ImCloud nokor #36, #37). It lets an app ask **one** relay, usually its
own home relay, where a contact's devices are online **anywhere in the mesh**, and tells it the
relay each device is really reachable through. Relays still never pass messages to each other:
only answers to lookups.

**Frames (additions to the presence frames above; older relays and apps ignore them):**

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"announce","mailbox":"…","caps":["stream"],"home":"https://n0.example/relay"}` | `home` (optional, ≤ 200 bytes, `http(s)://`): the relay URL the device's iroh endpoint is homed on now. A device keeps one mailbox session per relay it uses and announces on each; `home` says which relay to dial it through, whichever relay is asked. Announce again when the home relay changes |
| client → relay | `{"t":"lookup","mailbox":"…","at_ms":…,"pass_pub":"…","sig":"…"}` | Unchanged, `hops` absent or 0. A mesh relay answers from its own table **and** asks its presence peers |
| relay → relay | the same `lookup` frame with `"hops":1` | Forwarded unchanged (same `at_ms`, `pass_pub`, `sig`) to every presence peer, in parallel, over the relay's own ALPN as a client session. A frame with `hops` ≥ 1 is answered from the local table only and never forwarded again |
| relay → client | `{"t":"seen","mailbox":"…","devices":[{"device":"…","endpoint":"…","last_seen_ms":…,"caps":["stream"],"home":"…","relay":"…"}]}` | Merged answer: one entry per `device`, the most recently heard. `relay`: the URL of the relay that has the device online (the answering relay fills its own public URL for local entries and the peer's URL for forwarded ones). `home`: as announced (empty when the device didn't say). Dial a device through `home` when present, else through `relay` |

**Authorisation is unchanged.** The signature is made with the **contact pass** seed over
`"imcloud-presence-lookup-v1\0" ‖ mailbox tag (32) ‖ at_ms (8 BE)`. Each relay checks it against
the passes the mailbox listed **at that relay**. A relay that doesn't hold the mailbox, or gets a
bad signature, answers that part empty, as before. So a forwarding relay learns nothing new: it
can't read or prove anything more than it could before, and peers see only lookups the asker
signed. A lookup a session makes for its own mailbox (`own`, no pass) is answered locally and
**not** forwarded. An app asks its own relays for its own devices.

**Rules (defaults):**

- `peers`: `"<endpoint id>@<relay url>"`, like the reputation peers. Only these relays take
  forwarded lookups from each other. A forwarded lookup from a listed peer doesn't count against
  that peer's per-endpoint budget. The per-pass budget (60 a minute) still applies on every relay.
- A forwarding relay waits for its peers for at most **1.5 s**, then answers with what it has. A
  peer that is down is skipped, with no error to the client.
- Peer sessions are kept open (pinged every 25 s), so a forwarded lookup costs one round trip
  between relays.
- Errors are as before: `rate_limited` (the asker's budget), otherwise an empty `seen`.

**What apps do (ImCloud protocol 96 and Veasna Messenger):**

1. Ask presence on the **own home relay first** when its caps list `presence_mesh`. It answers for
   the whole mesh. Fall back to the contact's listed relays (at most 2) when it doesn't, or when
   the answer is empty and the contact's relays aren't in the mesh.
2. Dial a device through its `home`, else its `relay`. Add both as path hints. iroh tries every
   known path at once, so a stale hint costs nothing.
3. Announce `home` on every relay session, and announce again when the endpoint's home relay
   changes, for example when a relay goes down and iroh moves to another.

**Hints with two relays.** Hints that name where a device can be reached carry an optional list
beside the single `relay`, which stays for older apps:

- JSON hints (the direct-P2P hello's `hint`, own-device `net_hint`): `{"relay":"<home>",
  "relays":["<home>","<second>"],"addrs":[…]}`. `relays` holds at most 2 URLs, the home relay
  first, then the second relay the device keeps a mailbox session on and announces at. Readers
  take `relays` when present, else `relay`.
- Contact cards: a new TLV tag in the card's `ext` block, **0x03 device relays**: `device_key 32 |
  n u8 (≤ 2) | (relay_len u8 | relay URL)*`. Tag 0x02 (one relay plus LAN addresses) is unchanged,
  and older readers skip tags they don't know.
- pkarr (iroh's DNS record) still publishes the **home relay only**, as iroh does. The second
  relay reaches apps through hints and presence answers.

### Online status (`presence_beat`, `presence_status`)

Offered with the mailbox (ImCloud nokor #155, veasna-relay #34). It shows a person as **online,
away or last seen** without the device holding a session open, so a phone that only wakes now and
then, or a LAN agent passing its members' status on, keeps it. Session presence (above) stays as
it is and counts as online.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"register",…,"visibility":"contacts"}` | New optional field: who may see this person's status: `public`, `contacts` (default) or `none`. Empty keeps the earlier value |
| client → relay | `{"t":"beat","beat":{"mailbox","device","state","seq","at_ms","sig"}}` | One beat from the device itself. `state`: `active`, `away` or `offline`. `sig` = Ed25519 by the **device key** over `"veasna-presence-beat-v1\0" ‖ mailbox tag (32) ‖ device (32) ‖ state (1: active 1, away 2, offline 3) ‖ seq (8 BE) ‖ at_ms (8 BE)` |
| client → relay | `{"t":"beats","items":[beat,…]}` | Beats of several devices passed on by a forwarder (a LAN agent): at most 500 a frame and 2 frames a minute per sender. The relay notes the device as reachable through the forwarder, not through itself |
| relay → client | `{"t":"beat_ok","results":["ok","ignored","refused",…]}` | One result per beat. `ok` also for a repeat (nothing changes); `ignored`: over the device's budget; `refused`: bad signature, `at_ms` more than 10 min old or 2 min ahead, or a device that didn't register this mailbox here in the last 14 days |
| client → relay | `{"t":"status","items":[{"mailbox","at_ms","pass_pub","sig"}]}` | How these people are (at most 64). `pass_pub` + `sig` as for a presence `lookup` (a contact pass over the tag and `at_ms`), needed for `contacts` |
| relay → client | `{"t":"status_list","items":[{"mailbox","state","last_seen_ms"}]}` | `state`: `online`, `away`, `offline` or `recently`. `last_seen_ms` is 0 with `recently` |

Rules (defaults):

- A beat counts **6 minutes** (`active`) or **32 minutes** (`away`) from when the relay takes it;
  `offline` ends it at once. Apps beat every 5 minutes when active and every 15 when away, plus on
  each change. The highest `seq` per device wins: a repeated or late beat changes nothing and costs
  no budget. A device with a live announced session counts as online whatever its beats say.
- A person's state is the best of their devices; `last_seen_ms` is when they were last online here
  (kept across restarts, written at most once a minute).
- Who gets a real answer: their own sessions always; anyone for `public`; a contact with a valid
  pass signature for `contacts`; nobody else for `none`. Everyone else, and an unknown mailbox,
  gets `recently`, so nobody learns whether a mailbox exists.
- Mesh relays ask their presence peers (`"hops":1`, never forwarded again) about people they
  can't show online themselves, and keep each peer answer **30 s** per (mailbox, pass). Relays
  never send beats or status to each other on their own: only answers to questions.
- **14 days:** only devices that registered the mailbox here in the last 14 days may beat, and a
  mailbox unused that long forgets its "last seen". (Passes stay with the mailbox: they also
  guard mail, which lives as long as the mailbox does.)
- **Flood protection:** 4 beats a minute per device (`offline` always taken); 120 status
  questions a minute per asking endpoint plus the presence lookup budget per pass; refused or
  over-budget beats and status questions count as strikes. More than 600 strikes in an hour block
  the endpoint (and, at 4×, its IP) for an hour, then a day, then a week; a clean week starts
  over. Blocked senders get `blocked` for these frames only.
- Nothing here can loop: beats go one way (device or forwarder → relay) and are never passed on;
  a status question goes at most one hop between listed peers; an answer never causes a question.

### Delegations (`delegate`)

Offered with the mailbox (features include `"delegate"`; ImCloud nokor #353 follow-up "Relay
Link"). A device that registered its mailbox here can let **one other endpoint** watch that mailbox
for it, for example the LAN agent the person belongs to, so the person's other devices on that
LAN get relay mail through the agent without each holding a session here. The relay keeps no
table of delegations: the delegate shows a signed token in its own session.

- **Delegation:** `{mailbox, device, delegate, issued_ms, expires_ms, sig}` (hex fields), with
  `sig = Ed25519(device signing key, "veasna-relay-delegate-v1\0" ‖ relay endpoint id (32) ‖
  mailbox tag (32) ‖ device (32) ‖ delegate endpoint id (32) ‖ issued_ms (8 BE) ‖ expires_ms (8 BE))`.
  Good for one relay, one mailbox and one delegate, for at most **7 days**.
- It counts only while `device` registered the mailbox **here** in the last 14 days (the rule for
  beats), only from the session of the `delegate` endpoint itself, and only if no later
  registration revoked it.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"delegate","delegations":[…]}` | Show delegations (at most 64 a frame, 1024 a session). The mailboxes taken may then be `fetch`ed, `wait`ed and `watch`ed in this session, and their mail acknowledged |
| relay → client | `{"t":"delegated","results":[{"mailbox","ok","reason"}]}` | One result each. `reason`: `invalid` (malformed, bad signature, another relay), `not_yours` (for another endpoint), `expired` (past `expires_ms`, longer than 7 days, or issued more than 2 minutes ahead), `not_registered` (the device didn't register here in 14 days, or it was revoked), `full` |
| client → relay | `{"t":"watch","items":[{"mailbox","since_seq"}],"wait_ms":25000}` | Waits up to 25 s until one of these mailboxes (registered or delegated in this session; at most 256) has mail after its `since_seq`. An owner may use it too |
| relay → client | `{"t":"ready","mailboxes":["…"]}` | The mailboxes that have mail now; empty when the wait ran out |
| client → relay | `{"t":"register",…,"revoke_delegates":true}` | New optional field: every delegation of this mailbox issued before now stops counting (sessions that already showed one keep it until they end) |

Rules:

- A delegate can't register the mailbox, change its passes or visibility, announce presence or
  ask for intro tickets: those stay `forbidden` as for anyone who didn't register.
- **Stamps.** A delegate's `fetch` adds no `fetched` stamp. Its **acknowledgement** does (a
  delegate acknowledges only mail a device of the person already got from it), so a sender's
  `fetched` keeps meaning that one of the person's devices has the mail, and a late copy of
  acknowledged mail is still answered `duplicate` for 7 days.
- **Flood protection:** each refused delegation is a strike against the sender, as for refused
  beats; a blocked sender gets `blocked`.
- **Clients that don't know delegations are unaffected:** nothing changes in the frames they send
  or the answers they get. A device that never signs a delegation is never watched by anyone.
- **Nothing here can loop:** a delegate only reads mail and acknowledges it; the relay never sends
  mail anywhere on its own.

### Stickers (`stickers`)

Offered with the mailbox unless the relay turns it off (`[endpoint.stickers] enabled = false`;
features include `"stickers"`). The relay keeps **P2P sticker packs** for the people who publish
them, so a sticker from a pack that lives on no server can still be shown to anyone. The pack
document, its signature and the claim are in veasna-core PROTOCOL.md §5.6.3; the open crate's
`stickers` module checks them.

**Writing** needs a mailbox session in which the publisher registered their own mailbox (a
`register` with their device certificate). Files travel as hex.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"stk_put","doc":"…","cert":"…","sig":"…"}` | Publish a pack: `doc` the pack document exactly as signed (at most 64 KiB), `cert` the signing device's certificate, `sig` its signature. A newer `version` replaces the pack; the same version with the same bytes is a no-op |
| relay → client | `{"t":"stk_put_ok","missing":["sha256",…],"claims":["…"]}` | The files the relay doesn't hold yet, and a first-seen claim for each file this person published here first |
| client → relay | `{"t":"stk_file","sha256":"…","data":"…"}` | One file of a pack published here: kept only when its length, SHA-256 and WebP header match the pack (`stk_ok`) |
| client → relay | `{"t":"stk_remove","root":"…","pack":"…"}` | Take a pack down (`root` optional: the first person registered in the session) → `stk_ok` |
| client → relay | `{"t":"stk_mine"}` | This session's people's packs here → `{"t":"stk_mine","packs":[{"key","version","used_ms"}]}` |

Errors: `invalid` (the document breaks a rule, the signature or certificate doesn't check, or a
file doesn't match), `forbidden` (the person didn't register here in this session, or no pack of
theirs lists the file), `stale` (a newer version, or other bytes for this version, is kept),
`quota` (the person keeps the most packs allowed), `full` (the relay's sticker space is full).

**Reading** is plain HTTPS on the relay's address, for anyone, as on a Nokor IM Main Server:

| Request | Answer |
|---|---|
| `GET /stickers/p/<root>/<pack>` | `{doc, cert, sig, claims, files}`: the signed document, the relay's claim for each of its files (whoever published that file here first), and how many files it holds. `ETag`; cached 5 minutes |
| `GET /stickers/f/<sha256>` | The file (`image/webp`), cached for good |

Both answer 404 when the relay doesn't keep the pack or file, or keeps no stickers.

**Claims.** The first time any pack here lists a file, the relay records the publisher and the
time, for good. A claim is `relay (32) ‖ file sha256 (32) ‖ root (32) ‖ first_ms (8 BE) ‖ sig
(64)`, `sig = Ed25519(relay endpoint key, "veasna-stclaim-v1\0" ‖ the first 104 bytes)`. A pack
that copies someone else's picture shows the other person in that file's claim.

**Keeping.** A pack and its files stay while they are used: publishing it, and every read of the
pack or of one of its files, keeps it for `keep_days` (30) more. A file no kept pack lists goes a
day after it came. Limits: 5 packs a person (`packs_per_root`), 100 stickers a pack, 256 KiB a
file, `max_mib` (2048) in all. Writes count against the session's frame limits like any other.

**Nothing here can loop:** the relay sends nothing anywhere on its own, and a read only renews the
pack it reads.

## Version 3: rendezvous slots (`rendezvous`)

Offered with `[endpoint.rendezvous] enabled = true`. Two apps that share a short code meet here:
the code names a **slot** (a number this relay handed out) and carries a secret that only the two
apps know. They run a PAKE through the slot, so the relay passes bytes it can't read or change
undetected, and then swap whatever they like (ImCloud: signed contact cards). Ranges: each relay
hands out numbers from its own range (`slots = "450-899"`), which ImCloud's signed relay list
names (`rdv_slots`), so an app knows which relay a code belongs to.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"rdv_open"}` | Open a slot; a session holds one (a new open cancels the last) |
| relay → client | `{"t":"rdv_slot","slot":482,"expires_secs":180}` | The number to read out with the secret |
| client → relay | `{"t":"rdv_join","slot":482}` | Join a slot someone read out |
| relay → client | `{"t":"rdv_joined","slot":482}` | Joined. Only the first join is taken: a later one is refused and **closes** the slot (`second_join`) |
| client → relay | `{"t":"rdv_send","slot":482,"data":"base64"}` | Pass `data` (≤ 6 KiB of text) to the other side; at most 8 per side; only after a join |
| client → relay | `{"t":"rdv_wait","slot":482,"wait_ms":30000,"joined":false}` | Wait (≤ 30 s) for messages, a close, or a join the client hasn't seen (`joined: false`) |
| relay → client | `{"t":"rdv_data","slot":482,"joined":true,"items":["…"],"closed":"done"}` | What arrived; `closed` once the slot is gone: `done`, `wrong_code`, `cancel`, `timeout`, `left`, `second_join` |
| client → relay | `{"t":"rdv_close","slot":482,"reason":"done"}` | Close it (`done`, `wrong_code`, `cancel`) |
| relay → client | `{"t":"rdv_ok","slot":482}` | Taken |

Errors: `no_such_slot` (unknown, closed, expired, or not this session's), `rate_limited`, `full`,
`invalid`. Rules and limits (defaults): a slot lasts `ttl_secs` (180) and its number isn't handed
out again before then, even once closed; a session that ends closes its slots (`left`); per client
IP and per endpoint, 5 opens and 10 joins per 10 minutes; 120 joins a minute in all. Slots are
kept in memory only. The client IP is the one the relay saw when the client connected (from
`X-Forwarded-For` behind the built-in front or a trusted proxy).

## Ephemeral shake matching (`shake`)

Offered with `[endpoint.shake] enabled = true` (off by default). Implements `veasna-core`
`PROTOCOL.md` §9.9: two devices shaking within ±10 s in the same exact 5-character lowercase
geohash `area` (~5 km × 5 km) discover each other over temporary iroh endpoint keys without
revealing their permanent account identity or endpoint.

Requires a session with a `challenge` (protocol version 2 or newer). When `[endpoint.shake]` is
enabled without `[endpoint.mailbox]`, the relay answers `v: 2` with a `challenge` and lists
`shake` in `features`. When disabled, `shake` is omitted from `features` and `shake` /
`shake_wait` frames receive `unknown`.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"shake","v":1,"at_ms":…,"session_pub":"…","name":"…","emoji":"…","area":"w281z","sig":"…"}` | Register a shake from the connection's temporary endpoint key. `sig` is Ed25519 over `"veasna-shake-v1\0" ‖ challenge(32) ‖ session_pub(32) ‖ at_ms(i64 BE) ‖ area_len(1) ‖ area`. |
| client → relay | `{"t":"shake_wait","wait_ms":10000}` | Wait up to 10 s (minimum 100 ms) for a new match. At most one wait per accepted `shake` and one active wait per connection. |
| relay → client | `{"t":"shake_matches","at_ms":…,"ttl_ms":15000,"peers":[{"session_pub":"…","endpoint":"…","name":"…","emoji":"…","delta_ms":…}]}` | Immediate answer to `shake` (`peers: []` if nobody yet), and answer to `shake_wait` on match, timeout, or expiry. |

Rules and limits: entries stay in memory only for 15 s (never logged or written to disk); exact
5-char lowercase geohash `area` required; `±5 s` clock skew; `name` ≤ 40 chars and `emoji` ≤ 16
chars with control and bidi characters stripped; at most 20 matches per response; 2 requests / 10 s
per connection (`sess:<id>`); 20 requests / 10 s per IP (IPv6 grouped by `/64`); at most 16 entries
per IP, 256 per area, and 4,096 total (evicting the oldest entry from the heaviest IP). Each match
is delivered at most once per side. A `session_pub` held by another live endpoint is refused with
`conflict`.

Errors: `bad_request`, `bad_sig`, `conflict`, `rate_limited`, `no_shake`, `already_waited`,
`already_waiting`, `invalid`, `unknown`.

## Relay admin (`admin`)

Whoever runs a relay can link their own messenger app to it as an **admin**, to see the relay's
stats and how much mail each account keeps, and to run maintenance. It is on by default
(`[endpoint.admin]`), but nobody is an admin until the host makes an invite. `admin` is never
listed in `welcome` or caps: a client finds out by trying.

**What admins can't see.** Mail is sealed end to end, and the admin view adds no way around
that: it never shows envelopes, envelope ids, senders, contact passes or stamp details. It does
show **which account (root key) keeps how much mail**, so clients should tell their users that
a relay's operator can see how much mail their account keeps on it.

### Linking an admin

1. On the relay host, `veasna-relay admin invite [--label NAME]` prints a link and a QR code:

   ```text
   veasna://relay-admin?relay=<relay URL, percent-encoded>&id=<relay endpoint id, hex>&code=<64 hex>
   ```

   `code` is 32 random bytes. The relay keeps only `SHA-256(code)`, and the invite can be
   redeemed **once**, within `invite_minutes` (15 by default). Clients also accept the same link
   with `imcloud://`.
2. The app connects to `id` through `relay` (as for any session, see "Finding the endpoint") and
   sends `admin_redeem` with the code.
3. The relay pins the app's **endpoint id** as an admin. From then on that key, proven by the
   QUIC handshake of every connection, is the credential: there is no token to keep or leak.
   Admin access **does not expire**. It ends when the host runs `veasna-relay admin revoke <id>`
   or an admin sends the `revoke` action (an app can revoke itself to unlink).

### Frames

Admin frames work in a session of any version. Every frame's `t` starts with `admin_`. Answers
may be up to 1 MiB, so a client should read them with the version-2 size limit.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"t":"admin_redeem","code":"…","label":"Pixel 8"}` | Redeem an invite; `label` is used when the invite has none |
| relay → client | `{"t":"admin_linked","admin":{…},"endpoint_id":"…","public_url":"…","version":"0.2.0"}` | The caller is an admin now (`admin` as in `admin_admins_ok`) |
| client → relay | `{"t":"admin_stats","history":"none"}` | Stats now; `history` `day` adds one sample a minute for 24 h, `month` one an hour for 30 days |
| relay → client | `{"t":"admin_stats_ok","stats":{…},"history":[…]}` | See below |
| client → relay | `{"t":"admin_usage","sort":"bytes","offset":0,"limit":200}` | Mail usage per account, one page (`limit` at most 200); `sort`: `bytes`, `mail`, `oldest`, `last_seen`, `registered` |
| relay → client | `{"t":"admin_usage_ok","total":12,"offset":0,"items":[…]}` | See below |
| client → relay | `{"t":"admin_audit","limit":100,"before_ms":…}` | The newest audit entries (at most 500), older than `before_ms` when set |
| relay → client | `{"t":"admin_audit_ok","entries":[{"at_ms":…,"admin":"…","action":"…","target":"…","detail":"…"}]}` | Newest first; `admin` is an endpoint id, or `cli` for the host |
| client → relay | `{"t":"admin_admins"}` | Admins and blocks |
| relay → client | `{"t":"admin_admins_ok","admins":[{"id":"…","label":"…","added_ms":…,"last_used_ms":…,"you":true}],"blocks":{"endpoints":[{"id":"…","at_ms":…,"by":"…"}],"roots":[…]}}` | `you` marks the caller |
| client → relay | `{"t":"admin_action","action":"…","target":"…","label":"…"}` | Run an action (below) |
| relay → client | `{"t":"admin_action_ok","action":"…","target":"…","changed":2,"bytes":5120,"invite":"…"}` | `changed`: items affected; `bytes`: bytes freed; `invite`: the link, for `invite` |

Errors are `error` frames: `forbidden` (the caller isn't an admin: the answer to **every**
admin frame, known or not, and to a bad, used or expired code), `invalid`, `not_found`,
`unavailable` (for example usage on a relay without the mailbox), `rate_limited`, `failed`.

**Stats** (`stats`), counts only: `version`, `started_ms`, `uptime_secs`, `features`, `tls`,
`quic`, `cert_expires_ms` (the TLS certificate's expiry, when the relay can read it), `access`
(`mode`, `list_size`, `connections`, `endpoints`, `allowed_total`, `denied_total`,
`over_capacity_total`), `list` (endpoint list sources), `sessions`, `max_sessions`,
`peak_connections`, `traffic` (`bytes_in`, `bytes_out`, `packets_in`, `packets_out`,
`packets_dropped`, `bytes_rate_limited`, `conns_rate_limited`), `mailbox` (`mailboxes`,
`max_mailboxes`, `mail`, `bytes`, `max_bytes`, `visitors`, `badged`, `blocked_roots`, `online` (accounts with a device online),
`online_devices` (devices online now, each counted once), `peak_online_devices_day`,
`peak_online_devices_month`, `put`, `fetched`, `refused` by reason, `lookups_rate_limited`) and `admin_requests`. Counters
count since the relay started. A client ignores fields it doesn't know.

**History samples:** `{at_ms, connections, endpoints, sessions, mailboxes, mail, mail_bytes,
bytes_in, bytes_out, denied, over_capacity, put, refused, online_devices, online_accounts}`
(the last two are 0 from relays older than these fields). The counters (`bytes_*`, `denied`,
`over_capacity`, `put`, `refused`) are what happened during the sample's interval (a minute or
an hour). The rest is the value at its end, except `connections`, `endpoints`, `sessions`, `online_devices` and
`online_accounts` in hour samples, which are the hour's highest. History is kept in memory and starts again when the
relay restarts.

**Usage rows:** `{mailbox, root, mail, bytes, oldest_ms, newest_ms, registered_ms, last_seen_ms,
expires_ms, max_mail, max_bytes, secured, passes, visitor, pq_pinned, badge, level}`. `root` is
the account's root public key. `passes` is a count, `level` the owner's reputation level (when
the relay keeps the ledger), and `max_*` is this mailbox's quota (the badge quota for badge
holders). Clients may show an account's public `@@name` or profile name next to `root` when they
know one; the relay never looks names up.

**Actions:**

| `action` | `target` | Does |
|---|---|---|
| `clear_mailbox` | mailbox tag | Deletes its mail (lost for good; ask the user first). The registration stays |
| `drop_mailbox` | mailbox tag | Drops the registration with its mail; its owner can register again |
| `block_endpoint` / `unblock_endpoint` | endpoint id | The relay refuses (or admits again) this endpoint whatever the access mode. The relay itself and admins can't be blocked |
| `block_root` / `unblock_root` | account root | Drops the account's mailbox; its registrations are refused (`blocked`) until unblocked |
| `reload` | — | Re-reads the endpoint lists and served files now |
| `prune` | — | Drops expired mail and lapsed registrations now |
| `invite` | — | Makes a one-time invite for another admin (`label`); the link comes back in `invite` |
| `revoke` | admin endpoint id | Removes an admin (yourself too) |

Every redeem and action is appended to the relay's audit log, which admins read with
`admin_audit`. Entries name the admin, the action and its target, never mail content.

**Limits:** 5 redeem attempts per endpoint and per IP, and 30 in all, per 10 minutes. Each admin
may send 50 admin frames per 10 seconds. The `invite` action is limited further: each admin
may hold 3 unused, unexpired invites at a time (32 for the whole relay) and make 6 per hour; more
get `rate_limited`, and a refused invite is not written to the audit log. Invites the host makes
with the CLI are not limited. Clients that invite their own other devices back off on their own
and treat `rate_limited` as "try later". None of this changes the relay's other limits.

## Coming next

- **`assist`, layer 2.** A local assist relay on a shop's or office's LAN that also relays media
  and calls in one hop (prototype first).

## Compatibility rules

- The iroh relay protocol is never changed. Clients that don't know this protocol use the relay
  as a plain relay.
- New features add frames and fields. A field a client doesn't know is ignored, and a frame the
  relay doesn't know gets an `unknown` error.
- A change that would break version-1 clients gets a new ALPN (`imcloud/relay/2`). The relay
  then offers both.
