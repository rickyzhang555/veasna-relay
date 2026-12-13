# veasna-relay

A small, access-controlled [iroh](https://github.com/n0-computer/iroh) relay server for
Veasna apps and agents.

When two devices can't reach each other directly (NAT, firewalls, mobile networks), iroh
falls back to a relay that forwards their packets. Those packets are end-to-end encrypted
QUIC, so the relay **cannot read them**. It only sees which endpoint IDs talk to each other,
their IP addresses and how much traffic they send. `veasna-relay` wraps the upstream
[`iroh-relay`](https://crates.io/crates/iroh-relay) server with:

- **Access control by endpoint ID.** Allowlist (default), denylist, or open. Clients are
  identified by the Ed25519 key they prove in the relay handshake, so any iroh client works
  with no tokens or extra setup.
- **Hot-reloaded multi-source endpoint lists.** Merge a single file (`list_file`), a directory
  of `*.txt` files (`list_dir`), inline entries (`endpoints`), and an optional signed HTTPS URL
  (`list_url`). Re-read on change and on `SIGHUP`. Each source keeps its own last good copy on
  error, so a typo in one file can neither open the relay up nor drop the other sources.
- **Connection caps and rate limits.** You can set a total cap, a per-endpoint cap and a
  per-connection receive rate. Rate limits are mandatory in open mode.
- **TLS and standalone QUIC address discovery.** Let's Encrypt (ACME), a fixed certificate, or
  a certificate that a separate renewer (such as certbot) updates on disk. QUIC address
  discovery (UDP 7842) can run both with `[tls]` and standalone behind a reverse proxy.
- **Optional discovery files (`[files]`).** Serve ImCloud's pre-signed `relays.json`,
  `announcements.json`, and `caps.json` (`/imcloud/v1/caps`) as opaque JSON bytes with CORS,
  `ETag`/`If-None-Match` (304) and hot-reload. The relay never signs or verifies them.
- **ImCloud relay protocol (`[endpoint]`, optional).** The relay runs an iroh endpoint of its
  own that speaks the open [ImCloud relay protocol](PROTOCOL.md) (`imcloud/relay/1`). Version 1
  carries keep-alive sessions, so a client that relies on this relay alone stays reachable (iroh
  drops an idle relay connection after 60 s). The endpoint is announced in the generated
  `/imcloud/v1/caps`, and it admits exactly the clients the relay admits. Version 2 adds the
  secured mailbox (below).
- **`/healthz`.** Reports counters only (including `tls`, `quic`, and per-source list counts),
  never endpoint IDs, and binds to localhost by default. Optional Prometheus metrics come from
  iroh-relay.
- **Packaging.** A distroless Docker image, a hardened systemd unit and a single static-ish binary.

It speaks the standard iroh 1.5 relay protocol: clients add its URL to their relay map like
any other iroh relay.

## The secured mailbox: only your contacts can leave you mail

veasna-relay can hold offline mail while your devices are away (`[endpoint.mailbox]`), and it
is **secured by default**:

- **Only your contacts can leave you mail.** When you approve someone, your app gives them an
  anonymous *contact pass*, a key derived from your identity and theirs. Each piece of mail
  they leave is signed with it, and the relay takes mail only under a pass your mailbox lists.
- **The relay can't tell who your contacts are.** Your mailbox lists only the passes' public
  halves: random-looking keys, with no names and no identity keys. Mail itself is sealed end to
  end; the relay can't read it or see who sent it.
- **Strangers get a small request inbox**, for contact requests only (20 a day per sender, 60
  a day in all). Removing a contact drops their pass at your next registration, and their mail
  is refused from then on.
- **Signed transit stamps.** The relay signs when it took each message and when your device
  fetched it, so the sender's app can show where a message waited, never who you are.
- **One connection.** The mailbox runs on the same `imcloud/relay/1` session as the
  keep-alive, and a waiting device gets new mail at once.

The open crate [`veasna-mailbox`](crates/veasna-mailbox) holds the rules, passes, stamps and
frames; ImCloud's Mini LAN Agent links the same crate. The protocol is in [PROTOCOL.md](PROTOCOL.md).

## Relay admin: your relay in your messenger app

Link your own messenger app to the relay you run and see how it's doing:

```bash
# systemd: run it as the relay's user, with its config
sudo -u veasna-relay veasna-relay --config /etc/veasna-relay/config.toml admin invite --label "My phone"
# docker: the container already knows its config
docker exec veasna-relay veasna-relay admin invite --label "My phone"
```

The command prints a link and a QR code. In your app, tap **Add** (next to the pen beside search)
and paste the link or scan the code within 15 minutes; it works once. The relay's admin page
shows up in the app's Settings once a relay is linked, and your other devices are linked too. Your app's device key becomes an admin and stays one until
you run `veasna-relay admin revoke <id>` (see `admin list`) or unlink in the app. Admins see:

- **stats**: uptime, version, devices and accounts online now (with the day's and month's peak), connections, traffic, rate limiting, mailbox totals, refusals by
  reason and certificate expiry, with charts for the last day and month;
- **mail usage per account**: which account (root key) keeps how much mail, how old it is and
  how much of its quota it uses. Never message content, senders or contact passes. Tell your
  users this: a relay's operator can see how much mail each account keeps on it;
- **maintenance**: clear or drop a mailbox, block or unblock an endpoint or an account, reload the
  lists, clean up expired mail, invite and revoke admins.

Every action goes to `audit.log` in `[endpoint.admin] dir` (`veasna-relay admin audit`). The
frames are in [PROTOCOL.md](PROTOCOL.md#relay-admin-admin).

## Quick start

```bash
cargo run --release -- --dev
```

This runs an **open** relay on `http://127.0.0.1:3340` over plain HTTP, rate limited, for
local testing only. Point an iroh endpoint at it:

```rust
let map = iroh::RelayMap::empty();
let url: iroh::RelayUrl = "http://127.0.0.1:3340".parse()?;
map.insert(url.clone(), std::sync::Arc::new(iroh_relay::RelayConfig::new(url, None)));
let ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
    .relay_mode(iroh::RelayMode::Custom(map))
    .bind()
    .await?;
```

## Running in production

1. Copy [`config.example.toml`](config.example.toml) to `/etc/veasna-relay/config.toml`.
2. Put the endpoint IDs allowed to use the relay in `/etc/veasna-relay/endpoints.txt`
   (see [`endpoints.example.txt`](endpoints.example.txt)), or point `access.list_dir` at a
   directory where local agents write `*.txt` files. `veasna-relay endpoint-id <id>` checks
   and normalizes an ID.
3. Choose a deployment layout below: **relay-owned TLS** or **reverse-proxy fronted** (nginx / Caddy).
4. Check it: `veasna-relay --config /etc/veasna-relay/config.toml check-config`.
   `check-config` also verifies TLS/QUIC certificates (presence, key match, TLS 1.3 support, and
   that the certificate covers any configured `hostnames`).
5. Start it with Docker or systemd (below). ImCloud clients use `https://relay.example.com/relay`.

Open these firewall ports: `80/tcp` (HTTP, captive-portal probe), `443/tcp` (HTTPS) and, with
QUIC address discovery, **`7842/udp`**.

> **Note on QUIC address discovery (QAD):** Clients must be told the relay's QUIC port in their
> relay config (for example `RelayConfig::new(url, Some(RelayQuicConfig::new(7842)))`) to use
> QAD. ImCloud configures this on its side.

### Layout 1: Relay-owned TLS with `[files]`

`veasna-relay` owns ports `80/tcp`, `443/tcp`, and `7842/udp` directly:

```toml
[relay]
http_bind = "[::]:80"

[tls]
cert_mode = "acme"
hostnames = ["relay.example.com"]
cert_dir = "/var/lib/veasna-relay/certs"

[quic]
enabled = true
bind = "[::]:7842"

[files]
enabled = true
relays_json = "/etc/veasna-relay/relays.json"
announcements_json = "/etc/veasna-relay/announcements.json"
caps_json = "/etc/veasna-relay/caps.json"

[access]
mode = "allowlist"
list_file = "/etc/veasna-relay/endpoints.txt"
list_dir = "/etc/veasna-relay/endpoints.d"
```

When `[files] enabled = true`, `veasna-relay` runs a small front HTTP/HTTPS router that serves
`/relays.json`, `/announcements.json`, and `/imcloud/v1/caps` from memory (with
`Content-Type: application/json`, `Access-Control-Allow-Origin: *`, `Cache-Control: max-age=300`,
and `ETag` / `If-None-Match` 304) and proxies `/relay` (including WebSocket upgrades), `/ping`,
and `/generate_204` to the inner `iroh-relay` on loopback. ACME TLS-ALPN-01 continues to work.

### Layout 2: Behind nginx (or Caddy) with standalone QUIC address discovery

When nginx terminates TLS on `443/tcp` using certbot certificates, `veasna-relay` listens on
loopback HTTP for `/relay` and `/ping` **and** runs standalone QUIC address discovery directly on
`7842/udp` using the same certbot PEM files (reloaded automatically when certbot renews in place):

```toml
# /etc/veasna-relay/config.toml
[relay]
http_bind = "127.0.0.1:3340"

[quic]
enabled = true
bind = "[::]:7842"
cert_path = "/etc/letsencrypt/live/relay.example.com/fullchain.pem"
key_path = "/etc/letsencrypt/live/relay.example.com/privkey.pem"
hostnames = ["relay.example.com"]

[access]
mode = "allowlist"
list_file = "/etc/veasna-relay/endpoints.txt"
list_dir = "/etc/veasna-relay/endpoints.d"
```

Matching nginx server block (forwards only `= /relay` and `= /ping`, serves the discovery JSON
files directly, and exposes `/pkarr` if an address server runs alongside):

```nginx
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name relay.example.com;

    ssl_certificate     /etc/letsencrypt/live/relay.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/relay.example.com/privkey.pem;

    location = /relay {
        proxy_pass http://127.0.0.1:3340;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 3600s;
    }

    location = /ping {
        proxy_pass http://127.0.0.1:3340;
        proxy_set_header Host $host;
    }

    location = /relays.json {
        alias /etc/veasna-relay/relays.json;
        default_type application/json;
        add_header Access-Control-Allow-Origin *;
        add_header Cache-Control "max-age=300";
    }

    location = /announcements.json {
        alias /etc/veasna-relay/announcements.json;
        default_type application/json;
        add_header Access-Control-Allow-Origin *;
        add_header Cache-Control "max-age=300";
    }

    location = /imcloud/v1/caps {
        alias /etc/veasna-relay/caps.json;
        default_type application/json;
        add_header Access-Control-Allow-Origin *;
        add_header Cache-Control "max-age=300";
    }
}
```

### Running an address server next to the relay

ImCloud runs an external [`iroh-dns-server`](https://github.com/n0-computer/iroh-dns-server)
(1.6.0) next to the relay at `https://HOST/pkarr`. It is **not** embedded in `veasna-relay`.

When `veasna-relay` terminates TLS itself (`[tls]` with `[files] enabled`), it can serve
`/pkarr` on its own: set `pkarr_upstream` to the address server's HTTP listener and no reverse
proxy is needed. It refuses bodies over 4 KiB, puts the client's address in `X-Forwarded-For`
(replacing whatever the client sent, so `smart` rate limiting sees real clients) and adds
`Access-Control-Allow-Origin: *`:

```toml
[files]
enabled = true
pkarr_upstream = "172.17.0.1:8341"   # iroh-dns-server on the Docker host's bridge address
```

Otherwise, put it behind nginx or Caddy as below.

`docker-compose.example.yml` includes an optional `iroh-dns-server` service behind the `dns`
profile (`docker compose -f docker-compose.example.yml --profile dns up -d`). Configure it to
bind pkarr HTTP on loopback only, cap request bodies at 4 KiB, and enable `smart` rate limiting:

```toml
# ./config/iroh-dns-server.toml
[http]
bind_addr = "0.0.0.0:8053"   # published on host as 127.0.0.1:8053 only

[pkarr_put_rate_limit]
# Smart per-client rate limiting for pkarr PUT requests.
strategy = "smart"

[pkarr]
max_body_size = 4096         # 4 KiB request body cap
```

Reverse-proxy `/pkarr` on the same host:

**nginx:**

```nginx
location /pkarr/ {
    proxy_pass http://127.0.0.1:8053/pkarr/;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    client_max_body_size 4k;
}
```

**Caddy:**

```caddy
relay.example.com {
    handle /relay {
        reverse_proxy 127.0.0.1:3340
    }
    handle /ping {
        reverse_proxy 127.0.0.1:3340
    }
    handle /pkarr/* {
        request_body {
            max_size 4KB
        }
        reverse_proxy 127.0.0.1:8053
    }
}
```

### Docker

```bash
docker build -t veasna-relay .
docker run -d --name veasna-relay \
  -p 80:80 -p 443:443 -p 7842:7842/udp \
  -v "$PWD/config:/etc/veasna-relay:ro" \
  -v veasna-relay-state:/var/lib/veasna-relay \
  veasna-relay
```

See [`docker-compose.example.yml`](docker-compose.example.yml). The image runs as a
non-root user and has a built-in `HEALTHCHECK` (`veasna-relay healthcheck`).

### systemd

```bash
sudo install -m 0755 target/release/veasna-relay /usr/local/bin/
sudo install -m 0644 packaging/systemd/veasna-relay.service /etc/systemd/system/
sudo systemctl enable --now veasna-relay
sudo systemctl reload veasna-relay   # re-read endpoint lists and discovery files now
```

## Configuration

Every key is documented in [`config.example.toml`](config.example.toml). The essentials:

| Key | Default | Meaning |
| --- | --- | --- |
| `relay.http_bind` | `[::]:80` | Plain HTTP listener (the relay itself when `[tls]` is off) |
| `tls.cert_mode` | — | `acme`, `manual` or `reloading` |
| `quic.enabled` | `false` | Standalone QUIC address discovery (also enabled by `[tls].quic_addr_discovery`) |
| `quic.bind` | `[::]:7842` | QUIC UDP listen address |
| `quic.cert_path` / `key_path` | — | PEM certificate and key for QUIC when `[tls]` is absent (hot-reloaded) |
| `files.enabled` | `false` | Serve `/relays.json`, `/announcements.json`, `/imcloud/v1/caps` from memory |
| `access.mode` | `allowlist` | `allowlist`, `denylist` or `open` |
| `access.list_file` | — | Endpoint list file, hot-reloaded |
| `access.list_dir` | — | Directory of `*.txt` endpoint list files, merged with per-file fallback |
| `access.list_url` | — | Optional HTTPS URL returning an endpoint list (`http://` allowed on loopback only) |
| `access.list_url_pubkey` | — | Optional 64-hex Ed25519 verifying key for `X-Signature` on `list_url` |
| `access.max_connections` | `10000` | Concurrent connections in total (`0` = unlimited) |
| `access.max_connections_per_endpoint` | `4` | Concurrent connections per endpoint ID |
| `limits.client_rx_bytes_per_second` | 2 MiB/s | Per-connection receive rate |
| `status.bind` | `127.0.0.1:9091` | `GET /healthz` (counters only) |
| `status.metrics_bind` | off | Prometheus metrics |

Environment: `VEASNA_RELAY_CONFIG` (config path), `VEASNA_RELAY_LOG` (log filter, for example
`debug`), `VEASNA_RELAY_LOG_JSON=true` (JSON logs).

### `access.list_url` agent contract

When `access.list_url` is set, `veasna-relay` periodically issues `GET <list_url>` (subject to
`list_url_timeout_secs` and `list_url_max_bytes`):

- **Response body:** UTF-8 text in the same format as `endpoints.txt` (`#` comments, blank lines
  ignored, one 64-hex or 52-base32 endpoint ID per line).
- **Signature (when `access.list_url_pubkey` is set):** `access.list_url_pubkey` is a 64-character
  hex Ed25519 public key. The response **must** include an `X-Signature` header containing a
  128-character hex detached Ed25519 signature over the exact byte sequence:

  ```text
  "veasna-relay-endpoints-v1\0" || response_body_bytes
  ```

- Any HTTP error, timeout, oversized body, missing/invalid signature, or parse error is logged
  and ignored; the relay keeps the last good copy from `list_url`.

### What access control can and can't do

- A client is checked **when it connects**. Removing an endpoint from the list stops new
  connections. An existing connection lasts until it drops, so restart the relay to cut
  everyone off at once.
- An endpoint that isn't admitted can't receive traffic through this relay. Listed endpoints
  can only reach other endpoints connected to the same relay.
- Endpoint IDs are public keys, not secrets. The allowlist limits who can use your
  bandwidth. It doesn't make traffic more private: that comes from iroh's end-to-end
  encryption.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
```

The tests start the relay on localhost and connect real iroh relay clients and iroh 1.5
endpoints, with direct paths turned off so traffic must go through the relay.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any
contribution you submit for inclusion in this project, as defined in the Apache-2.0 license,
is dual licensed as above, without any additional terms or conditions.

Built on [`iroh-relay`](https://github.com/n0-computer/iroh) by n0, Inc. (MIT OR Apache-2.0).
