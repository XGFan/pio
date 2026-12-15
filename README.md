# PIO — Proxies In One

A self-hosted forward-proxy manager. It keeps a pool of upstream proxies —
synced from [Webshare](https://www.webshare.io/) API keys and/or added
manually — and exposes them locally through a single port that speaks **both
HTTP and SOCKS5**. Clients authenticate with credentials the daemon owns; the
daemon rewrites auth and tunnels each connection to the chosen upstream.

It ships as a Go daemon (`piod`) with two admin surfaces: a macOS
menu-bar app and an optional cookie-protected LAN web panel.

## Features

- **Unified single proxy port.** One TCP port serves HTTP and SOCKS5; the
  protocol is auto-detected per connection from the first byte (`0x05` →
  SOCKS5, otherwise HTTP). Default `127.0.0.1:8080`, bindable to `0.0.0.0`
  for LAN/remote exposure. SOCKS5 BIND and UDP ASSOCIATE are accepted when the
  routed-to upstream supports them, and answered `0x07` otherwise (see
  [SOCKS5 BIND & UDP ASSOCIATE](#socks5-bind--udp-associate)). Plain-HTTP (non-CONNECT) requests are served one per
  client connection (`Connection: close`), so each is parsed, authenticated
  and routed on its own.
- **Two ways to authenticate / route:**
  - **Per-user mapping** — each local user (username + password) is mapped to
    one upstream. The client uses those credentials; the daemon routes to the
    mapped proxy.
  - **Universal password + display name** — set one daemon-wide *universal
    proxy password*; any client can then connect with
    `username = a proxy's display name` and `password = the universal
    password` to route through that specific proxy, no per-proxy user needed.
    Only upstreams with an **unambiguous** display name are routable this way.
- **Per-user domain rules.** A local user can send chosen target domains
  through other upstreams than its mapping; edited live in the web panel or via
  the API. See [Per-user domain rules](#per-user-domain-rules).
- **Bound listeners.** Extra ports whose connections all act as one local
  user, with no proxy authentication, for clients that can't send proxy
  credentials (e.g. Chromium's `--proxy-server`). See
  [Bound listeners](#bound-listeners).
- **Upstream sources:** Webshare API keys (periodic sync of the proxy list)
  and manually-added HTTP / HTTPS / SOCKS5 proxies. The web panel's *Add manual
  proxy* dialog accepts a pasted proxy URL
  (`socks5://user:pass@host:port`, also `http`/`https`/`socks`/`socks5h`) and
  fills in the protocol, host, port and credentials from it.
- **Connectivity / latency testing.** On-demand probes that fetch
  `http://www.gstatic.com/generate_204` through a proxy and record the
  round-trip time, shown in the admin UI's Latency column (`failed` when the
  probe did not complete). `POST /api/v1/upstreams/test-latency` probes every
  upstream in one batch; `POST /api/v1/upstreams/{id}/test-latency` probes a
  single one — that is the per-row test button in the web panel's Manual
  Proxies table, so a freshly added manual proxy can be checked on its own
  without probing the whole synced fleet.
- **Built-in `default` upstream.** A reserved, always-present upstream named
  `default` that egresses straight out of the daemon's own host network — no
  upstream hop. Map a user to it (it's offered in the admin UI's mapping
  dropdown), or reach it by name (`username = default`) via the universal
  password / subscription. See [Built-in `default` upstream](#built-in-default-upstream).
- **Subscription endpoint.** When enabled (and a universal password is set),
  the daemon serves a public `GET /subscription?password=…` that returns a
  subscription list for proxy clients — one line per routable proxy. A `type`
  query parameter picks the line scheme: `socks`/`socks5`/omitted → SOCKS,
  `type=http` → HTTP-proxy lines.
- **Chrome extension.** A Manifest V3 browser extension ([`extension/`](extension/))
  that consumes a subscription URL, lists the proxies, and applies a chosen one
  browser-wide — authenticating it automatically via
  `chrome.webRequest.onAuthRequired`. See [`extension/README.md`](extension/README.md).
- **Hot-switch routing.** Remapping a user or editing/deleting an upstream
  tears down in-flight connections to the old target within ~1 TCP RTT.
- **Encrypted at rest.** API keys, upstream passwords, and the universal
  password are AES-256-GCM encrypted with a per-install master key. (Local
  user passwords are stored plaintext by design, so the UI can reveal them;
  see the threat model note below.)

## Architecture

```
                    ┌──────────────────────────────────────────┐
  proxy clients ──▶ │ Unified listener  (HTTP + SOCKS5, 1 port) │
                    │   └─ sniff first byte → dispatch           │
                    └───────────────┬───────────────────────────┘
                                    │ Acquire(user, pass)
                    ┌───────────────▼───────────────┐
                    │ routing.Core (in-memory, RCU)  │ ◀── SQLite (data.db)
                    │   Users / Upstreams /          │     migrations, settings,
                    │   ByDisplayName / UniversalPwd │     api_keys, local_users
                    └───────────────┬───────────────┘
                                    │ DialUpstream (http/https/socks5 CONNECT)
                                    ▼
                              upstream proxy ──▶ target

  admin: macOS app + web panel ─▶ REST API (loopback) / web panel (LAN)
  public: GET /subscription (query-param auth only)
```

- `cmd/piod` — the daemon entry point.
- `internal/listener` — the unified HTTP/SOCKS5 listener and per-protocol handlers.
- `internal/tunnel` — credential resolution (`Acquire`) and upstream dialing.
- `internal/routing` — the immutable in-memory routing snapshot (COW/RCU swap).
- `internal/repo` / `internal/store` — SQLite access and embedded migrations.
- `internal/api` — the JSON REST surface (loopback, used by the macOS app).
- `internal/web` — the LAN web admin panel (cookie auth) + public `/subscription`.
- `ui/PIO` — the macOS SwiftUI menu-bar app.
- `extension/` — the Chrome (MV3) browser proxy-switcher extension.

## Running

Build and run the daemon:

```sh
go build -o piod ./cmd/piod

# Loopback-only (macOS app talks to the unauthenticated loopback API):
./piod run --data-dir ./data

# Also expose the LAN web admin panel:
PIO_WEB_PASSWORD=secret ./piod run \
  --data-dir ./data --web-bind 0.0.0.0:9090
```

### CLI

```
piod version
piod add-key --label=<s> --key=<sk_...> [--data-dir=<path>]
piod sync    --key-id=<id>              [--data-dir=<path>]
piod run     [--data-dir=<path>] [--web-bind=<addr>] [--web-password=<s>]
             [--web-auth-mode=password|forward-auth] [--web-auth-header=<h>]
```

- `--web-bind` — serve the web panel on this address (disabled when empty).
- `--web-auth-mode` — how the panel authenticates (default `password`):
  - `password` — the panel's own cookie-session password challenge.
  - `forward-auth` — trust an identity header injected by an upstream
    forward-auth proxy (e.g. tinyauth). No password challenge; a hand-typed
    `/login` redirects straight to the panel instead of showing a dead form.
    The panel is open to anyone who can reach it directly, so **it MUST sit
    behind a proxy that authenticates requests and strips client-supplied
    copies of the header**.
- `--web-password` — required in `password` mode; prefer the
  `$PIO_WEB_PASSWORD` env var to keep it out of the process list. Ignored in
  `forward-auth` mode.
- `--web-auth-header` — in `forward-auth` mode, the request header carrying the
  authenticated identity (default `Remote-Email`; the panel only checks that it
  is present and non-empty).

### Environment overrides (for declarative deploys)

| Variable | Effect |
| --- | --- |
| `PIO_WEB_PASSWORD` | Web admin panel password (alternative to `--web-password`; used in `password` mode). |
| `PIO_WEB_AUTH_MODE` | `password` (default) or `forward-auth` (alternative to `--web-auth-mode`). |
| `PIO_WEB_AUTH_HEADER` | Forward-auth identity header (alternative to `--web-auth-header`; default `Remote-Email`). |
| `PIO_PROXY_BIND` | Force the proxy listener bind address (e.g. `0.0.0.0`); persisted back to the DB on boot. |
| `PIO_PROXY_AUTOSTART` | `true`/`1` starts the proxy listener on boot. |
| `PIO_UDP_PORT_RANGE` | UDP ports of the shared SOCKS5 UDP relay pool, e.g. `20000-20015` (keep it outside the OS ephemeral range). Unset: the mixed port's own number, on UDP. |
| `PIO_UDP_ADVERTISE_HOST` | IP or hostname returned to clients as the UDP relay address. Unset: the address the client connected to. |
| `PIO_BOUND_LISTENERS` | Comma-separated `addr=username` bound listeners, e.g. `0.0.0.0:8081=chrome-cdp`. An invalid value fails startup. See [Bound listeners](#bound-listeners). |
| `PIO_WEB_TRUSTED_HOSTS` | Comma-separated hostnames; in `forward-auth` mode the identity header is honoured only when the request's Host is one of them (e.g. `pio.example.com`). Defeats DNS-rebinding pages that reach the panel through a proxy. Unset: any Host. |
| `PIO_API_TOKEN` | When set, the web server's `/api/v1/*` also accepts requests carrying `X-Api-Token: <token>`, for headless callers. Unset: off. |
| `API_PORT` | Program API listener port serving `/v1/*` and `GET /openapi.json` (default `9091`). |
| `CLIENT_API_KEYS` | Comma-separated `name:key` Bearer keys for the program API (`/v1/*`). Unset: `/v1/*` returns 404. Invalid syntax fails startup. |
| `PUBLIC_URL` | Public base URL written into OpenAPI `servers` on the program API (e.g. `https://pio.example.com`). |

### Data directory & secrets

State lives under the data dir (`<data-dir>/data.db` plus
`<data-dir>/master.key`, mode `0600`). The master key decrypts every other
secret; back it up alongside the database, and treat read access to both as
equivalent to full compromise.

## Settings

Edited in the admin UI (macOS app or web panel) or via `PUT /api/v1/settings`.

**The listen address and port are only editable while the proxy is stopped**
(they take effect on the next Start — there is no live rebind). Changing
`proxy_bind`/`proxy_port` while running returns `409 proxy_running`; the flow is
**Stop → edit → Apply → Start**. The other settings (sync interval, subscription
host/enable, universal password) don't touch the listener and stay editable at
any time.

| Setting | Meaning |
| --- | --- |
| Listen addr (`proxy_bind`) | Interface the unified proxy binds to. |
| Mixed Port (`proxy_port`) | The single HTTP+SOCKS5 proxy port (default 8080). |
| Sync interval (`sync_interval_minutes`) | Webshare resync cadence. |
| Universal password | Master credential for display-name routing. Viewable and editable in the web panel's System card (masked by default; a reveal button shows the current value). Set via `PUT /api/v1/settings/universal-password`; read back via `GET /api/v1/settings/universal-password` (admin-gated). Empty string clears it. |
| Subscription enabled / host | Gate + public host for the subscription endpoint. |

Proxy on/off is controlled separately via `POST /api/v1/proxy/start` /
`/stop` so the listener state machine stays authoritative.

## Built-in `default` upstream

The daemon ships with one reserved upstream, **`default`**, seeded automatically
on boot. Routing to it dials the target **straight out of the daemon's own host
network** — there is no upstream proxy hop, so traffic exits from the machine
the daemon runs on.

- **How to use it.** Either map a local user to it — it appears in the admin
  UI's user→upstream mapping dropdown alongside synced/manual proxies — or, with
  a universal password set, connect with `username = default` and
  `password = <universal-password>`. It is also emitted in the subscription list
  as `socks://default:…@host:port#default`.
- **Built-in, not a managed proxy.** `default` is selectable as a mapping target
  but is otherwise immutable: it can't be edited, renamed, replaced, or deleted,
  it never appears under an API key's upstream list or the manual-proxy list, and
  a Webshare sync never removes it. It is addressed purely by name.
- **⚠️ Security — wider egress reach.** Unlike a remote upstream (which exits
  from the proxy's network), `default` exits from the daemon's host, so any
  client routed to it can reach that host's local and internal network —
  including `localhost`, RFC1918 services, and cloud metadata
  (`169.254.169.254`). The one exception is the host itself: TCP dials from
  `default` to loopback, the unspecified address or any address on the host's
  own interfaces are refused (checked on the resolved address), since the
  unauthenticated loopback admin API and the web panel listen there. A
  Service IP that hairpins back to the daemon isn't caught by this, so in
  `forward-auth` mode also set `PIO_WEB_TRUSTED_HOSTS`. Because it is reachable by anyone holding the universal
  proxy password, **distribute that password accordingly** (or rely on per-user
  mapping only). The same applies to UDP: `default` relays SOCKS5 UDP from the
  host as well. One consequence: a client running on the daemon's own host
  that opens a UDP association can have it claimed by another client sending
  to that relay port through `default` before the real client's first
  datagram, because both appear to come from the same host. Don't rely on UDP
  isolation between clients on the daemon host itself.

## Per-user domain rules

Each local user keeps its mapped upstream as the **default route** and may add
rules that send matching targets elsewhere:

- **Matching.** A rule's domain matches itself and every subdomain
  (`jable.tv` matches `jable.tv` and `www.jable.tv`, not `notjable.tv`). When
  several rules match, the longest domain wins, so rule order doesn't matter.
  An IP rule matches only that IP. Input like `+.example.com`, `*.example.com`,
  `.example.com`, a trailing dot or upper case is stored as `example.com`.
- **What is matched.** The HTTP CONNECT target, a plain-HTTP request's
  authority, and the SOCKS5 CONNECT target. SOCKS5 BIND and UDP ASSOCIATE
  always use the default route. The universal-password path has no rules.
- **Deleted upstreams.** If a rule's upstream disappears (e.g. removed by a
  Webshare sync), the rule stays, marked broken: matching connections are
  refused rather than falling back to the default route. Deleting a manual
  proxy or an API key that a rule references returns `409`, like a mapped user.
- **Live changes.** Saving a user's rules closes only that user's connections
  whose route changed; everything else keeps running. Remapping the default
  route doesn't close connections that a rule routes.

API (whole-set replace):

```sh
GET /api/v1/users/{username}/rules
PUT /api/v1/users/{username}/rules
    {"rules": [{"domain": "jable.tv", "upstream_proxy_id": "<upstream id>"}]}
# → 200 {"rules": [...normalized], "closed_connections": n}
```

`upstream_proxy_id` is `null` for a broken rule in GET; PUT requires every rule
to name an existing upstream (`default` included). `GET /api/v1/users` also
returns each user's `rules`.

Headless callers authenticate with `X-Api-Token` when `PIO_API_TOKEN` is set:

```sh
curl -X PUT http://pio:9090/api/v1/users/chrome-cdp/rules \
  -H "X-Api-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"rules":[{"domain":"jable.tv","upstream_proxy_id":"default"}]}'
```

The token grants the full admin API. In forward-auth mode, anyone who can
reach the web port directly can also forge the identity header (unless
`PIO_WEB_TRUSTED_HOSTS` pins the Host), so restrict who can reach that port
either way.

## Bound listeners

`PIO_BOUND_LISTENERS="0.0.0.0:8081=chrome-cdp"` opens an extra port on which
every connection is served as local user `chrome-cdp` — its mapping and its
domain rules — with **no proxy authentication**: HTTP needs no
`Proxy-Authorization`, SOCKS5 may pick no-auth (offered user/pass is accepted
and ignored). Bound listeners start and stop with the main proxy listener.

- **Access control is the network's job.** Anyone who can reach the port uses
  that user. Expose it only where intended (e.g. a cluster-internal Service
  plus a NetworkPolicy).
- **No ban list.** Bound ports neither consult nor feed the per-IP auth-failure
  ban, so a ban earned on the main port can't cut a bound client off.
- **No UDP.** UDP ASSOCIATE is answered `0x07` on bound ports (their relay
  ports would collide with the main listener's).
- The bound user must exist; until it does, connections get `502`.

## SOCKS5 BIND & UDP ASSOCIATE

The listener accepts all three SOCKS5 commands. Whether a connection may use
BIND or UDP ASSOCIATE depends on the upstream it routes to; if that upstream
can't, the request is answered `0x07` (command not supported).

| Upstream | BIND | UDP ASSOCIATE |
| --- | --- | --- |
| Webshare (synced) | no | no |
| Manual `http` / `https` | no | no |
| Manual `socks5` | if declared | if declared |
| Built-in `default` | no | yes (relayed from the daemon's host) |

A manual socks5 proxy's support is declared by its operator: the *Supported
SOCKS5 commands* boxes in the web panel, or `udp_supported` / `bind_supported`
on `POST` / `PATCH /api/v1/manual-proxies`. On `PATCH`, an omitted flag keeps
its current value. Setting either on an http/https proxy is a `400`; switching a
proxy to http/https clears both. `GET /api/v1/upstreams` and
`/api/v1/manual-proxies` report the effective values.

- **BIND** is passed through to the upstream. Its first reply names the address
  the upstream listens on, for the client to hand to its peer; an unspecified
  or private address there (servers often answer `0.0.0.0`) is replaced with
  the upstream's own. The second reply (the peer's address) reaches the client
  unchanged.
- **UDP ASSOCIATE** is relayed through a small pool of shared UDP ports
  (`PIO_UDP_PORT_RANGE`, by default just the mixed port's number), on the
  interface the client connected to. Datagrams are routed by relay port plus
  source address, and accepted only from the control connection's IP. How an
  association learns its source decides how strong that routing is:
  - **Declared** — the request's DST names the client's own IP and the port it
    will send from (what RFC 1928 asks for). The association owns that exact
    source at once, pool-wide, and one port serves any number of declared
    associations. A newer association declaring the same source takes it over
    and the older one ends. Two things address-based routing cannot tell
    apart: datagrams the older owner left in flight on the same relay port
    reach the newer one, and a client that reuses a port for a new association
    *without* declaring it, while the old one is still open, has its datagrams
    go to the old one. A declared association that receives nothing for 15 s
    (most likely it declared a port it never sends from) is closed.
  - **Undeclared** — any other DST: `0.0.0.0:0` or another placeholder (sing's
    client sends `::`, or loopback, with port 0), or an address that is not the
    client's own, such as a destination. The association locks onto its first valid
    datagram's source (unless another association owns that source). Until
    then no other undeclared association of that
    client IP gets the same port, so the pool size bounds how many of one IP
    may await their first datagram at once (a new one waits up to 5 s for a
    free port, then fails); one that sends nothing for 15 s is closed. An
    ended association's source is ignored for 60 s, so its leftover datagrams
    are dropped rather than claimed. What remains: if a client's source port
    changes mid-association (a NAT remapping it), or a new socket reuses the
    port of an association whose control connection has not closed yet, while
    another undeclared association of the same IP awaits its first datagram,
    that association can claim the traffic — and send it out through its own
    upstream. The guards also cost availability for clients that open many
    short associations: a new association whose source port happens to be
    one ended less than 60 s ago never gets its datagrams through, and is
    closed after 15 s. Clients that must never cross identities, or that
    churn associations, should declare.

  The association ends when the client's TCP control connection closes, when
  the upstream ends its own association, or when the upstream is edited,
  remapped or deleted. Domain destinations are resolved by the socks5
  upstream, or by the daemon's host for `default`. Fragmented datagrams
  (`FRAG ≠ 0`) are dropped. The pool's ports stay bound while the listener
  runs; pick a range outside the OS's ephemeral range (Linux:
  `net.ipv4.ip_local_port_range`, by default 32768–60999).

## Subscription

When **subscription is enabled** and a **universal password is set**, the web
server exposes:

```
GET /subscription?password=<universal-password>&type=<socks|socks5|http>
```

- Authentication is the `password` query parameter only — **no cookie**.
  Wrong/missing password → `401`; the endpoint returns `404` when disabled or
  no universal password is set. Failed attempts are rate-limited per IP by the
  shared deny-list (10 failures / 60s → 5-minute ban). When a ban first trips,
  the offending client IP is logged at `WARN` (`client banned: …`) so a
  mis-configured client can be tracked down — see the deployment note below on
  why the proxy Service must preserve real client IPs.
- The optional `type` parameter selects the line scheme. `socks`, `socks5`, and
  the omitted default all emit SOCKS lines; `http` emits HTTP-proxy lines. Both
  point at the **same** unified proxy port (it auto-detects the protocol from
  the first byte per connection) — only the URI scheme differs.
- Response is `text/plain`, one line per routable proxy:

  ```
  # type=socks | type=socks5 | (omitted)
  socks://{display-name}:{universal-password}@{subscription-host}:{mixed-port}#{display-name}

  # type=http
  http://{display-name}:{universal-password}@{subscription-host}:{mixed-port}#{display-name}
  ```

The web panel's **Subscription** card has a "Copy subscription URL" button
that yields the full URL (including `?password=`), built from the panel's own
origin (where `/subscription` is served).

The `type=http` form exists for clients that can only use authenticated HTTP
proxies — notably the **Chrome extension** under [`extension/`](extension/),
which applies a chosen proxy browser-wide and supplies the per-proxy
credentials via `chrome.webRequest.onAuthRequired` (Chrome cannot authenticate
SOCKS proxies). See [`extension/README.md`](extension/README.md).

## Deployment

`Dockerfile` builds a static (CGO-free) image; `deploy/k8s.yaml` runs it with
a PVC for `/data`, the web panel on `:9090` behind a Traefik ingress, and the
unified proxy port (`:8080`) exposed via a MetalLB `LoadBalancer` Service.
CI (`.woodpecker.yaml`) applies the manifest and rolls the new image on each
push to `master`.

The proxy `LoadBalancer` sets **`externalTrafficPolicy: Local`** — this is
load-bearing, not a tweak. Under the default `Cluster` policy kube-proxy SNATs
every LAN client to one in-cluster source IP, so all clients share a single
identity in the per-IP deny-list: a single client spamming wrong credentials
trips the 10-failures/60s ban and silently knocks **every** LAN client offline
(TCP connects, then the daemon closes it before the first byte). `Local`
preserves the real client IP, so a bad client only bans itself and shows up in
the ban log. On single-node MetalLB L2 the VIP is announced from the node that
holds the pod, so `Local` keeps full reachability.

The shipped manifest runs the panel in **`forward-auth` mode** behind the
cluster's tinyauth (a Traefik `forwardAuth` middleware): users authenticate at
tinyauth once and PIO trusts the `Remote-Email` it injects, so there is no
second password prompt. The panel is gated by a single port-only-via-Traefik
guarantee — the `pio` Service is `ClusterIP` (reachable solely through the
ingress) and only the proxy port `:8080` is exposed to the LAN. A separate
`pio-public` Ingress serves **`/subscription` without tinyauth** so machine
clients (the Chrome extension, proxy auto-config) keep working off the
`?password=` query auth. To run without tinyauth, drop `PIO_WEB_AUTH_MODE`
(falling back to the `PIO_WEB_PASSWORD` challenge) and remove
`default-tinyauth@kubernetescrd` from the `pio` Ingress.

To offer SOCKS5 UDP, expose the relay ports over UDP on the proxy Service —
the mixed port's number by default, or the (small) `PIO_UDP_PORT_RANGE` — and
set `PIO_UDP_ADVERTISE_HOST` to the address clients
reach (the LoadBalancer IP) — the pod's own address is what the daemon would
advertise otherwise. `externalTrafficPolicy: Local` matters here too: the relay
only accepts datagrams from the control connection's client IP, which SNAT
would rewrite.

## Development

```sh
go build ./...
go test ./...
( cd ui/PIO && swift build )   # macOS app
```

Migrations are plain `.sql` files under `internal/store/migrations/`, applied
in lexicographic order and recorded in `schema_migrations`.
