# Reverse proxy (`hub proxy`)

A reverse proxy for one Docker host. It reads the same `traefik.*` labels as Traefik v3, live, from the Docker API, and
gets its certificates from Let's Encrypt. It ships in the hub image (`ghcr.io/simnjs/quayside`) and runs in **its own
container** (`/hub proxy serve`), so that updating the hub never cuts the other sites.

## What it does

- Port 80: answers the HTTP-01 challenge of an order in progress, redirects everything else to HTTPS (301 for GET/HEAD,
  308 otherwise).
- Port 443: TLS 1.2/1.3, HTTP/1.1 and HTTP/2, WebSocket, SSE, bodies streamed both ways without buffering.
- Routing from the container labels, reloaded without a restart when containers start, stop or change health.
- Certificates: one per router, renewed 30 days before they expire, stored in Traefik's `acme.json` format. Until a
  host has one, it is served with a self-signed certificate.
- Forward-auth with the hub's identity server (or any other), and temporary closing of public sites.
- Dashboard (`api@internal`): routers, middlewares, certificates, errors, counters; JSON on `/api/rawdata`.

| Labels | Supported |
|---|---|
| Rules (v3 syntax) | `Host` (with `*.x`), `HostRegexp`, `Path`, `PathPrefix`, `PathRegexp`, `Method`, `Header(Regexp)`, `Query(Regexp)`, `ClientIP`, `&&`, `\|\|`, `!`, parentheses; implicit priority = length of the rule |
| Routers | `rule`, `priority`, `service`, `middlewares`, `entrypoints`, `tls*` |
| Services | `loadbalancer.server.port/scheme/url` (`http`, `h2c`), `passhostheader`; several containers for one service are balanced |
| Middlewares | `forwardauth`, `headers` (CORS and security headers included), `redirectregex`, `redirectscheme`, `basicauth` (apr1, bcrypt, SHA), `stripprefix(regex)`, `addprefix`, `replacepath(regex)`, `chain`, `ipallowlist`, `ratelimit`, `inflightreq`, `buffering` (size limits), `retry` (connection failures); `compress` is accepted without effect |

### Limits

- Docker labels are the only source of routes: no configuration files, no Swarm, no Kubernetes.
- HTTP only: `traefik.tcp.*` and `traefik.udp.*` labels are reported and ignored. No HTTP/3.
- No `https` backends, no v2 rule syntax, no TLS stores or options per router.
- One certificate resolver: `tls.certresolver` on a router is read but every certificate goes through the same one.
- Wildcard certificates need DNS-01, which only knows the Cloudflare API.

## Install

Requirements: ports 80 and 443 free, a Docker network shared with the sites (`proxy` by default), and a DNS record for
each site pointing to this machine.

```yaml
services:
  proxy:
    image: ghcr.io/simnjs/quayside:latest      # better: pin a version, and update the proxy only when you choose to
    container_name: proxy                 # another name: set PROXY_SELF to it
    command: ["proxy", "serve"]
    user: "1003:1003"                     # any uid that owns ./data
    group_add: ["989"]                    # group of /var/run/docker.sock: stat -c %g /var/run/docker.sock
    restart: unless-stopped
    environment:
      ACME_EMAIL: admin@example.com
      # PROXY_ACME_DIRECTORY: https://acme-staging-v02.api.letsencrypt.org/directory   # first tries
      # CF_DNS_API_TOKEN: …               # DNS-01 through Cloudflare instead of HTTP-01
      # PROXY_SITES_URL: ""               # no hub identity server: closed sites off
    ports: ["80:80", "443:443"]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./data:/data                      # mkdir data && chown 1003:1003 data && chmod 700 data
    networks: [proxy]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    healthcheck:
      test: ["CMD", "/hub", "proxy", "healthcheck"]
      interval: 15s
      timeout: 5s
      retries: 3
      start_period: 10s

networks:
  proxy:
    external: true                        # docker network create proxy
```

A site then only needs labels:

```yaml
    labels:
      - traefik.enable=true
      - traefik.http.routers.blog.rule=Host(`blog.example.com`)
      - traefik.http.services.blog.loadbalancer.server.port=3000
```

`docker exec proxy /hub proxy check` shows what is routed where, and every label it could not accept.

To see the dashboard, give the proxy's own container a router with `service=api@internal` **and an authentication
middleware**: it has no login of its own.

## Certificates

The challenge is chosen by `PROXY_ACME_CHALLENGE`. Left unset, it is `dns-01` when `CF_DNS_API_TOKEN` is set and
`http-01` otherwise.

| | `http-01` | `dns-01` |
|---|---|---|
| Needs | port 80 of each host reachable from the Internet | domain hosted by Cloudflare, API token allowed to read the zones and edit the DNS |
| Wildcards (`*.example.com`) | no: the name is reported in the log and on the dashboard, the other names are ordered | yes |
| Host not public yet | no | yes |

With HTTP-01:

- Before an order, the proxy asks for a random token through the public name. If the host has no address, or if another
  server answers, **nothing is ordered**: the reason is in the log and on the dashboard, and the check is done again
  every 15 minutes. If the connection fails (some routers do not loop back to their own public address), the order is
  placed anyway.
- Only the tokens of the order in progress are answered. Any other path on port 80 keeps its redirect to HTTPS.
- Behind a CDN, port 80 must reach the proxy without a redirect to HTTPS on the way.

With both, to stay within Let's Encrypt's rate limits: one order at a time, 10 per hour at most (the first
certificates of a large installation take a few hours), and after a failure a wait of 1 h, doubled up to 24 h, for the
same names. The waits are in memory: a restart tries again at once, so use the staging directory while you are testing.
Staging certificates are stored in the same `acme.json`: empty the data directory before going back to production.

Without any ACME setting the proxy starts, serves self-signed certificates, and orders by HTTP-01 for the hosts that
lead to it. `PROXY_ACME=off` stops all orders; the certificates already in `acme.json` are still served.

`acme.json` uses Traefik's format, and an existing file is used as it is, whatever resolvers it holds; only the section
named by `CERT_RESOLVER` is written, atomically, with mode 600. The ACME account is next to it, in `acme-account.json`.

`PROXY_EXTRA_CERTS` keeps certificates for names that have no router, such as the host of a [mail server](../mail/README.md).

## Configuration

Everything is read from the environment at startup. Nothing is required.

| Variable | Default | Role |
|---|---|---|
| `PROXY_HTTP_LISTEN`, `PROXY_HTTPS_LISTEN` | `0.0.0.0:80`, `0.0.0.0:443` | listening addresses |
| `PROXY_ADMIN_LISTEN` | `127.0.0.1:8082` | `/ping`, for the healthcheck |
| `PROXY_DATA` | `/data` | `acme.json`, `acme-account.json`, `closed-sites.json` |
| `PROXY_DOCKER_SOCKET` | `/var/run/docker.sock` | Docker API, only read |
| `PROXY_NETWORK` | `proxy` | network used to reach a container that is on several (`traefik.docker.network` overrides it) |
| `PROXY_EXPOSED_BY_DEFAULT` | off | `1`: containers without `traefik.enable` are routed too |
| `PROXY_CONSTRAINT` | none | `label=value`: only these containers |
| `PROXY_SELF` | `proxy` | name of the proxy's container; its labels count even before it is healthy |
| `PROXY_ACME` | `on` | `off`: no order |
| `PROXY_ACME_CHALLENGE` | `dns-01` with `CF_DNS_API_TOKEN`, otherwise `http-01` | see above |
| `CF_DNS_API_TOKEN` | none | Cloudflare token for DNS-01 |
| `ACME_EMAIL` | none | contact of the ACME account |
| `PROXY_ACME_DIRECTORY` | `https://acme-v02.api.letsencrypt.org/directory` | ACME directory (staging, or another authority) |
| `PROXY_ACME_IMPORT` | none | `acme.json` copied on the first start, when `PROXY_DATA` has none |
| `CERT_RESOLVER` | `cloudflare` | section of `acme.json` that is written (only a name) |
| `PROXY_EXTRA_CERTS` | none | names always covered; `a,b;c` = two certificates |
| `PROXY_RENEW_BEFORE_DAYS` | `30` | renewal this long before the end |
| `PROXY_CLOUDFLARE_API`, `PROXY_DOH` | Cloudflare's | DNS-01: API, and DNS over HTTPS resolver that checks the TXT records |
| `PROXY_SITES_URL`, `PROXY_SITE_CHECK_URL` | `http://auth:8081/fa/sites`, `http://auth:8081/fa/check?site=1` | closed sites, from the hub's identity server; `PROXY_SITES_URL` set to an empty value turns them off |
| `PROXY_SITES_EVERY` | `3` | seconds between two readings of that list |
| `PROXY_BODY_IDLE_TIMEOUT` | `300` | seconds without receiving anything before a request body is cut |
| `PROXY_IDLE_TIMEOUT` | `180` | seconds before an unused connection is closed |
| `PROXY_HEADER_TIMEOUT` | `60` | seconds to send the request headers |
| `PROXY_DIAL_TIMEOUT` | `30` | seconds to connect to a service |
| `PROXY_AUTH_TIMEOUT` | `10` | seconds for a forward-auth answer |
| `PROXY_RESPONSE_HEADER_TIMEOUT` | `0` (none) | seconds for a service to start answering |
| `PROXY_HSTS` | none | `max-age` of a `Strict-Transport-Security` header added to every HTTPS response |
| `PROXY_ACCESS_LOG` | off | `1`: one line per request |
| `PROXY_THREADS` | number of CPUs, 4 at most | runtime threads |
| `PROXY_MAX_CONNECTIONS` | `20000` | simultaneous client connections |
| `RUST_LOG` | `info` | log level |

## Commands

```text
hub proxy serve          the proxy
hub proxy check          routing table built from the current containers, and its errors (exit code 1 if any)
hub proxy certs          certificates in acme.json (names, expiry)
hub proxy healthcheck    GET /ping
```

`docker kill -s HUP proxy` reads `acme.json` again.

Before an update, run `proxy check` with the new image: it only reads the Docker socket.

```bash
docker run --rm --user 0:0 --network none -v /var/run/docker.sock:/var/run/docker.sock:ro \
  ghcr.io/simnjs/quayside:<version> proxy check
```

## Moving from Traefik

The labels of your stacks stay as they are. Middlewares and routers declared in Traefik's configuration files must
become labels, for example on the proxy's container.

1. Start the proxy beside Traefik on other ports (`127.0.0.1:8880:80`, `127.0.0.1:8443:443`) with `PROXY_ACME=off` and a
   **copy** of Traefik's `acme.json` in its data directory (owned by its uid, mode 600). Copy the labels of Traefik's own
   container (shared middlewares, dashboard) to the proxy's, **unchanged**: a definition declared twice is kept only if
   both are identical.
2. Read `docker exec proxy /hub proxy check`, and compare some answers with
   `curl --resolve blog.example.com:8443:127.0.0.1 https://blog.example.com:8443/`.
3. Switch: stop Traefik, copy its `acme.json` again, publish ports 80 and 443, set `PROXY_ACME=on`, recreate the proxy.
   The sites are down for a few seconds.
4. To go back: stop the proxy, start Traefik. Its own `acme.json` was never modified.

A program that reads `acme.json` from another container must mount the **directory**, not the file: the proxy replaces
the file at each write, and a mounted file would stay on the old version.

## Deliberate differences with Traefik

- **Closed by default.** A router answers **503** on everything its rule covers when one of its middlewares is missing,
  invalid or defined differently by two containers, when the router itself is defined differently by two containers,
  when it has an unknown option (a typo such as `routers.x.middleware=…`), or when the labels are malformed. Traefik
  ignores such a router or the whole container, and the request falls to a router of lower priority, often without
  protection. Only an unreadable rule drops the router, since nobody knows what it covers.
- **Authentication server unreachable: 503** with `Retry-After: 5` (Traefik: empty 500). Never open.
- **What the authentication server judges** is what the router saw: `X-Forwarded-Host` is the host in lower case without a
  final dot (with its port when one was asked for), `X-Forwarded-Uri` the cleaned path, accents percent-encoded, and the
  query as received. A protected or closed address that a header cannot carry (raw characters outside ASCII in the
  query) gets a **400**; browsers always encode them.
- **Forwarded headers.** As Traefik without `forwardedHeaders.trustedIPs`: `X-Forwarded-For` is the TCP peer, and the
  client's `X-Forwarded-Proto/Host/Port/Server` are replaced. But `X-Real-Ip` is the verified client address:
  `CF-Connecting-IP` is believed only when the peer is in Cloudflare's ranges, and removed otherwise.
- **Real client address** for `ClientIP`, `ipallowlist`, `ratelimit` and `inflightreq` (Traefik: the TCP peer);
  `ipStrategy` is ignored, `inflightreq` counts per address.
- **Timeouts.** A request body is cut only after 300 s without receiving anything, with no limit on the total time.
- **Paused containers** lose their routes (Traefik keeps them and the request hangs).
- `compress` has no effect, `buffering` only applies its size limits, unsupported options set to `false` are accepted.

## Closing a public site

A public site (without forward-auth) is closed like a protected app: in the hub's identity server, the app whose
`launch_url` is on that host goes to mode `closed` (hub → admin → Services). The proxy reads the list every 3 seconds and
sends the requests of these hosts through `/fa/check?site=1`: a "closed" page (503) for everyone but the administrators.
The sign-in return path `/_id/` is never blocked. See "Mode site" in [idp/README.md](../idp/README.md).

## Measurements

Taken on 2026-10-28 with `proxy/banc/banc.sh`: one machine with 14 vCPUs, isolated Docker network, the same nginx
behind Traefik 3.7.14 and behind the proxy, **2 CPUs each**, TLS on both sides, load generator on 4 CPUs, 10 s per
measure, 1 KiB responses except for the transfers.

| Measure | direct (nginx, HTTP) | Traefik | Proxy |
|---|---|---|---|
| 1 HTTP/1.1 connection: p50 / p99 (added p50 latency) | 0.261 / 0.444 ms | 0.803 / 1.259 ms (+0.54 ms) | **0.683 / 1.024 ms (+0.42 ms)** |
| 50 HTTP/1.1 connections: req/s, p99 | 13,375, 71.8 ms | 6,525, 24.5 ms | **9,898, 9.5 ms** |
| HTTP/2, 4 connections × 25 streams: req/s, p99 | – | 6,506, 37.8 ms | **9,972, 17.7 ms** |
| 256 MiB on one connection: download / upload | 1,069 / 361 MiB/s | 210 / 217 MiB/s | **333 / 316 MiB/s** |
| Idle memory (cgroup) | – | 20.1 MiB | **2.3 MiB** |
| Memory after the load (peak) | – | 62.6 MiB (65.7) | **11.2 MiB (20.0)** |

## Development

`cargo test -p hub-proxy` runs without network: unit tests of each module, end-to-end tests of the real server in front
of fake services (`src/e2e.rs`), and certificate orders against a fake ACME server, Cloudflare API and DNS resolver
(`src/certs/tests.rs`). The module comment at the top of each file in `src/` describes its part.
