# Configuration

Everything is set by environment variables, read at startup. An empty variable counts as absent. When something is missing
or invalid, the program stops and names all of it at once.

With the kit, write the variables in `.env`, beside `compose.yaml`, then run `docker compose up -d --wait`.

- [Variables of the kit](#variables-of-the-kit): what `compose.yaml` and its companions read
- [Hub](#hub), [identity server](#identity-server), [files](#files), [webmail](#webmail)
- [Proxy](#proxy), [mail server](#mail-server), [host agent](#host-agent)

**Modules.** Portal, accounts and access rights are always there. The rest is off until its variable is set:

| Module | On when | Pages |
|---|---|---|
| Host agent | `HUB_AGENT_TOKEN` | Stacks, Monitoring, apps from GitHub, sign-in switch |
| Files | `CDN_PUBLIC_URL` | Files |
| Webmail | `MAIL_API_URL` and `MAIL_API_SECRET`, or `MAIL_CLIENT_ID` | Mail |
| Mailbox administration | `MAIL_HUB_DOMAINS=*`, or the webmail with the host agent | Admin → Mail |
| Sign-in with Discord | `DISCORD_CLIENT_ID` and `DISCORD_CLIENT_SECRET` | a button on the sign-in page |

## Variables of the kit

Only `DOMAIN` is required. The hub and its identity server also receive everything else in `.env`, so any variable of the
tables [Hub](#hub) to [Webmail](#webmail) can be added there. The **proxy and the mail server** only receive what is listed
here: to give them another variable, add it to their `environment` in a `compose.override.yaml` listed last in `COMPOSE_FILE`.

| Variable | Default | Role |
|---|---|---|
| `DOMAIN` | **required** | your domain; gives the names below |
| `ACME_EMAIL` | none | contact given to Let's Encrypt |
| `HUB_HOST`, `ID_HOST` | `hub.<DOMAIN>`, `id.<DOMAIN>` | host names of the portal and of the sign-in pages (they set `PUBLIC_URL` and `IDP_ISSUER`) |
| `COMPOSE_FILE` | `compose.yaml` | files to use, separated by `:` (see [optional parts](install.md#optional-parts)) |
| `HUB_IMAGE` | `ghcr.io/simnjs/quayside:latest` | image of every part |
| `PROXY_IMAGE`, `MAIL_IMAGE` | `HUB_IMAGE` | another version for the proxy or the mail server |
| `HTTP_PORT`, `HTTPS_PORT` | `80`, `443` | ports of the proxy on the server |
| `HUB_API_PORT` | `9091` | port of the admin API, on `127.0.0.1` only |
| `HUB_CONTAINER`, `PROXY_CONTAINER`, `MAIL_CONTAINER` | `hub`, `proxy`, `mail` | names of the containers |
| `PROXY_NETWORK` | `proxy` | Docker network shared with your services |
| `PROXY_ACME`, `PROXY_ACME_DIRECTORY`, `CF_DNS_API_TOKEN` | see [Proxy](#proxy) | certificates |
| `TRAEFIK_CERTRESOLVER` | **required** by `compose.traefik.yaml` | certificate resolver of your Traefik |
| `TRAEFIK_ENTRYPOINT` | `websecure` | HTTPS entry point of your Traefik |
| `CDN_HOST` | `cdn.<DOMAIN>` | `compose.cdn.yaml`: host name of the shared files |
| `CDN_HIT_SECRET` | none | `compose.cdn.yaml`: turns on the view counter |
| `MAIL_API_SECRET` | **required** by `compose.mail.yaml` | secret shared by the hub and the mail server, at least 32 characters |
| `MAIL_HOST` | `mail.<DOMAIN>` | `compose.mail.yaml`: name of the mail server (it sets `MAIL_HOSTNAME`) |
| `SMTP_PORT` | `25` | `compose.mail.yaml`: port on the server; other servers only use 25 |
| `MAIL_MTA_STS_MODE`, `MAIL_POSTMASTER` | see [Mail server](#mail-server) | `compose.mail.yaml` |
| `HUB_AGENT_TOKEN` | **required** by `compose.agent.yaml` | written by the agent's install script |

## Hub

| Variable | Default | Role |
|---|---|---|
| `PUBLIC_URL` | **required** | public address of the hub, `https://hub.example.com` |
| `IDP_ISSUER` | **required** | public address of the sign-in pages, `https://id.example.com`; plain `http` is accepted for `localhost` only |
| `SITE_NAME` | `Hub` | name shown on every page, 60 characters at most |
| `HUB_DEFAULT_LANG` | `en` | `en` or `fr`, when neither the visitor nor the browser chooses |
| `BASE_DOMAIN` | host of `PUBLIC_URL` without its first label | domain suggested for new stacks |
| `HUB_DATA_DIR` | `/data` | databases and `secrets.json` |
| `PORT` | `3000` | listening port |
| `SESSION_SECRET` | generated in `secrets.json` | encrypts the session cookies |
| `HUB_AGENT_TOKEN` | none | token of the [host agent](#host-agent); empty: its module is off |
| `HUB_AGENT_SOCKET` | `/run/hub-agent/agent.sock` | its socket |
| `RUST_LOG` | `info` | log level |

## Identity server

Built into the hub.

| Variable | Default | Role |
|---|---|---|
| `IDP_SECRET_KEY` | generated in `secrets.json` | encrypts the signing keys and the cookies: base64, at least 32 bytes. Losing it means losing the keys |
| `IDP_SETUP_TOKEN` | random, in the log | token of the first launch, at least 16 characters |
| `IDP_PASSWORD_LOGIN` | `1` | `0`: no passwords, Discord only |
| `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` | none | sign-in with Discord: both or neither |
| `IDP_CONTACT` | "an administrator" | who to ask for access, on the "access denied" page |
| `IDP_HOME_URL` | `PUBLIC_URL` | where a sign-in without destination ends |
| `IDP_ALIAS_HOSTS` | none | former host names, redirected to the issuer, separated by commas |
| `IDP_ACCESS_TOKEN_TYP` | `at+jwt` | `JWT` for a service that refuses the standard type |
| `IDP_DATABASE_PATH` | `<HUB_DATA_DIR>/idp.db` | database |
| `IDP_ALLOW_NEW_DB` | none | `1`: start with an empty database even though there are traces of an older one |
| `IDP_PUBLIC_LISTEN`, `IDP_INTERNAL_LISTEN` | `0.0.0.0:8080`, `0.0.0.0:8081` | listening addresses |

### A separate identity server

An older layout, where the identity server is another container. It is used when one of the variables below is set and
`IDP_SECRET_KEY` is not; the client, its secret, the token and `SESSION_SECRET` are then **required**. With the built-in server, leave them
all empty: the hub registers itself.

| Variable | Default | Role |
|---|---|---|
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | registered by the hub | OpenID Connect client of the hub |
| `IDP_API_TOKEN` | created by the hub | admin API token |
| `IDP_INTERNAL_URL` | `http://auth:8081` | address between containers |
| `IDP_API_URL` | `http://auth:8081/api/v1` | admin API |
| `OIDC_SLUG` | `hub` | the hub's own app, hidden from the portal |

## Files

| Variable | Default | Role |
|---|---|---|
| `CDN_PUBLIC_URL` | none: module off | public address of the files, on a host of its own |
| `CDN_DIR` | `/cdn` | where they are stored |
| `CDN_MAX_BYTES` | `2147483648` (2 GiB) | largest file |
| `CDN_HIT_SECRET` | none: no view counter | secret that nginx sends with each view |
| `CDN_CLEANUP` | `1` | `0`: never delete expired files, for a test instance on someone else's data |
| `FFMPEG` | `/usr/local/bin/ffmpeg` | makes GIFs and removes the location data of photos; included in the image |

## Webmail

| Variable | Default | Role |
|---|---|---|
| `MAIL_API_URL` | none | the hub's mail server, `http://mail:8081` |
| `MAIL_API_SECRET` | none | secret shared with it, at least 32 characters |
| `MAIL_HUB_DOMAINS` | none | domains it serves, separated by commas; `*`: all, and their administration |
| `MAIL_HIDDEN_ACCOUNTS` | none | technical mailboxes left out of Admin → Mail |
| `MAIL_ACCOUNT_URL` | none | page where people manage their filters, linked from the webmail |
| `MAIL_CLIENT_ID` | none | with a Stalwart server instead: public OpenID Connect client whose audience it expects |
| `MAIL_JMAP_URL` | `http://stalwart:8080` | with a Stalwart server: its address |

## Proxy

Command `proxy serve`. Details: [proxy/README.md](../proxy/README.md).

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

## Mail server

Command `mail serve`. Details: [mail/README.md](../mail/README.md).

| Variable | Default | Role |
|---|---|---|
| `MAIL_HOSTNAME` | **required** by `serve` | public name of the server: banner, EHLO, `Received`; the name of the MX and PTR records |
| `MAIL_API_SECRET` | **required** by `serve` | secret shared with the hub, at least 32 characters |
| `MAIL_TLS_HOSTS` | `MAIL_HOSTNAME` | names served with TLS and announced in the MTA-STS policy, separated by commas. A domain's MX is the name that belongs to it, otherwise the first |
| `MAIL_POSTMASTER` | `postmaster@` the domain of `MAIL_HOSTNAME` (`mail.example.com` → `postmaster@example.com`) | mailbox that receives `postmaster@` of the domains that have no such address |
| `MAIL_DATA_DIR` | `/data` | `mail.db`, `blobs/`, `backups/` |
| `MAIL_TLS` | `files:/data/certs` | `files:<directory>` (`<host>/fullchain.pem` and `privkey.pem`), `traefik:<acme.json>` (`traefik-wildcard:` also accepts a wildcard certificate), or `self-signed` |
| `MAIL_SMTP_LISTEN` | `0.0.0.0:2525` | SMTP |
| `MAIL_API_LISTEN` | `0.0.0.0:8081` | internal API |
| `MAIL_WEB_LISTEN` | `0.0.0.0:8080` | public web: MTA-STS policy |
| `MAIL_MAX_MESSAGE` | `52428800` (50 MiB) | size of a message, in bytes |
| `MAIL_MAX_RECIPIENTS` | `100` | recipients of a message |
| `MAIL_DEFAULT_QUOTA` | `5368709120` (5 GiB) | quota of a new mailbox, in bytes; `0`: none |
| `HUB_DEFAULT_LANG` | `en` | `en` or `fr`, the same setting as the hub: see [Languages](../mail/README.md#languages) |
| `MAIL_SEND_LIMIT_HOUR` | `200` | outside recipients per hour and mailbox; `0`: no limit |
| `MAIL_DNS` | `system` | resolver: `system`, `cloudflare`, `quad9`, `google` |
| `MAIL_DNSBL` | `zen.spamhaus.org,bl.spamcop.net,psbl.surriel.com` | DNS blocklists |
| `MAIL_MTA_STS_MODE` | `testing` | published policy: `testing` or `enforce` |
| `MAIL_TRUSTED_NETWORKS` | `127.0.0.0/8,::1/128` | networks never banned |
| `MAIL_LOOP_CHECK` | on | `0`: also deliver to an MX that has one of our names, useful while another server still holds it |
| `RUST_LOG` | `info` | log level |

## Host agent

A systemd service, set up in `/etc/hub-agent/agent.env`, not in the hub's `.env`. Details:
[agent/README.md](../agent/README.md).

| Variable | Default | Purpose |
|---|---|---|
| `HUB_AGENT_ROOT` | `/opt/hub` | root of the stacks repository |
| `HUB_AGENT_STACKS_DIR` | `<root>/stacks` | folder with one sub-folder per stack; must be the root or inside it |
| `HUB_AGENT_BUILDS_DIR` | `/var/cache/hub-agent/builds` | sources of the apps built from GitHub; given to the owner of the root |
| `HUB_AGENT_STATE_DIR` | `/var/lib/hub-agent` | alert settings, app history and webhook secrets |
| `HUB_AGENT_TRASH_DIR` | `<state>/trash` | deleted stacks are moved here with their data, never erased; set to mode 700 |
| `HUB_AGENT_METRICS_DB` | `<state>/metrics.db` | SQLite database of the monitoring |
| `HUB_AGENT_SOCKET` | `/run/hub-agent/agent.sock` | socket to listen on |
| `HUB_AGENT_HUB_STACK` | `hub` | name of the hub's own stack, always critical |
| `HUB_AGENT_CRITICAL_STACKS` | `auth,traefik,proxy,hub` | read-only stacks, separated by commas |
| `HUB_AGENT_TOKEN_FILE` | `<stacks>/<hub stack>/.env` | file with a `HUB_AGENT_TOKEN=` line, read again at each request |
| `HUB_AGENT_TOKEN` | none | the token itself, used instead of the file; no option, because options show in `ps` |
| `HUB_AGENT_PUBLIC_URL` | none | the hub's address: GitHub webhooks (impossible without it), commit author, name on the alerts |
| `HUB_AGENT_COMMIT_EMAIL` | `hub-agent@<host of the public URL>` | e-mail of the commit author |
| `HUB_AGENT_STALWART_ADMIN` | every `admin@` address | Stalwart's admin mailbox, which cannot be deleted |
| `HUB_AGENT_ENV_LISTS` | none | JSON file that declares the ID lists |
| `HUB_DEFAULT_LANG` | `en` | `en` or `fr`, the same setting as the hub: see [Languages](../agent/README.md#languages); option `--default-lang` |
| `RUST_LOG` | `info` | log level |
