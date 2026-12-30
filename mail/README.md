# Mail server (`hub mail`)

A small mail server for the domains of one hub. It receives mail over SMTP, sends it with DKIM signatures, and serves the
hub's webmail. It ships in the hub image (`ghcr.io/simnjs/quayside`) and runs in **its own container** (`/hub mail serve`),
without access to the hub's other secrets.

## What it does

- **Receiving** (port 25): STARTTLS, SPF, DKIM, DMARC and reverse DNS checks, unknown recipients and relaying refused,
  bare LF/CR refused (SMTP smuggling), size and rate limits, bans for scanners, spam filter (rules, DNS blocklists,
  Bayesian filter that learns from the webmail's "junk" button). DMARC and TLS-RPT reports are parsed and delivered.
- **Sending**: DKIM (RSA and Ed25519), direct delivery to the MX with STARTTLS and MTA-STS, retries for 5 days, delivery
  failure and delay notices, 200 outside recipients per hour and mailbox by default.
- **Mailboxes**: personal mailboxes, aliases, team mailboxes (members read and send), shares (guests read and manage, but
  do not send), quotas. Deleting a mailbox first exports it as `.eml` files to `backups/`.
- **Webmail API**: the part of JMAP (RFC 8620/8621) the hub's webmail uses, on an internal port only the hub reaches.
- **Storage**: SQLite for the metadata and the full-text search, one file per message content.
- **Import** from a Stalwart server, and back.

### Receiving messages

Messages being received share a memory budget: 64 MiB, or twice `MAIL_MAX_MESSAGE` when that is more (100 MiB by default).

- A message takes memory as its content arrives; the size a sender announces reserves nothing.
- One network (a /24 in IPv4, a /64 in IPv6) holds at most the size of one message of `MAIL_MAX_MESSAGE`, and the last
  eighth of the budget is kept for networks that hold little. Without room, the answer is `452`: the sender tries again.
- After `DATA`, 96 KiB must arrive every 3 minutes (about 550 bytes per second) until the message ends, a command line
  must be complete within 5 minutes, and a session lasts 30 minutes at most. Past that, the answer is `421` and the
  connection closes: the sender tries again.

Networks in `MAIL_TRUSTED_NETWORKS` are only held to the whole budget and to these times.

### Limits

- **The hub's webmail is the only client**: no IMAP, no POP3, no authenticated SMTP submission (465/587), no ManageSieve.
  Phones and desktop mail programs cannot connect.
- One server: no cluster, no replication.
- Mail is sent directly from the machine: outgoing port 25 must be open (many providers block it), and the IP address
  needs a clean reputation and a PTR record.

## Install

You need a host name for the server (`mail.example.com`), its A record, **the PTR record of the IP address set to the
same name** (at your hosting provider), port 25 open both ways, and a certificate for the name.

```yaml
services:
  mail:
    image: ghcr.io/simnjs/quayside:latest      # better: pin a version
    container_name: mail
    command: ["mail", "serve"]
    user: "1002:1002"                     # any uid that owns ./data
    restart: unless-stopped
    environment:
      MAIL_HOSTNAME: mail.example.com
      MAIL_API_SECRET: ${MAIL_API_SECRET:?} # openssl rand -base64 48; the same value for the hub
      HUB_DEFAULT_LANG: en                # en or fr: delivery notices, folders of new mailboxes
    ports:
      - "0.0.0.0:25:2525"                 # IPv4: over IPv6, Docker may hide the sender's address, which SPF and bans need
    volumes:
      - ./data:/data                      # mkdir -p data/certs && chown -R 1002:1002 data && chmod 700 data
    networks: [proxy]
    healthcheck:
      test: ["CMD", "/hub", "mail", "healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3
    labels:                               # MTA-STS policy, over HTTPS
      - traefik.enable=true
      - traefik.http.routers.mail-sts.rule=Host(`mta-sts.example.com`)
      - traefik.http.services.mail-sts.loadbalancer.server.port=8080

  # Copies the certificate of mail.example.com out of the proxy's acme.json (no network)
  mail-certs:
    image: ghcr.io/simnjs/quayside:latest
    command: ["mail", "certs", "--from", "traefik:/proxy/acme.json", "--to", "/certs",
              "--hosts", "mail.example.com", "--every", "21600", "--owner", "1002:1002"]
    user: "0:0"                           # reads acme.json (mode 600)
    network_mode: none
    restart: unless-stopped
    volumes:
      - ../proxy/data:/proxy:ro           # the directory: the file is replaced at each write
      - ./data/certs:/certs
    healthcheck:
      disable: true

networks:
  proxy:
    external: true
```

The internal API (port 8081) must stay on the Docker network: **never publish or route it**.

1. **Certificate.** With the hub's [proxy](../proxy/README.md), set `PROXY_EXTRA_CERTS=mail.example.com` on the proxy; the
   `mail-certs` service above does the rest. With another ACME client, put `fullchain.pem` and `privkey.pem` in
   `data/certs/mail.example.com/` and drop `mail-certs`. Certificates are read again every 6 hours, or at once with
   `docker kill -s HUP mail`. Without a certificate the server runs, but without STARTTLS.
2. **Domain and keys.**
   ```bash
   docker exec mail /hub mail domain add example.com
   docker exec mail /hub mail dkim new example.com
   ```
3. **DNS.** Publish the TXT records printed by `dkim new`, and those of `docker exec mail /hub mail dns`: MX, SPF, DMARC,
   MTA-STS, TLS-RPT. The A record of `mta-sts.example.com` points to the reverse proxy.
4. **Signature.** `docker exec mail /hub mail dkim check example.com` enables the keys once they are visible in the DNS.
5. **Mailbox.** `docker exec mail /hub mail account create ann@example.com --name Ann`, or from the hub's Mail page.
6. **Hub.** Set `MAIL_API_URL=http://mail:8081`, `MAIL_API_SECRET` (the same) and `MAIL_HUB_DOMAINS=*` on the hub.

To check the port from another machine:
`openssl s_client -starttls smtp -connect mail.example.com:25 -servername mail.example.com`.

Once mail flows well in both directions, set `MAIL_MTA_STS_MODE=enforce` and publish the new `_mta-sts` value given by
`mail dns`.

## Configuration

Everything is read from the environment at startup. If a required variable is missing, `serve` stops and names all of
those that are.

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
| `HUB_DEFAULT_LANG` | `en` | `en` or `fr`, the same setting as the hub: see [Languages](#languages) |
| `MAIL_SEND_LIMIT_HOUR` | `200` | outside recipients per hour and mailbox; `0`: no limit |
| `MAIL_DNS` | `system` | resolver: `system`, `cloudflare`, `quad9`, `google` |
| `MAIL_DNSBL` | `zen.spamhaus.org,bl.spamcop.net,psbl.surriel.com` | DNS blocklists |
| `MAIL_MTA_STS_MODE` | `testing` | published policy: `testing` or `enforce` |
| `MAIL_TRUSTED_NETWORKS` | `127.0.0.0/8,::1/128` | networks never banned, and without connection, rate or memory share limits |
| `MAIL_LOOP_CHECK` | on | `0`: also deliver to an MX that has one of our names, useful while another server still holds it |
| `RUST_LOG` | `info` | log level |

### Languages

Texts exist in English and in French.

- What answers a request (errors shown in the webmail and on the hub's Mail page) follows its `Accept-Language` header,
  which the hub sends. Without the header, as with an older hub, the texts are in French.
- What has no request behind it follows `HUB_DEFAULT_LANG`: delivery failure and delay notices, the reasons kept in the
  sending queue, and the names of the folders created with a new mailbox.

Existing folders are never renamed. **A French installation must set `HUB_DEFAULT_LANG=fr`** to keep its notices and new
mailboxes in French. The logs and the command line's own messages are in English.

## Commands

```text
hub mail serve | healthcheck
hub mail domain list | domain add <domain>
hub mail dns                                   DNS records expected for each domain
hub mail dkim new <domain> [--prefix hub] | dkim check <domain> | dkim list
hub mail account list | show <address> | create <address> [--group] [--name <name>] | delete <address>
hub mail account alias add|remove <mailbox> <alias>
hub mail queue | queue retry|cancel <no.>
hub mail certs --from traefik:<acme.json> --to <directory> --hosts h1,h2 [--every <seconds>] [--owner uid:gid] [--allow-wildcard]
hub mail import --from <url> --key-file <file> [--accounts a,b | --domains d1,d2] [--skip a,b]
                [--sync new|mirror [--every <seconds>]] [--concurrency 1-4] [--dry-run]
hub mail import --reverse --since <RFC 3339 date> --from <url> --key-file <file> [--accounts … | --domains …] [--skip a,b] [--dry-run]
```

Run them in the container: `docker exec mail /hub mail account list`.

**Backups.** Save `mail.db` with SQLite's own backup (`sqlite3 data/mail.db ".backup mail-backup.db"`), then copy
`blobs/`: the files in it never change, so the server does not need to stop.

## Moving from Stalwart

`hub mail import` copies the domains, mailboxes (same ids), aliases, groups, shares, identities, folders and messages
(flags, dates, threads) through Stalwart's JMAP API, with an administrator API key. It ends with a count per folder and
exits with an error at the slightest difference. It can be run again: nothing is copied twice.

- The key file holds the key alone, or `STALWART_API_KEY=…`. The key is never printed.
- **Every mailbox is copied by default.** `--skip admin@example.com` leaves some out, such as Stalwart's own administration
  account.
- `--sync new` adds what is missing. `--sync mirror` also applies the changes and deletions made in Stalwart.
- A domain present here is local: messages sent to it from here are delivered here. Import a domain only when its users
  move, or try in a throwaway `MAIL_DATA_DIR`.

1. Try with `--dry-run`, then import. Create the DKIM keys and publish them; keep Stalwart's selectors in the DNS.
2. Take port 25 away from Stalwart, without stopping its API. Senders try again later, nothing is lost.
3. Import once more, publish port 25 of this server, and update the DNS (`mail dns`): the MTA-STS id changes with the policy.
4. Point the hub at this server. IMAP and SMTP submission are gone: remove their SRV, `autoconfig` and `autodiscover` records.
5. Keep Stalwart stopped, not deleted, for a while. To go back, `--reverse --since <time of the switch>` pushes the
   messages received or written here since then to Stalwart.

## Internal API

For the hub only, with `Authorization: Bearer <MAIL_API_SECRET>`. `Accept-Language: en` or `fr` chooses the language of
the texts (French without it).

Errors are `{"error": "<text>", "code": "<code>"}`: compare the code (`address_taken`, `unknown_domain`,
`unknown_mailbox`, `no_mailbox`…), never the text. In JMAP answers, compare the standard `type`; only `description` is
translated.

- JMAP, with `X-Hub-User: <mailbox address>`: `GET /jmap/session`, `POST /jmap/`, `POST /jmap/upload/{account}/`,
  `GET /jmap/download/{account}/{blob}/{name}?accept=`, `GET /jmap/eventsource/?types=&closeafter=&ping=`.
- Management: `GET|POST /admin/accounts`, `DELETE /admin/accounts/{id}`,
  `POST /admin/accounts/{id}/aliases|members|shares|type`, `GET|POST /admin/domains`, `POST /admin/domains/{name}/dkim`,
  `GET /admin/dns`, `GET /admin/queue`, `POST /admin/queue/{no.}/retry|cancel`.
- `POST /admin/accounts` `{address, name, aliases, shared, members, shares}` creates the mailbox, its aliases (on any
  local domain) and its members (team mailbox) or guests (personal one) in one transaction: a refusal leaves nothing.
- `POST /admin/check` `{addresses: […]}` (50 at most) → `{results: [{address, status}]}` in the same order; `status` is
  `free`, `invalid`, `unknownDomain`, or `taken` with `usedBy` (the mailbox that receives it) and `via` (`box`, `alias`,
  `plus`: sub-address `name+…@` of a taken address). Same rules as creation.

## Measurements

Taken on 2026-10-27 on a machine with 14 vCPUs, with the `banc_serveur_mail` benchmark (instructions at the top of
`src/banc.rs`): a mailbox of 10,000 messages (75 MiB, one in ten with a 40 KiB attachment), DNS checks off (the server is
measured, not the resolvers), the real server in an isolated container and the load from another one.

| Measure | Result |
|---|---|
| Idle memory (`docker stats`) | **4.3 MiB** |
| Peak memory (50 JMAP connections, then 20 SMTP connections) | **29.5 MiB** |
| JMAP list (50 threads + total), p50 / p95 | 7.7 / 9.0 ms |
| JMAP conversation with bodies, p50 | 2.5 ms |
| JMAP folders and counters / unread, p50 | 2.1 / 2.3 ms |
| JMAP full-text search (9,995 results), p50 | 31 ms |
| JMAP throughput (50 connections × 100 lists of 31 KB) | 502 req/s |
| Inbound SMTP (20 connections × 50 messages of 10 KiB) | 285 msg/s, p50 61 ms / p95 95 ms |
| Writing one message (fsync of the content + SQLite `FULL`) | ~170 msg/s |

For comparison only, not on the same data: a Stalwart v0.16 with 11 mailboxes used 502.9 MiB when idle.

## Development

`cargo test -p hub-mail` runs without outside network (fake Stalwart, fake MX, generated certificates), including an
end-to-end test of the whole server on local ports (`src/e2e.rs`). The module comment at the top of each file in `src/`
describes its part.
