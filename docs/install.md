# Installation

- [Try it on your computer](#try-it-on-your-computer)
- [Install it on a server](#install-it-on-a-server)
- [First admin](#first-admin)
- [Add and protect a service](#add-and-protect-a-service)
- [Optional parts](#optional-parts): [host agent](#host-agent), [file sharing](#file-sharing), [mail server](#mail-server), [Discord](#sign-in-with-discord)
- [When something is wrong](#when-something-is-wrong)

## Try it on your computer

No domain and no certificate. Only Docker, and ports 3000 and 8080 free:

```sh
docker run -d --name hub -v hub-data:/data \
  -p 127.0.0.1:3000:3000 -p 127.0.0.1:8080:8080 \
  -e PUBLIC_URL=http://localhost:3000 -e IDP_ISSUER=http://localhost:8080 \
  ghcr.io/simnjs/quayside:latest
docker logs hub
```

The log gives an address and a setup token: open the address, enter the token, choose a username and a password. You are
in the portal, as its administrator.

Use `localhost`, not `127.0.0.1` or the name of the machine: browsers accept the hub's secure cookies over plain HTTP
on `localhost` only. For the same reason this trial cannot be opened from another device.

To remove it, data included: `docker rm -f hub && docker volume rm hub-data`.

## Install it on a server

You need:

- a Linux server with Docker and the Compose plugin, 2.24 or later (`docker compose version`), x86-64 or ARM64;
- a domain, with two DNS records that point to the server: `hub.example.com` and `id.example.com` (the sign-in pages). A
  wildcard record, `*.example.com`, covers them and every service you add later;
- ports 80 and 443 free and reachable from the Internet. If a Traefik already uses them, follow
  [Behind your own Traefik](reverse-proxies.md#behind-your-own-traefik) instead.

```sh
sudo install -d -o "$USER" /opt/hub /opt/hub/stacks /opt/hub/stacks/hub
cd /opt/hub/stacks/hub
curl -fsSLO https://raw.githubusercontent.com/simnJS/quayside/main/compose.yaml
curl -fsSL -o .env https://raw.githubusercontent.com/simnJS/quayside/main/.env.example
```

Any folder works. This one is where the [host agent](#host-agent) looks for the hub, if you install it one day.

Open `.env`, set `DOMAIN` and `ACME_EMAIL`, then start:

```sh
docker compose up -d --wait
```

The proxy asks Let's Encrypt for the certificates, which takes a few seconds. Until it has them, the browser shows a
warning about a self-signed certificate: wait and reload, do not accept it.

The hub makes its own secrets and keeps them in its volume: there is nothing else to generate, and no folder to `chown`.

## First admin

```sh
docker compose logs hub
```

shows, as long as nobody is an administrator:

```text
================ FIRST LAUNCH ================
No admin account yet. Create it here:
  https://id.example.com/setup
Setup token:
  …
==============================================
```

Open the address, enter the token, choose a username and a password (12 characters or more). Nobody can create this
account without the token. It changes at each start, and stops working once an administrator exists.

Other people cannot register. Create their accounts in **Admin → Users**: each gets a temporary password, to change at the
first sign-in.

Locked out? From the server:

```sh
docker compose exec hub /hub idp user password alex    # prints a new temporary password
docker compose exec hub /hub idp user list
```

## Add and protect a service

A service is any container on the `proxy` network with `traefik.*` labels:

```yaml
services:
  wiki:
    image: my/wiki
    networks: [proxy]
    labels:
      - traefik.enable=true
      - traefik.http.routers.wiki.rule=Host(`wiki.example.com`)
      - traefik.http.routers.wiki.middlewares=sso@docker     # an account of the hub is required
      - traefik.http.services.wiki.loadbalancer.server.port=8080

networks:
  proxy:
    external: true
```

Without the `middlewares` line the site is public. With it, the request is refused until the hub knows the service and who
may open it.

**With the [host agent](#host-agent)**, that is a switch on **Admin → Services**, which also writes the label for you.

**Without it**, declare the service once through the admin API, which only listens on the server itself:

```sh
TOKEN=$(docker compose exec -T hub /hub idp api-token create setup)
curl -s http://127.0.0.1:9091/api/v1/apps -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
  "slug": "wiki", "name": "Wiki", "description": "Team notes",
  "launch_url": "https://wiki.example.com",
  "forward": [{"host": "wiki.example.com", "path_prefix": "/"}]
}'
docker compose exec -T hub /hub idp api-token revoke setup
```

The service appears in the portal of the administrators. Give it to others in **Admin → Users**, or to every account by
adding `"open_to_all": true`. For a public site that should only be listed, leave `forward` out.

The protected application receives who is signed in, in these headers: `X-Auth-User`, `X-Auth-Name`, `X-Auth-Email`,
`X-Auth-Groups`, `X-Auth-Admin`, `X-Auth-Discord-Id`. An application that trusts them must have no route without
`sso@docker`; if it needs a public one, give that route the `strip-sso@docker` middleware, which removes them.

An application that supports OpenID Connect can use the hub directly, with `https://id.example.com` as the issuer. Its
client is created with `PUT /api/v1/apps/<slug>/oidc`: see [the identity server](../idp/README.md) (in French).

## Optional parts

Each part is a file next to `compose.yaml`, listed in `COMPOSE_FILE` in `.env`:

```sh
COMPOSE_FILE=compose.yaml:compose.agent.yaml:compose.cdn.yaml:compose.mail.yaml
```

Download the ones you want, for example:

```sh
curl -fsSLO https://raw.githubusercontent.com/simnJS/quayside/main/compose.cdn.yaml
```

After each change of `.env`: `docker compose up -d --wait`.

### Host agent

Turns on **Stacks**, **Monitoring**, apps built from GitHub, and the sign-in switch of the Services page. It is a systemd
service that runs **as root** on the server: read [why, and what limits it](../agent/README.md#why-it-runs-as-root) first.
Without it, everything else works.

```sh
curl -fsSLO https://raw.githubusercontent.com/simnJS/quayside/main/compose.agent.yaml
curl -fsSLO https://raw.githubusercontent.com/simnJS/quayside/main/scripts/install-agent.sh
less install-agent.sh          # it is short
sudo bash install-agent.sh
```

It downloads the agent of the latest release, checks it, and writes `HUB_AGENT_TOKEN` in `.env`. Then add
`compose.agent.yaml` to `COMPOSE_FILE` and run `docker compose up -d --wait`.

The agent manages the stacks in `/opt/hub/stacks/<name>/compose.yaml`. If yours are elsewhere:
[agent/README.md](../agent/README.md#configuration).

### File sharing

Turns on **Files**: uploads by drag and drop, public links on `https://cdn.example.com`, an upload API for tools such as
ShareX, and a network drive (WebDAV).

1. Point `cdn.example.com` to the server.
2. Download `compose.cdn.yaml` and add it to `COMPOSE_FILE`.
3. To count the views, add `CDN_HIT_SECRET=<openssl rand -hex 32>` to `.env`.

Administrators have access. For other people, create an app whose slug is `cdn` with the API call shown
[above](#add-and-protect-a-service) (`"slug": "cdn"`, `"launch_url": "https://hub.example.com/files"`, no `forward`), then
give it to them in **Admin → Users**.

### Mail server

Turns on **Mail**: mailboxes on your domain, read and written in the hub. The webmail is the only client: there is no IMAP
and no SMTP submission, so **phones and desktop mail programs cannot connect**. Running a mail server also takes
care of its reputation; start with a domain you can afford to experiment with.

Before anything else, check with your provider that port 25 is open **both ways** (many block it) and that you can set the
reverse DNS of your IP address.

1. DNS: an A record for `mail.example.com`, one for `mta-sts.example.com`, and the reverse DNS (PTR) of the IP
   address set to `mail.example.com`.
2. Download `compose.mail.yaml`, add it to `COMPOSE_FILE`, add `MAIL_API_SECRET=<openssl rand -hex 32>` to `.env`, and run
   `docker compose up -d --wait`.
3. Declare the domain and create its signing keys:

   ```sh
   docker compose exec mail /hub mail domain add example.com
   docker compose exec mail /hub mail dkim new example.com
   docker compose exec mail /hub mail dns
   ```

4. Publish the TXT records of `dkim new` and the records of `dns` (MX, SPF, DMARC, MTA-STS, TLS-RPT). Then turn the
   signature on: `docker compose exec mail /hub mail dkim check example.com`.
5. Create mailboxes in **Admin → Mail**, and link them to accounts.

The certificate of `mail.example.com` comes from the bundled proxy; `mail-certs` copies it. **Behind your own Traefik** that
does not work as is: see [reverse proxies](reverse-proxies.md#mail-server-behind-your-own-traefik).

More, including how to move from Stalwart: [mail/README.md](../mail/README.md).

### Sign in with Discord

In the [Discord developer portal](https://discord.com/developers/applications), create an application, add the redirect
`https://id.example.com/callback/discord`, and put its `DISCORD_CLIENT_ID` and `DISCORD_CLIENT_SECRET` in `.env`. Accounts
can then link Discord on their account page. An unknown Discord account is still refused.

`IDP_PASSWORD_LOGIN=0` leaves Discord as the only way in.

## When something is wrong

| What you see | Look at |
|---|---|
| `hub` restarts in a loop | `docker compose logs hub`: it names every missing or invalid variable |
| Certificate warning that stays | `docker compose exec proxy /hub proxy check`, then `docker compose logs proxy`: usually the DNS record does not lead here, or port 80 is closed |
| `port is already allocated` | another web server uses 80 or 443: stop it, or keep it and use [your own Traefik](reverse-proxies.md#behind-your-own-traefik) |
| 404 on a service | its container must be on the `proxy` network, with `traefik.enable=true`; `proxy check` lists what is routed |
| 503 on a service | a middleware is missing or a label is wrong: `proxy check` says which |
| 403 on a protected service | the hub does not know the service, or the account has no access to it |
| `idp.db` or `secrets.json` missing at start | the hub refuses to replace lost data with a new database: [restore the backup](updating.md#restore) |
