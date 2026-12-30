# Reverse proxies

The hub needs HTTPS in front of it, and something that asks it, for each request to a protected service, whether the visitor
may pass. The bundled proxy does both. Traefik does too.

| | Bundled proxy | Your Traefik |
|---|---|---|
| Set up by | `compose.yaml`, nothing to do | `compose.traefik.yaml` |
| Services described by | `traefik.*` labels | the same |
| Certificates | Let's Encrypt (HTTP-01, or DNS-01 with Cloudflare) | your certificate resolvers |
| Closing a public site from the hub | yes | protected sites only |
| A route whose middleware is missing | closed (503) | **ignored** by Traefik |

## The bundled proxy

It reads the labels of the containers on the `proxy` network and follows them live. What it supports, its limits compared
with Traefik and all its settings: [proxy/README.md](../proxy/README.md).

```sh
docker compose exec proxy /hub proxy check     # what is routed where, and every label it could not accept
```

- **Certificates without port 80**, or wildcards: set `CF_DNS_API_TOKEN` in `.env` if your domain is at Cloudflare.
- **First tries**: `PROXY_ACME_DIRECTORY=https://acme-staging-v02.api.letsencrypt.org/directory` gives certificates that
  browsers refuse, but without the strict limits of the real service.
- **Behind Cloudflare's proxy**: use its "Full (strict)" mode.

## Behind your own Traefik

Needs Traefik v3 with the Docker provider, on a Docker network it shares with your services.

```sh
curl -fsSLO https://raw.githubusercontent.com/simnJS/quayside/main/compose.traefik.yaml
```

In `.env`, beside `DOMAIN`:

```sh
COMPOSE_FILE=compose.yaml:compose.traefik.yaml
TRAEFIK_CERTRESOLVER=letsencrypt     # name of a certificate resolver in your Traefik
#TRAEFIK_ENTRYPOINT=websecure        # name of its HTTPS entry point
#PROXY_NETWORK=proxy                 # the shared network; it must exist
```

The bundled proxy is then not started, and `docker compose up -d --wait` publishes nothing on ports 80 and 443.

A service is protected as with the bundled proxy, plus the TLS line that Traefik asks for:

```yaml
      - traefik.http.routers.wiki.tls.certresolver=letsencrypt
      - traefik.http.routers.wiki.middlewares=sso@docker
```

### Keep protected services closed

`compose.traefik.yaml` declares the `sso` and `strip-sso` middlewares on the hub's container, so that it works at once. But
while that container restarts, Traefik no longer knows them, and it **ignores** a router whose middleware is missing. If
another router covers the same address, the request goes there, without protection.

As soon as you protect a service, copy the eight `traefik.http.middlewares.…` labels of `compose.traefik.yaml` to the
container of Traefik itself, unchanged. Both copies can stay: Traefik accepts them as long as they are identical.

### Mail server behind your own Traefik

`compose.mail.yaml` takes the certificate of the mail server from the bundled proxy. With your Traefik, replace that part in
a file of your own, added at the end of `COMPOSE_FILE`:

- mount the folder of its `acme.json` in `mail-certs`, instead of the `proxy-data` volume;
- make Traefik order a certificate for `mail.example.com`, with a router that names it.

Or give the files yourself: `/data/certs/mail.example.com/fullchain.pem` and `privkey.pem`, readable by user 1001.

## Another proxy

nginx, Caddy or anything else can publish the hub itself. Send, with the original `Host` header:

| To | What |
|---|---|
| port 3000 of the hub | `hub.example.com`. Do not buffer responses: some pages receive events as they happen |
| port 8080 of the hub | `id.example.com` |

Set `X-Forwarded-For` to the address of the client, and never publish port 8081.

Protecting services takes more: for each request, a call to `http://auth:8081/fa/check` with `X-Forwarded-Host`,
`X-Forwarded-Uri` and `X-Forwarded-Method`, and `/_id/` on every protected host sent to port 8080. The contract is Traefik's
`forwardAuth`; it is not tested with other proxies.

## Moving from Traefik to the bundled proxy

The labels stay as they are. Step by step, with both side by side: [proxy/README.md](../proxy/README.md#moving-from-traefik).
