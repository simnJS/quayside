<div align="center">

<img src="web/public/icon.svg" width="88" alt="">

# Quayside

**One sign-in and one home page for everything you host.**

A self-hosted portal with per-person access, a reverse proxy, a Docker admin, file sharing and mail.<br>
One small Rust program, no database server, a few MiB of memory.

[![CI](https://github.com/simnJS/quayside/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/simnJS/quayside/actions/workflows/ci.yml)
[![Image: amd64 and arm64](https://img.shields.io/badge/image-amd64%20%7C%20arm64-4f46e5)](https://github.com/simnJS/quayside/pkgs/container/quayside)
[![Licence: AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-4f46e5)](LICENSE)

[Quick start](#quick-start) · [Tour](#tour) · [How it fits together](#how-it-fits-together) · [Documentation](#documentation)

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/home-dark.webp"><img alt="Home page of the hub: the services an account can open, and their state" src="docs/images/home-light.webp"></picture>

</div>

You run a few services on a server: a wiki, photos, a blog. Quayside gives them a front door. People sign in once and see the
services you gave them; the others stay closed. The rest is there when you want it, and off until then.

## Quick start

### Try it, without a domain

With Docker, on your computer:

```sh
docker run -d --name hub -v hub-data:/data \
  -p 127.0.0.1:3000:3000 -p 127.0.0.1:8080:8080 \
  -e PUBLIC_URL=http://localhost:3000 -e IDP_ISSUER=http://localhost:8080 \
  ghcr.io/simnjs/quayside:latest
docker logs hub
```

The log shows an address and a setup token. Open it, enter the token, create your account: you are in. To remove everything:
`docker rm -f hub && docker volume rm hub-data`.

### Install it on a server

You need Docker with Compose 2.24 or later, ports 80 and 443, and two DNS records that point to the server: `hub.example.com`
and `id.example.com`.

```sh
sudo install -d -o "$USER" /opt/hub /opt/hub/stacks /opt/hub/stacks/hub
cd /opt/hub/stacks/hub
curl -fsSLO https://raw.githubusercontent.com/simnJS/quayside/main/compose.yaml
curl -fsSL -o .env https://raw.githubusercontent.com/simnJS/quayside/main/.env.example
```

Set `DOMAIN` and `ACME_EMAIL` in `.env`, then:

```sh
docker compose up -d --wait
docker compose logs hub
```

Open the address in the log, enter the setup token, create your account. Certificates come from Let's Encrypt, secrets are
generated, and there is no folder to prepare.

Next: [add and protect a service](docs/install.md#add-and-protect-a-service). Already running Traefik?
[Keep it](docs/reverse-proxies.md#behind-your-own-traefik).

## Tour

<table>
<tr>
<td width="50%" valign="top">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/services-dark.webp"><img alt="Admin page listing services with their protection and access" src="docs/images/services-light.webp"></picture>

**Services and access**<br>Every service, who may open it, and a switch that puts the sign-in in front of it. A site can also be closed for a while, except for administrators.

</td>
<td width="50%" valign="top">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/users-dark.webp"><img alt="Admin page listing accounts and their access rights" src="docs/images/users-light.webp"></picture>

**Accounts**<br>Username and password, Discord if you want it. No open registration: you create the accounts and choose what each one sees.

</td>
</tr>
<tr>
<td width="50%" valign="top">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/stacks-dark.webp"><img alt="Admin page listing Docker stacks and their containers" src="docs/images/stacks-light.webp"></picture>

**Docker stacks**<br>Start, stop, update and create Compose stacks, or build an app from its GitHub repository and redeploy it on each push.

</td>
<td width="50%" valign="top">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/stack-dark.webp"><img alt="Editor of a stack's compose.yaml" src="docs/images/stack-light.webp"></picture>

**Edit with a safety net**<br>Logs, <code>compose.yaml</code> and <code>.env</code> in the browser. A change is checked before it is applied, and undone if the stack does not start.

</td>
</tr>
<tr>
<td width="50%" valign="top">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/monitoring-dark.webp"><img alt="Charts of CPU, memory, disk and network" src="docs/images/monitoring-light.webp"></picture>

**Monitoring**<br>CPU, memory, disk and network of the server and of each container, with alerts on Discord.

</td>
<td width="50%" valign="top">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/files-dark.webp"><img alt="File manager with image previews" src="docs/images/files-light.webp"></picture>

**Files**<br>Public links with previews, expiry dates, an upload API for ShareX and a WebDAV network drive.

</td>
</tr>
<tr>
<td width="50%" valign="top">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/mail-dark.webp"><img alt="Webmail showing an inbox and a message" src="docs/images/mail-light.webp"></picture>

**Mail**<br>Personal and shared mailboxes on your domain, conversations, search and keyboard shortcuts.

</td>
<td width="50%" valign="top">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/sign-in-dark.webp"><img alt="Sign-in page" src="docs/images/sign-in-light.webp"></picture>

**One sign-in**<br>An OpenID Connect provider for the apps that support it, and a check in front of those that do not. In English and French.

</td>
</tr>
</table>

## How it fits together

```mermaid
flowchart LR
  V([Visitors]) -->|HTTPS| P[Reverse proxy]
  P -->|portal, sign-in| H[Hub + identity server]
  P -->|allowed requests| S[Your services]
  P -.->|may this person pass?| H
  P --> C[Files, by nginx]
  H --> C
  H <--> M[Mail server]
  W([Other mail servers]) <-->|SMTP| M
  H -.->|unix socket| A[Host agent, root]
  A --> D[Docker]
```

The hub, the proxy and the mail server are the same image started with different commands, each in its own container: updating
the hub does not cut your sites. Data is in SQLite files and folders, in Docker volumes.

| Part | What it does | Needs | At first |
|---|---|---|---|
| Portal and identity server | home page, accounts, access, OpenID Connect | two host names | **on** |
| [Reverse proxy](proxy/README.md) | HTTPS, certificates, routing from `traefik.*` labels, sign-in in front of services | ports 80 and 443 | **on**, or [your Traefik](docs/reverse-proxies.md) |
| [Host agent](agent/README.md) | stacks, monitoring, apps from GitHub, sign-in switch | a systemd service, **as root** | off |
| [File sharing](docs/install.md#file-sharing) | links, upload API, WebDAV | one more host name | off |
| [Mail server](mail/README.md) | mailboxes and webmail | port 25 both ways, reverse DNS, DNS records | off |

### What it does not do

- One server. No cluster, no Kubernetes, no high availability.
- The mail server has no IMAP: mailboxes are read in the hub, **not in a phone's or desktop's mail app**.
- Without the host agent, a service is declared with [one API call](docs/install.md#add-and-protect-a-service), not in the
  interface.
- The bundled proxy handles HTTP only, and takes its routes from Docker labels only.

### Memory

Read with `docker stats` on an x86-64 machine, December 2026, on a demo installation with every part on and seven stacks:

| Container | Memory |
|---|---|
| Hub, just started | 4.3 MiB |
| Hub, in use | 7.3 MiB, then 25 to 32 MiB after password sign-ins (checking a password takes 19 MiB, on purpose) |
| Proxy | 3.8 to 7.8 MiB |
| Mail server | 5.2 to 7.0 MiB |

Benchmarks under load, with their conditions: [proxy](proxy/README.md#measurements), [mail server](mail/README.md#measurements).

## Configuration

`DOMAIN` is the only required variable of the kit. The ones you are most likely to want, in `.env`:

| Variable | Default | Role |
|---|---|---|
| `SITE_NAME` | `Hub` | name shown on every page |
| `HUB_DEFAULT_LANG` | `en` | `en` or `fr` |
| `HUB_HOST`, `ID_HOST` | `hub.` and `id.` + domain | other host names |
| `HUB_IMAGE` | `ghcr.io/simnjs/quayside:latest` | pin a version |
| `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` | none | sign-in with Discord |
| `COMPOSE_FILE` | `compose.yaml` | turn on the [optional parts](docs/install.md#optional-parts) |

All of them: [docs/configuration.md](docs/configuration.md).

## Updating and backup

```sh
docker compose pull && docker compose up -d --wait
```

Back up the volume `hub_hub-data` first: it holds the accounts (`idp.db`) **and** the secrets that decrypt them
(`secrets.json`). One is useless without the other. The exact commands, and how to restore: [docs/updating.md](docs/updating.md).

## Security

- The first account needs a token that only the container's log shows. Nobody can register.
- Passwords are hashed with Argon2id, attempts are limited, and signing out ends the sessions on every protected site.
- If the hub is down, protected services are closed, not open.
- The hub runs unprivileged and without the Docker socket. Two parts are powerful: the proxy, which mounts that socket, and
  the optional agent, which is **root**: with it, a hub administrator can run anything on the server.
- The project has not had an external security audit.

Threat model and accepted risks: [docs/security.md](docs/security.md). To report a vulnerability: [SECURITY.md](SECURITY.md).

## Documentation

| Page | About |
|---|---|
| [Installation](docs/install.md) | step by step, optional parts, troubleshooting |
| [Configuration](docs/configuration.md) | every variable |
| [Reverse proxies](docs/reverse-proxies.md) | bundled proxy, your Traefik, others |
| [Updating and backup](docs/updating.md) | and coming from an older, private version |
| [Security model](docs/security.md) | what is protected, from whom |
| Parts | [proxy](proxy/README.md) · [mail](mail/README.md) · [agent](agent/README.md) · [identity](idp/README.md) (in French) |

## Development

Rust and Node 22. The interface is embedded in the binary, so it is built first:

```sh
npm ci --prefix web && npm --prefix web run build
cargo test
docker build -t hub .
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the rest.

## Licence

[AGPL-3.0](LICENSE) © Simon Gay. You can use, change and host it freely. If you offer a modified version to others over a
network, you must offer them its source too.
