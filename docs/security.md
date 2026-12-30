# Security model

What the hub protects, from whom, and what it does not protect. To report a vulnerability: [SECURITY.md](../SECURITY.md).

## In short

- The **identity server** runs in the hub's process. Whoever controls that process controls every account.
- The **host agent**, optional, is root on the server. An administrator of a hub that has it can run anything on the machine:
  give the `admins` group accordingly.
- Without the agent, the hub's container has no access to Docker or to the host: no Docker socket, no capability, an
  unprivileged user.
- The **bundled proxy** mounts the Docker socket. It only reads it, but the socket itself has no such limit (`:ro` applies to
  the file, not to what is asked through it): treat this container as privileged.
- Containers on the `proxy` network can talk to each other. Do not put there what you do not trust.

## Ports

| Port in the container | Who reaches it | What it serves |
|---|---|---|
| 3000 | the proxy | portal and its API |
| 8080 | the proxy | sign-in pages, OpenID Connect, return from the sign-in (`/_id/`) |
| 8081 | containers of the `proxy` network, and `127.0.0.1:9091` of the server | forward-auth check, admin API (token required), OpenID Connect between servers |

**Never publish or route 8081.** The same goes for port 8081 of the mail server.

## What is worth stealing

| Secret | Where | Gives |
|---|---|---|
| `secrets.json` (or `IDP_SECRET_KEY` and `SESSION_SECRET`) | hub's volume, mode 600 | with `idp.db`, the signing keys: a session as anyone, on every service |
| admin API tokens (`idp_…`) | only a hash is stored | the whole administration of accounts and access |
| `HUB_AGENT_TOKEN`, with the agent's socket | `.env` | root on the server |
| `MAIL_API_SECRET` | `.env` | every mailbox, from the `proxy` network |
| `CF_DNS_API_TOKEN` | `.env`, given to the proxy only | your DNS zone |
| `DISCORD_CLIENT_SECRET` | `.env` | posing as your Discord application |

## Attackers considered

1. **Someone on the Internet**, who can reach the server directly even if a CDN stands in front, and choose any header.
2. **An account without rights**, which controls its own profile (name, avatar, e-mail).
3. **A compromised container** on the `proxy` network, which reaches the hub without going through the proxy.
4. **A protected application**, which receives its visitors' cookies for its own host.

Out of scope: root on the server, a compromised Discord account, a CDN that sees the traffic in clear.

## Protections

The names in the last column are tests, in `idp/tests/abuse.rs` unless noted.

| Threat | What stops it | Tests |
|---|---|---|
| Someone else claims a new installation | `/setup` needs a token from the container's log, dead once an administrator exists | `idp/tests/local.rs` |
| Guessing passwords | Argon2id, at most two computations at once; limits per address and per username; same answer for an unknown account | `idp/tests/local.rs` |
| Redirect to a hostile site after the sign-in | destinations checked against the issuer and the declared hosts; exact match of `redirect_uri` | `open_redirect_*`, `authorize_redirect_uri_variants_refused` |
| Stolen or replayed authorization code | single use, 60 s, bound to its client and address, PKCE S256; a replay revokes the tokens; a code dies with its session | `pkce_downgrades_and_mixups_refused`, `code_*` |
| Stolen refresh token | replaced at each use; reuse revokes the family | `refresh_reuse_revokes_latest_token_and_only_its_family` |
| Session that survives a sign-out or a deactivation | everything is deleted in one transaction | `global_logout_deactivation_and_deletion_end_every_session` |
| Sign-in started by another browser | `state`, ticket and forms bound to the browser by encrypted cookies | `discord_callback_bound_to_browser_and_upstream_pkce` |
| Cookie of one protected site used on another | each session and ticket is bound to one host | `forward_auth_cookie_and_ticket_bound_to_their_host` |
| Forged `X-Auth-*` headers | the proxy replaces them on protected routes; `strip-sso` removes them on public ones | `fa_check_binds_forwarded_host_and_never_echoes_client_identity` |
| Forged client address | `CF-Connecting-IP` is believed only from Cloudflare's ranges | `cf_connecting_ip_trusted_only_from_cloudflare` |
| Admin API without a token | a token is required on every route; none exists on the public port | `admin_api_needs_a_valid_token_on_every_route` |
| HTML in a name | everything is escaped; strict content security policy | `discord_profile_cannot_inject_headers_html_or_mailbox` |
| Hostile media file | ffmpeg runs without environment, confined by Landlock to its input and one working folder, without `/data` or TCP | `server/src/sandbox.rs` |
| Hostile HTML in a shared file or an e-mail | files are on a host of their own, sandboxed; messages are cleaned, shown in a frame without scripts, remote images blocked | server tests |
| Protected site left open by an error | the bundled proxy answers 503 when a middleware or the identity server is missing | `proxy/src/e2e.rs` |

## Accepted risks

- **One process.** A flaw that lets an attacker read files or run code in the hub exposes the identity server, and the agent's
  token if there is one. An overloaded or stopped hub closes the protected services.
- **Access tokens last an hour.** A service that checks them offline still accepts them after a sign-out or a deactivation.
- **Forced sign-out.** A link on another site can sign a visitor out (nothing more).
- **Forged addresses from inside.** A container on the `proxy` network can call the hub directly with an `X-Forwarded-For` of
  its choice, and so avoid the limits per address or write a false address in the sign-in history.
- **Plain HTTP between containers** on the `proxy` network.
- **Landlock depends on the kernel** (Linux 5.13 or later, 6.7 or later to block TCP). Where it is missing, ffmpeg runs without that sandbox, and the
  log says so.

## Good practice

- Drop capabilities on the containers you put on the `proxy` network (`cap_drop: [ALL]`, or at least `NET_RAW`).
- Keep a second administrator, and few of them.
- Revoke API tokens you no longer use: `docker compose exec hub /hub idp api-token list`.
- Keep `.env` readable by its owner only (`chmod 600 .env`), and [backups](updating.md#back-up) somewhere safe.
- Look at **Admin → Sign-ins** from time to time.
