# Updating and backing up

## Update

```sh
docker compose pull && docker compose up -d --wait
```

The hub restarts in a few seconds. Sessions survive. Protected services answer 503 in the meantime: they stay closed.

`latest` follows the `main` branch. To choose when to change, set a version in `.env`; the versions are in the
[releases](https://github.com/simnJS/quayside/releases):

```sh
HUB_IMAGE=ghcr.io/simnjs/quayside:1.2.3
```

`PROXY_IMAGE` and `MAIL_IMAGE` pin the proxy and the mail server separately, so that an update of the hub does not restart
them. Compare your `compose*.yaml` with the ones of the new version now and then: they change too.

The host agent is updated by running [`install-agent.sh`](../scripts/install-agent.sh) again. Your settings are kept. The
hub and the agent do not have to be updated together.

**Back up before you update.** The databases are upgraded at the first start, and an older version may refuse to open them.

## Back up

| Volume | Contains |
|---|---|
| `hub_hub-data` | accounts, access rights, sign-in keys (`idp.db`), the secrets that decrypt them (`secrets.json`), webmail settings |
| `hub_proxy-data` | certificates; they can be ordered again, within the limits of Let's Encrypt |
| `hub_cdn-data` | shared files and their database |
| `hub_mail-data` | mailboxes |

`idp.db` without `secrets.json` is useless, and the other way round: keep them together. **The backup holds secrets**: store
it accordingly. Keep `.env` with it.

The databases must not change while they are copied, so stop the hub for a moment:

```sh
docker compose stop hub
(umask 077; docker run --rm -v hub_hub-data:/data:ro alpine tar -cz -C /data . > hub-data.tar.gz)
docker compose start hub
```

The same three lines save the other volumes, with their container stopped (`hub` for `cdn-data`, `mail` for `mail-data`).
While `mail` is stopped, other servers keep the messages and try again.

## Restore

In the folder of the installation, with the same `.env`:

```sh
docker compose rm -sf hub
docker volume rm hub_hub-data                  # the damaged data: be sure of your backup
docker compose create hub
docker run --rm -i -v hub_hub-data:/data alpine tar -xz -C /data < hub-data.tar.gz
docker compose up -d --wait
```

If the hub finds traces of a database that has disappeared, it refuses to start instead of making an empty one. That is
nearly always a volume that is not mounted: check it before you use `IDP_ALLOW_NEW_DB=1`.

## Coming from a private version

Versions from before the public release had the addresses of one installation as built-in defaults. They are gone. If you
ran such a version, set these **before** you update, with the values you use now:

| Variable | Where | Without it |
|---|---|---|
| `PUBLIC_URL`, `IDP_ISSUER` | hub | the hub does not start, and says so |
| `CDN_PUBLIC_URL` | hub | **file sharing is turned off** |
| `HUB_AGENT_TOKEN` | hub | was already required; now, without it, stacks and monitoring are turned off instead of stopping the hub |
| `HUB_DEFAULT_LANG=fr` | hub, mail server, agent | texts without a visitor's choice are now **in English**: pages, delivery notices, folders of new mailboxes, alerts |
| `MAIL_HOSTNAME` | mail server | the mail server does not start |
| `MAIL_TLS_HOSTS` | mail server | only `MAIL_HOSTNAME` has a certificate; list every name if several domains have their own MX |
| `MAIL_POSTMASTER` | mail server | becomes `postmaster@` the domain of `MAIL_HOSTNAME` |
| `HUB_AGENT_ROOT` | agent | becomes `/opt/hub`: the agent finds no stacks |
| `HUB_AGENT_BUILDS_DIR`, `HUB_AGENT_TRASH_DIR` | agent | now under `/var/cache/hub-agent` and `/var/lib/hub-agent` |
| `HUB_AGENT_PUBLIC_URL` | agent | GitHub webhooks cannot be created |
| `HUB_AGENT_ENV_LISTS` | agent | lists of IDs kept in a stack's `.env` are no longer built in: [declare them](../agent/README.md#id-lists) |

To see what is missing without touching the running hub, start the new image once with your settings and no data:

```sh
docker run --rm --env-file .env ghcr.io/simnjs/quayside:latest
```

Stop it with Ctrl+C. It lists what it does not accept; otherwise it starts on an empty database that disappears with it.
An installation that has `IDP_API_TOKEN` gets a refusal about a missing database instead: its variables are then complete.

Secrets already in `.env` (`IDP_SECRET_KEY`, `SESSION_SECRET`, `OIDC_CLIENT_SECRET`, `IDP_API_TOKEN`) stay in charge: keep
them there, nothing is generated in their place. The data folders keep their format.

For CI, the deployment job now runs only when the repository variable `DEPLOY_ENABLED` is `true`.
