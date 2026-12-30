# hub-agent

The hub runs in a container without the Docker socket and without access to the other stacks' `.env` files. What it
needs from the machine, it asks this agent, through a unix socket and a **closed list of operations**.

What the agent can do:

- **Stacks**: list the Docker Compose stacks, read their logs, start, stop, update, edit, create and delete them, and
  switch the hub's sign-in on a Traefik router.
- **Monitoring**: CPU, memory, disk and network of the machine and of each container, with Discord alerts.
- **Apps from GitHub** (needs `gh`): build an app from its repository's Dockerfile, redeploy it on each push, go back to
  an earlier version.
- **Mailboxes** (needs a Stalwart container): create, share, convert and delete mailboxes.
- **ID lists** (off by default): edit a list of IDs, such as a website's admins, kept in a stack's `.env`.

## Why it runs as root

It drives Docker, reads and writes `.env` files that only root can read, reads the containers' cgroups, and runs `git`
and `gh` as the owner of the stacks folder. Access to Docker is already equivalent to root, so treat the agent's token
like a root password. What limits it:

- it listens on a unix socket only, and every request needs the token; without a configured token, all are refused;
- an operation that is not in the list does not exist, and no command ever goes through a shell;
- critical stacks are read-only, their secrets are never shown, and the hub's own stack cannot be restarted from the hub;
- paths, critical stacks and ID lists come from the agent's configuration, never from a request.

The agent does not know who is signed in: the hub checks that the user is an administrator before it calls. An
administrator of the hub can therefore run any container on the machine.

## Requirements

- Linux with systemd, cgroups v2 and `runuser` (util-linux: present on Debian, Ubuntu, Fedora…)
- Docker with the Compose plugin (`docker compose`)

Optional. Without them the rest works, and the `capabilities` operation reports what is available:

| Missing | Effect |
|---|---|
| `git`, or a stacks root that is not a git repository | changes are applied but not committed |
| `gh` | apps from GitHub are unavailable |
| a container named `stalwart`, or its API key | mailbox operations are unavailable |
| `deploy-allowlist` | no stack can be deployed with `scripts/deploy.sh` |
| `scripts/cf-dns.sh` | DNS records are not created or deleted with the stacks |

## Install

In the folder of the hub's `compose.yaml` and `.env`:

```sh
curl -fsSLO https://raw.githubusercontent.com/simnJS/quayside/main/compose.agent.yaml
curl -fsSLO https://raw.githubusercontent.com/simnJS/quayside/main/scripts/install-agent.sh
less install-agent.sh
sudo bash install-agent.sh
```

The script downloads the binary of the latest release (x86-64 or ARM64) and checks its SHA-256, installs it in
`/usr/local/sbin`, writes `/etc/hub-agent/agent.env`, adds a random `HUB_AGENT_TOKEN` to the hub's `.env`, and starts the
service. `--stacks-root` changes the folder of the stacks (`/opt/hub`), `--version` picks a release.

Then connect the hub: in `.env`, add `compose.agent.yaml` to `COMPOSE_FILE`, for example
`COMPOSE_FILE=compose.yaml:compose.agent.yaml`, and run `docker compose up -d --wait`.

For GitHub webhooks and named alerts, set `HUB_AGENT_PUBLIC_URL` in `/etc/hub-agent/agent.env`, then
`sudo systemctl restart hub-agent`. The log, `journalctl -u hub-agent -n 20`, says where the stacks are and what is on or
off; a wrong setting stops the agent with the reason.

To keep a history of every change, make the root a git repository:

```sh
git init /opt/hub
printf '.env\ndata/\n' > /opt/hub/.gitignore   # keep secrets and data out of it
```

### Build it yourself

With Rust, from a clone of the repository:

```sh
cargo build --release --locked -p hub-agent
cp agent/hub-agent.service target/release/
sudo scripts/install-agent.sh --hub-dir /opt/hub/stacks/hub --from target/release
```

### Folders

```
/opt/hub/                    root (HUB_AGENT_ROOT), optionally a git repository
├── stacks/<name>/           one folder per stack: compose.yaml, .env, data
├── deploy-allowlist         optional: stacks that scripts/deploy.sh may deploy, one per line
└── scripts/
    ├── deploy.sh            optional: called with the stack's name
    └── cf-dns.sh            optional: called with "<domain>" or "delete <domain>"
```

A stack created with a domain joins the external Docker network `proxy` and gets `traefik.*` labels: that network must
exist (`docker network create proxy`).

## Configuration

Each setting is an environment variable, usually in `/etc/hub-agent/agent.env`, or the option of the same name
(`HUB_AGENT_STACKS_DIR` is `--stacks-dir`; see `hub-agent --help`). An empty variable counts as absent. Restart the agent
after a change.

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
| `HUB_DEFAULT_LANG` | `en` | `en` or `fr`, the same setting as the hub: see [Languages](#languages); option `--default-lang` |

Options only: `--no-metrics` (do not collect; for a second, test agent) and `--no-alerts` (log the alerts instead of
sending them). `RUST_LOG` sets the log level (`info` by default).

If your stacks are directly in `/opt/stacks/<name>`, set both `HUB_AGENT_ROOT` and `HUB_AGENT_STACKS_DIR` to `/opt/stacks`.

### Languages

Texts exist in English and in French. The answer to a request (errors, build logs) follows its `Accept-Language` header,
which the hub sends; without the header, as with an older hub, it is in French. What has no request behind it, such as the
Discord alerts, follows `HUB_DEFAULT_LANG`. **A French installation must set `HUB_DEFAULT_LANG=fr`** to keep its alerts in
French. The agent's own logs are in English.

### Apps from GitHub

Install [`gh`](https://cli.github.com) and sign in with the account that owns the stacks root (`gh auth login`, then
`gh auth setup-git`). Only repositories that this account administers can be deployed. GitHub must be able to reach
`<public URL>/api/hooks/github/<app>`.

### Stalwart

The agent talks to the container named `stalwart`, port 8080, and reads `STALWART_API_KEY` in `<stacks>/stalwart/.env`.
Before a mailbox is deleted or converted, its messages are saved in `<stacks>/stalwart/data/backups/`.

### ID lists

`HUB_AGENT_ENV_LISTS` names a file such as `/etc/hub-agent/env-lists.json`:

```json
[
  {
    "id": "site-admins",
    "label": "Website admins",
    "url": "https://www.example.com",
    "stack": "website",
    "variable": "ADMIN_DISCORD_IDS"
  }
]
```

The variable must already be in the stack's `.env`, with its values separated by commas (`ADMIN_DISCORD_IDS=` for an empty
list). After each change the stack is brought up again. `url` is optional. `pattern`, also optional, is the regular
expression that a whole value must match: a Discord ID (`\d{15,21}`) by default. A critical stack is refused.

## Update

Run the install script again, in the same folder: it replaces the binary and restarts the service. Settings and token are kept.

The hub and the agent can be updated separately. A restart interrupts a deployment in progress.

## Uninstall

```sh
sudo systemctl disable --now hub-agent
sudo rm /etc/systemd/system/hub-agent.service /usr/local/sbin/hub-agent
sudo systemctl daemon-reload
```

The stacks keep running. `/etc/hub-agent`, `/var/cache/hub-agent` and `/var/lib/hub-agent` are left in place: the last one
holds the trash, so look at it before you delete it.

## Protocol

`POST /` on the socket, with `Authorization: Bearer <token>` and `{"op": "...", "args": {...}}`. The answer is 200 with
JSON, or 400 (operation refused or failed), 401 (token) or 404 (unknown operation) with
`{"error": "<text>", "code": "<code>"}`. `Accept-Language: en` or `fr` chooses the language of the texts (French without
it): compare the code (`unknown_stack`, `invalid_signature`…), never the text. The operations are listed in
[`src/ops.rs`](src/ops.rs).

Some values are data and stay in French in every language: a build's `status` (`en attente`, `en cours`, `déployé`,
`échec`) and `reason` (`création`, `manuel`, `push de …`, `retour arrière vers …`). The `webhook` text of `app_create`,
`app_webhook_install` and `stack_delete` comes with `webhookOk`, which says whether it succeeded.

```sh
sudo curl -s --unix-socket /run/hub-agent/agent.sock http://agent/ \
  -H "Authorization: Bearer $TOKEN" -d '{"op": "capabilities"}'
# {"gh":false,"git":true,"stalwart":false}
```

## Tests

`cargo test -p hub-agent` needs neither root nor Docker: `tests/ops.rs` runs the real binary on a temporary folder, with
stand-ins for `docker`, `git` and `gh`.
