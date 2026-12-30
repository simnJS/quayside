#!/usr/bin/env bash
# Installs or updates the hub's host agent, a systemd service that runs as root. What it does, in order:
#   1. downloads the agent of the latest release and checks its SHA-256 (or takes the one of --from)
#   2. puts it in /usr/local/sbin/hub-agent
#   3. on the first install, writes /etc/hub-agent/agent.env, and a random HUB_AGENT_TOKEN in the hub's .env
#   4. installs and starts hub-agent.service
# Why root, and what limits it: agent/README.md
set -euo pipefail

REPO=https://github.com/simnJS/quayside
usage() {
  cat <<TXT
usage: sudo $0 [--hub-dir <folder>] [--stacks-root <folder>] [--version <x.y.z>] [--from <folder>]
  --hub-dir      folder of the hub's compose.yaml and .env (default: the current one)
  --stacks-root  folder that holds stacks/<name>/compose.yaml (default: /opt/hub; created if missing)
  --version      a given release instead of the latest one
  --from         folder with a hub-agent binary you built and hub-agent.service, instead of a download
TXT
}
die() { echo "error: $*" >&2; exit 1; }

hub_dir=$PWD root=/opt/hub version='' from=''
while [ $# -gt 0 ]; do
  case $1 in
    --hub-dir) hub_dir=${2:?} ;;
    --stacks-root) root=${2:?} ;;
    --version) version=${2:?} ;;
    --from) from=${2:?} ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift 2
done

[ "$(id -u)" = 0 ] || die "run it as root (sudo)"
[ -d /run/systemd/system ] || die "systemd is required"
docker compose version >/dev/null 2>&1 || die "Docker with the Compose plugin is required"
hub_dir=$(cd "$hub_dir" && pwd)
[ -f "$hub_dir/.env" ] || die "no .env in $hub_dir: install the hub first, or give its folder with --hub-dir"

# 1. The agent
if [ -z "$from" ]; then
  case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) die "no binary for $(uname -m): build it (agent/README.md) and use --from" ;;
  esac
  from=$(mktemp -d)
  trap 'rm -rf "$from"' EXIT
  file=hub-agent-linux-$arch.tar.gz
  url=$REPO/releases/latest/download
  [ -z "$version" ] || url=$REPO/releases/download/v${version#v}
  curl -fsSL --proto '=https' -o "$from/$file" "$url/$file"
  curl -fsSL --proto '=https' -o "$from/$file.sha256" "$url/$file.sha256"
  (cd "$from" && sha256sum --check --quiet "$file.sha256") || die "wrong SHA-256, nothing was installed"
  tar -xzf "$from/$file" -C "$from" --no-same-owner
fi

# 2. The binary
install -m 755 -o root -g root "$from/hub-agent" /usr/local/sbin/hub-agent

# 3. Settings, on the first install only
if [ ! -d "$root/stacks" ]; then
  owner=${SUDO_USER:-root}
  install -d -o "$owner" -g "$(id -gn "$owner")" "$root" "$root/stacks"
fi
if [ ! -f /etc/hub-agent/agent.env ]; then
  install -d -m 755 /etc/hub-agent
  cat > /etc/hub-agent/agent.env <<TXT
# Settings of the host agent: https://github.com/simnJS/quayside/blob/main/agent/README.md#configuration
HUB_AGENT_ROOT=$root
HUB_AGENT_TOKEN_FILE=$hub_dir/.env
#HUB_AGENT_PUBLIC_URL=https://hub.example.com
#HUB_DEFAULT_LANG=en
TXT
fi
if ! grep -q '^HUB_AGENT_TOKEN=.' "$hub_dir/.env"; then
  [ -z "$(tail -c 1 "$hub_dir/.env")" ] || echo >> "$hub_dir/.env"
  echo "HUB_AGENT_TOKEN=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" >> "$hub_dir/.env"
fi
chmod o-rwx "$hub_dir/.env"

# 4. The service
install -m 644 -o root -g root "$from/hub-agent.service" /etc/systemd/system/hub-agent.service
systemctl daemon-reload
systemctl enable --quiet hub-agent
systemctl restart hub-agent
sleep 1
systemctl is-active --quiet hub-agent || { journalctl -u hub-agent -n 20 --no-pager >&2; die "the agent did not start"; }

cat <<TXT
The host agent is running (journalctl -u hub-agent). Settings: /etc/hub-agent/agent.env

If the hub is not connected to it yet, add compose.agent.yaml to COMPOSE_FILE in $hub_dir/.env:
  COMPOSE_FILE=compose.yaml:compose.agent.yaml
then: docker compose up -d
TXT
