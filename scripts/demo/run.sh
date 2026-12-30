#!/usr/bin/env bash
# Installs the kit from scratch on a disposable Debian machine (a privileged container with its own Docker and systemd),
# fills it with invented data and, with `shots`, takes the pictures of the README. Nothing else on the computer is touched.
#
#   scripts/demo/run.sh up <hub image> <folder with hub-agent>    e.g. hub:dev target/release
#   scripts/demo/run.sh shots                                     needs Chrome, Node, and npm i --no-save playwright-core sharp
#   scripts/demo/run.sh down
#
# The hub is then on https://127.0.0.1:$PORT, for a browser that resolves *.example.com to it (see shots.mjs).
set -euo pipefail
cd "$(dirname "$0")/../.."
NAME=hub-demo PORT=${PORT:-8443}
in_demo() { docker exec -i "$NAME" "$@"; }

up() {
  local image=$1 agent=$2 sites="nginx:1.29-alpine redis:8-alpine nginxinc/nginx-unprivileged:1.29-alpine"
  docker build -q -t "$NAME" scripts/demo
  docker run -d --name "$NAME" --hostname demo --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp \
    -p "127.0.0.1:$PORT:443" "$NAME" > /dev/null
  until in_demo docker info > /dev/null 2>&1; do sleep 0.5; done
  for i in $sites; do docker image inspect "$i" > /dev/null 2>&1 || docker pull -q "$i"; done
  # shellcheck disable=SC2086
  docker save "$image" $sites | in_demo docker load -q
  in_demo docker tag "$image" ghcr.io/simnjs/quayside:latest

  # The hub, as docs/install.md says
  in_demo mkdir -p /opt/hub/stacks/hub /root/kit
  tar -c compose*.yaml .env.example | in_demo tar -x --no-same-owner -C /opt/hub/stacks/hub
  tar -c scripts agent/hub-agent.service | in_demo tar -x --no-same-owner -C /root/kit
  docker cp -q "$agent/hub-agent" "$NAME:/root/kit/agent/hub-agent"
  in_demo bash -euo pipefail -s <<'IN'
cd /opt/hub/stacks/hub
cp .env.example .env
cat >> .env <<TXT
COMPOSE_FILE=compose.yaml:compose.agent.yaml:compose.cdn.yaml:compose.mail.yaml
IDP_SETUP_TOKEN=demo-setup-token-0123456789
MAIL_API_SECRET=$(openssl rand -hex 32)
CDN_HIT_SECRET=$(openssl rand -hex 32)
PROXY_ACME=off
TXT
git -c init.defaultBranch=main init -q /opt/hub
printf '.env\ndata/\n' > /opt/hub/.gitignore
/root/kit/scripts/install-agent.sh --hub-dir /opt/hub/stacks/hub --from /root/kit/agent
docker compose up -d --wait 2>&1 | tail -n 1
python3 /root/kit/scripts/demo/seed.py
IN
  echo "ready: https://127.0.0.1:$PORT"
}

case ${1:-} in
  up) up "${2:?hub image}" "${3:?folder with the hub-agent binary}" ;;
  shots) PORT=$PORT node scripts/demo/shots.mjs "${@:2}" ;;
  down) docker rm -fv "$NAME" ;;
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
