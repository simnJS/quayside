#!/usr/bin/env bash
# Benchmark of the proxy against Traefik on one machine, isolated from whatever else runs there:
#   - internal Docker network `proxybench` (no published port; both only see the containers labelled `bench=1`);
#   - backend: nginx (1 KiB on /small, 256 MiB on /big, PUT /upload/… written to a tmpfs);
#   - traefik:v3 and the proxy (local image), 2 CPUs each, same backend, self-signed TLS;
#   - load generator: the `banc` test of the proxy crate, in --release, 4 CPUs, on the same network;
#   - memory: cgroups of the two containers (idle, then peak after the load).
# Needs: Docker, cgroup v2, sudo (to read the cgroups), and the `hub-rust-dev` image (see "Development" in README.md).
# Usage, from the root of the repository: docker build -t hub-proxy:banc . && proxy/banc/banc.sh
# Variables: IMAGE (hub-proxy:banc), RUST_IMAGE (hub-rust-dev), BANC_SECS (10), BANC_CONNS (50).
# The banc-* containers and the proxybench network are removed at the end (and at the start, if a run left them).
set -euo pipefail
cd "$(dirname "$0")/../.."
IMAGE=${IMAGE:-hub-proxy:banc}
RUST_IMAGE=${RUST_IMAGE:-hub-rust-dev}
SECS=${BANC_SECS:-10}
CONNS=${BANC_CONNS:-50}
D=docker
[[ -w /var/run/docker.sock ]] || D="sudo docker"
WORK=$(mktemp -d)
trap 'cleanup' EXIT

cleanup() {
  $D rm -f banc-backend banc-traefik banc-proxy >/dev/null 2>&1 || true
  $D network rm proxybench >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
cleanup
WORK=$(mktemp -d)

$D network create --internal proxybench >/dev/null
mkdir -p "$WORK/www"
head -c 1024 /dev/zero | tr '\0' 'x' > "$WORK/www/small"
head -c $((256 << 20)) /dev/zero > "$WORK/www/big"
cat > "$WORK/nginx.conf" <<'EOF'
server {
  listen 80;
  root /www;
  keepalive_requests 1000000;
  # Body read in full before the answer (a `return` would answer before the end of the upload)
  location /upload/ { client_max_body_size 0; client_body_temp_path /tmp/corps; root /tmp/dav; dav_methods PUT; create_full_put_path on; }
}
EOF
chmod -R a+rX "$WORK"

LABELS=(--label bench=1 --label traefik.enable=true
  --label 'traefik.http.routers.banc.rule=Host(`bench.test`)'
  --label traefik.http.services.banc.loadbalancer.server.port=80)
$D run -d --name banc-backend --network proxybench --cpus 2 --tmpfs /tmp:size=1g "${LABELS[@]}" \
  -v "$WORK/www:/www:ro" -v "$WORK/nginx.conf:/etc/nginx/conf.d/default.conf:ro" nginx:1-alpine >/dev/null

$D run -d --name banc-traefik --network proxybench --cpus 2 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro traefik:v3 \
  --providers.docker=true --providers.docker.exposedbydefault=false --providers.docker.network=proxybench \
  '--providers.docker.constraints=Label(`bench`,`1`)' \
  --entrypoints.websecure.address=:8443 --entrypoints.websecure.http.tls=true --log.level=ERROR >/dev/null

$D run -d --name banc-proxy --network proxybench --cpus 2 --user 0:0 --tmpfs /data \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -e PROXY_NETWORK=proxybench -e PROXY_CONSTRAINT=bench=1 -e PROXY_ACME=off -e PROXY_SITES_URL= \
  -e PROXY_HTTPS_LISTEN=0.0.0.0:8443 -e PROXY_HTTP_LISTEN=0.0.0.0:8080 -e RUST_LOG=warn \
  "$IMAGE" proxy serve >/dev/null

sleep 3
mem() { # $1 = container → "current KiB (peak KiB)", cgroup v2, whatever the cgroup driver
  local pid cg
  pid=$($D inspect -f '{{.State.Pid}}' "$1")
  cg=/sys/fs/cgroup$(sudo sed -n 's/^0:://p' "/proc/$pid/cgroup")
  echo "$(( $(sudo cat "$cg/memory.current") / 1024 )) KiB (peak $(( $(sudo cat "$cg/memory.peak") / 1024 )) KiB)"
}
echo "## Memory, idle"
for c in banc-traefik banc-proxy; do echo "- $c: $(mem $c)"; done

echo "## Load ($SECS s per measure, $CONNS connections)"
CACHE=$HOME/.cache/hub-cargo
mkdir -p "$CACHE"
# The benchmark network has no Internet access: the crates are downloaded first
$D run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/cargo -v "$CACHE:/cargo" -v "$PWD:/src" -w /src \
  "$RUST_IMAGE" cargo fetch -q --locked
$D run --rm --network proxybench --cpus 4 --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/cargo \
  -e CARGO_TARGET_DIR=/src/target/banc -v "$CACHE:/cargo" -v "$PWD:/src" -w /src \
  -e BANC_SECS="$SECS" -e BANC_CONNS="$CONNS" \
  -e BANC_TARGETS=direct=http://banc-backend:80,traefik=https://banc-traefik:8443,proxy=https://banc-proxy:8443 \
  "$RUST_IMAGE" cargo test -q --offline --release -p hub-proxy banc -- --ignored --nocapture 2>&1 | grep -E '^\|' || true

echo "## Memory after the load"
for c in banc-traefik banc-proxy; do echo "- $c: $(mem $c)"; done
