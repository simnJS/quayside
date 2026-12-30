# A disposable Debian machine with systemd and Docker, to try the installation kit from scratch (scripts/demo/run.sh)
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus docker.io docker-cli docker-compose iptables ca-certificates curl git python3 sudo \
    && rm -rf /var/lib/apt/lists/* \
    && systemctl mask getty.target systemd-logind.service systemd-udevd.service
VOLUME /var/lib/docker
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
