# Hub: React SPA (Vite) embedded in a Rust binary (axum), in a distroless image that does not run as root.
# The same image holds the hub (`/hub`), its reverse proxy (`/hub proxy serve`) and its mail server (`/hub mail serve`).

# The SPA is the same for every architecture: built once, on the machine's own one
FROM --platform=$BUILDPLATFORM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM rust:1-slim-trixie AS build
WORKDIR /src
# Dependency layer, rebuilt only when a Cargo.toml or Cargo.lock changes
COPY Cargo.toml Cargo.lock ./
COPY server/Cargo.toml server/
COPY agent/Cargo.toml agent/
COPY idp/Cargo.toml idp/
COPY mail/Cargo.toml mail/
COPY proxy/Cargo.toml proxy/
RUN mkdir -p server/src agent/src idp/src mail/src proxy/src web/dist && echo 'fn main() {}' > server/src/main.rs && echo 'fn main() {}' > agent/src/main.rs \
    && touch idp/src/lib.rs mail/src/lib.rs proxy/src/lib.rs \
    && cargo build --release --locked -p hub \
    && cargo clean --release --locked -p hub -p idp -p hub-mail -p hub-proxy \
    && rm -rf server/src idp/src mail/src proxy/src
# Identity server (idp crate): sources, SQL migrations, assets of the sign-in pages
COPY idp/src idp/src
COPY idp/migrations idp/migrations
COPY idp/static idp/static
COPY server/src server/src
COPY mail/src mail/src
COPY proxy/src proxy/src
COPY --from=web /web/dist web/dist
# The sources can be older than the empty ones compiled above: touched, so that Cargo never takes those for up to date.
# The binary must then answer, or the build stops
RUN find server idp mail proxy -name '*.rs' -exec touch {} + \
    && cargo build --release --locked -p hub && install -m 755 target/release/hub /hub \
    && { /hub idp 2>&1 || true; } | grep -q 'usage: hub idp'
# A new named volume takes the owner and mode of the folder it is mounted on: these must exist and belong to uid 1001
RUN install -d -m 700 /rootfs/data && install -d -m 755 /rootfs/cdn

# Static ffmpeg: GIFs and photos of the file sharing (the hub runs it in a Landlock sandbox)
FROM mwader/static-ffmpeg:9.0.2@sha256:7d9bdaaf887f7e6ce6151f67325c344074b5ff1fb75316011c3376503e449a7b AS ffmpeg

FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /hub /hub
COPY --from=ffmpeg /ffmpeg /usr/local/bin/ffmpeg
COPY --from=build --chown=1001:1001 /rootfs/ /
USER 1001:1001
ENV PORT=3000
# 3000: hub; 8080: sign-in pages of the built-in identity server; 8081: its internal API, never to be routed publicly
EXPOSE 3000 8080 8081
# Every 2 s while it starts, so that `docker compose up --wait` answers quickly (Docker 25 or later)
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --start-interval=2s --retries=3 CMD ["/hub", "healthcheck"]
ENTRYPOINT ["/hub"]
