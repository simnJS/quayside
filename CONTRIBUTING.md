# Contributing

Bug reports, fixes and questions are welcome. For a new feature, open an issue first: the hub stays small on purpose, and it
would be a pity to write code that does not fit. For a vulnerability, see [SECURITY.md](SECURITY.md).

## Set up

Rust (stable) and Node 22.

```sh
npm ci --prefix web
npm --prefix web run build      # first: the interface is embedded in the binary
cargo test
```

To work on the interface with live reload, run the hub and Vite side by side:

```sh
PUBLIC_URL=http://localhost:5173 IDP_ISSUER=http://localhost:8080 HUB_DATA_DIR=/tmp/hub-dev cargo run -p hub
npm --prefix web run dev
```

The first command prints the address and the token that create the administrator. Then work on `http://localhost:5173`, the
address of Vite: it passes the requests on to the hub.

| Folder | Contains |
|---|---|
| `server/` | the hub: portal, administration, files, webmail relay |
| `web/` | its interface (React, Vite, Tailwind) |
| `idp/` | identity server, a library of the hub |
| `proxy/`, `mail/` | reverse proxy and mail server, commands of the same binary |
| `agent/` | host agent, a separate binary |

Comments are partly in French, for historical reasons. New ones are in English.

## Before a pull request

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
npm --prefix web run build
```

- Texts shown to people exist in English and in French: `web/src/i18n/{en,fr}/`, and `t!("français", "English")` on the server.
- The interface has one set of components, `web/src/components/ui/`, and its colours, sizes and radii in `web/src/app/globals.css`: use them rather than new ones. The sign-in pages (`idp/static/pages.css`) repeat those values.
- Add a test for what you fix. Changes to the sign-in belong in `idp/tests/abuse.rs` too.
- A new environment variable goes in [docs/configuration.md](docs/configuration.md), and must not have a default that suits only
  your installation.
- One subject per pull request, and a message that says why.

The pictures of the README come from a disposable machine filled with invented data: [`scripts/demo/run.sh`](scripts/demo/run.sh).

By contributing, you agree that your work is published under the [AGPL-3.0](LICENSE).
