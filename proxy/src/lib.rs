//! Reverse proxy du hub (remplace Traefik) : `hub proxy <commande>`, dans son propre conteneur (stack `proxy`), pour
//! qu'un déploiement du hub ne coupe jamais tous les sites.
//!
//! - Ports 80 (redirection vers HTTPS) et 443 (TLS 1.2/1.3, HTTP/1.1 et HTTP/2), WebSocket, SSE et flux sans tampon
//!   (`server`, `forward`).
//! - Routage par les labels `traefik.*` des conteneurs (`labels`), suivis en direct par l'API Docker (`docker`) :
//!   aucune stack à réécrire, mêmes règles (`rule`) et mêmes middlewares (`middleware`) que Traefik.
//! - Certificats Let's Encrypt par HTTP-01, ou DNS-01 Cloudflare (`certs`), stockés au format `acme.json` de Traefik (lu par
//!   `hub mail certs`).
//! - Forward-auth du serveur d'identité du hub (`auth`), et fermeture temporaire des sites publics.
//! - Tableau de bord `api@internal` (`dashboard`).

pub mod auth;
pub mod certs;
pub mod config;
pub mod dashboard;
pub mod docker;
pub mod forward;
pub mod labels;
pub mod middleware;
pub mod model;
pub mod net;
pub mod req;
pub mod rule;
pub mod server;
pub mod table;

#[cfg(test)]
mod banc;
#[cfg(test)]
mod e2e;

use std::process::ExitCode;

/// Fournisseur cryptographique de rustls (aws-lc-rs) : plusieurs dépendances activent aussi ring, rustls refuse
/// alors de choisir seul. Idempotent, à appeler avant toute configuration TLS (tests compris).
pub fn init_crypto() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

const USAGE: &str = "hub proxy <command>
  serve          reverse proxy (ports 80 and 443), configured by environment variables (see proxy/README.md)
  check          reads the containers from the Docker API, prints the routing table and its errors (exit code 1 if any)
  certs          certificates in acme.json (names, expiry)
  healthcheck    GET /ping on PROXY_ADMIN_LISTEN (container healthcheck)";

/// `hub proxy <commande>`
pub fn main(args: Vec<String>) -> ExitCode {
    let cmd = args.first().map(String::as_str).unwrap_or("");
    if !matches!(cmd, "serve" | "check" | "certs" | "healthcheck") {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let cfg = match config::Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration: {e:#}");
            return ExitCode::FAILURE;
        }
    };
    if cmd != "healthcheck" {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
            .with_target(false)
            .init();
    }
    let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(cfg.threads).enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let res = rt.block_on(async move {
        match cmd {
            "serve" => server::run(cfg).await.map(|()| ExitCode::SUCCESS),
            "check" => check(cfg).await,
            "certs" => certs_cmd(cfg),
            _ => Ok(healthcheck(cfg.admin_listen).await),
        }
    });
    match res {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn healthcheck(addr: std::net::SocketAddr) -> ExitCode {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let probe = async {
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        s.write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await?;
        Ok::<_, std::io::Error>(buf.starts_with(b"HTTP/1.1 200"))
    };
    match tokio::time::timeout(std::time::Duration::from_secs(3), probe).await {
        Ok(Ok(true)) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

/// `hub proxy check` : la table telle que la construirait le proxy avec les conteneurs actuels
async fn check(cfg: config::Config) -> anyhow::Result<ExitCode> {
    let containers = docker::Docker::new(&cfg.docker_socket).running().await?;
    let dynamic = labels::build(&containers, &cfg.provider);
    let env = middleware::Env { auth: auth::AuthClient::default() };
    let table = table::Table::build(dynamic, &table::Table::empty(), &env);
    println!("{} containers, {} routers (websecure, by priority):", containers.len(), table.routes.len());
    for r in &table.routes {
        let target = match &r.target {
            table::Target::Upstream(u) => {
                format!("{} [{}]", u.name, u.servers.iter().map(|s| s.addr.to_string()).collect::<Vec<_>>().join(", "))
            }
            table::Target::Dashboard => "api@internal".into(),
            table::Target::Noop => "noop@internal".into(),
            table::Target::Closed(why) => format!("CLOSED (503): {why}"),
        };
        let rule = table.config.routers.get(&r.name).map(|d| d.rule.as_str()).unwrap_or_default();
        let mws: Vec<&str> = r.middlewares.iter().map(|m| m.name.as_str()).collect();
        println!("  {:>5}  {:<28} {rule}\n         middlewares [{}] → {target}", r.priority, r.name, mws.join(", "));
    }
    println!("Wanted certificates: {:?}", table.cert_groups());
    if table.errors.is_empty() {
        println!("No error.");
        Ok(ExitCode::SUCCESS)
    } else {
        println!("Errors:");
        for e in &table.errors {
            println!("  - {e}");
        }
        Ok(ExitCode::FAILURE)
    }
}

fn certs_cmd(cfg: config::Config) -> anyhow::Result<ExitCode> {
    print!("{}", certs::render(&certs::list(&cfg.certs.store)?));
    Ok(ExitCode::SUCCESS)
}
