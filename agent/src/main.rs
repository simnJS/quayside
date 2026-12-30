//! Agent privilégié du hub (root, systemd `hub-agent`).
//!
//! Le conteneur hub n'a ni socket Docker ni accès aux .env des autres stacks : il demande à cet agent, via le socket
//! unix /run/hub-agent/agent.sock (monté dans le conteneur), une liste FERMÉE d'opérations (voir `ops.rs`).
//! Requête : `POST /` `{"op": "...", "args": {...}}` avec `Authorization: Bearer $HUB_AGENT_TOKEN`.
//! Les droits (admin ou non) sont vérifiés côté hub avant l'appel. Jamais de shell : chaque commande est lancée avec
//! ses arguments ; Docker par son API (sauf `docker compose config/up/down/pull`), Stalwart par JMAP.
//! Chemins et noms : `config.rs`.

mod apps;
mod compose;
mod config;
mod docker;
mod env_lists;
mod error;
mod i18n;
mod mail;
mod metrics;
mod ojson;
mod ops;
mod py;
mod server;
mod stacks;
mod stalwart;
mod util;

use clap::Parser;
use config::{Config, ConfigArgs, conf};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

/// Privileged host agent of the hub: a unix socket and a closed list of operations
#[derive(Parser)]
#[command(name = "hub-agent", version)]
struct Args {
    /// Unix socket to listen on [default: /run/hub-agent/agent.sock]
    #[arg(long, env = "HUB_AGENT_SOCKET", value_name = "FILE")]
    socket: Option<String>,
    #[command(flatten)]
    config: ConfigArgs,
    /// Do not collect metrics (monitoring still reads the database): for a second, test agent
    #[arg(long)]
    no_metrics: bool,
    /// SQLite database of the metrics [default: <state>/metrics.db]
    #[arg(long, env = "HUB_AGENT_METRICS_DB", value_name = "FILE")]
    metrics_db: Option<String>,
    /// Do not send Discord alerts (only log them)
    #[arg(long)]
    no_alerts: bool,
}

/// État partagé de l'agent.
pub struct Agent {
    pub docker: Arc<docker::Dock>,
    pub compose: compose::Cache,
    pub mail: mail::Mail,
    pub metrics: Arc<metrics::Metrics>,
    pub apps: Arc<apps::Apps>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .without_time()
        .with_target(false)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
    let args = Args::parse();
    if let Err(e) = run(args).await {
        tracing::error!("{e}");
        std::process::exit(1);
    }
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    config::init(Config::new(args.config, std::env::var(config::TOKEN_VAR).ok())?);
    i18n::init(conf().default_lang);
    let path = |v: Option<String>, default: PathBuf| v.filter(|s| !s.is_empty()).map_or(default, PathBuf::from);
    let socket = path(args.socket, "/run/hub-agent/agent.sock".into());
    let metrics_db = path(args.metrics_db, conf().state.join("metrics.db"));
    if !conf().state.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&conf().state)
            .map_err(|e| format!("cannot create {}: {e}", conf().state.display()))?;
    }
    if !conf().stacks.is_dir() {
        tracing::warn!("stacks folder {} not found: create it or set HUB_AGENT_ROOT", conf().stacks.display());
    }
    if conf().token().is_none() {
        tracing::warn!("no HUB_AGENT_TOKEN in {}: every request is refused until there is one", conf().token_file.display());
    }
    tracing::info!(
        "stacks in {}, git history {}, apps from GitHub {}",
        conf().stacks.display(),
        if util::git_ready() { "on" } else { "off (not a git repository, or no git)" },
        if apps::gh_ready() { "on" } else { "off (no gh command)" }
    );

    let api = docker::connect()?;
    let docker = Arc::new(docker::Dock::new(api.clone()));
    docker.start();
    let agent = Arc::new(Agent {
        docker: docker.clone(),
        compose: compose::Cache::default(),
        mail: mail::Mail::new(stalwart::Stalwart::new(api)),
        metrics: Arc::new(metrics::Metrics::new(metrics_db, !args.no_metrics, !args.no_alerts)),
        apps: Arc::new(apps::Apps::default()),
    });

    if socket.exists() {
        std::fs::remove_file(&socket)?;
    }
    let listener = tokio::net::UnixListener::bind(&socket).map_err(|e| format!("cannot listen on {}: {e}", socket.display()))?;
    // L'accès réel est contrôlé par le jeton ; le dossier n'est monté que dans le conteneur hub
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666))?;
    tracing::info!("hub-agent {}: listening on {}", env!("CARGO_PKG_VERSION"), socket.display());

    // Préchauffe le cache mail et les configs compose (première page du hub sans attente)
    mail::prewarm(agent.clone());
    let warm = agent.clone();
    tokio::spawn(async move {
        let stacks = compose::all_stacks().unwrap_or_default();
        for chunk in stacks.chunks(8) {
            futures_util::future::join_all(chunk.iter().map(|s| warm.compose.safe_routers(s))).await;
        }
    });
    agent.metrics.start(docker);

    // Arrêt immédiat sur SIGTERM (un déploiement en cours est interrompu)
    tokio::select! {
        r = axum::serve(listener, server::router(agent)) => r?,
        _ = shutdown() => tracing::info!("hub-agent: stopping"),
    }
    Ok(())
}

async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
