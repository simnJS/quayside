//! `hub mail serve` : ouvre le stockage, lance le SMTP entrant, le livreur de la file, l'API interne (JMAP +
//! gestion, pour le hub seul) et le web public (MTA-STS), plus les tâches de fond (ramassage des blobs,
//! rechargement des certificats).

use crate::config::Config;
use crate::i18n::{Refusal, refusal};
use crate::store::{Store, account};
use crate::{Ctx, SharedCtx};
use anyhow::{Context, Result};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use std::time::Duration;

/// En-tête portant l'adresse de la boîte de l'utilisateur connecté au hub (attribut `mailbox` de son compte)
pub const USER_HEADER: &str = "x-hub-user";

/// Résolveur DNS d'après `MAIL_DNS`
pub fn resolver(cfg: &Config) -> Result<mail_auth::MessageAuthenticator> {
    use mail_auth::MessageAuthenticator as M;
    let r = match cfg.dns.as_str() {
        "cloudflare" => M::new_cloudflare(),
        "quad9" => M::new_quad9(),
        "google" => M::new_google(),
        // Tests : jamais interrogé (les tests passent leurs propres caches DNS)
        "none" => M::new_cloudflare(),
        _ => M::new_system_conf().or_else(|e| {
            tracing::warn!("cannot read the system resolver ({e}), using Cloudflare instead");
            M::new_cloudflare()
        }),
    };
    r.map_err(|e| anyhow::anyhow!("DNS resolver: {e}"))
}

/// Contexte complet sur un stockage (serveur et tests)
pub fn context(cfg: Config) -> Result<SharedCtx> {
    let store = Store::open(&cfg.data_dir)?;
    Ok(Arc::new(Ctx {
        dns: resolver(&cfg)?,
        tls: crate::tls::Certs::load(&cfg)?,
        queue: crate::queue::Handle::new(),
        smtp: crate::smtp::Shared::new(&cfg),
        memory: Arc::new(crate::memory::Allowance::new(cfg.max_message)),
        store,
        cfg,
    }))
}

/// Comparaison en temps constant
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Secret du hub présent (`Authorization: Bearer <MAIL_API_SECRET>`)
pub fn check_secret(cfg: &Config, headers: &HeaderMap) -> bool {
    let Some(v) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else { return false };
    let Some(token) = v.strip_prefix("Bearer ") else { return false };
    !cfg.api_secret.is_empty() && same(token.trim().as_bytes(), cfg.api_secret.as_bytes())
}

/// Erreur JSON : `{"error": texte, "code": code stable}`
pub fn deny(status: StatusCode, r: Refusal) -> Response {
    let body = axum::Json(serde_json::json!({ "error": r.text, "code": r.code }));
    (status, [(header::CACHE_CONTROL, "no-store")], body).into_response()
}

/// 500 : panne du stockage, détaillée dans les logs seulement
pub fn storage_unavailable() -> Response {
    let r = refusal!(storage_unavailable, "stockage indisponible", "storage unavailable");
    deny(StatusCode::INTERNAL_SERVER_ERROR, r)
}

/// 401 : l'appelant n'est pas le hub
pub fn unauthorized() -> Response {
    deny(StatusCode::UNAUTHORIZED, refusal!(unauthorized, "secret du hub absent ou faux", "missing or wrong hub secret"))
}

/// Utilisateur du webmail : secret du hub + adresse de sa boîte (`X-Hub-User`). 401 sans secret valide,
/// 403 si l'adresse n'ouvre aucune boîte (boîte inconnue, boîte d'équipe). Réponse d'erreur en boîte (taille).
pub async fn login(ctx: &Ctx, headers: &HeaderMap) -> Result<account::Login, Box<Response>> {
    if !check_secret(&ctx.cfg, headers) {
        return Err(Box::new(unauthorized()));
    }
    let Some(user) = headers.get(USER_HEADER).and_then(|v| v.to_str().ok()).map(|v| v.trim().to_ascii_lowercase()) else {
        return Err(Box::new(deny(StatusCode::FORBIDDEN, refusal!(missing_user, "utilisateur absent", "missing user"))));
    };
    let r = ctx.store.read(move |c| account::login(c, &user)).await;
    match r {
        Ok(Some(l)) => Ok(l),
        Ok(None) => Err(Box::new(deny(
            StatusCode::FORBIDDEN,
            refusal!(no_mailbox, "Aucune boîte mail n'est liée à ton compte.", "No mailbox is linked to your account."),
        ))),
        Err(e) => {
            tracing::error!("webmail sign-in: {e:#}");
            Err(Box::new(storage_unavailable()))
        }
    }
}

async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

/// Tâches de fond : ramassage des blobs (toutes les heures), certificats (toutes les 6 h et sur SIGHUP)
fn background(ctx: SharedCtx) {
    let c = ctx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            let s = c.store.clone();
            match tokio::task::spawn_blocking(move || s.optimize_sync().and_then(|()| s.gc_blobs_sync())).await {
                Ok(Ok(0)) => {}
                Ok(Ok(n)) => tracing::info!("blobs: {n} unreferenced file(s) deleted"),
                Ok(Err(e)) => tracing::error!("blobs: cleanup failed: {e:#}"),
                Err(e) => tracing::error!("blobs: {e}"),
            }
        }
    });
    tokio::spawn(async move {
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).expect("signal");
        let mut tick = tokio::time::interval(Duration::from_secs(6 * 3600));
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = hup.recv() => tracing::info!("SIGHUP: reloading the certificates"),
            }
            if let Err(e) = ctx.tls.reload() {
                tracing::error!("certificates: reload failed, keeping the previous ones: {e:#}");
            }
        }
    });
}

/// Routes de l'API interne (hub) : JMAP + gestion
pub fn api_router(ctx: SharedCtx) -> axum::Router {
    crate::jmap::router(ctx.clone()).merge(crate::admin::router(ctx)).route("/healthz", axum::routing::get(|| async { "ok" }))
}

/// Adresses effectives des écoutes (ports éphémères en test)
#[derive(Clone, Copy, Debug)]
pub struct Running {
    pub smtp: std::net::SocketAddr,
    pub api: std::net::SocketAddr,
    pub web: std::net::SocketAddr,
}

/// Ouvre les trois écoutes de la configuration et lance SMTP, livreur, API interne, web public et tâches de fond
pub async fn start(ctx: SharedCtx) -> Result<Running> {
    let smtp =
        tokio::net::TcpListener::bind(ctx.cfg.smtp_listen).await.with_context(|| format!("SMTP {}", ctx.cfg.smtp_listen))?;
    let api = tokio::net::TcpListener::bind(ctx.cfg.api_listen).await.with_context(|| format!("API {}", ctx.cfg.api_listen))?;
    let web = tokio::net::TcpListener::bind(ctx.cfg.web_listen).await.with_context(|| format!("web {}", ctx.cfg.web_listen))?;
    let running = Running { smtp: smtp.local_addr()?, api: api.local_addr()?, web: web.local_addr()? };
    background(ctx.clone());
    tokio::spawn({
        let c = ctx.clone();
        async move {
            if let Err(e) = crate::smtp::run(c, smtp).await {
                tracing::error!("SMTP stopped: {e:#}");
            }
        }
    });
    tokio::spawn({
        let c = ctx.clone();
        async move {
            if let Err(e) = crate::queue::run(c).await {
                tracing::error!("queue stopped: {e:#}");
            }
        }
    });
    let web_app = crate::web::router(ctx.clone());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(web, web_app).await {
            tracing::error!("public web server stopped: {e}");
        }
    });
    let api_app = api_router(ctx).into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move {
        if let Err(e) = axum::serve(api, api_app).await {
            tracing::error!("internal API stopped: {e}");
        }
    });
    Ok(running)
}

pub async fn run(cfg: Config) -> Result<()> {
    let ctx = context(cfg)?;
    let n = ctx.store.read(|c| Ok((account::domains(c)?.len(), account::all(c)?.len()))).await?;
    tracing::info!("storage: {} domain(s), {} mailbox(es) in {}", n.0, n.1, ctx.cfg.data_dir.display());
    if ctx.tls.server_config().is_none() {
        tracing::warn!("no certificate: SMTP without STARTTLS ({})", ctx.cfg.tls_source);
    }
    let r = start(ctx.clone()).await?;
    tracing::info!("mail server {}: SMTP {}, internal API {}, web {}", ctx.cfg.hostname, r.smtp, r.api, r.web);
    // Arrêt : une session SMTP coupée avant son 250 sera reprise par l'expéditeur, rien n'est perdu
    shutdown().await;
    tracing::info!("stop requested");
    Ok(())
}

/// Image distroless : le binaire vérifie lui-même que l'API interne répond
pub async fn healthcheck() -> Result<()> {
    let cfg = Config::from_env_cli()?;
    let port = cfg.api_listen.port();
    tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(("127.0.0.1", port)))
        .await
        .context("timed out")?
        .context("internal API unreachable")?;
    Ok(())
}
