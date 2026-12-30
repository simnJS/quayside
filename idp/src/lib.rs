//! Identity server built into the hub: local accounts (username + password) and Discord sign-in, permissions per
//! account, OIDC provider (RS256, PKCE S256) and Traefik forward-auth on several domains.
//!
//! The hub turns it on (`server/src/boot.rs`) and serves its two routers on separate listeners
//! (`web::public_router`, `web::internal_router`). The forward-auth check is a reusable function
//! (`web::forward::verify`), independent of Traefik. `provision::ensure_hub` creates the hub's own OIDC client.

pub mod accounts;
pub mod audit;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod db;
pub mod discord;
pub mod i18n;
pub mod keys;
pub mod model;
pub mod net;
pub mod password;
pub mod provision;
pub mod ratelimit;
pub mod setup;
pub mod web;

use std::sync::Arc;

use anyhow::Result;
use axum_extra::extract::cookie::Key;

use crate::config::Config;
use crate::model::{Catalog, CatalogHandle};
use crate::web::{AppState, Inner};

pub async fn build_state(cfg: Config) -> Result<AppState> {
    anyhow::ensure!(cfg.password_login || cfg.discord.is_some(), "no way to sign in: password and Discord sign-in are both off");
    let db = db::open(&cfg.database_path, cfg.new_db)?;
    let keys = keys::KeyStore::load(&db, &cfg.secret_key).await?;
    let catalog = CatalogHandle::new(Catalog::load(&db).await?);
    let discord = cfg.discord.as_ref().map(|d| discord::Discord::new(d, cfg.discord_redirect_uri(), &cfg.issuer)).transpose()?;
    let setup = setup::Setup::open(&db, cfg.setup_token.as_deref())?;
    let cookie_key = Key::from(&crypto::derive_key(&cfg.secret_key, "cookies", 64));
    Ok(AppState(Arc::new(Inner {
        cfg,
        db,
        keys,
        catalog,
        discord,
        setup,
        passwords: password::Hasher::default(),
        limits: ratelimit::Limits::new(),
        cookie_key,
    })))
}

/// Tâches de fond (toutes les 10 min) : purge des objets expirés, rechargement du catalogue et des clés, rotation.
pub fn spawn_maintenance(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(600));
        loop {
            tick.tick().await;
            if let Err(e) = db::purge(&state.db).await {
                tracing::error!("purge: {e:#}");
            }
            state.limits.retain_recent();
            // Filet de sécurité : changements faits en CLI (rotation, grant) pris en compte sans redémarrage
            if let Err(e) = state.catalog.reload(&state.db).await {
                tracing::error!("catalog: {e:#}");
            }
            match state.keys.maintain(&state.db).await {
                Ok(Some(kid)) => {
                    audit::log(&state.db, audit::Event::new("key_rotate").detail(serde_json::json!({ "kid": kid, "auto": true })))
                        .await
                }
                Ok(None) => {}
                Err(e) => tracing::error!("key rotation: {e:#}"),
            }
        }
    });
}

/// Démarre l'identité : état, tâches de fond, écoutes publique et interne (servies jusqu'à `shutdown`).
/// Renvoie l'état (pour un appel en direct, ex. `web::forward::verify` depuis le futur reverse proxy) et la tâche des
/// écoutes, qui ne se termine qu'à l'arrêt ou sur une erreur fatale.
pub async fn serve(
    cfg: Config,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(AppState, tokio::task::JoinHandle<Result<()>>)> {
    use anyhow::Context;
    use std::net::SocketAddr;
    let (public_addr, internal_addr) = (cfg.public_listen.clone(), cfg.internal_listen.clone());
    let state = build_state(cfg).await?;
    spawn_maintenance(state.clone());
    let public = tokio::net::TcpListener::bind(&public_addr).await.with_context(|| format!("listening on {public_addr}"))?;
    let internal =
        tokio::net::TcpListener::bind(&internal_addr).await.with_context(|| format!("listening on {internal_addr}"))?;
    tracing::info!(issuer = %state.cfg.issuer, "identity server listening on {public_addr} (public) and {internal_addr} (internal)");
    state.setup.announce(&state.cfg.url("/setup"));
    let public_app = web::public_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let internal_app = web::internal_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    // Un seul signal d'arrêt pour les deux écoutes
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(());
    tokio::spawn(async move {
        shutdown.await;
        let _ = stop_tx.send(());
    });
    let stopped = |mut rx: tokio::sync::watch::Receiver<()>| async move {
        let _ = rx.changed().await;
    };
    let (s1, s2) = (stopped(stop_rx.clone()), stopped(stop_rx));
    let task = tokio::spawn(async move {
        tokio::try_join!(async { axum::serve(public, public_app).with_graceful_shutdown(s1).await }, async {
            axum::serve(internal, internal_app).with_graceful_shutdown(s2).await
        },)?;
        Ok(())
    });
    Ok((state, task))
}
