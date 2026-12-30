//! Couche HTTP : état partagé, cookies, IP client, en-têtes de sécurité, assemblage des routeurs.

pub mod account;
pub mod admin;
pub mod csrf;
pub mod forward;
pub mod login;
pub mod oidc;
pub mod pages;

use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, FromRef, FromRequestParts, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{any, get, post};
use axum_extra::extract::cookie::{Cookie, Key, PrivateCookieJar, SameSite};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::config::Config;
use crate::crypto::token_hash;
use crate::db::{Db, now};
use crate::discord::Discord;
use crate::keys::KeyStore;
use crate::model::{CatalogHandle, User, user_by_id};
use crate::password::Hasher;
use crate::ratelimit::Limits;
use crate::setup::Setup;
use rusqlite::OptionalExtension;

pub const SESSION_COOKIE: &str = "__Host-idp_session";
pub const STATE_COOKIE: &str = "__Host-idp_state";
pub const FA_COOKIE: &str = "__Host-idp_fa";
pub const FA_STATE_COOKIE: &str = "__Host-idp_fa_state";

pub struct Inner {
    pub cfg: Config,
    pub db: Db,
    pub keys: KeyStore,
    pub catalog: CatalogHandle,
    /// `None`: Discord sign-in off
    pub discord: Option<Discord>,
    pub setup: Setup,
    pub passwords: Hasher,
    pub limits: Limits,
    pub cookie_key: Key,
}

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

impl Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl FromRef<AppState> for Key {
    fn from_ref(s: &AppState) -> Key {
        s.cookie_key.clone()
    }
}

/// Cookie `__Host-` : Secure, Path=/, sans Domain (lié à l'hôte exact), HttpOnly, SameSite=Lax, chiffré (PrivateCookieJar).
pub fn host_cookie(name: &'static str, value: String, max_age: i64) -> Cookie<'static> {
    Cookie::build((name, value))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(cookie::time::Duration::seconds(max_age.max(0)))
        .build()
}

pub fn cookie_removal(name: &'static str) -> Cookie<'static> {
    Cookie::build((name, "")).path("/").secure(true).http_only(true).same_site(SameSite::Lax).build()
}

/// IP du client (`net::client_ip`) : `CF-Connecting-IP` seulement si le pair vu par Traefik est Cloudflare.
pub struct ClientIp(pub Option<IpAddr>);

impl ClientIp {
    pub fn string(&self) -> Option<String> {
        self.0.map(|ip| ip.to_string())
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
        Ok(ClientIp(crate::net::client_ip(&parts.headers, peer)))
    }
}

/// Hôte de la requête (en minuscules, sans port).
pub fn request_host(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    let raw = headers.get(header::HOST).and_then(|v| v.to_str().ok()).or_else(|| uri.authority().map(|a| a.as_str()))?;
    let host = raw.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map(|(h, _)| h).unwrap_or(raw);
    Some(host.to_ascii_lowercase())
}

pub struct SessionInfo {
    pub hash: Vec<u8>,
    pub user: User,
    pub auth_time: i64,
    pub expires_at: i64,
}

/// Session principale valide (cookie déchiffré, non expirée, compte actif).
pub async fn current_session(state: &AppState, jar: &PrivateCookieJar) -> Option<SessionInfo> {
    let token = jar.get(SESSION_COOKIE)?.value().to_string();
    let hash = token_hash(&token);
    let row: Option<(i64, i64, i64)> = state
        .db
        .conn()
        .query_row(
            "SELECT user_id, auth_time, expires_at FROM sessions WHERE id_hash = ? AND expires_at > ?",
            rusqlite::params![hash, now()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .ok()?;
    let (user_id, auth_time, expires_at) = row?;
    let user = user_by_id(&state.db, user_id).await.ok()??;
    user.is_active.then_some(SessionInfo { hash, user, auth_time, expires_at })
}

pub fn no_store(mut r: Response) -> Response {
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

pub fn too_many() -> Response {
    no_store((StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "60")], crate::i18n::ctx().t().too_many).into_response())
}

/// Contexte des pages (langue, page en cours, hôte protégé ou émetteur) pour toute la requête. Sur /fa/check, la page
/// s'affichera sur l'hôte protégé : la page en cours est alors `X-Forwarded-Uri`.
async fn page_context(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let fa_check = req.uri().path() == "/fa/check";
    let host = request_host(headers, req.uri());
    let here = if fa_check {
        headers.get("x-forwarded-uri").and_then(|v| v.to_str().ok()).unwrap_or("/").to_string()
    } else {
        req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into())
    };
    let ctx = crate::i18n::PageCtx {
        lang: crate::i18n::Lang::from_headers(headers).unwrap_or(state.cfg.default_lang),
        site: state.cfg.site_name.as_str().into(),
        issuer: state.cfg.issuer.as_str().into(),
        home: state.cfg.home_url.as_str().into(),
        contact: state.cfg.contact.as_deref().map(Into::into),
        on_issuer: !fa_check && host.as_deref() == Some(state.cfg.issuer_host.as_str()),
        here: safe_next(Some(&here)).unwrap_or_else(|| "/".into()),
    };
    crate::i18n::scope(ctx, next.run(req)).await
}

#[derive(serde::Deserialize)]
pub struct LangQuery {
    l: Option<String>,
    next: Option<String>,
}

/// Sélecteur EN/FR des pages (`/lang` sur l'émetteur, `/_id/lang` sur un hôte protégé) : cookie d'un an, puis retour à
/// la page (chemin relatif à l'hôte seulement).
pub async fn set_lang(State(s): State<AppState>, axum::extract::Query(q): axum::extract::Query<LangQuery>) -> Response {
    let lang = q.l.as_deref().and_then(crate::i18n::Lang::parse).unwrap_or(s.cfg.default_lang);
    let dest = safe_next(q.next.as_deref()).unwrap_or_else(|| "/".into());
    let cookie =
        format!("{}={}; Path=/; Max-Age=31536000; Secure; HttpOnly; SameSite=Lax", crate::i18n::LANG_COOKIE, lang.code());
    no_store((StatusCode::SEE_OTHER, [(header::LOCATION, dest), (header::SET_COOKIE, cookie)]).into_response())
}

/// Seules les destinations relatives à l'émetteur sont acceptées après connexion (pas de redirection ouverte).
pub fn safe_next(next: Option<&str>) -> Option<String> {
    let n = next?;
    let ok = n.starts_with('/')
        && !n.starts_with("//")
        && !n.contains('\\')
        && !n.bytes().any(|b| b.is_ascii_control())
        && n.len() <= 4096;
    ok.then(|| n.to_string())
}

// --- Assemblage ------------------------------------------------------------------------------

const CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self' https://cdn.discordapp.com; \
                   form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

fn security_headers(router: Router) -> Router {
    let set = |name: &'static str, value: &'static str| {
        SetResponseHeaderLayer::if_not_present(HeaderName::from_static(name), HeaderValue::from_static(value))
    };
    router
        .layer(set("content-security-policy", CSP))
        .layer(set("x-content-type-options", "nosniff"))
        .layer(set("x-frame-options", "DENY"))
        .layer(set("referrer-policy", "no-referrer"))
        .layer(set("strict-transport-security", "max-age=63072000"))
        .layer(set("cross-origin-opener-policy", "same-origin"))
        .layer(set("cache-control", "no-store"))
}

fn trace_layer<B>(router: Router<B>) -> Router<B>
where
    B: Clone + Send + Sync + 'static,
{
    // Chemin seul dans les journaux : jamais la query string (codes, tickets, state…)
    router.layer(
        TraceLayer::new_for_http()
            .make_span_with(|req: &Request| tracing::debug_span!("http", method = %req.method(), path = %req.uri().path())),
    )
}

/// Port public (routé par Traefik) : écran de connexion, OIDC, retour forward-auth sur les hôtes protégés.
pub fn public_router(state: AppState) -> Router {
    let cors_state = state.clone();
    let token_cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin: &HeaderValue, _| {
            origin.to_str().is_ok_and(|o| cors_state.catalog.get().cors_origins.contains(o))
        }))
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
        .max_age(Duration::from_secs(3600));
    let public_cors = CorsLayer::new().allow_origin(Any).allow_methods([Method::GET]);

    let api = Router::new()
        .route("/token", post(oidc::token))
        .route("/userinfo", get(oidc::userinfo).post(oidc::userinfo))
        .route("/revoke", post(oidc::revoke))
        .layer(token_cors);
    let meta = Router::new()
        .route("/.well-known/openid-configuration", get(oidc::discovery))
        .route("/jwks", get(oidc::jwks))
        .layer(public_cors);

    let router = Router::new()
        .route("/", get(|State(s): State<AppState>| async move { Redirect::to(&s.cfg.home_url) }))
        .route("/login", get(login::login_page))
        .route("/login/password", post(account::password_login))
        .route("/login/password/change", get(account::change_page).post(account::change_submit))
        .route("/setup", get(account::setup_page).post(account::setup_submit))
        .route("/account", get(account::account_page))
        .route("/account/password", post(account::account_password))
        .route("/account/discord/link", post(account::link_start))
        .route("/account/discord/unlink", post(account::unlink))
        .route("/login/discord", get(login::start))
        .route("/callback/discord", get(login::callback))
        .route("/logout", get(oidc::end_session).post(oidc::end_session))
        .route("/authorize", get(oidc::authorize_get).post(oidc::authorize_post))
        .route("/fa/start", get(forward::start))
        .route("/_id/callback", get(forward::callback))
        .route("/_id/logout", get(forward::logout))
        .route("/lang", get(set_lang))
        .route("/_id/lang", get(set_lang))
        .route("/static/pages.css", get(pages::css))
        .route("/static/geist.woff2", get(pages::font))
        .route("/static/icon.svg", get(pages::icon))
        .route("/favicon.svg", get(pages::icon))
        .route("/favicon.ico", get(pages::icon))
        .merge(api)
        .merge(meta)
        .fallback(|| async { pages::not_found() })
        .layer(middleware::from_fn_with_state(state.clone(), host_guard))
        .layer(middleware::from_fn_with_state(state.clone(), page_context))
        .layer(RequestBodyLimitLayer::new(64 * 1024))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(20)))
        .with_state(state);
    trace_layer(security_headers(router))
}

/// Port interne (jamais routé par Traefik) : vérification forward-auth, API d'admin, et endpoints OIDC
/// back-channel pour les clients du réseau Docker (le hub appelle http://auth:8081/token sans passer par Cloudflare).
pub fn internal_router(state: AppState) -> Router {
    let router = Router::new()
        .route("/fa/check", any(forward::check))
        .route("/fa/sites", get(forward::sites))
        .route("/healthz", get(|| async { "ok" }))
        .route("/token", post(oidc::token))
        .route("/userinfo", get(oidc::userinfo).post(oidc::userinfo))
        .route("/revoke", post(oidc::revoke))
        .route("/jwks", get(oidc::jwks))
        .route("/.well-known/openid-configuration", get(oidc::discovery))
        .nest("/api/v1", admin::router(state.clone()))
        .layer(middleware::from_fn_with_state(state.clone(), page_context))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(30)))
        .with_state(state);
    trace_layer(router)
}

/// Aiguillage par hôte : l'émetteur sert tout sauf /_id/ ; les hôtes protégés et ceux des sites fermés (retour de la
/// connexion des admins, langue de la page « fermé ») ne servent que /_id/ ; les alias (ex. auth.example.com) redirigent
/// vers l'émetteur.
async fn host_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(host) = request_host(req.headers(), req.uri()) else { return pages::not_found() };
    let path = req.uri().path();
    if host == state.cfg.issuer_host {
        if path.starts_with("/_id/") {
            return pages::not_found();
        }
        return next.run(req).await;
    }
    if state.cfg.alias_hosts.contains(&host) {
        let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        return Redirect::permanent(&state.cfg.url(pq)).into_response();
    }
    if path.starts_with("/_id/") {
        let cat = state.catalog.get();
        if cat.is_forward_host(&host) || cat.closed_site_hosts().contains(&host) {
            return next.run(req).await;
        }
    }
    pages::not_found()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_must_be_relative() {
        assert_eq!(safe_next(Some("/authorize?client_id=x")).as_deref(), Some("/authorize?client_id=x"));
        assert!(safe_next(Some("//evil.com")).is_none());
        assert!(safe_next(Some("https://evil.com")).is_none());
        assert!(safe_next(Some("/\\evil.com")).is_none());
        assert!(safe_next(Some("/a\nb")).is_none());
        assert!(safe_next(None).is_none());
    }

    #[test]
    fn client_ip_priority() {
        // Dernier saut de X-Forwarded-For (posé par Traefik) ; CF-Connecting-IP seulement si ce saut est Cloudflare
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "9.9.9.9, 1.1.1.1".parse().unwrap());
        assert_eq!(crate::net::client_ip(&h, None), Some("1.1.1.1".parse().unwrap()));
        h.insert("cf-connecting-ip", "2.2.2.2".parse().unwrap());
        assert_eq!(crate::net::client_ip(&h, None), Some("1.1.1.1".parse().unwrap()), "en-tête falsifié ignoré");
        h.insert("x-forwarded-for", "9.9.9.9, 172.64.1.1".parse().unwrap());
        assert_eq!(crate::net::client_ip(&h, None), Some("2.2.2.2".parse().unwrap()), "relayé par Cloudflare");
    }

    #[test]
    fn host_strips_port() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "ID.example.com:443".parse().unwrap());
        assert_eq!(request_host(&h, &Uri::from_static("/")).as_deref(), Some("id.example.com"));
    }
}
