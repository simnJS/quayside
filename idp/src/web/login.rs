//! Écran de connexion et connexion Discord amont (state CSRF lié au cookie, PKCE, usage unique). Password sign-in is in
//! `web::account`.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::PrivateCookieJar;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use super::{
    AppState, ClientIp, STATE_COOKIE, SessionInfo, account, cookie_removal, current_session, host_cookie, no_store, pages,
    safe_next, too_many,
};
use crate::accounts::by_discord;
use crate::audit::{self, Event};
use crate::config::LOGIN_STATE_TTL;
use crate::crypto::{ct_eq, random_token, token_hash};
use crate::db::now;
use crate::model::update_from_discord;

#[derive(Deserialize)]
pub struct LoginQuery {
    next: Option<String>,
    force: Option<String>,
}

pub fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// URL de l'écran de connexion qui reviendra vers `next` (chemin relatif à l'émetteur).
pub fn login_url(next: &str, force: bool) -> String {
    format!("/login?next={}{}", enc(next), if force { "&force=1" } else { "" })
}

pub fn destination(state: &AppState, next: Option<&str>) -> String {
    match next.filter(|n| !n.is_empty()) {
        Some(n) => state.cfg.url(n),
        None => state.cfg.home_url.clone(),
    }
}

pub async fn login_page(State(s): State<AppState>, jar: PrivateCookieJar, Query(q): Query<LoginQuery>) -> Response {
    let next = safe_next(q.next.as_deref());
    let force = q.force.is_some();
    // First launch: nobody can sign in yet, the first admin is created first
    if s.setup.pending(&s.db).is_some() {
        let to = next.as_deref().map(|n| format!("/setup?next={}", enc(n))).unwrap_or_else(|| "/setup".into());
        return no_store(Redirect::to(&to).into_response());
    }
    // Déjà connecté (autre onglet) : on continue directement
    if !force && current_session(&s, &jar).await.is_some() {
        return no_store(Redirect::to(&destination(&s, next.as_deref())).into_response());
    }
    account::login_screen(&s, jar, next.as_deref(), force, StatusCode::OK, "", None)
}

pub async fn start(State(s): State<AppState>, ip: ClientIp, jar: PrivateCookieJar, Query(q): Query<LoginQuery>) -> Response {
    let Some(discord) = &s.discord else { return pages::not_found() };
    if !s.limits.login.check(ip.0) {
        return too_many();
    }
    let next = safe_next(q.next.as_deref()).unwrap_or_default();
    if q.force.is_none() && current_session(&s, &jar).await.is_some() {
        return no_store(Redirect::to(&destination(&s, Some(&next))).into_response());
    }
    let state = random_token();
    let (url, verifier) = discord.authorize_url(&state);
    let r = s.db.conn().execute(
        "INSERT INTO login_states (state_hash, pkce_verifier, next, expires_at) VALUES (?, ?, ?, ?)",
        params![token_hash(&state), verifier, next, now() + LOGIN_STATE_TTL],
    );
    if let Err(e) = r {
        tracing::error!("login_states: {e}");
        return pages::internal();
    }
    let jar = jar.add(host_cookie(STATE_COOKIE, state, LOGIN_STATE_TTL));
    no_store((jar, Redirect::to(url.as_str())).into_response())
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

fn link_failed(text: &str) -> Response {
    let t = crate::i18n::ctx().t();
    pages::message(StatusCode::BAD_REQUEST, t.discord_link_failed, text, Some(("/account", t.account_title)))
}

fn retry(text: &str, next: &str) -> Response {
    let t = crate::i18n::ctx().t();
    let href = if next.is_empty() { "/login".to_string() } else { login_url(next, false) };
    pages::message(StatusCode::BAD_REQUEST, t.login_failed, text, Some((&href, t.try_again)))
}

/// Service privé qui a demandé la connexion (destination `/fa/start?rd=…` d'une app forward-auth, ou
/// `/authorize?client_id=…` d'un client OIDC) : son nom sur l'écran de connexion. Rien pour une app ouverte à tous.
pub fn private_app(s: &AppState, next: &str) -> Option<String> {
    let url = Url::parse(&format!("https://x{next}")).ok()?;
    let param = |k: &str| url.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned());
    let cat = s.catalog.get();
    let app = match url.path() {
        "/fa/start" => {
            let rd = Url::parse(&param("rd")?).ok()?;
            let path = super::forward::normalize_path(rd.path())?;
            cat.forward_app(&rd.host_str()?.to_ascii_lowercase(), &path)?.clone()
        }
        "/authorize" => {
            let client = cat.clients.get(&param("client_id")?)?;
            cat.apps.get(&client.app_slug)?.clone()
        }
        _ => return None,
    };
    (!app.open_to_all).then_some(app.name)
}

pub async fn callback(
    State(s): State<AppState>,
    ip: ClientIp,
    jar: PrivateCookieJar,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(discord) = &s.discord else { return pages::not_found() };
    if !s.limits.login.check(ip.0) {
        return too_many();
    }
    let ip_s = ip.string();
    let cookie_state = jar.get(STATE_COOKIE).map(|c| c.value().to_string());
    let jar = jar.remove(cookie_removal(STATE_COOKIE));
    let fail = |reason: &'static str| Event::new("login_failed").ip(ip_s.as_deref()).detail(json!({ "reason": reason }));
    let t = crate::i18n::ctx().t();

    // 1. state : présent, égal (temps constant) à celui du cookie de ce navigateur, connu et non expiré, consommé
    let (Some(state), Some(cookie_state)) = (q.state.as_deref(), cookie_state.as_deref()) else {
        audit::log(&s.db, fail("state_missing")).await;
        return (jar, retry(t.login_expired, "")).into_response();
    };
    if !ct_eq(state.as_bytes(), cookie_state.as_bytes()) {
        audit::log(&s.db, fail("state_mismatch")).await;
        return (jar, retry(t.login_other_browser, "")).into_response();
    }
    // Same return address for the two uses of Discord: linking it to an open account, or signing in
    match account::take_link_state(&s, state) {
        Ok(None) => {}
        Ok(Some((verifier, session_hash, expires_at))) => {
            let mine = |x: &SessionInfo| x.hash == session_hash;
            if expires_at < now() || !current_session(&s, &jar).await.as_ref().is_some_and(mine) {
                audit::log(&s.db, fail("link_session_mismatch")).await;
                return (jar, link_failed(t.login_expired)).into_response();
            }
            let code = q.code.as_deref().filter(|c| q.error.is_none() && !c.is_empty() && c.len() <= 512);
            let Some(code) = code else { return (jar, link_failed(t.discord_cancelled)).into_response() };
            return match discord.profile(code, verifier).await {
                // Session read again: it may have been closed during the exchange with Discord
                Ok(p) => match current_session(&s, &jar).await.filter(mine) {
                    Some(session) => account::link_finish(&s, jar, &session, &p, ip_s.as_deref()).await,
                    None => (jar, link_failed(t.login_expired)).into_response(),
                },
                Err(e) => {
                    tracing::warn!("Discord link: {e}");
                    (jar, link_failed(t.discord_failed)).into_response()
                }
            };
        }
        Err(e) => {
            tracing::error!("link_states: {e}");
            return (jar, pages::internal()).into_response();
        }
    }
    let row =
        s.db.conn()
            .query_row(
                "DELETE FROM login_states WHERE state_hash = ? RETURNING pkce_verifier, next, expires_at",
                [token_hash(state)],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)),
            )
            .optional();
    let row = match row {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("login_states: {e}");
            return (jar, pages::internal()).into_response();
        }
    };
    let Some((verifier, next, expires_at)) = row.filter(|r| r.2 >= now()) else {
        audit::log(&s.db, fail("state_expired")).await;
        return (jar, retry(t.login_expired, "")).into_response();
    };
    let _ = expires_at;

    // 2. Retour Discord
    if q.error.is_some() {
        return (jar, retry(t.discord_cancelled, &next)).into_response();
    }
    let Some(code) = q.code.as_deref().filter(|c| !c.is_empty() && c.len() <= 512) else {
        audit::log(&s.db, fail("code_missing")).await;
        return (jar, retry(t.discord_incomplete, &next)).into_response();
    };
    let profile = match discord.profile(code, verifier).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("Discord sign-in: {e}");
            audit::log(&s.db, fail("discord_error")).await;
            return (jar, retry(t.discord_failed, &next)).into_response();
        }
    };

    // 3. Pas d'inscription libre : seul un compte existant et actif peut se connecter
    let user = match by_discord(&s.db, &profile.id).await {
        Ok(u) => u,
        Err(e) => {
            tracing::error!("account: {e}");
            return (jar, pages::internal()).into_response();
        }
    };
    let Some(user) = user.filter(|u| u.is_active) else {
        let reason = "unknown_or_inactive";
        audit::log(
            &s.db,
            Event::new("login_failed")
                .user(&profile.id)
                .ip(ip_s.as_deref())
                .detail(json!({ "reason": reason, "username": profile.username })),
        )
        .await;
        let retry = if next.is_empty() { "/login".to_string() } else { login_url(&next, false) };
        return (jar, pages::unknown_account(&profile.username, &profile.id, &retry)).into_response();
    };
    if let Err(e) = update_from_discord(&s.db, &user, &profile).await {
        tracing::error!("profile: {e}");
    }

    // 4. Nouvelle session (jamais réutiliser l'identifiant d'une session précédente)
    let jar = match account::open_session(&s, jar.clone(), user.id, ip_s.as_deref(), None) {
        Ok(Some(jar)) => jar,
        // Deactivated or deleted during the exchange with Discord
        Ok(None) => return (jar, retry(t.login_expired, &next)).into_response(),
        Err(e) => {
            tracing::error!("session: {e:#}");
            return (jar, pages::internal()).into_response();
        }
    };
    audit::log(
        &s.db,
        Event::new("login")
            .user(&user.discord_id)
            .ip(ip_s.as_deref())
            .detail(json!({ "method": "discord", "username": profile.username })),
    )
    .await;
    no_store((jar, Redirect::to(&destination(&s, Some(&next)))).into_response())
}
