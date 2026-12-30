//! Screens of local accounts: password sign-in, change of a temporary password, first-launch setup, and the account
//! page (change password, link or unlink Discord).
//!
//! Every POST here checks, in this order: feature turned on, CSRF, rate limit, then the secret. Forms answer with a page
//! that continues by itself (`pages::continue_to`) rather than a redirect: Chrome applies the CSP `form-action` to the
//! redirects of a form, and the chain goes on to other origins (clients, Discord).

use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::PrivateCookieJar;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::json;

use super::login::{destination, enc, login_url};
use super::pages::{self, AccountView, LoginForm, SetupForm};
use super::{AppState, ClientIp, SESSION_COOKIE, STATE_COOKIE, SessionInfo, cookie_removal, csrf, current_session, host_cookie};
use super::{no_store, safe_next, too_many};
use crate::accounts::{self, FirstAdmin, LinkOutcome, Password, SetupOutcome, StoredPassword};
use crate::audit::{self, Event};
use crate::config::{LOGIN_STATE_TTL, PASSWORD_CHANGE_TTL, SESSION_TTL};
use crate::crypto::{b64url, ct_eq, random_token, sha256, token_hash};
use crate::db::now;
use crate::i18n::{Texts, ctx};
use crate::model::{DiscordProfile, User, user_by_id, valid_discord_id};
use crate::password::{Weak, check_policy, normalize_username};

/// Between a sign-in with a temporary password and the choice of the new one. No session yet: only says which account,
/// until when, and for which stored hash (so it dies with the change).
pub const CHANGE_COOKIE: &str = "__Host-idp_pwchange";

// --- Sessions --------------------------------------------------------------------------------

/// Opens a new session: new random id, the browser's previous one is deleted, never reused. `verified`: hash the password
/// was checked against; `None` returned if it changed meanwhile, or if the account was deactivated.
pub fn open_session(
    s: &AppState,
    jar: PrivateCookieJar,
    user_id: i64,
    ip: Option<&str>,
    verified: Option<&str>,
) -> anyhow::Result<Option<PrivateCookieJar>> {
    let token = random_token();
    let t = now();
    {
        let mut c = s.db.conn();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active: bool =
            tx.query_row("SELECT is_active FROM users WHERE id = ?", [user_id], |r| r.get(0)).optional()?.unwrap_or(false);
        let hash: Option<String> =
            tx.query_row("SELECT hash FROM passwords WHERE user_id = ?", [user_id], |r| r.get(0)).optional()?;
        if !active || verified.is_some() && verified != hash.as_deref() {
            return Ok(None);
        }
        if let Some(old) = jar.get(SESSION_COOKIE) {
            tx.execute("DELETE FROM sessions WHERE id_hash = ?", [token_hash(old.value())])?;
        }
        tx.execute(
            "INSERT INTO sessions (id_hash, user_id, auth_time, created_at, expires_at, ip) VALUES (?, ?, ?, ?, ?, ?)",
            params![token_hash(&token), user_id, t, t, t + SESSION_TTL, ip],
        )?;
        tx.execute("UPDATE users SET last_login = ? WHERE id = ?", params![t, user_id])?;
        tx.commit()?;
    }
    Ok(Some(
        jar.add(host_cookie(SESSION_COOKIE, token, SESSION_TTL))
            .remove(cookie_removal(csrf::CSRF_COOKIE))
            .remove(cookie_removal(CHANGE_COOKIE)),
    ))
}

fn internal(what: &str, e: impl std::fmt::Display) -> Response {
    tracing::error!("{what}: {e:#}");
    pages::internal()
}

async fn log_failure(s: &AppState, action: &str, reason: &str, user: Option<&User>, ip: Option<&str>) {
    // The typed username is never logged when unknown: people type their password in the wrong field
    let mut e = Event::new(action).ip(ip).detail(json!({ "method": "password", "reason": reason }));
    if let Some(u) = user {
        e = e.user(&u.discord_id);
    }
    audit::log(&s.db, e).await;
}

fn weak_text(t: &Texts, w: Weak) -> &'static str {
    match w {
        Weak::TooShort => t.password_too_short,
        Weak::TooLong => t.password_too_long,
        Weak::TooSimple => t.password_too_simple,
    }
}

/// New password typed twice: accepted, or the text saying why not
fn check_new(t: &Texts, new: &str, confirm: &str, username: &str) -> Result<(), &'static str> {
    if new != confirm {
        return Err(t.password_mismatch);
    }
    check_policy(new, username).map_err(|w| weak_text(t, w))
}

// --- Password sign-in ------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LoginBody {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    next: Option<String>,
    /// Re-authentication asked by a client (prompt=login): kept for the Discord button of an error screen
    #[serde(default)]
    force: String,
}

/// Sign-in screen, with whatever this instance offers
pub fn login_screen(
    s: &AppState,
    jar: PrivateCookieJar,
    next: Option<&str>,
    force: bool,
    status: StatusCode,
    username: &str,
    error: Option<&str>,
) -> Response {
    let href = s.discord.as_ref().map(|_| {
        let mut href = String::from("/login/discord");
        if let Some(n) = next {
            href.push_str(&format!("?next={}{}", enc(n), if force { "&force=1" } else { "" }));
        }
        href
    });
    let app = next.and_then(|n| super::login::private_app(s, n));
    if !s.cfg.password_login {
        return (jar, pages::login(status, href.as_deref(), None, app.as_deref(), error)).into_response();
    }
    let (jar, token) = csrf::issue(jar);
    let form = LoginForm { csrf: &token, next: next.unwrap_or_default(), force, username };
    (jar, pages::login(status, href.as_deref(), Some(form), app.as_deref(), error)).into_response()
}

pub async fn password_login(
    State(s): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    jar: PrivateCookieJar,
    Form(f): Form<LoginBody>,
) -> Response {
    if !s.cfg.password_login {
        return pages::not_found();
    }
    let t = ctx().t();
    let next = safe_next(f.next.as_deref());
    let again = |jar, status, error| login_screen(&s, jar, next.as_deref(), f.force == "1", status, &f.username, Some(error));
    if !csrf::valid(&headers, &jar, &f.csrf) {
        return again(jar, StatusCode::BAD_REQUEST, t.form_expired);
    }
    if !s.limits.password.check(ip.0) || !s.limits.account.check_sign_in(&f.username) {
        return too_many();
    }
    let ip_s = ip.string();
    let found = async {
        let user = accounts::by_username(&s.db, f.username.trim()).await?;
        let stored = user.as_ref().map(|u| accounts::stored_password(&s.db, u.id)).transpose()?.flatten();
        anyhow::Ok((user, stored))
    };
    let (user, stored) = match found.await {
        Ok(v) => v,
        Err(e) => return internal("password sign-in", e),
    };
    // Same work and same answer whether the account exists, has a password, is active, or not: the reason only goes to
    // the audit log
    let Ok(ok) = s.passwords.verify(&f.password, stored.as_ref().map(|p| p.hash.as_str())).await else { return busy() };
    let (user, stored) = match (user, stored) {
        (Some(u), Some(p)) if ok && u.is_active && p.expires_at.is_none_or(|e| e > now()) => (u, p),
        (user, stored) => {
            let reason = match (&user, &stored) {
                (None, _) => "unknown_user",
                (Some(_), None) => "no_password",
                (Some(_), Some(_)) if !ok => "wrong_password",
                (Some(u), Some(_)) if !u.is_active => "inactive",
                _ => "temporary_password_expired",
            };
            log_failure(&s, "login_failed", reason, user.as_ref(), ip_s.as_deref()).await;
            return again(jar, StatusCode::UNAUTHORIZED, t.bad_credentials);
        }
    };
    if stored.must_change {
        let value = format!("{}:{}:{}", user.id, now() + PASSWORD_CHANGE_TTL, fingerprint(&stored.hash));
        let jar = jar.add(host_cookie(CHANGE_COOKIE, value, PASSWORD_CHANGE_TTL));
        let to = format!("/login/password/change?next={}", enc(next.as_deref().unwrap_or_default()));
        return no_store((jar, Redirect::to(&to)).into_response());
    }
    match open_session(&s, jar.clone(), user.id, ip_s.as_deref(), Some(&stored.hash)) {
        Ok(Some(jar)) => signed_in(&s, jar, &user, "password", next.as_deref(), ip_s.as_deref()).await,
        // Password changed or account deactivated during the check
        Ok(None) => again(jar, StatusCode::UNAUTHORIZED, t.bad_credentials),
        Err(e) => internal("session", e),
    }
}

fn busy() -> Response {
    let mut r = no_store((StatusCode::SERVICE_UNAVAILABLE, ctx().t().too_many).into_response());
    r.headers_mut().insert(axum::http::header::RETRY_AFTER, axum::http::HeaderValue::from_static("5"));
    r
}

async fn signed_in(
    s: &AppState,
    jar: PrivateCookieJar,
    user: &User,
    method: &str,
    next: Option<&str>,
    ip: Option<&str>,
) -> Response {
    let detail = json!({ "method": method, "username": user.username });
    audit::log(&s.db, Event::new("login").user(&user.discord_id).ip(ip).detail(detail)).await;
    (jar, pages::continue_to(&destination(s, next))).into_response()
}

// --- Temporary password ----------------------------------------------------------------------

fn fingerprint(hash: &str) -> String {
    b64url(&sha256(hash.as_bytes()))
}

/// Account signed in with a temporary password that this browser may now change
async fn change_ticket(s: &AppState, jar: &PrivateCookieJar) -> Option<(User, StoredPassword)> {
    let value = jar.get(CHANGE_COOKIE)?.value().to_string();
    let mut parts = value.splitn(3, ':');
    let (id, expires, fp) = (parts.next()?.parse().ok()?, parts.next()?.parse::<i64>().ok()?, parts.next()?);
    let user = user_by_id(&s.db, id).await.ok()??;
    let stored = accounts::stored_password(&s.db, id).ok()??;
    let live = expires > now() && user.is_active && stored.must_change;
    (live && ct_eq(fingerprint(&stored.hash).as_bytes(), fp.as_bytes())).then_some((user, stored))
}

#[derive(Deserialize)]
pub struct NextQuery {
    next: Option<String>,
}

pub async fn change_page(State(s): State<AppState>, jar: PrivateCookieJar, Query(q): Query<NextQuery>) -> Response {
    if !s.cfg.password_login {
        return pages::not_found();
    }
    let next = safe_next(q.next.as_deref()).unwrap_or_default();
    if change_ticket(&s, &jar).await.is_none() {
        return no_store(Redirect::to(&login_url(&next, false)).into_response());
    }
    let (jar, token) = csrf::issue(jar);
    (jar, pages::change_password(StatusCode::OK, &token, &next, None)).into_response()
}

#[derive(Deserialize)]
pub struct ChangeBody {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    current: String,
    #[serde(default)]
    new: String,
    #[serde(default)]
    confirm: String,
    next: Option<String>,
}

pub async fn change_submit(
    State(s): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    jar: PrivateCookieJar,
    Form(f): Form<ChangeBody>,
) -> Response {
    if !s.cfg.password_login {
        return pages::not_found();
    }
    let t = ctx().t();
    let next = safe_next(f.next.as_deref()).unwrap_or_default();
    let again = |jar, error| {
        let (jar, token) = csrf::issue(jar);
        (jar, pages::change_password(StatusCode::BAD_REQUEST, &token, &next, Some(error))).into_response()
    };
    if !csrf::valid(&headers, &jar, &f.csrf) {
        return again(jar, t.form_expired);
    }
    if !s.limits.password.check(ip.0) {
        return too_many();
    }
    let Some((user, stored)) = change_ticket(&s, &jar).await else {
        return no_store(Redirect::to(&login_url(&next, false)).into_response());
    };
    if let Err(text) = check_new(t, &f.new, &f.confirm, &user.username) {
        return again(jar, text);
    }
    match s.passwords.verify(&f.new, Some(&stored.hash)).await {
        Ok(false) => {}
        Ok(true) => return again(jar, t.password_unchanged),
        Err(_) => return busy(),
    }
    let ip_s = ip.string();
    match replace_password(&s, jar, &user, &stored.hash, &f.new, ip_s.as_deref()).await {
        Ok(jar) => signed_in(&s, jar, &user, "password", Some(&next), ip_s.as_deref()).await,
        Err(r) => *r,
    }
}

/// Stores the new password, which ends every session and refresh token of the account, and opens a new session here.
async fn replace_password(
    s: &AppState,
    jar: PrivateCookieJar,
    user: &User,
    verified: &str,
    new: &str,
    ip: Option<&str>,
) -> Result<PrivateCookieJar, Box<Response>> {
    let hash = s.passwords.hash(new).await.map_err(|_| Box::new(busy()))?;
    let expired = || pages::error(ctx().t().login_expired);
    match accounts::set_password(&s.db, user.id, Password { hash: &hash, temporary: false }, Some(verified)) {
        Ok(true) => {}
        Ok(false) => return Err(Box::new(expired())),
        Err(e) => return Err(Box::new(internal("password change", e))),
    }
    audit::log(&s.db, Event::new("password_change").user(&user.discord_id).ip(ip)).await;
    match open_session(s, jar, user.id, ip, Some(&hash)) {
        Ok(Some(jar)) => Ok(jar),
        Ok(None) => Err(Box::new(expired())),
        Err(e) => Err(Box::new(internal("session", e))),
    }
}

// --- First launch ----------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct SetupBody {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    new: String,
    #[serde(default)]
    confirm: String,
    #[serde(default)]
    discord_id: String,
    next: Option<String>,
}

fn setup_screen(s: &AppState, jar: PrivateCookieJar, f: &SetupBody, status: StatusCode, error: Option<&str>) -> Response {
    let (jar, csrf) = csrf::issue(jar);
    let next = safe_next(f.next.as_deref()).unwrap_or_default();
    let form = SetupForm {
        csrf: &csrf,
        next: &next,
        username: &f.username,
        name: &f.name,
        discord_id: &f.discord_id,
        password: s.cfg.password_login,
    };
    (jar, pages::setup(status, &form, error)).into_response()
}

pub async fn setup_page(State(s): State<AppState>, jar: PrivateCookieJar, Query(q): Query<NextQuery>) -> Response {
    if s.setup.pending(&s.db).is_none() {
        return pages::not_found();
    }
    let f = SetupBody { next: q.next, ..Default::default() };
    setup_screen(&s, jar, &f, StatusCode::OK, None)
}

pub async fn setup_submit(
    State(s): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    jar: PrivateCookieJar,
    Form(f): Form<SetupBody>,
) -> Response {
    let t = ctx().t();
    let Some(epoch) = s.setup.pending(&s.db) else { return pages::not_found() };
    if !csrf::valid(&headers, &jar, &f.csrf) {
        return setup_screen(&s, jar, &f, StatusCode::BAD_REQUEST, Some(t.form_expired));
    }
    if !s.limits.password.check(ip.0) {
        return too_many();
    }
    let ip_s = ip.string();
    // The token first: without it, nothing else is said (not even whether a username is free)
    if !s.setup.token_matches(&f.token) {
        audit::log(&s.db, Event::new("setup_failed").ip(ip_s.as_deref()).detail(json!({ "reason": "wrong_token" }))).await;
        return setup_screen(&s, jar, &f, StatusCode::FORBIDDEN, Some(t.setup_wrong_token));
    }
    let bad = |jar, text| setup_screen(&s, jar, &f, StatusCode::BAD_REQUEST, Some(text));
    let outcome = if s.cfg.password_login {
        let Some(username) = normalize_username(&f.username) else { return bad(jar, t.username_invalid) };
        if let Err(text) = check_new(t, &f.new, &f.confirm, &username) {
            return bad(jar, text);
        }
        let Ok(hash) = s.passwords.hash(&f.new).await else { return busy() };
        let who = FirstAdmin::Local { username: &username, name: Some(&f.name), hash: &hash };
        accounts::create_first_admin(&s.db, epoch, who).await
    } else {
        let id = f.discord_id.trim();
        if !valid_discord_id(id) {
            return bad(jar, t.discord_id_invalid);
        }
        accounts::create_first_admin(&s.db, epoch, FirstAdmin::Discord { id }).await
    };
    let user = match outcome {
        Ok(SetupOutcome::Created(u)) => u,
        Ok(SetupOutcome::Closed) => return pages::not_found(),
        Ok(SetupOutcome::UsernameTaken) => return bad(jar, t.username_taken),
        Err(e) => return internal("setup", e),
    };
    audit::log(&s.db, Event::new("setup").user(&user.discord_id).ip(ip_s.as_deref())).await;
    let next = safe_next(f.next.as_deref());
    if !s.cfg.password_login {
        return no_store(Redirect::to(&login_url(next.as_deref().unwrap_or_default(), false)).into_response());
    }
    match open_session(&s, jar, user.id, ip_s.as_deref(), None) {
        Ok(Some(jar)) => signed_in(&s, jar, &user, "setup", next.as_deref(), ip_s.as_deref()).await,
        Ok(None) => no_store(Redirect::to("/login").into_response()),
        Err(e) => internal("session", e),
    }
}

// --- Account page ----------------------------------------------------------------------------

fn account_screen(
    s: &AppState,
    jar: PrivateCookieJar,
    user: &User,
    status: StatusCode,
    error: Option<&str>,
    done: Option<&str>,
) -> Response {
    let (jar, token) = csrf::issue(jar);
    let password = s.cfg.password_login && user.has_password;
    let view = AccountView {
        csrf: &token,
        user,
        change_password: password,
        discord_on: s.discord.is_some(),
        // Linking and unlinking ask for the current password: only for a local account that has one
        can_link: password && accounts::is_local_id(&user.discord_id),
        error,
        done,
    };
    (jar, pages::account(status, &view)).into_response()
}

#[derive(Deserialize)]
pub struct DoneQuery {
    done: Option<String>,
}

pub async fn account_page(State(s): State<AppState>, jar: PrivateCookieJar, Query(q): Query<DoneQuery>) -> Response {
    let Some(session) = current_session(&s, &jar).await else {
        return no_store(Redirect::to(&login_url("/account", false)).into_response());
    };
    let t = ctx().t();
    let done = match q.done.as_deref() {
        Some("password") => Some(t.password_changed),
        Some("linked") => Some(t.discord_linked),
        Some("unlinked") => Some(t.discord_unlinked),
        _ => None,
    };
    account_screen(&s, jar, &session.user, StatusCode::OK, None, done)
}

/// Common to the forms of the account page: session, CSRF, limits, then the current password (a session left open is not
/// enough to change how the account signs in). Returns the hash it was checked against.
async fn confirm_identity(
    s: &AppState,
    ip: &ClientIp,
    headers: &HeaderMap,
    jar: &PrivateCookieJar,
    f: &ChangeBody,
) -> Result<(SessionInfo, String), Box<Response>> {
    let t = ctx().t();
    let Some(session) = current_session(s, jar).await else {
        return Err(Box::new(no_store(Redirect::to(&login_url("/account", false)).into_response())));
    };
    let user = &session.user;
    if !csrf::valid(headers, jar, &f.csrf) {
        return Err(Box::new(account_screen(s, jar.clone(), user, StatusCode::BAD_REQUEST, Some(t.form_expired), None)));
    }
    if !s.limits.password.check(ip.0) || !s.limits.account.check_reauth(user.id) {
        return Err(Box::new(too_many()));
    }
    let stored = accounts::stored_password(&s.db, user.id).map_err(|e| Box::new(internal("account", e)))?;
    let ok = s.passwords.verify(&f.current, stored.as_ref().map(|p| p.hash.as_str())).await.map_err(|_| Box::new(busy()))?;
    match stored {
        // A temporary password (reset by an admin meanwhile) only opens the change screen
        Some(p) if ok && !p.must_change => Ok((session, p.hash)),
        _ => {
            log_failure(s, "reauth_failed", "wrong_password", Some(user), ip.string().as_deref()).await;
            Err(Box::new(account_screen(s, jar.clone(), user, StatusCode::FORBIDDEN, Some(t.wrong_current_password), None)))
        }
    }
}

pub async fn account_password(
    State(s): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    jar: PrivateCookieJar,
    Form(f): Form<ChangeBody>,
) -> Response {
    if !s.cfg.password_login {
        return pages::not_found();
    }
    let t = ctx().t();
    let (session, verified) = match confirm_identity(&s, &ip, &headers, &jar, &f).await {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let user = &session.user;
    let refused = |text| account_screen(&s, jar.clone(), user, StatusCode::BAD_REQUEST, Some(text), None);
    if let Err(text) = check_new(t, &f.new, &f.confirm, &user.username) {
        return refused(text);
    }
    if f.new == f.current {
        return refused(t.password_unchanged);
    }
    match replace_password(&s, jar.clone(), user, &verified, &f.new, ip.string().as_deref()).await {
        Ok(jar) => no_store((jar, Redirect::to("/account?done=password")).into_response()),
        Err(r) => *r,
    }
}

// --- Discord link ----------------------------------------------------------------------------

pub async fn link_start(
    State(s): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    jar: PrivateCookieJar,
    Form(f): Form<ChangeBody>,
) -> Response {
    let Some(discord) = s.discord.as_ref().filter(|_| s.cfg.password_login) else { return pages::not_found() };
    let (session, _) = match confirm_identity(&s, &ip, &headers, &jar, &f).await {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if session.user.discord().is_some() {
        let t = ctx().t();
        return account_screen(&s, jar, &session.user, StatusCode::CONFLICT, Some(t.discord_already_linked), None);
    }
    let state = random_token();
    let (url, verifier) = discord.authorize_url(&state);
    let r = s.db.conn().execute(
        "INSERT INTO link_states (state_hash, pkce_verifier, session_hash, expires_at) VALUES (?, ?, ?, ?)",
        params![token_hash(&state), verifier, session.hash, now() + LOGIN_STATE_TTL],
    );
    if let Err(e) = r {
        return internal("link_states", e);
    }
    let jar = jar.add(host_cookie(STATE_COOKIE, state, LOGIN_STATE_TTL));
    (jar, pages::continue_to(url.as_str())).into_response()
}

/// Link in progress for this `state`, consumed: (PKCE verifier, session that started it, expiry)
pub fn take_link_state(s: &AppState, state: &str) -> rusqlite::Result<Option<(String, Vec<u8>, i64)>> {
    s.db.conn()
        .query_row(
            "DELETE FROM link_states WHERE state_hash = ? RETURNING pkce_verifier, session_hash, expires_at",
            [token_hash(state)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
}

/// End of a link, back from Discord, in the session that started it (checked by the caller).
pub async fn link_finish(
    s: &AppState,
    jar: PrivateCookieJar,
    session: &SessionInfo,
    p: &DiscordProfile,
    ip: Option<&str>,
) -> Response {
    let t = ctx().t();
    let user = &session.user;
    let event = |action| Event::new(action).user(&user.discord_id).ip(ip);
    let (reason, text) = match accounts::link_discord(&s.db, user, &session.hash, p) {
        Ok(LinkOutcome::Linked) => {
            audit::log(&s.db, event("discord_link").detail(json!({ "discord_id": p.id, "username": p.username }))).await;
            return no_store((jar, Redirect::to("/account?done=linked")).into_response());
        }
        Ok(LinkOutcome::Taken) => ("taken", t.discord_taken),
        Ok(LinkOutcome::AlreadyLinked) => ("already_linked", t.discord_already_linked),
        Ok(LinkOutcome::SessionEnded) => return no_store(Redirect::to("/login?next=%2Faccount").into_response()),
        Err(e) => return internal("Discord link", e),
    };
    audit::log(&s.db, event("discord_link_failed").detail(json!({ "reason": reason, "discord_id": p.id }))).await;
    account_screen(s, jar, user, StatusCode::CONFLICT, Some(text), None)
}

pub async fn unlink(
    State(s): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    jar: PrivateCookieJar,
    Form(f): Form<ChangeBody>,
) -> Response {
    // Password sign-in off: Discord is the only way in, never removed
    if s.discord.is_none() || !s.cfg.password_login {
        return pages::not_found();
    }
    let (session, verified) = match confirm_identity(&s, &ip, &headers, &jar, &f).await {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let user = &session.user;
    match accounts::unlink_discord(&s.db, user) {
        Ok(true) => {}
        Ok(false) => {
            let t = ctx().t();
            return account_screen(&s, jar, user, StatusCode::CONFLICT, Some(t.discord_cannot_unlink), None);
        }
        Err(e) => return internal("Discord unlink", e),
    }
    let ip_s = ip.string();
    let detail = json!({ "discord_id": user.linked_discord });
    audit::log(&s.db, Event::new("discord_unlink").user(&user.discord_id).ip(ip_s.as_deref()).detail(detail)).await;
    // Every session was closed (one may have been opened through that Discord account): a new one here
    match open_session(&s, jar, user.id, ip_s.as_deref(), Some(&verified)) {
        Ok(Some(jar)) => no_store((jar, Redirect::to("/account?done=unlinked")).into_response()),
        Ok(None) => no_store(Redirect::to("/login").into_response()),
        Err(e) => internal("session", e),
    }
}
