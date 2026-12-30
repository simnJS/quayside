//! API d'admin (port interne uniquement) pour le hub et scripts/sso.py.
//! Authentification : `Authorization: Bearer idp_…` (jetons nommés, stockés hachés, créés par `idp api-token create`).

use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Router};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::AppState;
use crate::accounts::{self, Password};
use crate::audit::{self, Event};
use crate::crypto::{random_token, sha256, token_hash};
use crate::db::now;
use crate::model::{
    self, ADMINS, AppMode, User, UserView, app_group, compile_redirect_regex, ensure_user, find_account, group_add, group_remove,
    group_remove_in, list_users, logout_everywhere, set_app_mode, set_attributes, user_groups, valid_host, valid_mailbox,
    valid_slug,
};
use crate::password;

#[derive(Clone)]
struct Actor(String);

/// Third field: stable `code` in the answer, for refusals a client words itself (the hub translates them)
pub struct ApiError(StatusCode, String, Option<&'static str>);

impl ApiError {
    fn bad(m: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, m.into(), None)
    }
    fn not_found(m: impl Into<String>) -> Self {
        Self(StatusCode::NOT_FOUND, m.into(), None)
    }
    fn conflict(m: impl Into<String>) -> Self {
        Self(StatusCode::CONFLICT, m.into(), None)
    }
    fn code(mut self, code: &'static str) -> Self {
        self.2 = Some(code);
        self
    }
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        let e = e.into();
        tracing::error!("admin API: {e:#}");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into(), None)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": self.1 });
        if let Some(code) = self.2 {
            body["code"] = json!(code);
        }
        (self.0, Json(body)).into_response()
    }
}

type ApiResult<T = Json<Value>> = Result<T, ApiError>;

async fn require_token(State(s): State<AppState>, mut req: Request, next: Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    // Recherche par empreinte SHA-256 du jeton (256 bits d'aléa) : pas de comparaison du secret lui-même
    let name: Option<String> = match token {
        Some(t) if t.starts_with("idp_") => {
            s.db.conn()
                .query_row("SELECT name FROM api_tokens WHERE hash = ?", [token_hash(t)], |r| r.get(0))
                .optional()
                .ok()
                .flatten()
        }
        _ => None,
    };
    let Some(name) = name else {
        return ApiError(StatusCode::UNAUTHORIZED, "invalid API token".into(), None).into_response();
    };
    let _ = s.db.conn().execute(
        "UPDATE api_tokens SET last_used = ? WHERE name = ? AND (last_used IS NULL OR last_used < ?)",
        params![now(), name, now() - 60],
    );
    req.extensions_mut().insert(Actor(name));
    next.run(req).await
}

pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/users", get(users).post(create_local_user))
        .route("/users/{id}/password", put(set_user_password))
        .route("/users/{id}", get(user).put(put_user).patch(patch_user).delete(delete_user))
        .route("/users/{id}/groups/{group}", put(add_to_group).delete(remove_from_group))
        .route("/users/{id}/mailbox", put(set_mailbox).delete(unset_mailbox))
        .route("/users/{id}/logout", post(logout_user))
        .route("/groups", get(groups))
        .route("/apps", get(apps).post(create_app))
        .route("/apps/{slug}", get(app).patch(patch_app).delete(delete_app))
        .route("/apps/{slug}/forward", post(add_rule).delete(remove_rule))
        .route("/apps/{slug}/oidc", put(put_client).delete(delete_client))
        .route("/apps/{slug}/oidc/secret", post(rotate_secret))
        .route("/forward/ensure", post(ensure_forward))
        .route("/events", get(events))
        .route("/keys/rotate", post(rotate_keys))
        .route_layer(middleware::from_fn_with_state(state, require_token))
}

async fn admin_event(s: &AppState, actor: &Actor, op: &str, user: Option<&str>, detail: Value) {
    let mut d = match detail {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    d.insert("op".into(), json!(op));
    d.insert("by".into(), json!(actor.0));
    let mut e = Event::new("admin").detail(Value::Object(d));
    if let Some(u) = user {
        e = e.user(u);
    }
    audit::log(&s.db, e).await;
}

/// Runs a change that takes rights away, refused if it would leave the instance without an admin able to sign in
fn unless_last_admin(
    s: &AppState,
    u: &User,
    change: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<()>,
) -> Result<(), ApiError> {
    let methods = accounts::Methods { password: s.cfg.password_login, discord: s.discord.is_some() };
    if accounts::unless_last_admin(&s.db, u.id, methods, change)? {
        return Ok(());
    }
    Err(ApiError::conflict("last admin: make another account admin first").code("last_admin"))
}

/// `key`: stable id of the account, or the Discord ID linked to it
async fn view(s: &AppState, key: &str) -> ApiResult<UserView> {
    let u = find_account(&s.db, key).await?.ok_or_else(|| ApiError::not_found("no such account"))?;
    let g = user_groups(&s.db, u.id).await?;
    Ok(UserView::new(&u, g))
}

// --- Utilisateurs ----------------------------------------------------------------------------

async fn users(State(s): State<AppState>) -> ApiResult {
    Ok(Json(json!(list_users(&s.db).await?)))
}

async fn user(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult {
    Ok(Json(json!(view(&s, &id).await?)))
}

#[derive(Deserialize, Default)]
struct PutUser {
    name: Option<String>,
}

/// Crée le compte s'il n'existe pas (seul moyen de créer un compte). Idempotent.
async fn put_user(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path(id): Path<String>,
    body: Option<Json<PutUser>>,
) -> ApiResult {
    let body = body.map(|b| b.0).unwrap_or_default();
    let (u, created) = ensure_user(&s.db, &id, body.name.as_deref()).await.map_err(|e| ApiError::bad(e.to_string()))?;
    if created {
        admin_event(&s, &a, "user_create", Some(&u.discord_id), json!({})).await;
    }
    Ok(Json(json!(view(&s, &id).await?)))
}

#[derive(Deserialize)]
struct PatchUser {
    name: Option<String>,
    is_active: Option<bool>,
    /// Fusion : valeur `null` = attribut retiré. `mailbox` passe par /mailbox (unicité).
    attributes: Option<Map<String, Value>>,
}

async fn patch_user(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path(id): Path<String>,
    Json(p): Json<PatchUser>,
) -> ApiResult {
    let u = find_account(&s.db, &id).await?.ok_or_else(|| ApiError::not_found("no such account"))?;
    let name = p.name.as_deref().map(str::trim);
    if name.is_some_and(|n| n.is_empty() || n.chars().count() > 100) {
        return Err(ApiError::bad("invalid name"));
    }
    // First: a refusal leaves everything as it was
    if p.is_active == Some(false) {
        unless_last_admin(&s, &u, |c| {
            c.execute("UPDATE users SET is_active = 0, updated_at = ? WHERE id = ?", params![now(), u.id])?;
            accounts::end_everything(c, u.id)
        })?;
    }
    if let Some(name) = name {
        s.db.conn().execute("UPDATE users SET name = ?, updated_at = ? WHERE id = ?", params![name, now(), u.id])?;
    }
    if p.is_active == Some(true) {
        s.db.conn().execute("UPDATE users SET is_active = 1, updated_at = ? WHERE id = ?", params![now(), u.id])?;
        if user_groups(&s.db, u.id).await?.iter().any(|g| g == ADMINS) {
            // An admin is back: a setup token issued meanwhile is dead for good
            accounts::bump_admin_epoch(&s.db.conn())?;
        }
    }
    if let Some(changes) = p.attributes {
        let mut attrs = u.attrs();
        for (k, v) in changes {
            if k == "mailbox" || k == "discord_id" {
                return Err(ApiError::bad(format!("attribute {k}: use its own endpoint")));
            }
            if v.is_null() {
                attrs.remove(&k);
            } else {
                attrs.insert(k, v);
            }
        }
        set_attributes(&s.db, u.id, &attrs).await?;
    }
    admin_event(&s, &a, "user_update", Some(&u.discord_id), json!({ "is_active": p.is_active })).await;
    Ok(Json(json!(view(&s, &id).await?)))
}

async fn delete_user(State(s): State<AppState>, Extension(a): Extension<Actor>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let u = find_account(&s.db, &id).await?.ok_or_else(|| ApiError::not_found("no such account"))?;
    unless_last_admin(&s, &u, |c| c.execute("DELETE FROM users WHERE id = ?", [u.id]).map(|_| ()))?;
    admin_event(&s, &a, "user_delete", Some(&u.discord_id), json!({})).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreateLocal {
    username: String,
    name: Option<String>,
    /// Chosen by the admin; generated when absent. Temporary either way.
    password: Option<String>,
}

fn password_login_on(s: &AppState) -> Result<(), ApiError> {
    if s.cfg.password_login {
        return Ok(());
    }
    Err(ApiError::conflict("password sign-in is turned off (IDP_PASSWORD_LOGIN=0)").code("password_login_off"))
}

/// Temporary password: (hash, the password itself when it was generated here)
async fn temporary_password(s: &AppState, username: &str, chosen: Option<String>) -> Result<(String, Option<String>), ApiError> {
    let (plain, generated) = match chosen {
        Some(p) => {
            password::check_policy(&p, username).map_err(|e| ApiError::bad(e.to_string()).code("weak_password"))?;
            (p, false)
        }
        None => (password::generate(), true),
    };
    let hash = s.passwords.hash(&plain).await;
    let hash =
        hash.map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "too many sign-ins in progress, retry".into(), Some("busy")))?;
    Ok((hash, generated.then_some(plain)))
}

fn with_temporary(u: &UserView, generated: Option<String>) -> Value {
    let mut v = json!(u);
    if let Some(p) = generated {
        v["temporary_password"] = json!(p);
    }
    v
}

/// New local account, with a temporary password to change at the first sign-in (returned once if generated here).
async fn create_local_user(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(b): Json<CreateLocal>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    password_login_on(&s)?;
    let username = password::normalize_username(&b.username)
        .ok_or_else(|| ApiError::bad(password::USERNAME_RULE).code("invalid_username"))?;
    let (hash, generated) = temporary_password(&s, &username, b.password).await?;
    let p = Password { hash: &hash, temporary: true };
    let u: User = accounts::create_local(&s.db, &username, b.name.as_deref(), p)
        .await?
        .ok_or_else(|| ApiError::conflict("username already taken").code("username_taken"))?;
    admin_event(&s, &a, "user_create", Some(&u.discord_id), json!({ "local": true, "username": username })).await;
    Ok((StatusCode::CREATED, Json(with_temporary(&view(&s, &u.discord_id).await?, generated))))
}

#[derive(Deserialize, Default)]
struct SetPassword {
    password: Option<String>,
}

/// Sets or resets a password (temporary, to change at the next sign-in): local account, or one created from Discord, which
/// then has both. Ends the account's sessions and refresh tokens.
async fn set_user_password(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path(id): Path<String>,
    body: Option<Json<SetPassword>>,
) -> ApiResult {
    password_login_on(&s)?;
    let u = find_account(&s.db, &id).await?.ok_or_else(|| ApiError::not_found("no such account"))?;
    let (hash, generated) = temporary_password(&s, &u.username, body.and_then(|b| b.0.password)).await?;
    accounts::set_password(&s.db, u.id, Password { hash: &hash, temporary: true }, None)?;
    admin_event(&s, &a, "password_reset", Some(&u.discord_id), json!({})).await;
    Ok(Json(with_temporary(&view(&s, &u.discord_id).await?, generated)))
}

fn check_group(s: &AppState, group: &str) -> Result<(), ApiError> {
    if group == ADMINS {
        return Ok(());
    }
    match group.strip_prefix("app:") {
        Some(slug) if s.catalog.get().apps.contains_key(slug) => Ok(()),
        _ => Err(ApiError::bad(format!("unknown group: {group} (admins or app:<slug of an existing app>)"))),
    }
}

async fn add_to_group(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path((id, group)): Path<(String, String)>,
) -> ApiResult {
    check_group(&s, &group)?;
    let u = find_account(&s.db, &id).await?.ok_or_else(|| ApiError::not_found("no such account"))?;
    group_add(&s.db, u.id, &group).await?;
    admin_event(&s, &a, "grant", Some(&u.discord_id), json!({ "group": group })).await;
    Ok(Json(json!(view(&s, &id).await?)))
}

async fn remove_from_group(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path((id, group)): Path<(String, String)>,
) -> ApiResult {
    let u = find_account(&s.db, &id).await?.ok_or_else(|| ApiError::not_found("no such account"))?;
    if group == ADMINS {
        unless_last_admin(&s, &u, |c| group_remove_in(c, u.id, ADMINS))?;
    } else {
        group_remove(&s.db, u.id, &group).await?;
    }
    admin_event(&s, &a, "revoke", Some(&u.discord_id), json!({ "group": group })).await;
    Ok(Json(json!(view(&s, &id).await?)))
}

#[derive(Deserialize)]
struct MailboxBody {
    mailbox: String,
}

/// Boîte Stalwart liée (claim OIDC `mailbox`) : unique par compte ; donne l'accès à l'app « mail ».
async fn set_mailbox(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path(id): Path<String>,
    Json(b): Json<MailboxBody>,
) -> ApiResult {
    let mailbox = b.mailbox.trim().to_ascii_lowercase();
    if !valid_mailbox(&mailbox) {
        return Err(ApiError::bad("invalid address"));
    }
    let (u, _) = ensure_user(&s.db, &id, None).await.map_err(|e| ApiError::bad(e.to_string()))?;
    let taken: Option<String> =
        s.db.conn()
            .query_row(
                "SELECT discord_id FROM users WHERE json_extract(attributes, '$.mailbox') = ? COLLATE NOCASE AND id != ?",
                params![mailbox, u.id],
                |r| r.get(0),
            )
            .optional()?;
    if let Some(other) = taken {
        return Err(ApiError::conflict(format!("mailbox already linked to account {other}")));
    }
    let mut attrs = u.attrs();
    attrs.insert("mailbox".into(), json!(mailbox));
    set_attributes(&s.db, u.id, &attrs).await?;
    group_add(&s.db, u.id, &app_group("mail")).await?;
    admin_event(&s, &a, "mailbox_link", Some(&u.discord_id), json!({ "mailbox": mailbox })).await;
    Ok(Json(json!(view(&s, &id).await?)))
}

async fn unset_mailbox(State(s): State<AppState>, Extension(a): Extension<Actor>, Path(id): Path<String>) -> ApiResult {
    let u = find_account(&s.db, &id).await?.ok_or_else(|| ApiError::not_found("no such account"))?;
    let mut attrs = u.attrs();
    attrs.remove("mailbox");
    set_attributes(&s.db, u.id, &attrs).await?;
    group_remove(&s.db, u.id, &app_group("mail")).await?;
    admin_event(&s, &a, "mailbox_unlink", Some(&u.discord_id), json!({})).await;
    Ok(Json(json!(view(&s, &id).await?)))
}

async fn logout_user(State(s): State<AppState>, Extension(a): Extension<Actor>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let u = find_account(&s.db, &id).await?.ok_or_else(|| ApiError::not_found("no such account"))?;
    logout_everywhere(&s.db, u.id).await?;
    admin_event(&s, &a, "logout_everywhere", Some(&u.discord_id), json!({})).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn groups(State(s): State<AppState>) -> ApiResult {
    let rows: Vec<(String, Option<String>)> =
        s.db.conn()
            .prepare(
                "SELECT g.name, group_concat(u.discord_id) FROM groups g
             LEFT JOIN user_groups ug ON ug.group_id = g.id LEFT JOIN users u ON u.id = ug.user_id
             GROUP BY g.id ORDER BY g.name",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
    let out: Vec<Value> = rows
        .into_iter()
        .map(|(name, members)| {
            let m: Vec<&str> = members.as_deref().map(|m| m.split(',').collect()).unwrap_or_default();
            json!({ "name": name, "members": m })
        })
        .collect();
    Ok(Json(json!(out)))
}

// --- Apps ------------------------------------------------------------------------------------

fn app_json(s: &AppState, slug: &str) -> Option<Value> {
    let cat = s.catalog.get();
    let a = cat.apps.get(slug)?;
    let rules = cat.app_rules.get(slug).cloned().unwrap_or_default();
    let client = cat.clients.values().find(|c| c.app_slug == slug).map(|c| {
        json!({
            "client_id": c.client_id,
            "public": c.is_public(),
            "redirect_uris": c.redirect_uris,
            "redirect_regex": c.redirect_regex_src,
            "post_logout_redirect_uris": c.post_logout_uris,
            "cors_origins": c.cors_origins,
            "require_pkce": c.pkce_required(),
        })
    });
    let kind = if client.is_some() {
        "oidc"
    } else if !rules.is_empty() {
        "forward"
    } else {
        "other"
    };
    Some(json!({
        "slug": a.slug, "name": a.name, "launch_url": a.launch_url, "description": a.description,
        "open_to_all": a.open_to_all, "kind": kind, "forward": rules, "oidc": client,
        "mode": a.mode, "closed_message": a.closed_message,
        "group": app_group(&a.slug),
    }))
}

async fn apps(State(s): State<AppState>) -> ApiResult {
    let cat = s.catalog.get();
    let mut slugs: Vec<&String> = cat.apps.keys().collect();
    slugs.sort_by_key(|k| cat.apps[*k].name.to_lowercase());
    Ok(Json(json!(slugs.into_iter().filter_map(|k| app_json(&s, k)).collect::<Vec<_>>())))
}

async fn app(State(s): State<AppState>, Path(slug): Path<String>) -> ApiResult {
    app_json(&s, &slug).map(Json).ok_or_else(|| ApiError::not_found("unknown app"))
}

#[derive(Deserialize)]
struct RuleBody {
    host: String,
    #[serde(default = "root")]
    path_prefix: String,
}

fn root() -> String {
    "/".into()
}

#[derive(Deserialize)]
struct CreateApp {
    slug: String,
    name: String,
    #[serde(default)]
    launch_url: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    open_to_all: bool,
    #[serde(default)]
    forward: Vec<RuleBody>,
}

fn check_rule(r: &RuleBody) -> Result<(String, String), ApiError> {
    let host = r.host.trim().to_ascii_lowercase();
    if !valid_host(&host) {
        return Err(ApiError::bad("invalid host"));
    }
    let prefix = r.path_prefix.trim().to_string();
    if !prefix.starts_with('/') || prefix.contains(['?', '#', '\\']) || prefix.contains("..") {
        return Err(ApiError::bad("invalid path prefix"));
    }
    Ok((host, prefix))
}

fn check_launch_url(u: &str) -> Result<(), ApiError> {
    if u.is_empty() || url::Url::parse(u).is_ok_and(|x| x.scheme() == "https") {
        Ok(())
    } else {
        Err(ApiError::bad("launch_url: https URL expected"))
    }
}

async fn create_app(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(b): Json<CreateApp>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if !valid_slug(&b.slug) || b.slug == ADMINS {
        return Err(ApiError::bad("invalid slug ([a-z0-9-]+)"));
    }
    if b.name.trim().is_empty() {
        return Err(ApiError::bad("name required"));
    }
    check_launch_url(&b.launch_url)?;
    let rules = b.forward.iter().map(check_rule).collect::<Result<Vec<_>, _>>()?;
    {
        // Tout ou rien : une règle déjà prise annule la création (transaction annulée en sortant du bloc)
        let mut c = s.db.conn();
        let tx = c.transaction()?;
        let id: Option<i64> = tx
            .query_row(
                "INSERT INTO apps (slug, name, launch_url, description, open_to_all, created_at) VALUES (?, ?, ?, ?, ?, ?)
                 ON CONFLICT(slug) DO NOTHING RETURNING id",
                params![b.slug, b.name.trim(), b.launch_url, b.description, b.open_to_all, now()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(id) = id else { return Err(ApiError::conflict("slug already used by an app")) };
        for (host, prefix) in rules {
            let r = tx.execute(
                "INSERT INTO forward_rules (app_id, host, path_prefix) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                params![id, host, prefix],
            )?;
            if r == 0 {
                return Err(ApiError::conflict(format!("{host}{prefix} is already protected by another app")));
            }
        }
        tx.execute(
            "INSERT INTO groups (name, created_at) VALUES (?, ?) ON CONFLICT DO NOTHING",
            params![app_group(&b.slug), now()],
        )?;
        tx.commit()?;
    }
    s.catalog.reload(&s.db).await?;
    admin_event(&s, &a, "app_create", None, json!({ "app": b.slug })).await;
    Ok((StatusCode::CREATED, Json(app_json(&s, &b.slug).unwrap_or_default())))
}

#[derive(Deserialize)]
struct PatchApp {
    name: Option<String>,
    launch_url: Option<String>,
    description: Option<String>,
    open_to_all: Option<bool>,
    /// `private` ou `closed` (fermée temporairement : page « fermé » pour tous sauf les admins)
    mode: Option<AppMode>,
    /// Message de la page « fermé » : absent = inchangé, `null` ou vide = aucun
    #[serde(default, deserialize_with = "present")]
    closed_message: Option<Value>,
}

/// Champ présent (même `null`) → `Some` ; absent → `None` (par `default`)
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    <Value as serde::Deserialize>::deserialize(d).map(Some)
}

/// Message de la page « fermé » : texte seul, 500 caractères au plus
fn closed_message(v: &Value) -> Result<Option<String>, ApiError> {
    match v {
        Value::Null => Ok(None),
        Value::String(m) => {
            let m = m.trim();
            if m.chars().count() > 500 {
                return Err(ApiError::bad("closed_message: at most 500 characters"));
            }
            Ok(Some(m.to_string()).filter(|m| !m.is_empty()))
        }
        _ => Err(ApiError::bad("closed_message: text or null")),
    }
}

async fn patch_app(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path(slug): Path<String>,
    Json(p): Json<PatchApp>,
) -> ApiResult {
    if !s.catalog.get().apps.contains_key(&slug) {
        return Err(ApiError::not_found("unknown app"));
    }
    if let Some(u) = &p.launch_url {
        check_launch_url(u)?;
    }
    let message = p.closed_message.as_ref().map(closed_message).transpose()?;
    if p.mode.is_some() || message.is_some() {
        let app = s.catalog.get().apps.get(&slug).cloned().ok_or_else(|| ApiError::not_found("unknown app"))?;
        let mode = p.mode.unwrap_or(app.mode);
        let message = message.unwrap_or(app.closed_message.clone());
        set_app_mode(&s.db, app.id, mode, message.as_deref()).await?;
    }
    s.db.conn().execute(
        "UPDATE apps SET name = COALESCE(?, name), launch_url = COALESCE(?, launch_url),
         description = COALESCE(?, description), open_to_all = COALESCE(?, open_to_all) WHERE slug = ?",
        params![p.name.as_deref().map(str::trim).filter(|n| !n.is_empty()), p.launch_url, p.description, p.open_to_all, slug],
    )?;
    s.catalog.reload(&s.db).await?;
    admin_event(&s, &a, "app_update", None, json!({ "app": slug, "open_to_all": p.open_to_all, "mode": p.mode })).await;
    Ok(Json(app_json(&s, &slug).unwrap_or_default()))
}

async fn delete_app(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path(slug): Path<String>,
) -> ApiResult<StatusCode> {
    // L'app et son groupe `app:<slug>` partent ensemble : une future app au même slug ne doit pas hériter des anciens membres
    {
        let mut c = s.db.conn();
        let tx = c.transaction()?;
        if tx.execute("DELETE FROM apps WHERE slug = ?", [&slug])? == 0 {
            return Err(ApiError::not_found("unknown app"));
        }
        tx.execute("DELETE FROM groups WHERE name = ?", [app_group(&slug)])?;
        tx.commit()?;
    }
    s.catalog.reload(&s.db).await?;
    admin_event(&s, &a, "app_delete", None, json!({ "app": slug })).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn app_id(s: &AppState, slug: &str) -> ApiResult<i64> {
    s.db.conn()
        .query_row("SELECT id FROM apps WHERE slug = ?", [slug], |r| r.get(0))
        .optional()?
        .ok_or_else(|| ApiError::not_found("unknown app"))
}

async fn add_rule(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path(slug): Path<String>,
    Json(b): Json<RuleBody>,
) -> ApiResult {
    let id = app_id(&s, &slug).await?;
    let (host, prefix) = check_rule(&b)?;
    let r = s.db.conn().execute(
        "INSERT INTO forward_rules (app_id, host, path_prefix) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
        params![id, host, prefix],
    )?;
    if r == 0 {
        return Err(ApiError::conflict(format!("{host}{prefix} is already protected")));
    }
    s.catalog.reload(&s.db).await?;
    admin_event(&s, &a, "forward_add", None, json!({ "app": slug, "host": host, "path_prefix": prefix })).await;
    Ok(Json(app_json(&s, &slug).unwrap_or_default()))
}

async fn remove_rule(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path(slug): Path<String>,
    Query(b): Query<RuleBody>,
) -> ApiResult {
    let id = app_id(&s, &slug).await?;
    s.db.conn().execute(
        "DELETE FROM forward_rules WHERE app_id = ? AND host = ? AND path_prefix = ?",
        params![id, b.host.to_ascii_lowercase(), b.path_prefix],
    )?;
    s.catalog.reload(&s.db).await?;
    admin_event(&s, &a, "forward_remove", None, json!({ "app": slug, "host": b.host })).await;
    Ok(Json(app_json(&s, &slug).unwrap_or_default()))
}

#[derive(Deserialize)]
struct EnsureForward {
    host: String,
    slug: String,
    name: String,
}

/// App forward-auth d'un hôte (verrou Discord en un clic du hub) : réutilise celle qui couvre `host/`, sinon la crée.
async fn ensure_forward(State(s): State<AppState>, Extension(a): Extension<Actor>, Json(b): Json<EnsureForward>) -> ApiResult {
    let host = b.host.trim().to_ascii_lowercase();
    if !valid_host(&host) {
        return Err(ApiError::bad("invalid host"));
    }
    if let Some(app) = s.catalog.get().forward_app(&host, "/") {
        return Ok(Json(app_json(&s, &app.slug).unwrap_or_default()));
    }
    let cat = s.catalog.get();
    let first = host.split('.').next().unwrap_or("app").to_string();
    let slug = if cat.apps.contains_key(&b.slug) { format!("{}-{first}", b.slug) } else { b.slug.clone() };
    if !valid_slug(&slug) || cat.apps.contains_key(&slug) {
        return Err(ApiError::conflict("slug not available"));
    }
    let body = CreateApp {
        slug: slug.clone(),
        name: b.name,
        launch_url: format!("https://{host}"),
        description: String::new(),
        open_to_all: false,
        forward: vec![RuleBody { host, path_prefix: "/".into() }],
    };
    let (_, Json(v)) = create_app(State(s.clone()), Extension(a), Json(body)).await?;
    Ok(Json(v))
}

// --- Clients OIDC ----------------------------------------------------------------------------

#[derive(Deserialize)]
struct PutClient {
    client_id: Option<String>,
    #[serde(default)]
    public: bool,
    redirect_uris: Vec<String>,
    redirect_regex: Option<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    cors_origins: Vec<String>,
    #[serde(default)]
    require_pkce: bool,
}

fn check_uri(u: &str) -> Result<(), ApiError> {
    let parsed = url::Url::parse(u).map_err(|_| ApiError::bad(format!("invalid URI: {u}")))?;
    let local = parsed.host_str() == Some("localhost") || parsed.host_str() == Some("127.0.0.1");
    if parsed.fragment().is_some() || !(parsed.scheme() == "https" || (parsed.scheme() == "http" && local)) {
        return Err(ApiError::bad(format!("https URI without fragment expected: {u}")));
    }
    Ok(())
}

fn new_secret() -> String {
    format!("{}{}", random_token(), random_token())
}

/// Crée ou met à jour le client OIDC d'une app. Le secret (client confidentiel) n'est renvoyé qu'à la création.
async fn put_client(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path(slug): Path<String>,
    Json(b): Json<PutClient>,
) -> ApiResult {
    let id = app_id(&s, &slug).await?;
    for u in b.redirect_uris.iter().chain(&b.post_logout_redirect_uris) {
        check_uri(u)?;
    }
    for o in &b.cors_origins {
        if model::origin_of(o).as_deref() != Some(o.as_str()) {
            return Err(ApiError::bad(format!("invalid origin: {o}")));
        }
    }
    if let Some(re) = &b.redirect_regex {
        if !re.starts_with("^https://") {
            return Err(ApiError::bad("redirect_regex must start with ^https://"));
        }
        compile_redirect_regex(re).map_err(|e| ApiError::bad(format!("redirect_regex: {e}")))?;
    }
    if b.redirect_uris.is_empty() && b.redirect_regex.is_none() {
        return Err(ApiError::bad("at least one redirect URI"));
    }
    let existing: Option<(String, Option<Vec<u8>>)> =
        s.db.conn()
            .query_row("SELECT client_id, secret_hash FROM oidc_clients WHERE app_id = ?", [id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
    let client_id = match (&existing, &b.client_id) {
        (Some((cid, _)), Some(wanted)) if cid != wanted => return Err(ApiError::conflict("client_id already set for this app")),
        (Some((cid, _)), _) => cid.clone(),
        (None, Some(wanted)) if valid_slug(wanted) => wanted.clone(),
        (None, Some(_)) => return Err(ApiError::bad("invalid client_id ([a-z0-9-]+)")),
        (None, None) => slug.clone(),
    };
    let owner: Option<i64> =
        s.db.conn().query_row("SELECT app_id FROM oidc_clients WHERE client_id = ?", [&client_id], |r| r.get(0)).optional()?;
    if owner.is_some_and(|o| o != id) {
        return Err(ApiError::conflict("client_id used by another app"));
    }
    let mut secret = None;
    let secret_hash: Option<Vec<u8>> = match (&existing, b.public) {
        (_, true) => None,
        (Some((_, Some(h))), false) => Some(h.clone()),
        _ => {
            let sec = new_secret();
            let h = sha256(sec.as_bytes());
            secret = Some(sec);
            Some(h)
        }
    };
    s.db.conn().execute(
        "INSERT INTO oidc_clients (client_id, app_id, secret_hash, redirect_uris, redirect_regex, post_logout_uris, cors_origins, require_pkce, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(client_id) DO UPDATE SET secret_hash = excluded.secret_hash, redirect_uris = excluded.redirect_uris,
           redirect_regex = excluded.redirect_regex, post_logout_uris = excluded.post_logout_uris,
           cors_origins = excluded.cors_origins, require_pkce = excluded.require_pkce
         WHERE oidc_clients.app_id = excluded.app_id",
        params![
            client_id,
            id,
            secret_hash,
            json!(b.redirect_uris).to_string(),
            b.redirect_regex,
            json!(b.post_logout_redirect_uris).to_string(),
            json!(b.cors_origins).to_string(),
            b.require_pkce,
            now()
        ],
    )?;
    s.catalog.reload(&s.db).await?;
    admin_event(&s, &a, "oidc_client", None, json!({ "app": slug, "client_id": client_id })).await;
    let mut v = app_json(&s, &slug).unwrap_or_default();
    if let Some(sec) = secret {
        v["oidc"]["client_secret"] = json!(sec);
    }
    v["issuer"] = json!(s.cfg.issuer);
    Ok(Json(v))
}

async fn rotate_secret(State(s): State<AppState>, Extension(a): Extension<Actor>, Path(slug): Path<String>) -> ApiResult {
    let id = app_id(&s, &slug).await?;
    let sec = new_secret();
    let r = s.db.conn().execute(
        "UPDATE oidc_clients SET secret_hash = ? WHERE app_id = ? AND secret_hash IS NOT NULL",
        params![sha256(sec.as_bytes()), id],
    )?;
    if r == 0 {
        return Err(ApiError::bad("no confidential client for this app"));
    }
    s.catalog.reload(&s.db).await?;
    admin_event(&s, &a, "oidc_secret_rotate", None, json!({ "app": slug })).await;
    Ok(Json(json!({ "client_secret": sec })))
}

async fn delete_client(
    State(s): State<AppState>,
    Extension(a): Extension<Actor>,
    Path(slug): Path<String>,
) -> ApiResult<StatusCode> {
    let id = app_id(&s, &slug).await?;
    s.db.conn().execute("DELETE FROM oidc_clients WHERE app_id = ?", [id])?;
    s.catalog.reload(&s.db).await?;
    admin_event(&s, &a, "oidc_client_delete", None, json!({ "app": slug })).await;
    Ok(StatusCode::NO_CONTENT)
}

// --- Journal, clés ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct EventsQuery {
    action: Option<String>,
    user: Option<String>,
    limit: Option<i64>,
    before: Option<i64>,
}

async fn events(State(s): State<AppState>, Query(q): Query<EventsQuery>) -> ApiResult {
    let actions: Vec<String> =
        q.action.as_deref().unwrap_or_default().split(',').map(str::trim).filter(|a| !a.is_empty()).map(String::from).collect();
    let rows = audit::recent(&s.db, &actions, q.user.as_deref(), q.limit.unwrap_or(60), q.before).await?;
    Ok(Json(json!(rows)))
}

async fn rotate_keys(State(s): State<AppState>, Extension(a): Extension<Actor>) -> ApiResult {
    let kid = s.keys.rotate(&s.db).await?;
    admin_event(&s, &a, "key_rotate", None, json!({ "kid": kid })).await;
    Ok(Json(json!({ "kid": kid })))
}
