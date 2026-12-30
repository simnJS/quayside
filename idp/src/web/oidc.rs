//! Fournisseur OpenID Connect : discovery, JWKS, authorize (code + PKCE), token (code, refresh avec rotation
//! et détection de réutilisation), userinfo, revoke, end_session.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Json, Redirect, Response};
use axum_extra::extract::cookie::PrivateCookieJar;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jsonwebtoken::Validation;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::Url;

use super::login::login_url;
use super::{AppState, ClientIp, SESSION_COOKIE, cookie_removal, current_session, no_store, pages, too_many};
use crate::audit::{self, Event};
use crate::config::{ACCESS_TOKEN_TTL, AUTH_CODE_TTL, REFRESH_FAMILY_MAX, REFRESH_TOKEN_TTL};
use crate::crypto::{b64url, ct_eq, is_pkce_value, pkce_s256_matches, random_bytes, random_token, sha256, token_hash};
use crate::db::now;
use crate::keys::KeyStore;
use crate::model::{Access, Client, User, access, can_access, user_by_id, user_by_sub, user_groups};

pub const SUPPORTED_SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];

// --- Erreurs OAuth (JSON) --------------------------------------------------------------------

pub struct OAuthError {
    status: StatusCode,
    error: &'static str,
    description: &'static str,
    basic_challenge: bool,
}

impl OAuthError {
    fn new(status: StatusCode, error: &'static str, description: &'static str) -> Self {
        Self { status, error, description, basic_challenge: false }
    }
    fn bad(error: &'static str, description: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, error, description)
    }
    fn grant(description: &'static str) -> Self {
        Self::bad("invalid_grant", description)
    }
    fn client(basic: bool) -> Self {
        Self { basic_challenge: basic, ..Self::new(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed") }
    }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let mut r = (self.status, Json(json!({ "error": self.error, "error_description": self.description }))).into_response();
        if self.basic_challenge {
            r.headers_mut().insert(header::WWW_AUTHENTICATE, basic_realm(&crate::i18n::ctx().site));
        }
        no_store(r)
    }
}

/// Site name as a quoted string: ASCII only, without quotes or backslashes
fn basic_realm(site: &str) -> HeaderValue {
    let name: String = site.chars().filter(|c| (c.is_ascii_graphic() || *c == ' ') && !matches!(c, '"' | '\\')).collect();
    let name = if name.trim().is_empty() { "Hub" } else { name.trim() };
    HeaderValue::from_str(&format!("Basic realm=\"{name}\"")).unwrap_or(HeaderValue::from_static("Basic realm=\"Hub\""))
}

fn bearer_error(description: &'static str) -> Response {
    let mut r =
        (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_token", "error_description": description }))).into_response();
    r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer error=\"invalid_token\""));
    no_store(r)
}

// --- Discovery / JWKS ------------------------------------------------------------------------

pub async fn discovery(State(s): State<AppState>) -> Response {
    let u = |p: &str| s.cfg.url(p);
    let body = json!({
        "issuer": s.cfg.issuer,
        "authorization_endpoint": u("/authorize"),
        "token_endpoint": u("/token"),
        "userinfo_endpoint": u("/userinfo"),
        "jwks_uri": u("/jwks"),
        "end_session_endpoint": u("/logout"),
        "revocation_endpoint": u("/revoke"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "userinfo_signing_alg_values_supported": ["none"],
        "scopes_supported": SUPPORTED_SCOPES,
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "name", "preferred_username",
                             "nickname", "picture", "groups", "discord_id", "email", "email_verified", "mailbox"],
        "authorization_response_iss_parameter_supported": true,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "claims_parameter_supported": false,
        "prompt_values_supported": ["none", "login"],
    });
    ([(header::CACHE_CONTROL, "public, max-age=300")], Json(body)).into_response()
}

pub async fn jwks(State(s): State<AppState>) -> Response {
    ([(header::CACHE_CONTROL, "public, max-age=300")], Json(s.keys.jwks())).into_response()
}

// --- Claims ----------------------------------------------------------------------------------

fn has_scope(scope: &str, wanted: &str) -> bool {
    scope.split(' ').any(|s| s == wanted)
}

/// Claims d'identité selon les scopes : profile → nom, pseudo, avatar, groupes ; email → e-mail et boîte liée.
fn user_claims(user: &User, groups: &[String], scope: &str) -> Map<String, Value> {
    let mut c = Map::new();
    if has_scope(scope, "profile") {
        c.insert("name".into(), json!(user.name));
        c.insert("preferred_username".into(), json!(user.username));
        c.insert("nickname".into(), json!(user.discord_username.as_deref().unwrap_or(&user.username)));
        if let Some(a) = &user.avatar {
            c.insert("picture".into(), json!(a));
        }
        c.insert("groups".into(), json!(groups));
        if let Some(d) = user.discord() {
            c.insert("discord_id".into(), json!(d));
        }
    }
    if has_scope(scope, "email") {
        c.insert("email".into(), json!(user.email.as_deref().unwrap_or_default()));
        c.insert("email_verified".into(), json!(user.email.is_some() && user.email_verified));
        if let Some(m) = user.mailbox() {
            c.insert("mailbox".into(), json!(m));
        }
    }
    c
}

#[derive(Serialize, Deserialize)]
pub struct AccessClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
    pub client_id: String,
    pub scope: String,
    pub auth_time: i64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Valide un jeton d'accès émis ici (signature, émetteur, expiration, type) ; ne regarde pas l'audience.
pub fn verify_access_token(s: &AppState, token: &str) -> Option<AccessClaims> {
    if KeyStore::header_typ(token).as_deref() != Some(s.cfg.access_token_typ.as_str()) {
        return None;
    }
    let mut v = Validation::new(jsonwebtoken::Algorithm::RS256);
    v.set_issuer(&[&s.cfg.issuer]);
    v.validate_aud = false;
    v.leeway = 30;
    v.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
    s.keys.verify::<AccessClaims>(token, &v).ok().map(|d| d.claims)
}

// --- /authorize ------------------------------------------------------------------------------

#[derive(Deserialize, Serialize, Default, Clone)]
pub struct AuthorizeParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    response_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_challenge: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_challenge_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_age: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_uri: Option<String>,
}

pub async fn authorize_get(State(s): State<AppState>, ip: ClientIp, jar: PrivateCookieJar, RawQuery(q): RawQuery) -> Response {
    match serde_urlencoded::from_str::<AuthorizeParams>(q.as_deref().unwrap_or_default()) {
        Ok(p) => authorize(s, ip, jar, p).await,
        Err(_) => pages::error(crate::i18n::ctx().t().invalid_authorize),
    }
}

pub async fn authorize_post(State(s): State<AppState>, ip: ClientIp, jar: PrivateCookieJar, body: Bytes) -> Response {
    match serde_urlencoded::from_bytes::<AuthorizeParams>(&body) {
        Ok(p) => authorize(s, ip, jar, p).await,
        Err(_) => pages::error(crate::i18n::ctx().t().invalid_authorize),
    }
}

fn redirect_with(uri: &str, params: &[(&str, &str)]) -> Response {
    let Ok(mut url) = Url::parse(uri) else { return pages::error(crate::i18n::ctx().t().invalid_return) };
    {
        let mut q = url.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(k, v);
        }
    }
    no_store((StatusCode::FOUND, [(header::LOCATION, url.to_string())]).into_response())
}

async fn authorize(s: AppState, ip: ClientIp, jar: PrivateCookieJar, p: AuthorizeParams) -> Response {
    if !s.limits.login.check(ip.0) {
        return too_many();
    }
    let cat = s.catalog.get();
    // Client et redirect_uri vérifiés AVANT toute redirection (jamais de redirection vers une adresse non enregistrée)
    let t = crate::i18n::ctx().t();
    let Some(client) = p.client_id.as_deref().and_then(|id| cat.clients.get(id)).cloned() else {
        return pages::error(t.unknown_app);
    };
    let Some(redirect_uri) = p.redirect_uri.clone().filter(|r| client.redirect_allowed(r)) else {
        tracing::warn!(client = %client.client_id, "redirect_uri refused");
        return pages::error(t.return_not_allowed);
    };
    let state = p.state.clone().unwrap_or_default();
    let issuer = s.cfg.issuer.clone();
    let err = |code: &str, desc: &str| {
        let mut params = vec![("error", code), ("error_description", desc), ("iss", issuer.as_str())];
        if !state.is_empty() {
            params.push(("state", state.as_str()));
        }
        redirect_with(&redirect_uri, &params)
    };

    if p.request.is_some() || p.request_uri.is_some() {
        return err("request_not_supported", "request objects are not supported");
    }
    if p.response_type.as_deref() != Some("code") {
        return err("unsupported_response_type", "only response_type=code is supported");
    }
    if p.response_mode.as_deref().is_some_and(|m| m != "query") {
        return err("invalid_request", "only response_mode=query is supported");
    }
    if state.len() > 2048 || p.nonce.as_deref().is_some_and(|n| n.len() > 512) {
        return err("invalid_request", "state or nonce too long");
    }
    let requested: Vec<&str> = p.scope.as_deref().unwrap_or_default().split_ascii_whitespace().collect();
    if !requested.contains(&"openid") {
        return err("invalid_scope", "the openid scope is required");
    }
    let mut granted: Vec<&str> = vec![];
    for sc in requested {
        if SUPPORTED_SCOPES.contains(&sc) && !granted.contains(&sc) {
            granted.push(sc);
        }
    }
    let scope = granted.join(" ");

    // PKCE : S256 uniquement ; obligatoire pour les clients publics
    let challenge = match (p.code_challenge.as_deref(), p.code_challenge_method.as_deref()) {
        (Some(c), Some("S256")) if is_pkce_value(c) => Some(c.to_string()),
        (Some(_), _) => {
            return err("invalid_request", "PKCE: code_challenge_method=S256 and a valid code_challenge are required");
        }
        (None, Some(_)) => return err("invalid_request", "PKCE: missing code_challenge"),
        (None, None) if client.pkce_required() => return err("invalid_request", "PKCE S256 is required for this client"),
        (None, None) => None,
    };

    let prompts: Vec<&str> = p.prompt.as_deref().unwrap_or_default().split_ascii_whitespace().collect();
    if prompts.contains(&"none") && prompts.len() > 1 {
        return err("invalid_request", "prompt=none cannot be combined");
    }
    if prompts.iter().any(|v| !["none", "login", "consent", "select_account"].contains(v)) {
        return err("invalid_request", "unknown prompt value");
    }
    let max_age = match p.max_age.as_deref() {
        Some(v) => match v.parse::<i64>() {
            Ok(n) if n >= 0 => Some(n),
            _ => return err("invalid_request", "invalid max_age"),
        },
        None => None,
    };

    let session = current_session(&s, &jar).await;
    let too_old = |auth_time: i64| max_age.is_some_and(|m| now() - auth_time > m);
    let force_login = prompts.contains(&"login") || session.as_ref().is_some_and(|ss| too_old(ss.auth_time));
    let Some(session) = session.filter(|_| !force_login) else {
        if prompts.contains(&"none") {
            return err("login_required", "sign-in required");
        }
        // Retour vers /authorize après la connexion, sans prompt=login (sinon boucle)
        let mut again = p.clone();
        again.prompt = None;
        let next = format!("/authorize?{}", serde_urlencoded::to_string(&again).unwrap_or_default());
        return no_store(Redirect::to(&login_url(&next, force_login)).into_response());
    };

    let user = session.user;
    let groups = user_groups(&s.db, user.id).await.unwrap_or_default();
    let Some(app) = cat.apps.get(&client.app_slug) else { return pages::internal() };
    match access(&user, &groups, app) {
        Access::Granted => {}
        Access::Denied => {
            audit::log(&s.db, Event::new("access_denied").user(&user.discord_id).app(&app.slug).ip(ip.string().as_deref())).await;
            if prompts.contains(&"none") {
                return err("access_denied", "access denied");
            }
            return super::forward::denied(app, &user);
        }
        // Fermée temporairement (RFC 6749 §4.1.2.1 : temporarily_unavailable)
        Access::Closed => {
            if prompts.contains(&"none") {
                return err("temporarily_unavailable", "service temporarily closed");
            }
            return pages::closed(&app.name, app.closed_message.as_deref(), None);
        }
    }

    let code = random_token();
    let t = now();
    let r = s.db.conn().execute(
        "INSERT INTO auth_codes (code_hash, client_id, user_id, session_hash, redirect_uri, scope, nonce, code_challenge, auth_time, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            token_hash(&code),
            client.client_id,
            user.id,
            session.hash,
            redirect_uri,
            scope,
            p.nonce,
            challenge,
            session.auth_time,
            t + AUTH_CODE_TTL
        ],
    );
    if let Err(e) = r {
        tracing::error!("auth_codes: {e}");
        return pages::internal();
    }
    audit::log(
        &s.db,
        Event::new("authorize")
            .user(&user.discord_id)
            .app(&app.slug)
            .ip(ip.string().as_deref())
            .detail(json!({ "client_id": client.client_id })),
    )
    .await;
    let mut params = vec![("code", code.as_str()), ("iss", s.cfg.issuer.as_str())];
    if !state.is_empty() {
        params.push(("state", state.as_str()));
    }
    redirect_with(&redirect_uri, &params)
}

// --- /token ----------------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct TokenRequest {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    token: Option<String>,
    #[allow(dead_code)]
    token_type_hint: Option<String>,
}

fn form_decode(s: &str) -> Option<String> {
    percent_encoding::percent_decode_str(&s.replace('+', " ")).decode_utf8().ok().map(|c| c.into_owned())
}

/// Authentification du client : client_secret_basic, client_secret_post, ou aucune (client public).
fn authenticate_client(s: &AppState, headers: &HeaderMap, req: &TokenRequest) -> Result<Arc<Client>, OAuthError> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")));
    let (client_id, secret, used_basic) = match basic {
        Some(b64) => {
            let raw = STANDARD.decode(b64.trim()).ok().and_then(|b| String::from_utf8(b).ok()).ok_or(OAuthError::client(true))?;
            let (id, secret) = raw.split_once(':').ok_or(OAuthError::client(true))?;
            let (id, secret) =
                (form_decode(id).ok_or(OAuthError::client(true))?, form_decode(secret).ok_or(OAuthError::client(true))?);
            if req.client_secret.is_some() || req.client_id.as_deref().is_some_and(|c| c != id) {
                return Err(OAuthError::bad("invalid_request", "several client authentication methods"));
            }
            (id, Some(secret), true)
        }
        None => (req.client_id.clone().ok_or(OAuthError::client(false))?, req.client_secret.clone(), false),
    };
    let client = s.catalog.get().clients.get(&client_id).cloned().ok_or(OAuthError::client(used_basic))?;
    // Client confidentiel : secret obligatoire, comparé en temps constant (empreintes SHA-256).
    // Client public : aucune authentification, la preuve vient de PKCE.
    if let Some(expected) = &client.secret_hash
        && !secret.as_deref().is_some_and(|sec| ct_eq(&sha256(sec.as_bytes()), expected))
    {
        return Err(OAuthError::client(used_basic));
    }
    Ok(client)
}

pub async fn token(State(s): State<AppState>, ip: ClientIp, headers: HeaderMap, body: Bytes) -> Response {
    if !s.limits.token.check(ip.0) {
        return too_many();
    }
    let ip_s = ip.string();
    let Ok(req) = serde_urlencoded::from_bytes::<TokenRequest>(&body) else {
        return OAuthError::bad("invalid_request", "invalid request body (duplicate parameter?)").into_response();
    };
    let client = match authenticate_client(&s, &headers, &req) {
        Ok(c) => c,
        Err(e) => {
            audit::log(&s.db, Event::new("client_auth_failed").ip(ip_s.as_deref()).detail(json!({ "client_id": req.client_id })))
                .await;
            return e.into_response();
        }
    };
    let r = match req.grant_type.as_deref() {
        Some("authorization_code") => code_grant(&s, &client, &req, ip_s.as_deref()).await,
        Some("refresh_token") => refresh_grant(&s, &client, &req, ip_s.as_deref()).await,
        Some(_) => Err(OAuthError::bad("unsupported_grant_type", "unsupported grant_type")),
        None => Err(OAuthError::bad("invalid_request", "missing grant_type")),
    };
    match r {
        Ok(body) => no_store(Json(body).into_response()),
        Err(e) => e.into_response(),
    }
}

struct CodeRow {
    client_id: String,
    user_id: i64,
    session_hash: Option<Vec<u8>>,
    redirect_uri: String,
    scope: String,
    nonce: Option<String>,
    code_challenge: Option<String>,
    auth_time: i64,
    expires_at: i64,
}

async fn revoke_family(s: &AppState, family: &[u8]) {
    let _ = s
        .db
        .conn()
        .execute("UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL", params![now(), family]);
}

async fn code_grant(s: &AppState, client: &Client, req: &TokenRequest, ip: Option<&str>) -> Result<Value, OAuthError> {
    let code = req.code.as_deref().ok_or(OAuthError::bad("invalid_request", "missing code"))?;
    let redirect_uri = req.redirect_uri.as_deref().ok_or(OAuthError::bad("invalid_request", "missing redirect_uri"))?;
    let hash = token_hash(code);
    let t = now();
    // Usage unique, atomique : seul le premier échange marque le code comme utilisé
    let row: Option<CodeRow> =
        s.db.conn()
            .query_row(
                "UPDATE auth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL
             RETURNING client_id, user_id, session_hash, redirect_uri, scope, nonce, code_challenge, auth_time, expires_at",
                params![t, hash],
                |r| {
                    Ok(CodeRow {
                        client_id: r.get(0)?,
                        user_id: r.get(1)?,
                        session_hash: r.get(2)?,
                        redirect_uri: r.get(3)?,
                        scope: r.get(4)?,
                        nonce: r.get(5)?,
                        code_challenge: r.get(6)?,
                        auth_time: r.get(7)?,
                        expires_at: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(|_| OAuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error"))?;
    let Some(row) = row else {
        // Code rejoué : on révoque tout ce qui a été émis avec (RFC 6749 §4.1.2)
        let replayed: Option<String> =
            s.db.conn()
                .query_row("SELECT client_id FROM auth_codes WHERE code_hash = ?", [&hash], |r| r.get(0))
                .optional()
                .ok()
                .flatten();
        if replayed.is_some() {
            let families: Vec<Vec<u8>> = {
                let c = s.db.conn();
                c.prepare("SELECT DISTINCT family_id FROM refresh_tokens WHERE code_hash = ?")
                    .and_then(|mut st| st.query_map([&hash], |r| r.get(0))?.collect())
                    .unwrap_or_default()
            };
            for f in families {
                revoke_family(s, &f).await;
            }
            audit::log(&s.db, Event::new("code_replay").ip(ip).detail(json!({ "client_id": client.client_id }))).await;
        }
        return Err(OAuthError::grant("code invalid, expired or already used"));
    };
    if row.client_id != client.client_id {
        return Err(OAuthError::grant("code issued to another client"));
    }
    if row.expires_at < t {
        return Err(OAuthError::grant("code expired"));
    }
    // La session qui a émis le code doit être encore ouverte : sinon un code obtenu juste avant une déconnexion
    // (/logout, « déconnecter partout », compte désactivé) s'échangerait après, avec un refresh de 30 jours
    if let Some(sh) = row.session_hash.as_deref() {
        let alive =
            s.db.conn()
                .query_row("SELECT 1 FROM sessions WHERE id_hash = ? AND expires_at > ?", params![sh, t], |_| Ok(()))
                .optional()
                .map_err(|_| OAuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error"))?;
        if alive.is_none() {
            return Err(OAuthError::grant("session closed since the authorization"));
        }
    }
    if !ct_eq(row.redirect_uri.as_bytes(), redirect_uri.as_bytes()) {
        return Err(OAuthError::grant("redirect_uri differs from the authorization"));
    }
    match (row.code_challenge.as_deref(), req.code_verifier.as_deref()) {
        (Some(ch), Some(v)) if is_pkce_value(v) && pkce_s256_matches(v, ch) => {}
        (Some(_), _) => return Err(OAuthError::grant("invalid PKCE code_verifier")),
        // Verifier sans challenge : tentative de rétrogradation
        (None, Some(_)) => return Err(OAuthError::grant("unexpected code_verifier")),
        (None, None) if client.pkce_required() => return Err(OAuthError::grant("PKCE required")),
        (None, None) => {}
    }
    let (user, groups) = active_user_with_access(s, row.user_id, client).await?;
    issue(
        s,
        client,
        &user,
        &groups,
        &row.scope,
        row.nonce.as_deref(),
        row.auth_time,
        row.session_hash.as_deref(),
        Some(&hash),
        None,
        ip,
    )
    .await
}

async fn active_user_with_access(s: &AppState, user_id: i64, client: &Client) -> Result<(User, Vec<String>), OAuthError> {
    let user = user_by_id(&s.db, user_id).await.ok().flatten().ok_or(OAuthError::grant("unknown account"))?;
    let groups = user_groups(&s.db, user.id).await.unwrap_or_default();
    let cat = s.catalog.get();
    let app = cat.apps.get(&client.app_slug).ok_or(OAuthError::grant("application deleted"))?;
    match access(&user, &groups, app) {
        Access::Granted => Ok((user, groups)),
        Access::Denied => Err(OAuthError::grant("access withdrawn")),
        // Fermeture temporaire : pas invalid_grant, pour que le client garde son jeton jusqu'à la réouverture
        Access::Closed => {
            Err(OAuthError::new(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "service temporarily closed"))
        }
    }
}

struct RefreshRow {
    family_id: Vec<u8>,
    client_id: String,
    user_id: i64,
    session_hash: Option<Vec<u8>>,
    scope: String,
    auth_time: i64,
    expires_at: i64,
    used_at: Option<i64>,
    revoked_at: Option<i64>,
}

/// Jeton déjà tourné présenté à nouveau : vol probable → toute la famille est révoquée et l'événement journalisé.
async fn refresh_reused(s: &AppState, row: &RefreshRow, client: &Client, ip: Option<&str>) -> OAuthError {
    revoke_family(s, &row.family_id).await;
    let did = user_by_id(&s.db, row.user_id).await.ok().flatten().map(|u| u.discord_id);
    let mut e = Event::new("refresh_reuse").ip(ip).detail(json!({ "client_id": client.client_id }));
    if let Some(d) = did.as_deref() {
        e = e.user(d);
    }
    audit::log(&s.db, e).await;
    OAuthError::grant("invalid refresh token")
}

async fn refresh_grant(s: &AppState, client: &Client, req: &TokenRequest, ip: Option<&str>) -> Result<Value, OAuthError> {
    let rt = req.refresh_token.as_deref().ok_or(OAuthError::bad("invalid_request", "missing refresh_token"))?;
    let hash = token_hash(rt);
    let t = now();
    let server_error = || OAuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error");
    let row: Option<RefreshRow> =
        s.db.conn()
            .query_row(
                "SELECT family_id, client_id, user_id, session_hash, scope, auth_time, expires_at, used_at, revoked_at
             FROM refresh_tokens WHERE hash = ?",
                [&hash],
                |r| {
                    Ok(RefreshRow {
                        family_id: r.get(0)?,
                        client_id: r.get(1)?,
                        user_id: r.get(2)?,
                        session_hash: r.get(3)?,
                        scope: r.get(4)?,
                        auth_time: r.get(5)?,
                        expires_at: r.get(6)?,
                        used_at: r.get(7)?,
                        revoked_at: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(|_| server_error())?;
    let Some(row) = row else { return Err(OAuthError::grant("invalid refresh token")) };
    if row.used_at.is_some() {
        return Err(refresh_reused(s, &row, client, ip).await);
    }
    if row.revoked_at.is_some() {
        return Err(OAuthError::grant("refresh token revoked"));
    }
    if row.client_id != client.client_id {
        revoke_family(s, &row.family_id).await;
        return Err(OAuthError::grant("token issued to another client"));
    }
    if row.expires_at < t {
        return Err(OAuthError::grant("refresh token expired"));
    }
    // Scope : identique ou réduit, jamais élargi
    let scope = match req.scope.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        Some(asked) => {
            if !asked.split_ascii_whitespace().all(|sc| has_scope(&row.scope, sc)) {
                return Err(OAuthError::bad("invalid_scope", "scope wider than the original"));
            }
            asked.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
        }
        None => row.scope.clone(),
    };
    let (user, groups) = match active_user_with_access(s, row.user_id, client).await {
        Ok(v) => v,
        Err(e) => {
            if e.error == "invalid_grant" {
                revoke_family(s, &row.family_id).await;
            }
            return Err(e);
        }
    };
    // Consommation atomique, seulement une fois tout vérifié : deux requêtes simultanées → une seule gagne
    let consumed =
        s.db.conn()
            .execute(
                "UPDATE refresh_tokens SET used_at = ? WHERE hash = ? AND used_at IS NULL AND revoked_at IS NULL",
                params![t, hash],
            )
            .map_err(|_| server_error())?;
    if consumed == 0 {
        return Err(refresh_reused(s, &row, client, ip).await);
    }
    let family = (row.family_id.clone(), row.scope.clone());
    issue(s, client, &user, &groups, &scope, None, row.auth_time, row.session_hash.as_deref(), None, Some(family), ip).await
}

/// Émet jeton d'accès + ID token (RS256), et un jeton de rafraîchissement si `offline_access`.
#[allow(clippy::too_many_arguments)]
async fn issue(
    s: &AppState,
    client: &Client,
    user: &User,
    groups: &[String],
    scope: &str,
    nonce: Option<&str>,
    auth_time: i64,
    session_hash: Option<&[u8]>,
    code_hash: Option<&[u8]>,
    family: Option<(Vec<u8>, String)>,
    ip: Option<&str>,
) -> Result<Value, OAuthError> {
    let server_error = || OAuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error");
    let t = now();
    let claims = user_claims(user, groups, scope);
    let access = AccessClaims {
        iss: s.cfg.issuer.clone(),
        sub: user.discord_id.clone(),
        aud: client.client_id.clone(),
        exp: t + ACCESS_TOKEN_TTL,
        iat: t,
        jti: random_token(),
        client_id: client.client_id.clone(),
        scope: scope.to_string(),
        auth_time,
        extra: claims.clone(),
    };
    let access_token = s.keys.sign(&s.cfg.access_token_typ, &access).map_err(|_| server_error())?;
    // at_hash : moitié gauche du SHA-256 du jeton d'accès (OIDC Core §3.1.3.6)
    let digest = sha256(access_token.as_bytes());
    let mut id = Map::new();
    id.insert("iss".into(), json!(s.cfg.issuer));
    id.insert("sub".into(), json!(user.discord_id));
    id.insert("aud".into(), json!(client.client_id));
    id.insert("azp".into(), json!(client.client_id));
    id.insert("exp".into(), json!(t + ACCESS_TOKEN_TTL));
    id.insert("iat".into(), json!(t));
    id.insert("auth_time".into(), json!(auth_time));
    id.insert("at_hash".into(), json!(b64url(&digest[..16])));
    if let Some(n) = nonce {
        id.insert("nonce".into(), json!(n));
    }
    id.extend(claims);
    let id_token = s.keys.sign("JWT", &Value::Object(id)).map_err(|_| server_error())?;

    let mut body = json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_TTL,
        "id_token": id_token,
        "scope": scope,
    });

    let (family_id, family_scope) = match family {
        Some(f) => (Some(f.0), f.1),
        None => (None, scope.to_string()),
    };
    if has_scope(&family_scope, "offline_access") {
        let rt = random_token();
        let family_id = family_id.unwrap_or_else(|| random_bytes::<16>().to_vec());
        let expires = (t + REFRESH_TOKEN_TTL).min(auth_time + REFRESH_FAMILY_MAX);
        if expires <= t {
            return Err(OAuthError::grant("session too old, sign in again"));
        }
        s.db
            .conn()
            .execute(
                "INSERT INTO refresh_tokens (hash, family_id, client_id, user_id, session_hash, code_hash, scope, auth_time, created_at, expires_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![token_hash(&rt), family_id, client.client_id, user.id, session_hash, code_hash, family_scope, auth_time, t, expires],
            )
            .map_err(|_| server_error())?;
        body["refresh_token"] = json!(rt);
    }
    let _ = ip;
    Ok(body)
}

// --- /userinfo -------------------------------------------------------------------------------

pub async fn userinfo(State(s): State<AppState>, ip: ClientIp, headers: HeaderMap) -> Response {
    if !s.limits.token.check(ip.0) {
        return too_many();
    }
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
    else {
        return bearer_error("missing token");
    };
    let Some(claims) = verify_access_token(&s, token.trim()) else { return bearer_error("invalid or expired token") };
    let cat = s.catalog.get();
    let Some(client) = cat.clients.get(&claims.client_id).filter(|c| c.client_id == claims.aud) else {
        return bearer_error("unknown client");
    };
    let Ok(Some(user)) = user_by_sub(&s.db, &claims.sub).await else { return bearer_error("unknown account") };
    let groups = user_groups(&s.db, user.id).await.unwrap_or_default();
    let Some(app) = cat.apps.get(&client.app_slug) else { return bearer_error("application deleted") };
    if !can_access(&user, &groups, app) {
        return bearer_error("access withdrawn");
    }
    let mut body = user_claims(&user, &groups, &claims.scope);
    body.insert("sub".into(), json!(user.discord_id));
    no_store(Json(Value::Object(body)).into_response())
}

// --- /revoke (RFC 7009) ----------------------------------------------------------------------

pub async fn revoke(State(s): State<AppState>, ip: ClientIp, headers: HeaderMap, body: Bytes) -> Response {
    if !s.limits.token.check(ip.0) {
        return too_many();
    }
    let Ok(req) = serde_urlencoded::from_bytes::<TokenRequest>(&body) else {
        return OAuthError::bad("invalid_request", "invalid request body").into_response();
    };
    let client = match authenticate_client(&s, &headers, &req) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Some(tok) = req.token.as_deref() {
        let row: Option<(Vec<u8>, String)> =
            s.db.conn()
                .query_row("SELECT family_id, client_id FROM refresh_tokens WHERE hash = ?", [token_hash(tok)], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()
                .ok()
                .flatten();
        if let Some((family, cid)) = row.filter(|r| r.1 == client.client_id) {
            let _ = cid;
            revoke_family(&s, &family).await;
        }
    }
    // Jetons d'accès (JWT, 1 h) : non révocables, réponse 200 quand même (RFC 7009 §2.2)
    no_store(StatusCode::OK.into_response())
}

// --- /logout (end_session) -------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct LogoutParams {
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
    client_id: Option<String>,
}

/// Ferme la session principale : sessions forward-auth (cascade) et jetons de rafraîchissement liés.
pub async fn end_session_db(s: &AppState, session_hash: &[u8]) {
    let c = s.db.conn();
    let _ = c.execute(
        "UPDATE refresh_tokens SET revoked_at = ? WHERE session_hash = ? AND revoked_at IS NULL",
        params![now(), session_hash],
    );
    let _ = c.execute("DELETE FROM sessions WHERE id_hash = ?", [session_hash]);
}

pub async fn end_session(
    State(s): State<AppState>,
    ip: ClientIp,
    jar: PrivateCookieJar,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> Response {
    let p: LogoutParams = if body.is_empty() {
        serde_urlencoded::from_str(q.as_deref().unwrap_or_default()).unwrap_or_default()
    } else {
        serde_urlencoded::from_bytes(&body).unwrap_or_default()
    };
    let cat = s.catalog.get();
    // Client désigné par l'ID token (signature et émetteur vérifiés, expiration tolérée) ou par client_id
    let hinted = p.id_token_hint.as_deref().and_then(|t| {
        let mut v = Validation::new(jsonwebtoken::Algorithm::RS256);
        v.set_issuer(&[&s.cfg.issuer]);
        v.validate_exp = false;
        v.validate_aud = false;
        v.required_spec_claims.clear();
        s.keys
            .verify::<Map<String, Value>>(t, &v)
            .ok()
            .and_then(|d| d.claims.get("aud").and_then(|a| a.as_str()).map(str::to_string))
    });
    let client_id = match (hinted, p.client_id) {
        (Some(h), Some(c)) if h != c => None,
        (Some(h), _) => Some(h),
        (None, c) => c,
    };
    let client = client_id.and_then(|id| cat.clients.get(&id).cloned());

    let jar = match current_session(&s, &jar).await {
        Some(sess) => {
            end_session_db(&s, &sess.hash).await;
            audit::log(&s.db, Event::new("logout").user(&sess.user.discord_id).ip(ip.string().as_deref())).await;
            jar.remove(cookie_removal(SESSION_COOKIE))
        }
        None => jar.remove(cookie_removal(SESSION_COOKIE)),
    };
    if let (Some(uri), Some(client)) = (p.post_logout_redirect_uri.as_deref(), client.as_ref())
        && client.post_logout_allowed(uri)
    {
        let mut params = vec![];
        if let Some(st) = p.state.as_deref() {
            params.push(("state", st));
        }
        return (jar, redirect_with(uri, &params)).into_response();
    }
    (jar, {
        let t = crate::i18n::ctx().t();
        pages::message(StatusCode::OK, t.signed_out_title, t.signed_out_text, Some((&s.cfg.home_url, t.back_hub)))
    })
        .into_response()
}
