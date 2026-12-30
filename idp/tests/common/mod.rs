//! Banc d'essai : faux Discord (HTTP local, vérifie PKCE et redirect_uri), navigateur avec cookies par hôte,
//! routeurs public et interne appelés sans réseau (tower oneshot).

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Json};
use axum::routing::{get, post};
use base64::Engine;
use http_body_util::BodyExt;
use idp::config::{Config, DiscordConfig};
use idp::web::AppState;
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

pub const ISSUER: &str = "https://id.test";
pub const HOME: &str = "https://hub.example.com";
pub const ADMIN_ID: &str = "100000000000000001";
pub const USER_ID: &str = "100000000000000002";
pub const OTHER_ID: &str = "111111111111111111";
pub const STRANGER_ID: &str = "999999999999999999";

#[derive(Clone, Default)]
pub struct FakeDiscord {
    /// code Discord → (profil, code_challenge reçu)
    codes: Arc<Mutex<HashMap<String, (Value, String)>>>,
    tokens: Arc<Mutex<HashMap<String, Value>>>,
}

async fn fake_token(
    State(f): State<FakeDiscord>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> axum::response::Response {
    let basic = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let expected = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("discord-client:discord-secret"));
    if basic != expected {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"}))).into_response();
    }
    if form.get("redirect_uri").map(String::as_str) != Some("https://id.test/callback/discord") {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"}))).into_response();
    }
    let code = form.get("code").cloned().unwrap_or_default();
    let Some((profile, challenge)) = f.codes.lock().unwrap().remove(&code) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"}))).into_response();
    };
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    if !idp::crypto::pkce_s256_matches(&verifier, &challenge) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant", "error_description": "pkce"}))).into_response();
    }
    let tok = format!("dtok-{code}");
    f.tokens.lock().unwrap().insert(tok.clone(), profile);
    Json(json!({"access_token": tok, "token_type": "Bearer", "expires_in": 600, "scope": "identify email"})).into_response()
}

async fn fake_me(State(f): State<FakeDiscord>, headers: HeaderMap) -> axum::response::Response {
    let tok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
    match f.tokens.lock().unwrap().get(tok) {
        Some(p) => Json(p.clone()).into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Resp {
    pub fn location(&self) -> String {
        self.headers.get(header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string()
    }
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers.get(name).and_then(|v| v.to_str().ok()).map(String::from)
    }
    pub fn set_cookies(&self) -> Vec<String> {
        self.headers.get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).map(String::from).collect()
    }
}

/// CSRF token of the form on a page
pub fn csrf_of(r: &Resp) -> String {
    let rest = r.body.split(r#"name="csrf" value=""#).nth(1).unwrap_or_else(|| panic!("no form: {}", r.body));
    rest.split('"').next().unwrap().to_string()
}

/// Where a page goes on by itself (`pages::continue_to`)
pub fn refresh_of(r: &Resp) -> String {
    let rest = r.body.split(r#"http-equiv="refresh" content="0;url="#).nth(1);
    rest.map(|x| x.split('"').next().unwrap().replace("&amp;", "&")).unwrap_or_default()
}

pub fn query_param(url: &str, name: &str) -> Option<String> {
    Url::parse(url).ok()?.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
}

pub struct Harness {
    pub state: AppState,
    pub public: Router,
    pub internal: Router,
    pub discord: FakeDiscord,
    pub api_token: String,
}

impl Harness {
    /// Password and Discord sign-in, and an admin already there (`setup` tests start from `with`)
    pub async fn new() -> Self {
        Self::with(|_| {}).await
    }

    /// `new`, with the configuration adjusted before startup
    pub async fn with(adjust: impl FnOnce(&mut Config)) -> Self {
        let discord = FakeDiscord::default();
        let fake = Router::new()
            .route("/api/oauth2/token", post(fake_token))
            .route("/api/users/@me", get(fake_me))
            .with_state(discord.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, fake).await.unwrap() });

        let mut cfg = Config::build(
            ISSUER,
            vec![42u8; 48],
            ":memory:".into(),
            Some(DiscordConfig {
                client_id: "discord-client".into(),
                client_secret: "discord-secret".into(),
                auth_url: format!("http://{addr}/oauth2/authorize"),
                token_url: format!("http://{addr}/api/oauth2/token"),
                api_url: format!("http://{addr}/api"),
            }),
        )
        .unwrap();
        cfg.alias_hosts = vec!["auth.test".into()];
        cfg.home_url = HOME.into();
        adjust(&mut cfg);
        let state = idp::build_state(cfg).await.unwrap();
        let api_token = format!("idp_{}", idp::crypto::random_token());
        state
            .db
            .conn()
            .execute(
                "INSERT INTO api_tokens (name, hash, created_at) VALUES ('test', ?, 0)",
                [idp::crypto::token_hash(&api_token)],
            )
            .unwrap();
        Self {
            public: idp::web::public_router(state.clone()),
            internal: idp::web::internal_router(state.clone()),
            state,
            discord,
            api_token,
        }
    }

    /// Local account with a permanent password; returns its stable id. Low-cost path: straight to the database.
    pub async fn local_user(&self, username: &str, password: &str) -> String {
        let hash = self.state.passwords.hash(password).await.unwrap();
        let p = idp::accounts::Password { hash: &hash, temporary: false };
        idp::accounts::create_local(&self.state.db, username, None, p).await.unwrap().unwrap().discord_id
    }

    /// Form of `path` filled in and sent: the page is read first, for its CSRF token.
    pub async fn submit(&self, b: &mut Browser, page: &str, action: &str, fields: &[(&str, &str)]) -> Resp {
        let r = b.get(&self.public, &format!("{ISSUER}{page}")).await;
        assert_eq!(r.status, StatusCode::OK, "{page}: {} {}", r.location(), r.body);
        let token = csrf_of(&r);
        let mut all = vec![("csrf", token.as_str())];
        all.extend_from_slice(fields);
        b.send(&self.public, Method::POST, &format!("{ISSUER}{action}"), Some(form(&all)), &[]).await
    }

    pub async fn password_login(&self, b: &mut Browser, username: &str, password: &str) -> Resp {
        self.submit(b, "/login?force=1", "/login/password", &[("username", username), ("password", password)]).await
    }

    /// Données de test : apps forward-auth sur deux domaines, client confidentiel (hub, ouvert à tous),
    /// client public à regex (stalwart-webui), comptes avec et sans accès.
    pub async fn seed(&self) {
        for (path, body) in [
            ("/apps", json!({"slug": "hub", "name": "Hub", "launch_url": "https://hub.test", "open_to_all": true})),
            ("/apps", json!({"slug": "mail", "name": "Mail"})),
            ("/apps", json!({"slug": "traefik", "name": "Traefik", "forward": [{"host": "traefik.example.com"}]})),
            ("/apps", json!({"slug": "roblox-dashboard", "name": "Roblox", "forward": [{"host": "roblox.example.org"}]})),
            (
                "/apps",
                json!({"slug": "mail-admin", "name": "Admin mail", "forward": [{"host": "mail.example.com", "path_prefix": "/admin"}]}),
            ),
        ] {
            let r = self.api(Method::POST, path, Some(body)).await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
        }
        for id in [ADMIN_ID, USER_ID, OTHER_ID] {
            assert!(self.api(Method::PUT, &format!("/users/{id}"), Some(json!({"name": "Test"}))).await.status.is_success());
        }
        assert!(self.api(Method::PUT, &format!("/users/{ADMIN_ID}/groups/admins"), None).await.status.is_success());
        assert!(self.api(Method::PUT, &format!("/users/{USER_ID}/groups/app:traefik"), None).await.status.is_success());
        let r = self.api(Method::PUT, &format!("/users/{USER_ID}/mailbox"), Some(json!({"mailbox": "bob@example.org"}))).await;
        assert!(r.status.is_success(), "{}", r.body);
    }

    pub async fn hub_client(&self) -> (String, String) {
        let r = self
            .api(
                Method::PUT,
                "/apps/hub/oidc",
                Some(json!({"client_id": "hub", "redirect_uris": ["https://hub.test/auth/callback"],
                "post_logout_redirect_uris": ["https://hub.test/"]})),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        ("hub".into(), r.json()["oidc"]["client_secret"].as_str().unwrap().to_string())
    }

    pub async fn mail_client(&self) {
        let r = self
            .api(
                Method::PUT,
                "/apps/mail/oidc",
                Some(json!({"client_id": "stalwart-webui", "public": true, "redirect_uris": [],
                "redirect_regex": r"^https://(mail\.example\.com|mail\.example\.org|webmail\.example\.com)/.*$",
                "cors_origins": ["https://webmail.example.com"]})),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    }

    pub async fn api(&self, method: Method, path: &str, body: Option<Value>) -> Resp {
        self.api_as(Some(&self.api_token.clone()), method, path, body).await
    }

    pub async fn api_as(&self, token: Option<&str>, method: Method, path: &str, body: Option<Value>) -> Resp {
        let mut b = Request::builder().method(method).uri(format!("/api/v1{path}"));
        if let Some(t) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let req = match body {
            Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        call(&self.internal, req).await
    }

    /// Vérification forward-auth telle que Traefik la fait ; les Set-Cookie d'une réponse non-2xx sont renvoyés
    /// au navigateur (comportement de Traefik), d'où `&mut Browser`.
    pub async fn fa_check(&self, browser: &mut Browser, host: &str, uri: &str, method: &str) -> Resp {
        self.fa_call(browser, "/fa/check", host, uri, method).await
    }

    /// Vérification en mode site (`/fa/check?site=1`), telle que le reverse proxy du hub la fait pour un site public
    /// de `/fa/sites` (mêmes en-têtes, mêmes Set-Cookie renvoyés au navigateur sur une réponse non-2xx).
    pub async fn fa_site(&self, browser: &mut Browser, host: &str, uri: &str, method: &str) -> Resp {
        self.fa_call(browser, "/fa/check?site=1", host, uri, method).await
    }

    /// Hôtes des sites fermés (`GET :8081/fa/sites`)
    pub async fn fa_sites(&self) -> Vec<String> {
        let r = call(&self.internal, Request::builder().uri("/fa/sites").body(Body::empty()).unwrap()).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        serde_json::from_value(r.json()["closed"].clone()).unwrap()
    }

    async fn fa_call(&self, browser: &mut Browser, check: &str, host: &str, uri: &str, method: &str) -> Resp {
        let mut b = Request::builder()
            .method(Method::GET)
            .uri(check)
            .header("x-forwarded-host", host)
            .header("x-forwarded-uri", uri)
            .header("x-forwarded-method", method)
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", "203.0.113.7");
        if let Some(c) = browser.cookie_header(host) {
            b = b.header(header::COOKIE, c);
        }
        let r = call(&self.internal, b.body(Body::empty()).unwrap()).await;
        if !r.status.is_success() {
            browser.apply_set_cookies(host, &r);
        }
        r
    }

    /// Simule l'utilisateur sur Discord : récupère state + challenge PKCE de l'URL d'autorisation, émet un code.
    pub fn discord_approve(&self, authorize_url: &str, discord_id: &str, username: &str) -> String {
        let profile = json!({"id": discord_id, "username": username, "global_name": format!("{username} G"),
                             "avatar": "abc123", "email": format!("{username}@example.com"), "verified": true});
        self.discord_approve_profile(authorize_url, profile)
    }

    /// Comme `discord_approve`, avec le profil Discord (`/users/@me`) fourni tel quel.
    pub fn discord_approve_profile(&self, authorize_url: &str, profile: Value) -> String {
        assert!(authorize_url.contains("/oauth2/authorize"), "{authorize_url}");
        assert_eq!(query_param(authorize_url, "code_challenge_method").as_deref(), Some("S256"));
        assert_eq!(query_param(authorize_url, "redirect_uri").as_deref(), Some("https://id.test/callback/discord"));
        let state = query_param(authorize_url, "state").unwrap();
        let challenge = query_param(authorize_url, "code_challenge").unwrap();
        let code = format!("dcode-{}", idp::crypto::random_token());
        self.discord.codes.lock().unwrap().insert(code.clone(), (profile, challenge));
        format!("{ISSUER}/callback/discord?code={code}&state={state}")
    }

    /// Connexion complète d'un navigateur sur l'émetteur (bouton Discord → Discord → retour).
    pub async fn login(&self, browser: &mut Browser, discord_id: &str) -> Resp {
        let r = browser.get(&self.public, &format!("{ISSUER}/login/discord")).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        let cb = self.discord_approve(&r.location(), discord_id, "tester");
        browser.get(&self.public, &cb).await
    }

    /// Connexion avec un profil Discord donné.
    pub async fn login_profile(&self, browser: &mut Browser, profile: Value) -> Resp {
        let r = browser.get(&self.public, &format!("{ISSUER}/login/discord?force=1")).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        let cb = self.discord_approve_profile(&r.location(), profile);
        browser.get(&self.public, &cb).await
    }

    pub async fn events(&self, action: &str) -> Vec<Value> {
        self.api(Method::GET, &format!("/events?action={action}"), None).await.json().as_array().cloned().unwrap_or_default()
    }
}

pub async fn call(app: &Router, req: Request<Body>) -> Resp {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    Resp { status, headers, body: String::from_utf8_lossy(&bytes).into_owned() }
}

/// `/fa/check` avec exactement ces en-têtes, valeurs en octets
pub async fn fa_bytes(h: &Harness, check: &str, headers: &[(&str, &[u8])]) -> Resp {
    let mut b = Request::builder().uri(check);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    call(&h.internal, b.body(Body::empty()).unwrap()).await
}

/// Navigateur minimal : un pot de cookies par hôte, vérifie les attributs des cookies `__Host-`.
#[derive(Default)]
pub struct Browser {
    jars: HashMap<String, HashMap<String, String>>,
    /// Address seen by Cloudflare; a fixed one by default
    pub ip: Option<String>,
}

impl Browser {
    /// Browser at another address (rate limits are per address)
    pub fn at(ip: &str) -> Self {
        Self { ip: Some(ip.into()), ..Self::default() }
    }

    /// Same cookies, in a second browser: what a thief of cookies, or a replayed request, would have
    pub fn copy(&self) -> Self {
        Self { jars: self.jars.clone(), ip: self.ip.clone() }
    }

    pub fn cookie_header(&self, host: &str) -> Option<String> {
        let jar = self.jars.get(host)?;
        (!jar.is_empty()).then(|| jar.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; "))
    }

    pub fn cookie(&self, host: &str, name: &str) -> Option<String> {
        self.jars.get(host)?.get(name).cloned()
    }

    pub fn set_cookie(&mut self, host: &str, name: &str, value: &str) {
        self.jars.entry(host.into()).or_default().insert(name.into(), value.into());
    }

    pub fn clear(&mut self, host: &str) {
        self.jars.remove(host);
    }

    pub async fn get(&mut self, app: &Router, url: &str) -> Resp {
        self.send(app, Method::GET, url, None, &[]).await
    }

    pub async fn send(
        &mut self,
        app: &Router,
        method: Method,
        url: &str,
        form: Option<String>,
        headers: &[(&str, &str)],
    ) -> Resp {
        let u = Url::parse(url).unwrap();
        let host = u.host_str().unwrap().to_string();
        let pq = match u.query() {
            Some(q) => format!("{}?{q}", u.path()),
            None => u.path().to_string(),
        };
        // Comme en prod : Cloudflare (pair 162.158.x vu par Traefik, posé en dernier X-Forwarded-For) annonce l'IP du client
        let mut b = Request::builder()
            .method(method)
            .uri(pq)
            .header(header::HOST, &host)
            .header("x-forwarded-for", "162.158.1.2")
            .header("cf-connecting-ip", self.ip.as_deref().unwrap_or("198.51.100.9"));
        if let Some(c) = self.cookie_header(&host) {
            b = b.header(header::COOKIE, c);
        }
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let req = match form {
            Some(f) => b.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(f)).unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let r = call(app, req).await;
        self.apply_set_cookies(&host, &r);
        r
    }

    pub fn apply_set_cookies(&mut self, host: &str, r: &Resp) {
        for sc in r.set_cookies() {
            let mut parts = sc.split(';').map(str::trim);
            let (name, value) = parts.next().unwrap().split_once('=').unwrap();
            let attrs: Vec<String> = parts.map(|p| p.to_ascii_lowercase()).collect();
            if name.starts_with("__Host-") {
                assert!(attrs.iter().any(|a| a == "secure"), "{sc} : Secure manquant");
                assert!(attrs.iter().any(|a| a == "httponly"), "{sc} : HttpOnly manquant");
                assert!(attrs.iter().any(|a| a == "path=/"), "{sc} : Path=/ manquant");
                assert!(!attrs.iter().any(|a| a.starts_with("domain")), "{sc} : Domain interdit");
                assert!(attrs.iter().any(|a| a == "samesite=lax"), "{sc} : SameSite manquant");
            }
            let removed = value.is_empty() || attrs.iter().any(|a| a == "max-age=0");
            let jar = self.jars.entry(host.to_string()).or_default();
            if removed {
                jar.remove(name);
            } else {
                jar.insert(name.to_string(), value.to_string());
            }
        }
    }
}

pub fn pkce_pair() -> (String, String) {
    let verifier = format!("{}{}", idp::crypto::random_token(), "x");
    let challenge = idp::crypto::b64url(&idp::crypto::sha256(verifier.as_bytes()));
    (verifier, challenge)
}

pub fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish()
}

pub fn basic(id: &str, secret: &str) -> String {
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}")))
}
