//! Serveur d'identité (stack `auth`) : API d'admin http://auth:8081/api/v1 (réseau Docker, jamais routée par
//! Traefik), jeton `Authorization: Bearer idp_…`. Clé des comptes : identifiant stable (`discord_id`, nom historique : ID Discord, ou
//! `local-…` pour un compte local). Erreurs {"error": "...", "code": "..."}.
//! Modèle exposé à la SPA : mêmes champs (camelCase) que les types TypeScript de la version Next.

use crate::cache::Swr;
use crate::config::Config;
use crate::i18n::Text;
use crate::tl;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const ADMINS: &str = "admins";

/// Apps du hub chez le serveur d'identité (`hub`, et `hub-rs` tant que l'instance de test existe)
const HUB_SLUGS: [&str; 2] = ["hub", "hub-rs"];

/// Longueur max du message affiché sur la page « temporairement fermé » (comme côté serveur d'identité)
pub const CLOSED_MESSAGE_MAX: usize = 500;

/// Rights of `account` are never older than this
pub const RIGHTS_MAX_AGE: Duration = Duration::from_secs(15);
/// Longest wait for the identity server in `account`
const RIGHTS_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, thiserror::Error)]
#[error("{}", .0.shown)]
pub struct IdpError(pub Text);

/// How an account can sign in
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct SignIn {
    pub password: bool,
    /// Temporary password, not changed yet
    pub password_change_required: bool,
    pub discord: bool,
    /// Its real Discord ID: its own, or the one linked to a local account
    pub discord_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct User {
    /// Stable id of the account: a Discord ID, or `local-…`
    pub discord_id: String,
    pub username: String,
    pub name: String,
    pub email: String,
    pub email_verified: bool,
    pub avatar: Option<String>,
    pub is_active: bool,
    pub admin: bool,
    pub groups: Vec<String>,
    pub mailbox: Option<String>,
    pub discord_username: Option<String>,
    pub last_login: Option<String>,
    /// `None`: identity server older than local accounts (Discord only)
    pub sign_in: Option<SignIn>,
    /// Sessions opened before this time (Unix seconds) are over
    #[serde(skip)]
    pub sessions_ended_at: Option<i64>,
}

impl User {
    /// Real Discord ID, its own or a linked one
    pub fn discord(&self) -> Option<&str> {
        match &self.sign_in {
            Some(s) => s.discord_id.as_deref(),
            None => Some(self.discord_id.as_str()).filter(|id| crate::util::is_discord_id(id)),
        }
    }

    /// `id` designates this account: its stable id, or its linked Discord ID
    pub fn is(&self, id: &str) -> bool {
        self.discord_id == id || self.discord() == Some(id)
    }

    /// Name typed or known by people: username of a local account, Discord username otherwise
    pub fn handle(&self) -> Option<&str> {
        if crate::util::is_local_id(&self.discord_id) { Some(&self.username) } else { self.discord_username.as_deref() }
    }

    pub fn is_admin(&self) -> bool {
        self.admin || self.groups.iter().any(|g| g == ADMINS)
    }

    /// CDN perso (hub → Fichiers) : groupe app:cdn ou admins
    pub fn can_use_cdn(&self) -> bool {
        self.is_admin() || self.groups.iter().any(|g| g == "app:cdn")
    }

    pub fn has_app(&self, slug: &str) -> bool {
        self.groups.iter().any(|g| *g == app_group(slug))
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AppKind {
    Oidc,
    Forward,
    Other,
}

/// Mode d'accès d'une app : `private` = seuls les comptes autorisés passent ; `closed` = page « temporairement
/// fermé » pour tout le monde sauf les admins
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AppMode {
    #[default]
    Private,
    Closed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct App {
    pub slug: String,
    pub name: String,
    pub launch_url: String,
    pub description: String,
    pub kind: AppKind,
    pub mode: AppMode,
    pub closed_message: Option<String>,
}

impl App {
    pub fn host(&self) -> Option<String> {
        url::Url::parse(&self.launch_url).ok().and_then(|u| {
            let host = u.host_str()?.to_string();
            Some(match u.port() {
                Some(p) => format!("{host}:{p}"),
                None => host,
            })
        })
    }
}

#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IdEvent {
    pub id: String,
    pub at: String,
    pub action: String,
    pub discord_id: Option<String>,
    pub username: Option<String>,
    pub app: Option<String>,
    pub ip: Option<String>,
    pub place: Option<String>,
}

pub fn app_group(slug: &str) -> String {
    if slug == ADMINS { ADMINS.to_string() } else { format!("app:{slug}") }
}

/// Horodatage ISO 8601 comme `Date.prototype.toISOString` (millisecondes, Z)
pub fn iso_ms(ms: i64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    t.format(&time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"))
        .unwrap_or_default()
}

fn iso(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => n.as_f64().map(|s| iso_ms((s * 1000.0) as i64)),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

#[derive(Deserialize)]
struct RUser {
    discord_id: String,
    username: String,
    name: String,
    email: Option<String>,
    email_verified: Option<bool>,
    avatar: Option<String>,
    discord_username: Option<String>,
    is_active: bool,
    is_admin: bool,
    groups: Vec<String>,
    #[serde(default)]
    attributes: serde_json::Map<String, Value>,
    #[serde(default)]
    last_login: Value,
    sign_in: Option<SignIn>,
    sessions_ended_at: Option<i64>,
}

impl From<RUser> for User {
    fn from(u: RUser) -> Self {
        let attr = |k: &str| u.attributes.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
        let admin = u.is_admin || u.groups.iter().any(|g| g == ADMINS);
        User {
            avatar: u.avatar.clone().filter(|s| !s.is_empty()).or_else(|| attr("avatar")),
            mailbox: attr("mailbox"),
            discord_id: u.discord_id,
            username: u.username,
            name: u.name,
            email: u.email.unwrap_or_default(),
            email_verified: u.email_verified.unwrap_or(false),
            is_active: u.is_active,
            admin,
            groups: u.groups,
            discord_username: u.discord_username,
            last_login: iso(&u.last_login),
            sign_in: u.sign_in,
            sessions_ended_at: u.sessions_ended_at,
        }
    }
}

#[derive(Deserialize)]
struct RApp {
    slug: String,
    name: String,
    launch_url: Option<String>,
    description: Option<String>,
    kind: AppKind,
    /// Absent chez un serveur d'identité antérieur au mode d'accès : privé
    mode: Option<AppMode>,
    closed_message: Option<String>,
}

impl From<RApp> for App {
    fn from(a: RApp) -> Self {
        App {
            slug: a.slug,
            name: a.name,
            launch_url: a.launch_url.unwrap_or_default(),
            description: a.description.unwrap_or_default(),
            kind: a.kind,
            mode: a.mode.unwrap_or_default(),
            closed_message: a.closed_message.filter(|m| !m.trim().is_empty()),
        }
    }
}

#[derive(Deserialize)]
struct REvent {
    id: Value,
    at: Value,
    action: String,
    discord_id: Option<String>,
    app: Option<String>,
    ip: Option<String>,
}

const ACTIONS: [&str; 4] = ["login", "login_failed", "logout", "authorize"];

#[derive(Clone)]
pub struct Identity {
    http: reqwest::Client,
    base: String,
    token: String,
    hub_slug: String,
    users_cache: Swr<Vec<User>>,
    apps_cache: Swr<Vec<App>>,
    rights: Arc<Mutex<HashMap<String, Slot>>>,
}

/// Last answer about one account; its lock is held while reading it, so that requests arriving together read it once
type Slot = Arc<tokio::sync::Mutex<Option<Answer>>>;

struct Answer {
    result: Result<Option<User>, IdpError>,
    /// When the question left: the rights are at least as recent
    asked: Instant,
    /// When the answer came
    came: Instant,
}

/// Refusals of the identity server an admin can meet, in the language of the request (its own texts are in English)
fn refusal(code: &str) -> Option<Text> {
    Some(match code {
        "last_admin" => tl!(
            "C'est le dernier admin qui peut se connecter : donne d'abord les droits admin à un autre compte",
            "This is the last admin who can sign in: make another account admin first"
        ),
        "username_taken" => tl!("Cet identifiant est déjà pris", "This username is already taken"),
        "invalid_username" => tl!(
            "Identifiant invalide : 2 à 32 caractères parmi a-z 0-9 . _ - avec au moins une lettre, sans commencer par discord- ou local-",
            "Invalid username: 2 to 32 characters among a-z 0-9 . _ - with at least one letter, not starting with discord- or local-"
        ),
        "password_login_off" => tl!(
            "La connexion par mot de passe est coupée (IDP_PASSWORD_LOGIN=0)",
            "Password sign-in is turned off (IDP_PASSWORD_LOGIN=0)"
        ),
        "busy" => tl!("Trop de connexions en cours, réessaie", "Too many sign-ins in progress, try again"),
        _ => return None,
    })
}

fn enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

impl Identity {
    pub fn new(cfg: &Config, http: reqwest::Client) -> Self {
        Self {
            http,
            base: cfg.idp_api_url.clone(),
            token: cfg.idp_api_token.clone(),
            hub_slug: cfg.oidc_slug.clone(),
            users_cache: Swr::default(),
            apps_cache: Swr::default(),
            rights: Default::default(),
        }
    }

    async fn api(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        allow404: bool,
    ) -> Result<Option<Value>, IdpError> {
        let mut req = self.http.request(method.clone(), format!("{}{path}", self.base)).bearer_auth(&self.token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let res =
            req.send().await.map_err(|e| IdpError(tl!("identité injoignable : {e}", "identity server unreachable: {e}")))?;
        let status = res.status();
        if allow404 && status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let text = res.text().await.unwrap_or_default();
        if !status.is_success() {
            let answer = serde_json::from_str::<Value>(&text).unwrap_or_default();
            let msg = answer
                .get("code")
                .and_then(Value::as_str)
                .and_then(refusal)
                .or_else(|| Some(answer.get("error")?.as_str()?.to_string().into()));
            return Err(IdpError(msg.unwrap_or_else(|| {
                tl!("identité {method} {path} → {}", "identity server: {method} {path} → {}", status.as_u16())
            })));
        }
        if text.is_empty() {
            return Ok(None);
        }
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| IdpError(tl!("identité : réponse invalide ({e})", "identity server: invalid response ({e})")))
    }

    async fn fetch_user(&self, discord_id: &str) -> Result<Option<User>, IdpError> {
        match self.api(reqwest::Method::GET, &format!("/users/{}", enc(discord_id)), None, true).await? {
            Some(v) => serde_json::from_value::<RUser>(v)
                .map(|u| Some(u.into()))
                .map_err(|e| IdpError(tl!("compte invalide : {e}", "invalid account: {e}"))),
            None => Ok(None),
        }
    }

    async fn get(&self, discord_id: &str) -> Result<User, IdpError> {
        self.fetch_user(discord_id).await?.ok_or_else(|| IdpError(tl!("Compte introuvable", "Account not found")))
    }

    /// Active account, with rights at most `RIGHTS_MAX_AGE` old: past that age, waits for the identity server, and an
    /// error is returned as such.
    pub async fn account(&self, id: &str) -> Result<Option<User>, IdpError> {
        let arrived = Instant::now();
        let slot = self.rights.lock().unwrap().entry(id.to_string()).or_default().clone();
        let mut last = slot.lock().await;
        let known = last.as_ref().filter(|a| match a.result {
            Ok(_) => a.asked.elapsed() < RIGHTS_MAX_AGE,
            // A failure only answers the requests that were already waiting for it
            Err(_) => a.came >= arrived,
        });
        let result = match known {
            Some(a) => a.result.clone(),
            None => {
                let asked = Instant::now();
                let result = tokio::time::timeout(RIGHTS_TIMEOUT, self.fetch_user(id)).await.unwrap_or_else(|_| {
                    Err(IdpError(tl!("le serveur d'identité ne répond pas", "the identity server does not answer")))
                });
                *last = Some(Answer { result: result.clone(), asked, came: Instant::now() });
                result
            }
        };
        Ok(result?.filter(|u| u.is_active))
    }

    /// Account that may use the file space now: the rule of the Files page (active, `app:cdn` or admin)
    pub async fn cdn_account(&self, id: &str) -> Result<Option<User>, IdpError> {
        Ok(self.account(id).await?.filter(User::can_use_cdn))
    }

    /// Lecture directe, pour les écritures
    pub async fn user_fresh(&self, discord_id: &str) -> Result<Option<User>, IdpError> {
        self.fetch_user(discord_id).await
    }

    pub async fn users(&self) -> Result<Vec<User>, IdpError> {
        let me = self.clone();
        let mut users = self
            .users_cache
            .get("users", Duration::from_secs(15), move || {
                let me = me.clone();
                async move {
                    let v = me.api(reqwest::Method::GET, "/users", None, false).await?.unwrap_or(json!([]));
                    let list: Vec<RUser> = serde_json::from_value(v)
                        .map_err(|e| IdpError(tl!("comptes invalides : {e}", "invalid accounts: {e}")))?;
                    Ok::<_, IdpError>(list.into_iter().map(User::from).collect())
                }
            })
            .await?;
        users.sort_by(|a, b| crate::util::cmp_fr(&a.name, &b.name));
        Ok(users)
    }

    /// Apps (sans celle du hub), triées par nom
    pub async fn apps(&self) -> Result<Vec<App>, IdpError> {
        let me = self.clone();
        let mut apps = self
            .apps_cache
            .get("apps", Duration::from_secs(60), move || {
                let me = me.clone();
                async move {
                    let v = me.api(reqwest::Method::GET, "/apps", None, false).await?.unwrap_or(json!([]));
                    let list: Vec<RApp> =
                        serde_json::from_value(v).map_err(|e| IdpError(tl!("apps invalides : {e}", "invalid apps: {e}")))?;
                    Ok::<_, IdpError>(list.into_iter().map(App::from).collect())
                }
            })
            .await?;
        // Le hub lui-même (et son instance de test pendant la réécriture) n'est pas un service à afficher
        apps.retain(|a| !self.is_hub_app(&a.slug));
        apps.sort_by(|a, b| crate::util::cmp_fr(&a.name, &b.name));
        Ok(apps)
    }

    /// App du hub lui-même (`OIDC_SLUG`, et les slugs connus du hub et de son instance de test)
    pub fn is_hub_app(&self, slug: &str) -> bool {
        slug == self.hub_slug || HUB_SLUGS.contains(&slug)
    }

    /// Services visibles par un utilisateur : groupe `app:<slug>`, ou tout pour les admins
    pub async fn apps_for(&self, user: &User) -> Result<Vec<App>, IdpError> {
        let apps = self.apps().await?;
        Ok(if user.is_admin() { apps } else { apps.into_iter().filter(|a| user.has_app(&a.slug)).collect() })
    }

    pub fn invalidate(&self) {
        self.users_cache.clear();
        self.rights.lock().unwrap().clear();
        self.apps_cache.clear();
    }

    async fn write<T>(&self, f: impl Future<Output = Result<T, IdpError>>) -> Result<T, IdpError> {
        let r = f.await;
        self.invalidate();
        r
    }

    pub async fn grant(&self, discord_id: &str, app: &str, name: Option<&str>) -> Result<User, IdpError> {
        if app != ADMINS && !self.apps().await?.iter().any(|a| a.slug == app) {
            return Err(IdpError(tl!("Service inconnu : {app}", "Unknown service: {app}")));
        }
        self.write(async {
            // PUT /users/{id} : crée le compte s'il n'existe pas (idempotent)
            let body = name.map(|n| json!({ "name": n })).unwrap_or(json!({}));
            self.api(reqwest::Method::PUT, &format!("/users/{}", enc(discord_id)), Some(body), false).await?;
            self.api(reqwest::Method::PUT, &format!("/users/{}/groups/{}", enc(discord_id), enc(&app_group(app))), None, false)
                .await?;
            self.get(discord_id).await
        })
        .await
    }

    fn with_password(v: Option<Value>) -> Result<(User, String), IdpError> {
        let v = v.unwrap_or_default();
        let password = v.get("temporary_password").and_then(Value::as_str).unwrap_or_default().to_string();
        let user =
            serde_json::from_value::<RUser>(v).map_err(|e| IdpError(tl!("compte invalide : {e}", "invalid account: {e}")))?;
        Ok((user.into(), password))
    }

    /// New local account and its temporary password, given once
    pub async fn create_local(&self, username: &str, name: Option<&str>) -> Result<(User, String), IdpError> {
        self.write(async {
            let body = json!({ "username": username, "name": name });
            Self::with_password(self.api(reqwest::Method::POST, "/users", Some(body), false).await?)
        })
        .await
    }

    /// New temporary password, given once; the account's sessions are closed
    pub async fn reset_password(&self, id: &str) -> Result<(User, String), IdpError> {
        self.write(async {
            let path = format!("/users/{}/password", enc(id));
            Self::with_password(self.api(reqwest::Method::PUT, &path, Some(json!({})), false).await?)
        })
        .await
    }

    pub async fn set_active(&self, id: &str, active: bool) -> Result<User, IdpError> {
        self.write(async {
            let path = format!("/users/{}", enc(id));
            self.api(reqwest::Method::PATCH, &path, Some(json!({ "is_active": active })), false).await?;
            self.get(id).await
        })
        .await
    }

    pub async fn revoke(&self, discord_id: &str, app: &str) -> Result<User, IdpError> {
        self.write(async {
            self.api(
                reqwest::Method::DELETE,
                &format!("/users/{}/groups/{}", enc(discord_id), enc(&app_group(app))),
                None,
                false,
            )
            .await?;
            self.get(discord_id).await
        })
        .await
    }

    pub async fn delete_user(&self, discord_id: &str) -> Result<User, IdpError> {
        self.write(async {
            let user = self.get(discord_id).await?;
            self.api(reqwest::Method::DELETE, &format!("/users/{}", enc(discord_id)), None, false).await?;
            Ok(user)
        })
        .await
    }

    pub async fn set_mailbox(&self, discord_id: &str, mailbox: Option<&str>) -> Result<User, IdpError> {
        self.write(async {
            let path = format!("/users/{}/mailbox", enc(discord_id));
            match mailbox {
                Some(m) => self.api(reqwest::Method::PUT, &path, Some(json!({ "mailbox": m })), false).await?,
                None => self.api(reqwest::Method::DELETE, &path, None, false).await?,
            };
            self.get(discord_id).await
        })
        .await
    }

    pub async fn ensure_forward_app(&self, host: &str, slug: &str, name: &str) -> Result<App, IdpError> {
        self.write(async {
            let v = self
                .api(reqwest::Method::POST, "/forward/ensure", Some(json!({ "host": host, "slug": slug, "name": name })), false)
                .await?
                .ok_or_else(|| IdpError(tl!("app forward-auth non créée", "forward-auth app not created")))?;
            serde_json::from_value::<RApp>(v).map(App::from).map_err(|e| IdpError(tl!("app invalide : {e}", "invalid app: {e}")))
        })
        .await
    }

    /// Mode d'accès d'une app. `closed_message` : `None` = inchangé, `Some("")` = aucun message.
    pub async fn set_app_mode(&self, slug: &str, mode: AppMode, closed_message: Option<&str>) -> Result<App, IdpError> {
        self.write(async {
            let mut body = json!({ "mode": mode });
            if let Some(m) = closed_message {
                body["closed_message"] = json!(m);
            }
            let v =
                self.api(reqwest::Method::PATCH, &format!("/apps/{}", enc(slug)), Some(body), false).await?.ok_or_else(|| {
                    IdpError(tl!("app non renvoyée par le serveur d'identité", "app not returned by the identity server"))
                })?;
            serde_json::from_value::<RApp>(v).map(App::from).map_err(|e| IdpError(tl!("app invalide : {e}", "invalid app: {e}")))
        })
        .await
    }

    pub async fn recent_events(&self, limit: usize) -> Result<Vec<IdEvent>, IdpError> {
        let v = self
            .api(reqwest::Method::GET, &format!("/events?action=login,login_failed,logout,authorize&limit={limit}"), None, false)
            .await?
            .unwrap_or(json!([]));
        let list: Vec<REvent> =
            serde_json::from_value(v).map_err(|e| IdpError(tl!("journal invalide : {e}", "invalid event log: {e}")))?;
        Ok(list
            .into_iter()
            .filter(|e| ACTIONS.contains(&e.action.as_str()))
            .map(|e| IdEvent {
                id: match &e.id {
                    Value::String(s) => s.clone(),
                    v => v.to_string(),
                },
                at: iso(&e.at).unwrap_or_else(|| iso_ms(0)),
                action: e.action,
                discord_id: e.discord_id,
                username: None,
                app: e.app,
                ip: e.ip,
                place: None,
            })
            .collect())
    }
}

#[cfg(test)]
impl Identity {
    /// Tests: every answer known so far reaches the maximum age
    pub fn let_rights_expire(&self) {
        for slot in self.rights.lock().unwrap().values() {
            if let Some(a) = slot.try_lock().unwrap().as_mut() {
                a.asked = a.asked.checked_sub(RIGHTS_MAX_AGE).unwrap();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modele() {
        let u: User = serde_json::from_value::<RUser>(json!({
            "discord_id": "123456789012345678", "username": "alice", "name": "Alice", "email": null,
            "avatar": "", "discord_username": "alice", "is_active": true, "is_admin": false,
            "groups": ["admins", "app:cdn"], "attributes": {"avatar": "https://cdn/a.png", "mailbox": "bob@example.com"},
            "created_at": 1, "last_login": 1760888041
        }))
        .unwrap()
        .into();
        assert!(u.admin && u.is_admin() && u.can_use_cdn());
        assert_eq!(u.avatar.as_deref(), Some("https://cdn/a.png"));
        assert_eq!(u.mailbox.as_deref(), Some("bob@example.com"));
        assert_eq!(u.last_login.as_deref(), Some("2025-10-19T15:34:01.000Z"));
        assert!(!u.email_verified);
        let v = serde_json::to_value(&u).unwrap();
        assert!(v.get("discordId").is_some() && v.get("emailVerified").is_some() && v.get("lastLogin").is_some());
    }

    #[test]
    fn hote_app() {
        let a = App {
            slug: "x".into(),
            name: "X".into(),
            launch_url: "https://cdn.example.com/math/".into(),
            description: String::new(),
            kind: AppKind::Forward,
            mode: AppMode::Private,
            closed_message: None,
        };
        assert_eq!(a.host().as_deref(), Some("cdn.example.com"));
        assert_eq!(app_group("admins"), "admins");
        assert_eq!(app_group("cdn"), "app:cdn");
    }

    #[test]
    fn mode_d_acces() {
        // Serveur d'identité antérieur au mode d'accès : champs absents → privé, sans message
        let a: App = serde_json::from_value::<RApp>(json!({
            "slug": "cdn", "name": "CDN", "launch_url": null, "description": null, "kind": "forward"
        }))
        .unwrap()
        .into();
        assert_eq!((a.mode, a.closed_message.as_deref()), (AppMode::Private, None));
        let a: App = serde_json::from_value::<RApp>(json!({
            "slug": "cdn", "name": "CDN", "kind": "oidc", "mode": "closed", "closed_message": "Maintenance jusqu'à 18 h"
        }))
        .unwrap()
        .into();
        assert_eq!((a.mode, a.closed_message.as_deref()), (AppMode::Closed, Some("Maintenance jusqu'à 18 h")));
        // Message vide = aucun ; `null` = privé (valeur par défaut)
        let a: App = serde_json::from_value::<RApp>(json!({
            "slug": "cdn", "name": "CDN", "kind": "oidc", "mode": null, "closed_message": "  "
        }))
        .unwrap()
        .into();
        assert_eq!((a.mode, a.closed_message), (AppMode::Private, None));
        // Modèle exposé à la SPA
        let v = serde_json::to_value(App { mode: AppMode::Closed, closed_message: Some("x".into()), ..a }).unwrap();
        assert_eq!((&v["mode"], &v["closedMessage"]), (&json!("closed"), &json!("x")));
    }

    /// Rights past their maximum age are read again before answering, and a failure is never replaced by the last answer
    #[tokio::test]
    async fn rights_are_never_older_than_their_maximum_age() {
        let idp = crate::e2e::members(&["1"]).await;
        let id = idp.identity();
        assert!(id.cdn_account("1").await.unwrap().is_some());
        // Within the maximum age, many requests make one question
        for _ in 0..20 {
            assert!(id.cdn_account("1").await.unwrap().is_some());
        }
        assert_eq!(idp.questions(), 1);
        idp.set("1", json!({ "groups": [] }));
        id.let_rights_expire();
        assert!(id.cdn_account("1").await.unwrap().is_none());
        idp.set("1", json!({ "groups": ["app:cdn"] }));
        id.let_rights_expire();
        assert!(id.cdn_account("1").await.unwrap().is_some());
        idp.down(true);
        id.let_rights_expire();
        assert!(id.cdn_account("1").await.is_err());
        assert!(id.cdn_account("1").await.is_err());
        idp.down(false);
        assert!(id.cdn_account("1").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn the_file_space_takes_an_active_account_with_the_app_or_admin() {
        let idp = crate::e2e::members(&["1"]).await;
        let id = idp.identity();
        for (account, allowed) in [
            (json!({ "groups": ["app:cdn"] }), true),
            (json!({ "groups": ["admins"] }), true),
            (json!({ "is_admin": true, "groups": [] }), true),
            (json!({ "groups": ["app:wiki"] }), false),
            (json!({ "is_active": false, "groups": ["app:cdn", "admins"] }), false),
        ] {
            idp.set("1", account.clone());
            id.invalidate();
            assert_eq!(id.cdn_account("1").await.unwrap().is_some(), allowed, "{account}");
        }
        assert!(id.cdn_account("2").await.unwrap().is_none(), "no such account");
    }
}
