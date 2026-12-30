//! Webmail du hub (/mail) : relais JMAP vers l'un des deux serveurs mail, choisi par le domaine de la boîte liée
//! au compte (`me.mailbox`), le temps de la bascule de Stalwart vers le serveur mail du hub :
//! - **serveur mail du hub** (`MAIL_API_URL`, domaines de `MAIL_HUB_DOMAINS`, `*` = tous) : API interne jointe
//!   avec le secret dédié `MAIL_API_SECRET` et l'adresse de la boîte (`X-Hub-User`) ; pas d'OIDC, pas de jeton
//!   gardé ici. C'est le serveur mail qui décide des boîtes visibles (la sienne, les boîtes d'équipe, les partages).
//! - **Stalwart** (les autres) : le serveur obtient pour chaque utilisateur un jeton JMAP chez le serveur d'identité
//!   (client OIDC public `stalwart-webui`, seule audience que Stalwart accepte ; code + PKCE, `offline_access`)
//!   puis relaie vers Stalwart par le réseau Docker interne. Le navigateur ne voit jamais le jeton.
//!
//! Jetons Stalwart : mémoire + SQLite `mail.db` (scellés JWE avec la clé de session), rafraîchis un seul à la fois
//! par utilisateur : le serveur d'identité révoque toute la famille si un jeton de rafraîchissement est rejoué.
//! Fichiers téléchargés : jamais interprétés sur l'origine du hub (pièce jointe, CSP sandbox, nosniff) ;
//! seules les images matricielles s'affichent dans la page.

use crate::error::ApiError;
use crate::oidc::random_token;
use crate::session::{clear_cookie, cookie, current_user, session_discord_id, set_cookie};
use crate::state::AppState;
use crate::t;
use aws_lc_rs::digest::{SHA256, digest};
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path as FsPath;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout, timeout_at};

const FLOW_COOKIE: &str = "hub_mail_oidc";
/// Limites de Stalwart (session JMAP : maxSizeRequest, maxSizeUpload)
pub const MAX_REQUEST: usize = 10_000_000;
pub const MAX_UPLOAD: usize = 50_000_000;
/// Marge avant expiration du jeton d'accès (secondes)
const EARLY_REFRESH: i64 = 60;
/// Durée de conservation d'un jeton scellé sur disque (le jeton de rafraîchissement vit 30 jours)
const SEAL_MAX_AGE: i64 = 31 * 86400;
/// Mémoire commune des corps JMAP en cours de relais (Kio) : le conteneur est limité à 128 Mo
const BODY_BUDGET_KIB: u32 = 32 * 1024;
/// Part de cette mémoire pour un compte (Kio) : une requête de taille maximale, plus les petites des autres onglets
const ACCOUNT_BUDGET_KIB: u32 = 10 * 1024;
/// Relais simultanés d'un compte, tous onglets confondus. Requêtes JMAP et téléchargements au-delà : ils attendent
/// leur tour. Envois et flux d'événements au-delà : 429 (un corps qui attend bloquerait les autres envois de la
/// même connexion HTTP/2).
const ACCOUNT_REQUESTS: usize = 16;
const ACCOUNT_DOWNLOADS: usize = 16;
const ACCOUNT_UPLOADS: usize = 32;
const ACCOUNT_EVENTS: usize = 64;
/// Durée totale d'un relais, réponse comprise
const REQUEST_LIMIT: Duration = Duration::from_secs(120);
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(600);
const UPLOAD_LIMIT: Duration = Duration::from_secs(900);
/// Plages de Cloudflare (https://www.cloudflare.com/ips/, relevées le 2026-10-27)
const CLOUDFLARE: [&str; 22] = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];
/// Images affichables dans la page (jamais SVG ni HTML : ils s'exécuteraient sur l'origine du hub)
const INLINE_TYPES: [&str; 6] = ["image/png", "image/jpeg", "image/gif", "image/webp", "image/avif", "image/bmp"];

#[derive(Clone, Serialize, Deserialize)]
struct Tokens {
    access: String,
    refresh: Option<String>,
    expires_at: i64,
}

type Slot = Arc<tokio::sync::Mutex<Option<Tokens>>>;

/// Délais de réception d'un corps
#[derive(Clone, Copy)]
struct Pace {
    /// Requête JMAP : délai de départ, puis débit moyen à tenir (octets par seconde ; 64 kbit/s, un téléphone en 2G)
    grace: Duration,
    rate: u32,
    /// Pièce jointe : plus long silence accepté (sa durée totale est bornée par `UPLOAD_LIMIT`)
    silence: Duration,
}

const PACE: Pace = Pace { grace: Duration::from_secs(30), rate: 8 * 1024, silence: Duration::from_secs(120) };

impl Pace {
    /// Temps accordé, depuis le début, à un corps dont `received` octets sont arrivés
    fn allowed(&self, received: usize) -> Duration {
        self.grace + Duration::from_secs_f64(received as f64 / f64::from(self.rate))
    }
}

/// Ce qu'un compte peut occuper à la fois
struct Share {
    /// Mémoire des corps JMAP (permis en Kio)
    bodies: Arc<Semaphore>,
    requests: Arc<Semaphore>,
    downloads: Arc<Semaphore>,
    uploads: Arc<Semaphore>,
    events: Arc<Semaphore>,
}

impl Share {
    fn new() -> Self {
        let slots = |n| Arc::new(Semaphore::new(n));
        Self {
            bodies: slots(ACCOUNT_BUDGET_KIB as usize),
            requests: slots(ACCOUNT_REQUESTS),
            downloads: slots(ACCOUNT_DOWNLOADS),
            uploads: slots(ACCOUNT_UPLOADS),
            events: slots(ACCOUNT_EVENTS),
        }
    }
}

/// Place d'une requête JMAP
struct Reserved {
    /// Gardée jusqu'à la fin de la réponse
    slot: OwnedSemaphorePermit,
    /// Mémoire du corps (part du compte, budget commun), rendue dès que le serveur mail a répondu
    memory: (OwnedSemaphorePermit, OwnedSemaphorePermit),
}

pub struct Mail {
    upstream: String,
    client_id: String,
    /// Sans délai global : flux EventSource et gros envois (le délai est posé requête par requête)
    http: reqwest::Client,
    users: Mutex<HashMap<String, Slot>>,
    db: Option<Mutex<rusqlite::Connection>>,
    /// Budget mémoire des corps JMAP lus avant relais (permis en Kio)
    bodies: Arc<Semaphore>,
    shares: Mutex<HashMap<String, Arc<Share>>>,
    pace: Pace,
}

/// Échec côté serveur mail ou identité, traduit pour la SPA
enum Fail {
    /// Pas (ou plus) de jeton valide : la SPA repasse par /api/mail/connect (Stalwart seulement)
    Connect,
    Upstream(String),
    /// Refus définitif (boîte non liée, boîte d'équipe…) : écran d'erreur, jamais de nouvelle autorisation
    Forbidden(String),
}

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        match self {
            Fail::Connect => (
                StatusCode::UNAUTHORIZED,
                [(header::CACHE_CONTROL, "no-store")],
                axum::Json(json!({ "error": "connect", "connect": "/api/mail/connect" })),
            )
                .into_response(),
            Fail::Upstream(m) => ApiError::Status(StatusCode::BAD_GATEWAY, m).into_response(),
            Fail::Forbidden(m) => ApiError::Forbidden(m).into_response(),
        }
    }
}

/// Compte du hub à l'origine d'une requête, et son serveur mail
struct Caller {
    account: String,
    route: Route,
}

/// Serveur mail d'un utilisateur du webmail
enum Route {
    /// Serveur mail du hub : adresse de la boîte liée au compte (en-tête `X-Hub-User`)
    Hub(String),
    /// Stalwart : identifiant du compte (clé du jeton OIDC)
    Stalwart(String),
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<i64>,
}

impl TokenResponse {
    fn into_tokens(self, previous_refresh: Option<String>) -> Tokens {
        Tokens {
            access: self.access_token,
            refresh: self.refresh_token.or(previous_refresh),
            expires_at: crate::jwe::now() + self.expires_in.unwrap_or(3600).clamp(60, 86400),
        }
    }
}

impl Mail {
    pub fn open(cfg: &crate::config::Config) -> Self {
        let db = cfg.data_dir.as_deref().filter(|_| cfg.webmail()).and_then(|dir| match Self::open_db(dir) {
            Ok(c) => Some(Mutex::new(c)),
            Err(e) => {
                tracing::warn!("webmail: {} unavailable ({e}), tokens kept in memory only", dir.display());
                None
            }
        });
        Self {
            upstream: cfg.mail_jmap_url.clone(),
            client_id: cfg.mail_client_id.clone(),
            http: reqwest::Client::builder()
                .user_agent(cfg.user_agent())
                .connect_timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("client HTTP"),
            users: Mutex::new(HashMap::new()),
            db,
            bodies: Arc::new(Semaphore::new(BODY_BUDGET_KIB as usize)),
            shares: Mutex::new(HashMap::new()),
            pace: PACE,
        }
    }

    fn share(&self, account: &str) -> Arc<Share> {
        let mut shares = self.shares.lock().expect("verrou des parts");
        shares.entry(account.to_string()).or_insert_with(|| Arc::new(Share::new())).clone()
    }

    /// Place d'une requête JMAP de `kib` Kio. La part du compte passe avant le budget commun : un compte qui a pris
    /// toute sa part attend chez lui, jamais dans la file commune. `None` : rien ne s'est libéré à temps.
    async fn reserve(&self, account: &str, kib: u32) -> Option<Reserved> {
        let share = self.share(account);
        let places = async {
            let slot = share.requests.clone().acquire_owned().await.ok()?;
            let own = share.bodies.clone().acquire_many_owned(kib).await.ok()?;
            let common = self.bodies.clone().acquire_many_owned(kib).await.ok()?;
            Some(Reserved { slot, memory: (own, common) })
        };
        timeout(REQUEST_LIMIT, places).await.ok().flatten()
    }

    fn open_db(dir: &FsPath) -> rusqlite::Result<rusqlite::Connection> {
        std::fs::create_dir_all(dir).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        let c = rusqlite::Connection::open(dir.join("mail.db"))?;
        c.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS mail_tokens (user TEXT PRIMARY KEY, sealed TEXT NOT NULL, updated INTEGER NOT NULL);",
        )?;
        Ok(c)
    }

    fn slot(&self, st: &AppState, user: &str) -> Slot {
        let mut users = self.users.lock().expect("verrou des jetons");
        users
            .entry(user.to_string())
            .or_insert_with(|| {
                let stored = self.db.as_ref().and_then(|db| {
                    let c = db.lock().expect("verrou mail.db");
                    let sealed: Option<String> =
                        c.query_row("SELECT sealed FROM mail_tokens WHERE user = ?1", [user], |r| r.get(0)).ok();
                    sealed.and_then(|s| st.sealer.unseal(&s)).and_then(|m| serde_json::from_value(Value::Object(m)).ok())
                });
                Arc::new(tokio::sync::Mutex::new(stored))
            })
            .clone()
    }

    fn persist(&self, st: &AppState, user: &str, tokens: Option<&Tokens>) {
        let Some(db) = &self.db else { return };
        let c = db.lock().expect("verrou mail.db");
        let r = match tokens {
            Some(t) => c.execute(
                "INSERT INTO mail_tokens (user, sealed, updated) VALUES (?1, ?2, ?3)
                 ON CONFLICT(user) DO UPDATE SET sealed = excluded.sealed, updated = excluded.updated",
                rusqlite::params![user, st.sealer.seal(&json!(t), SEAL_MAX_AGE), crate::jwe::now()],
            ),
            None => c.execute("DELETE FROM mail_tokens WHERE user = ?1", [user]),
        };
        if let Err(e) = r {
            tracing::warn!("webmail: writing mail.db failed ({e})");
        }
    }

    /// Jeton d'accès valide (rafraîchi avant expiration) ; `stale` = jeton que Stalwart vient de refuser
    async fn token(&self, st: &AppState, user: &str, stale: Option<&str>) -> Result<String, Fail> {
        let slot = self.slot(st, user);
        let mut guard = slot.lock().await;
        let Some(t) = guard.clone() else { return Err(Fail::Connect) };
        let refused = stale.is_some_and(|s| s == t.access);
        if !refused && t.expires_at - EARLY_REFRESH > crate::jwe::now() {
            return Ok(t.access);
        }
        let Some(refresh) = t.refresh.clone() else {
            *guard = None;
            self.persist(st, user, None);
            return Err(Fail::Connect);
        };
        let res = st
            .http
            .post(format!("{}/token", st.cfg.idp_internal_url))
            .form(&[("grant_type", "refresh_token"), ("refresh_token", refresh.as_str()), ("client_id", self.client_id.as_str())])
            .send()
            .await;
        match res {
            Ok(r) if r.status().is_success() => match r.json::<TokenResponse>().await {
                Ok(tr) => {
                    let fresh = tr.into_tokens(Some(refresh));
                    self.persist(st, user, Some(&fresh));
                    let access = fresh.access.clone();
                    *guard = Some(fresh);
                    Ok(access)
                }
                // Le jeton de rafraîchissement est déjà consommé : le rejouer ferait révoquer toute la famille
                Err(_) => {
                    *guard = None;
                    self.persist(st, user, None);
                    Err(Fail::Connect)
                }
            },
            Ok(r) if matches!(r.status(), StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED) => {
                let status = r.status().as_u16();
                let body: Value = r.json().await.unwrap_or(Value::Null);
                match body.get("error").and_then(Value::as_str) {
                    // Jeton expiré, révoqué ou session fermée : nouvelle autorisation (sans écran si la session tient)
                    Some("invalid_grant") => {
                        *guard = None;
                        self.persist(st, user, None);
                        Err(Fail::Connect)
                    }
                    e => Err(Fail::Upstream(t!(
                        "Serveur d'identité : refus ({})",
                        "Identity server refused ({})",
                        e.map_or(status.to_string(), str::to_string)
                    ))),
                }
            }
            // 429 (débit limité), 5xx, réseau : passager, le jeton est gardé
            _ => Err(Fail::Upstream(t!(
                "Serveur d'identité indisponible, réessaie dans un instant",
                "Identity server unavailable, try again in a moment"
            ))),
        }
    }

    /// Sous le verrou du compte : un rafraîchissement en cours ne réécrit pas le jeton après coup
    async fn forget(&self, st: &AppState, user: &str) {
        let slot = self.slot(st, user);
        let mut guard = slot.lock().await;
        *guard = None;
        self.persist(st, user, None);
        self.users.lock().expect("verrou des jetons").remove(user);
    }

    async fn store(&self, st: &AppState, user: &str, tokens: Tokens) {
        let slot = self.slot(st, user);
        let mut guard = slot.lock().await;
        self.persist(st, user, Some(&tokens));
        *guard = Some(tokens);
    }

    /// Requête vers Stalwart avec le jeton de l'utilisateur ; un 401 provoque un rafraîchissement et un second essai
    /// (seulement si la requête peut être rejouée : corps en mémoire)
    async fn send(
        &self,
        st: &AppState,
        user: &str,
        client_ip: Option<&str>,
        build: impl Fn(&reqwest::Client, &str) -> reqwest::RequestBuilder,
        replayable: bool,
    ) -> Result<reqwest::Response, Fail> {
        let mut access = self.token(st, user, None).await?;
        for attempt in 0..2 {
            let mut rb = build(&self.http, &self.upstream).bearer_auth(&access);
            // Stalwart lit l'IP réelle (bannissements) dans X-Forwarded-For
            if let Some(ip) = client_ip {
                rb = rb.header("X-Forwarded-For", ip);
            }
            let res = rb
                .send()
                .await
                .map_err(|e| Fail::Upstream(t!("Serveur mail injoignable ({e})", "Mail server unreachable ({e})")))?;
            if res.status() != StatusCode::UNAUTHORIZED {
                return Ok(res);
            }
            if attempt == 1 || !replayable {
                break;
            }
            access = self.token(st, user, Some(&access)).await?;
        }
        Err(Fail::Connect)
    }

    /// Requête vers le serveur mail du hub : secret dédié + adresse de la boîte, un seul essai (pas de jeton à
    /// rafraîchir). 401 = secret refusé (configuration) ; 403 = boîte refusée, message du serveur mail.
    async fn send_hub(
        &self,
        st: &AppState,
        mailbox: &str,
        client_ip: Option<&str>,
        build: impl Fn(&reqwest::Client, &str) -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, Fail> {
        let mut rb = build(&self.http, &st.cfg.mail_api_url)
            .bearer_auth(&st.cfg.mail_api_secret)
            .header("X-Hub-User", mailbox)
            .header("Accept-Language", crate::i18n::lang().code());
        if let Some(ip) = client_ip {
            rb = rb.header("X-Forwarded-For", ip);
        }
        let res =
            rb.send().await.map_err(|e| Fail::Upstream(t!("Serveur mail injoignable ({e})", "Mail server unreachable ({e})")))?;
        match res.status() {
            StatusCode::UNAUTHORIZED => {
                tracing::error!("webmail: the mail server refuses the hub's secret (MAIL_API_SECRET)");
                Err(Fail::Upstream(t!(
                    "Serveur mail : accès du hub refusé (configuration)",
                    "Mail server: hub access refused (configuration)"
                )))
            }
            // Seul refus du serveur mail (`mail/src/serve.rs`) : l'adresse n'ouvre aucune boîte. Texte du hub, dans la
            // langue de la requête, plutôt que celui du serveur mail (en français)
            StatusCode::FORBIDDEN => {
                Err(Fail::Forbidden(t!("Aucune boîte mail n'est liée à ton compte.", "No mailbox is linked to your account.")))
            }
            _ => Ok(res),
        }
    }

    /// Requête vers le serveur mail de l'utilisateur (mêmes chemins `/jmap/…` chez les deux)
    async fn forward(
        &self,
        st: &AppState,
        route: &Route,
        client_ip: Option<&str>,
        build: impl Fn(&reqwest::Client, &str) -> reqwest::RequestBuilder,
        replayable: bool,
    ) -> Result<reqwest::Response, Fail> {
        match route {
            Route::Hub(mailbox) => self.send_hub(st, mailbox, client_ip, build).await,
            Route::Stalwart(user) => self.send(st, user, client_ip, build, replayable).await,
        }
    }
}

fn in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net, bits)) = cidr.split_once('/') else { return false };
    let (Ok(net), Ok(bits)) = (net.parse::<IpAddr>(), bits.parse::<u32>()) else { return false };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => bits == 0 || bits <= 32 && (u32::from(a) ^ u32::from(n)) >> (32 - bits) == 0,
        (IpAddr::V6(a), IpAddr::V6(n)) => bits == 0 || bits <= 128 && (u128::from(a) ^ u128::from(n)) >> (128 - bits) == 0,
        _ => false,
    }
}

/// IP du visiteur : le pair vu par Traefik (dernier X-Forwarded-For ; Traefik ne fait confiance à aucun en-tête
/// reçu) ; si ce pair est Cloudflare, l'IP qu'il annonce. Un CF-Connecting-IP envoyé en direct est ignoré.
fn client_ip(headers: &HeaderMap) -> Option<String> {
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok());
    let parse = |v: &str| v.trim().parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    let peer = h("x-forwarded-for").and_then(|v| v.rsplit(',').next()).and_then(parse)?;
    let ip =
        if CLOUDFLARE.iter().any(|c| in_cidr(peer, c)) { h("cf-connecting-ip").and_then(parse).unwrap_or(peer) } else { peer };
    Some(ip.to_string())
}

/// Utilisateur connecté au hub (compte actif) et son serveur mail ; sinon 401 JSON (pas de session) ou 403 lisible
async fn route_of(st: &AppState, headers: &HeaderMap) -> Result<Caller, Box<Response>> {
    let user = match current_user(st, headers).await {
        Ok(Some(u)) => u,
        Ok(None) => return Err(Box::new(ApiError::Unauthorized.into_response())),
        Err(e) => return Err(Box::new(e.into_response())),
    };
    let mailbox = user.mailbox.as_deref().map(str::trim).filter(|m| !m.is_empty()).map(str::to_lowercase);
    let refuse = |m: &str| Err(Box::new(Fail::Forbidden(m.into()).into_response()));
    let account = user.discord_id;
    match mailbox {
        Some(m) if st.cfg.mail_on_hub(&m) => Ok(Caller { account, route: Route::Hub(m) }),
        // Chemin Stalwart : une boîte non liée est refusée au retour de l'autorisation (callback)
        _ if !st.cfg.mail_client_id.is_empty() => Ok(Caller { route: Route::Stalwart(account.clone()), account }),
        None => refuse(&t!("Aucune boîte mail n'est liée à ton compte.", "No mailbox is linked to your account.")),
        Some(_) => {
            refuse(&t!("Le webmail n'est pas encore ouvert pour cette boîte.", "Webmail isn't open for this mailbox yet."))
        }
    }
}

fn redirect(location: &str, cookies: &[String]) -> Response {
    let mut res = (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, location.to_string())]).into_response();
    for c in cookies {
        res.headers_mut().append(header::SET_COOKIE, HeaderValue::from_str(c).expect("cookie"));
    }
    res
}

fn mail_error(st: &AppState, msg: &str) -> Response {
    let mut url = url::Url::parse(&format!("{}/mail", st.cfg.public_url)).expect("URL publique");
    url.query_pairs_mut().append_pair("error", msg);
    redirect(url.as_str(), &[clear_cookie(FLOW_COOKIE, "/api/mail")])
}

fn redirect_uri(st: &AppState) -> String {
    format!("{}/api/mail/callback", st.cfg.public_url)
}

#[derive(Deserialize)]
pub struct ConnectQuery {
    next: Option<String>,
}

/// GET /api/mail/connect : autorisation chez le serveur d'identité pour le client `stalwart-webui` ; une boîte du
/// serveur mail du hub n'en a pas besoin (retour direct au webmail, bouton « Réessayer » compris)
pub async fn connect(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<ConnectQuery>) -> Response {
    let next = q.next.filter(|n| n.starts_with("/mail") && !n.starts_with("//")).unwrap_or_else(|| "/mail".into());
    let Some(user) = session_discord_id(&st, &headers) else {
        let mut url = url::Url::parse(&format!("{}/login", st.cfg.public_url)).expect("URL publique");
        url.query_pairs_mut().append_pair("next", &next);
        return redirect(url.as_str(), &[]);
    };
    if st.cfg.mail_api() || st.cfg.mail_client_id.is_empty() {
        match route_of(&st, &headers).await.map(|c| c.route) {
            Ok(Route::Stalwart(_)) => {}
            Ok(Route::Hub(_)) => return redirect(&format!("{}{next}", st.cfg.public_url), &[]),
            Err(_) => return mail_error(&st, &t!("Mail indisponible pour ce compte.", "Mail unavailable for this account.")),
        }
    }
    let state = random_token(32);
    let nonce = random_token(32);
    let verifier = random_token(48);
    let challenge = B64.encode(digest(&SHA256, verifier.as_bytes()));
    let mut url = url::Url::parse(&st.cfg.authorize_url()).expect("URL d'autorisation");
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &st.mail.client_id)
        .append_pair("redirect_uri", &redirect_uri(&st))
        .append_pair("scope", "openid email offline_access")
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    let flow = st.sealer.seal(&json!({ "state": state, "verifier": verifier, "user": user, "next": next }), 600);
    redirect(url.as_str(), &[set_cookie(FLOW_COOKIE, &flow, "/api/mail", 600)])
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// GET /api/mail/callback : échange du code (client public, PKCE), contrôle que le compte est bien celui du hub
pub async fn callback(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<CallbackQuery>) -> Response {
    if let Some(e) = &q.error {
        return mail_error(&st, q.error_description.as_deref().filter(|d| !d.is_empty()).unwrap_or(e));
    }
    let flow = cookie(&headers, FLOW_COOKIE).and_then(|c| st.sealer.unseal(c));
    let expired = || mail_error(&st, &t!("Connexion au mail expirée, réessaie.", "Mail sign-in expired, try again."));
    let Some(flow) = flow else { return expired() };
    let get = |k: &str| flow.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let (Some(code), Some(state)) = (q.code, q.state) else { return expired() };
    if state.is_empty() || state != get("state") {
        return expired();
    }
    if let Some(iss) = &q.iss
        && iss.trim_end_matches('/') != st.cfg.oidc_issuer.trim_end_matches('/')
    {
        return mail_error(&st, &t!("Émetteur inattendu", "Unexpected issuer"));
    }
    let user = get("user");
    if session_discord_id(&st, &headers).as_deref() != Some(user.as_str()) {
        return mail_error(
            &st,
            &t!("Session du hub changée pendant la connexion, réessaie.", "Hub session changed during sign-in, try again."),
        );
    }
    let res = st
        .http
        .post(format!("{}/token", st.cfg.idp_internal_url))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri(&st).as_str()),
            ("client_id", st.mail.client_id.as_str()),
            ("code_verifier", get("verifier").as_str()),
        ])
        .send()
        .await;
    let tokens = match res {
        Ok(r) if r.status().is_success() => match r.json::<TokenResponse>().await {
            Ok(t) => t.into_tokens(None),
            Err(_) => return mail_error(&st, &t!("Réponse d'identité incomplète", "Incomplete identity response")),
        },
        Ok(r) => return mail_error(&st, &t!("Échange du code refusé ({})", "Code exchange refused ({})", r.status().as_u16())),
        Err(_) => return mail_error(&st, &t!("Serveur d'identité injoignable", "Identity server unreachable")),
    };
    // Le jeton doit appartenir au même compte que la session du hub, avec une boîte liée
    let info = st.http.get(format!("{}/userinfo", st.cfg.idp_internal_url)).bearer_auth(&tokens.access).send().await;
    let info: Value = match info {
        Ok(r) if r.status().is_success() => r.json().await.unwrap_or(Value::Null),
        _ => return mail_error(&st, &t!("Profil indisponible", "Profile unavailable")),
    };
    if info.get("sub").and_then(Value::as_str) != Some(user.as_str()) {
        return mail_error(
            &st,
            &t!("Le compte connecté n'est pas celui du hub.", "This account isn't the one signed in to the hub."),
        );
    }
    if info.get("mailbox").and_then(Value::as_str).is_none_or(str::is_empty) {
        return mail_error(&st, &t!("Aucune boîte mail n'est liée à ton compte.", "No mailbox is linked to your account."));
    }
    st.mail.store(&st, &user, tokens).await;
    let next = get("next");
    let next = if next.starts_with("/mail") { next } else { "/mail".into() };
    redirect(&format!("{}{next}", st.cfg.public_url), &[clear_cookie(FLOW_COOKIE, "/api/mail")])
}

/// POST /api/mail/disconnect : oublie le jeton (la session Stalwart côté hub ; rien à oublier sur le serveur du hub)
pub async fn disconnect(State(st): State<AppState>, headers: HeaderMap) -> Response {
    match route_of(&st, &headers).await.map(|c| c.route) {
        Ok(Route::Stalwart(user)) => st.mail.forget(&st, &user).await,
        Ok(Route::Hub(_)) => {}
        Err(r) => return *r,
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Remplace les URL du serveur mail (publiques chez Stalwart, relatives chez le serveur du hub) par celles du proxy
/// (le navigateur ne parle qu'au hub)
fn rewrite_session(mut s: Value) -> Value {
    let urls = [
        ("apiUrl", "/api/mail/jmap"),
        ("downloadUrl", "/api/mail/download/{accountId}/{blobId}/{name}?accept={type}"),
        ("uploadUrl", "/api/mail/upload/{accountId}"),
        ("eventSourceUrl", "/api/mail/events?types={types}&closeafter={closeafter}&ping={ping}"),
    ];
    if let Some(o) = s.as_object_mut() {
        for (k, v) in urls {
            o.insert(k.into(), json!(v));
        }
        if let Some(caps) = o.get_mut("capabilities").and_then(Value::as_object_mut) {
            // WebSocket direct vers Stalwart : non relayé
            caps.remove("urn:ietf:params:jmap:websocket");
        }
    }
    s
}

/// GET /api/mail/session : session JMAP (comptes, capacités) aux URL du proxy
pub async fn session(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Caller { route, .. } = match route_of(&st, &headers).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let ip = client_ip(&headers);
    let res = st
        .mail
        .forward(&st, &route, ip.as_deref(), |c, up| c.get(format!("{up}/jmap/session")).timeout(Duration::from_secs(20)), true)
        .await;
    let res = match res {
        Ok(r) => r,
        Err(f) => return f.into_response(),
    };
    if !res.status().is_success() {
        return Fail::Upstream(t!("Session JMAP refusée ({})", "JMAP session refused ({})", res.status().as_u16()))
            .into_response();
    }
    match res.json::<Value>().await {
        Ok(s) => ([(header::CACHE_CONTROL, "no-store")], axum::Json(rewrite_session(s))).into_response(),
        Err(_) => Fail::Upstream(t!("Session JMAP illisible", "Unreadable JMAP session")).into_response(),
    }
}

/// POST /api/mail/jmap : requête JMAP relayée telle quelle
pub async fn api(State(st): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    let Caller { account: user, route } = match route_of(&st, &headers).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    // Corps lu seulement après l'authentification, dans un budget mémoire commun à toutes les requêtes en cours
    let announced = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok());
    if announced.is_some_and(|n| n > MAX_REQUEST) {
        return too_large(t!("Requête trop grosse (10 Mo maximum)", "Request too large (10 MB max)"));
    }
    let kib = u32::try_from(announced.unwrap_or(MAX_REQUEST).div_ceil(1024).max(1)).unwrap_or(BODY_BUDGET_KIB);
    let Some(Reserved { slot, memory }) = st.mail.reserve(&user, kib).await else { return busy() };
    let body = match receive(body, announced.unwrap_or(0), st.mail.pace).await {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let until = Instant::now() + REQUEST_LIMIT;
    let ip = client_ip(&headers);
    let res = st
        .mail
        .forward(
            &st,
            &route,
            ip.as_deref(),
            |c, up| {
                c.post(format!("{up}/jmap/"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .timeout(REQUEST_LIMIT)
                    .body(body.clone())
            },
            true,
        )
        .await;
    drop((body, memory));
    relay(res, &[header::CONTENT_TYPE], &[(header::CACHE_CONTROL, "no-store")], Some(until), slot)
}

/// Corps d'une requête JMAP, lu en entier au débit demandé par `pace` ; `announced` = taille annoncée (0 : inconnue)
async fn receive(body: Body, announced: usize, pace: Pace) -> Result<Bytes, Box<Response>> {
    let start = Instant::now();
    let mut chunks = body.into_data_stream();
    let mut out = Vec::with_capacity(announced.min(MAX_REQUEST));
    loop {
        match timeout_at(start + pace.allowed(out.len()), chunks.next()).await {
            Ok(None) => return Ok(out.into()),
            Ok(Some(Ok(c))) if out.len() + c.len() <= MAX_REQUEST => out.extend_from_slice(&c),
            Ok(Some(_)) => {
                return Err(Box::new(too_large(t!(
                    "Requête trop grosse (10 Mo maximum) ou interrompue",
                    "Request too large (10 MB max) or interrupted"
                ))));
            }
            // Pas de 408 : certains navigateurs renvoient alors la requête d'eux-mêmes
            Err(_) => {
                return Err(Box::new(
                    ApiError::BadRequest(t!(
                        "Connexion trop lente : requête interrompue, réessaie",
                        "Connection too slow: request interrupted, try again"
                    ))
                    .into_response(),
                ));
            }
        }
    }
}

/// 429 : la SPA réessaie d'elle-même une requête JMAP
fn busy() -> Response {
    ApiError::Status(
        StatusCode::TOO_MANY_REQUESTS,
        t!("Trop de transferts en cours sur ton compte, réessaie", "Too many transfers in progress on your account, try again"),
    )
    .into_response()
}

fn too_large(msg: String) -> Response {
    ApiError::Status(StatusCode::PAYLOAD_TOO_LARGE, msg).into_response()
}

/// Réponse du serveur mail renvoyée en flux, avec les seuls en-têtes choisis
fn relay(
    res: Result<reqwest::Response, Fail>,
    keep: &[header::HeaderName],
    extra: &[(header::HeaderName, &str)],
    until: Option<Instant>,
    slot: OwnedSemaphorePermit,
) -> Response {
    let res = match res {
        Ok(r) => r,
        Err(f) => return f.into_response(),
    };
    let status = StatusCode::from_u16(res.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out = Response::builder().status(status);
    for k in keep {
        if let Some(v) = res.headers().get(k.as_str()).and_then(|v| HeaderValue::from_bytes(v.as_bytes()).ok()) {
            out = out.header(k, v);
        }
    }
    for (k, v) in extra {
        out = out.header(k, *v);
    }
    out.body(stream_out(res, until, slot)).unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

/// Corps de la réponse, en flux. La lecture chez le serveur mail et la place du compte s'arrêtent à `until`, même si
/// le navigateur ne lit plus ; une réponse coupée finit en erreur, jamais comme une réponse complète.
fn stream_out(res: reqwest::Response, until: Option<Instant>, slot: OwnedSemaphorePermit) -> Body {
    // `None` marque la fin normale
    let (tx, rx) = tokio::sync::mpsc::channel::<Option<reqwest::Result<Bytes>>>(1);
    tokio::spawn(async move {
        let _slot = slot;
        let copy = async move {
            let mut chunks = std::pin::pin!(res.bytes_stream());
            loop {
                let item = tokio::select! {
                    () = tx.closed() => return,
                    item = chunks.next() => item,
                };
                let last = !matches!(item, Some(Ok(_)));
                if tx.send(item).await.is_err() || last {
                    return;
                }
            }
        };
        match until {
            Some(t) => drop(timeout_at(t, copy).await),
            None => copy.await,
        }
    });
    Body::from_stream(stream::unfold(rx, |mut rx| async move {
        match rx.recv().await {
            Some(Some(item)) => Some((item.map_err(std::io::Error::other), rx)),
            Some(None) => None,
            None => Some((Err(std::io::Error::other("relais interrompu")), rx)),
        }
    }))
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

#[derive(Deserialize)]
pub struct DownloadQuery {
    accept: Option<String>,
    /// 1 = affichage dans la page (images matricielles seulement)
    inline: Option<String>,
}

/// GET /api/mail/download/{account}/{blob}/{name} : pièce jointe ou image du message
pub async fn download(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((account, blob, name)): Path<(String, String, String)>,
    Query(q): Query<DownloadQuery>,
) -> Response {
    let Caller { account: user, route } = match route_of(&st, &headers).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    if !valid_id(&account) || !valid_id(&blob) {
        return ApiError::BadRequest(t!("Identifiant invalide", "Invalid ID")).into_response();
    }
    let accept = q
        .accept
        .filter(|a| a.len() < 128 && a.contains('/') && !a.contains(['\r', '\n']))
        .unwrap_or_else(|| "application/octet-stream".into());
    let inline = q.inline.as_deref() == Some("1") && INLINE_TYPES.contains(&accept.to_ascii_lowercase().as_str());
    let ip = client_ip(&headers);
    let path = format!("/jmap/download/{account}/{blob}/{}?accept={}", enc(&name), enc(&accept));
    let get = |c: &reqwest::Client, up: &str| c.get(format!("{up}{path}")).timeout(DOWNLOAD_LIMIT);
    let place = st.mail.share(&user).downloads.clone().acquire_owned();
    let Ok(Ok(slot)) = timeout(DOWNLOAD_LIMIT, place).await else { return busy() };
    let until = Instant::now() + DOWNLOAD_LIMIT;
    let res = st.mail.forward(&st, &route, ip.as_deref(), get, true).await;
    let res = match res {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            return ApiError::Status(
                StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
                t!("Fichier introuvable", "File not found"),
            )
            .into_response();
        }
        Err(f) => return f.into_response(),
    };
    let safe_name: String = name.chars().filter(|c| !c.is_control() && *c != '"' && *c != '\\').take(200).collect();
    let disposition = if inline {
        "inline".to_string()
    } else {
        format!(
            "attachment; filename=\"{}\"; filename*=UTF-8''{}",
            safe_name.replace(|c: char| !c.is_ascii(), "_"),
            enc(&safe_name)
        )
    };
    let ctype = if inline { accept } else { "application/octet-stream".into() };
    let mut out = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, ctype)
        .header(header::CONTENT_DISPOSITION, disposition)
        .header("X-Content-Type-Options", "nosniff")
        .header("Content-Security-Policy", "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox")
        // Un blob JMAP ne change jamais : cache privé du navigateur
        .header(header::CACHE_CONTROL, "private, max-age=86400, immutable");
    if let Some(len) = res.headers().get(header::CONTENT_LENGTH) {
        out = out.header(header::CONTENT_LENGTH, len.clone());
    }
    out.body(stream_out(res, Some(until), slot)).unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

/// POST /api/mail/upload/{account} : envoi d'une pièce jointe, en flux (non rejouable : jeton vérifié avant)
pub async fn upload(State(st): State<AppState>, headers: HeaderMap, Path(account): Path<String>, body: Body) -> Response {
    let Caller { account: user, route } = match route_of(&st, &headers).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    if !valid_id(&account) {
        return ApiError::BadRequest(t!("Compte invalide", "Invalid account")).into_response();
    }
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|n| n > MAX_UPLOAD)
    {
        return too_large(t!("Fichier trop gros (50 Mo maximum)", "File too large (50 MB max)"));
    }
    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() < 128)
        .unwrap_or("application/octet-stream")
        .to_string();
    let ip = client_ip(&headers);
    let Ok(slot) = st.mail.share(&user).uploads.clone().try_acquire_owned() else { return busy() };
    let until = Instant::now() + UPLOAD_LIMIT;
    let body = Mutex::new(Some(reqwest::Body::wrap_stream(attachment(body, st.mail.pace))));
    let res = st
        .mail
        .forward(
            &st,
            &route,
            ip.as_deref(),
            |c, up| {
                let rb = c.post(format!("{up}/jmap/upload/{account}/")).header(header::CONTENT_TYPE, ctype.as_str());
                let rb = rb.timeout(UPLOAD_LIMIT);
                match body.lock().expect("corps").take() {
                    Some(b) => rb.body(b),
                    None => rb,
                }
            },
            false,
        )
        .await;
    relay(res, &[header::CONTENT_TYPE], &[(header::CACHE_CONTROL, "no-store")], Some(until), slot)
}

/// Pièce jointe en flux : s'arrête au-delà de 50 Mo (aussi sans Content-Length) ou après un trop long silence
fn attachment(body: Body, pace: Pace) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> + Send + 'static {
    stream::try_unfold((body.into_data_stream(), 0usize), move |(mut chunks, seen)| async move {
        match timeout(pace.silence, chunks.next()).await {
            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "envoi interrompu")),
            Ok(None) => Ok(None),
            Ok(Some(Err(e))) => Err(std::io::Error::other(e)),
            Ok(Some(Ok(c))) if seen + c.len() > MAX_UPLOAD => Err(std::io::Error::other("fichier trop gros")),
            Ok(Some(Ok(c))) => {
                let seen = seen + c.len();
                Ok(Some((c, (chunks, seen))))
            }
        }
    })
}

#[derive(Deserialize)]
pub struct EventsQuery {
    types: Option<String>,
    closeafter: Option<String>,
    ping: Option<String>,
}

/// GET /api/mail/events : changements en direct (EventSource JMAP), relayés en flux
pub async fn events(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<EventsQuery>) -> Response {
    let Caller { account: user, route } = match route_of(&st, &headers).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let types = q
        .types
        .filter(|t| t.len() < 200 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b',' || b == b'*'))
        .unwrap_or_else(|| "*".into());
    let closeafter = if q.closeafter.as_deref() == Some("state") { "state" } else { "no" };
    // Battement régulier : Cloudflare coupe une connexion muette au bout de 100 s
    let ping = q.ping.and_then(|p| p.parse::<u32>().ok()).filter(|p| (10..=90).contains(p)).unwrap_or(30);
    let ip = client_ip(&headers);
    let path = format!("/jmap/eventsource/?types={types}&closeafter={closeafter}&ping={ping}");
    let get = |c: &reqwest::Client, up: &str| c.get(format!("{up}{path}")).header(header::ACCEPT, "text/event-stream");
    let Ok(slot) = st.mail.share(&user).events.clone().try_acquire_owned() else { return busy() };
    let res = st.mail.forward(&st, &route, ip.as_deref(), get, true).await;
    relay(
        res,
        &[header::CONTENT_TYPE],
        &[(header::CACHE_CONTROL, "no-cache, no-store"), (header::HeaderName::from_static("x-accel-buffering"), "no")],
        None,
        slot,
    )
}

#[cfg(test)]
impl Mail {
    /// Tests : jeton posé directement (sans passer par le serveur d'identité)
    pub async fn set_test_token(&self, st: &AppState, user: &str, access: &str, refresh: Option<&str>, expires_in: i64) {
        self.store(
            st,
            user,
            Tokens { access: access.into(), refresh: refresh.map(str::to_string), expires_at: crate::jwe::now() + expires_in },
        )
        .await;
    }

    pub fn set_upstream(&mut self, url: &str) {
        self.upstream = url.into();
    }

    /// Tests : aucun délai accordé, un corps qui n'est pas déjà là est en retard
    pub fn set_no_patience(&mut self) {
        self.pace = Pace { grace: Duration::ZERO, silence: Duration::ZERO, ..PACE };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    #[test]
    fn session_aux_url_du_proxy() {
        let s = rewrite_session(json!({
            "apiUrl": "https://mail.example.com/jmap/",
            "downloadUrl": "https://mail.example.com/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
            "uploadUrl": "https://mail.example.com/jmap/upload/{accountId}/",
            "eventSourceUrl": "https://mail.example.com/jmap/eventsource/?types={types}&closeafter={closeafter}&ping={ping}",
            "capabilities": { "urn:ietf:params:jmap:core": {}, "urn:ietf:params:jmap:websocket": { "url": "wss://mail.example.com/jmap/ws" } },
            "accounts": { "e": { "name": "alice@test.local" } }
        }));
        assert_eq!(s["apiUrl"], "/api/mail/jmap");
        assert_eq!(s["downloadUrl"], "/api/mail/download/{accountId}/{blobId}/{name}?accept={type}");
        assert_eq!(s["uploadUrl"], "/api/mail/upload/{accountId}");
        assert!(s["eventSourceUrl"].as_str().unwrap().starts_with("/api/mail/events?"));
        assert!(s["capabilities"].get("urn:ietf:params:jmap:websocket").is_none());
        assert_eq!(s["accounts"]["e"]["name"], "alice@test.local");
    }

    #[test]
    fn identifiants_et_ip() {
        assert!(valid_id("e") && valid_id("Gab12-_x"));
        assert!(!valid_id("") && !valid_id("../x") && !valid_id("a/b") && !valid_id("a b"));
        let ip = |xff: &'static str, cf: Option<&'static str>| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-for", HeaderValue::from_static(xff));
            if let Some(cf) = cf {
                h.insert("cf-connecting-ip", HeaderValue::from_static(cf));
            }
            client_ip(&h)
        };
        // Pair vu par Traefik = dernier X-Forwarded-For
        assert_eq!(ip("203.0.113.9, 198.51.100.4", None).as_deref(), Some("198.51.100.4"));
        // Arrivée par Cloudflare (v4 et v6) : IP annoncée par Cloudflare
        assert_eq!(ip("162.158.12.1", Some("2001:db8::1")).as_deref(), Some("2001:db8::1"));
        assert_eq!(ip("2a06:98c1::5", Some("203.0.113.9")).as_deref(), Some("203.0.113.9"));
        // En direct sur le VPS : l'en-tête Cloudflare est ignoré
        assert_eq!(ip("198.51.100.4", Some("203.0.113.9")).as_deref(), Some("198.51.100.4"));
        assert_eq!(ip("pas une ip", None), None);
        assert!(
            in_cidr("104.16.0.1".parse().unwrap(), "104.16.0.0/13") && !in_cidr("104.24.0.1".parse().unwrap(), "104.16.0.0/13")
        );
    }

    #[test]
    fn debit_demande() {
        assert_eq!(PACE.allowed(0), Duration::from_secs(30));
        // Chaque octet reçu donne du temps : une minute de plus pour 480 Kio, à 64 kbit/s
        assert_eq!(PACE.allowed(480 * 1024), Duration::from_secs(90));
        assert!(PACE.allowed(MAX_REQUEST) > Duration::from_secs(20 * 60));
    }

    #[tokio::test]
    async fn corps_recu_dans_le_delai() {
        let late = Pace { grace: Duration::ZERO, silence: Duration::ZERO, ..PACE };
        let part = |b: &'static [u8]| Ok::<_, std::io::Error>(Bytes::from_static(b));
        let complete = || Body::from_stream(stream::iter([part(b"ab"), part(b"cd")]));
        let unfinished = || Body::from_stream(stream::iter([part(b"ab")]).chain(stream::pending()));
        assert_eq!(receive(complete(), 4, late).await.unwrap(), "abcd");
        let quick = Pace { rate: u32::MAX, ..late };
        assert_eq!(receive(unfinished(), 4, quick).await.unwrap_err().status(), StatusCode::BAD_REQUEST);

        let got: Vec<_> = attachment(complete(), late).collect().await;
        assert!(got.len() == 2 && got.iter().all(Result::is_ok));
        let got: Vec<_> = attachment(unfinished(), late).collect().await;
        assert!(got.len() == 2 && got[1].as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::TimedOut));
    }

    #[tokio::test]
    async fn part_de_chaque_compte() {
        let mail = Mail::open(&crate::config::Config::test());
        let full = u32::try_from(MAX_REQUEST.div_ceil(1024)).unwrap();
        let held = mail.reserve("a", full).now_or_never().flatten().expect("première requête");
        // Les autres requêtes du même compte : les petites passent, la grosse attend sans gêner personne
        let small: Vec<_> = (1..ACCOUNT_REQUESTS - 1).map(|_| mail.reserve("a", 1).now_or_never().flatten().unwrap()).collect();
        let mut second = Box::pin(mail.reserve("a", full));
        assert!(second.as_mut().now_or_never().is_none());
        assert!(mail.reserve("b", full).now_or_never().flatten().is_some());
        drop(held);
        assert!(second.await.is_some());
        drop(small);
        // Nombre de relais simultanés, compte par compte
        let slots: Vec<_> = (0..ACCOUNT_REQUESTS).map(|_| mail.reserve("a", 1).now_or_never().flatten().unwrap()).collect();
        assert!(mail.reserve("a", 1).now_or_never().is_none());
        assert!(mail.reserve("b", 1).now_or_never().flatten().is_some());
        drop(slots);
        assert_eq!(mail.bodies.available_permits(), BODY_BUDGET_KIB as usize);
    }

    #[tokio::test]
    async fn reponse_relayee_jusqu_au_delai() {
        let guard = |f| timeout(Duration::from_secs(10), f);
        let response = || {
            let parts = ["un ", "deux ", "trois"].map(|p| Ok::<_, std::io::Error>(Bytes::from_static(p.as_bytes())));
            reqwest::Response::from(axum::http::Response::new(reqwest::Body::wrap_stream(stream::iter(parts))))
        };
        let slots = Arc::new(Semaphore::new(1));
        let slot = || slots.clone().try_acquire_owned().expect("place libre");
        let body = stream_out(response(), None, slot());
        assert_eq!(axum::body::to_bytes(body, 100).await.unwrap(), "un deux trois");
        drop(guard(slots.clone().acquire_owned()).await.expect("place rendue à la fin"));

        // Délai passé, réponse pas lue : la place est rendue, et la réponse ne passe pas pour complète
        let body = stream_out(response(), Some(Instant::now()), slot());
        drop(guard(slots.clone().acquire_owned()).await.expect("place rendue au délai"));
        assert!(axum::body::to_bytes(body, 100).await.is_err());

        // Navigateur parti : place rendue aussi, sans délai
        drop(stream_out(response(), None, slot()));
        drop(guard(slots.clone().acquire_owned()).await.expect("place rendue au départ"));
    }
}
