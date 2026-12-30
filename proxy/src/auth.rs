//! Forward-auth (`sso@docker`) : appel du serveur d'identité du hub (`http://auth:8081/fa/check`), connexions gardées
//! ouvertes ; et fermeture temporaire des sites publics (app de l'identité en mode `closed`).
//!
//! Le proxy tourne dans son propre conteneur : il n'appelle pas `idp::web::forward::verify` en direct (il lui faudrait
//! la base de l'identité et `IDP_SECRET_KEY`, qui déchiffre aussi les clés de signature : l'exposition sur Internet
//! resterait au seul conteneur du hub). L'aller-retour local garde les connexions ouvertes : ~0,1 ms.
//!
//! Comme Traefik sans `trustForwardHeader` : en-têtes du client transmis (Cookie compris), puis `X-Forwarded-Proto`,
//! `-Host`, `-Uri`, `-Method`, `-For` posés par le proxy. Réponse 2xx : les `authResponseHeaders` remplacent ceux de
//! la requête (le client ne peut pas les forger) ; sinon la réponse de l'identité est rendue telle quelle (redirection
//! vers la connexion, page « accès refusé » ou « fermé », cookies). Identité injoignable : 503, **jamais ouvert**.
//!
//! L'identité juge ce que le routeur a vu : même hôte, même chemin. Une requête dont l'hôte ou l'adresse ne tient pas
//! dans un en-tête (ASCII imprimable) est refusée ici : 400, sans appel à l'identité, qui la refuserait aussi.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use regex::Regex;

use crate::middleware::{Flow, Pass};
use crate::model;
use crate::req::{Body, BoxError, Ctx};

/// Client HTTP partagé vers le serveur d'identité (connexions gardées ouvertes)
#[derive(Clone)]
pub struct AuthClient {
    client: Client<HttpConnector, Empty<Bytes>>,
    timeout: Duration,
}

impl AuthClient {
    pub fn new(timeout: Duration) -> Self {
        let mut b = Client::builder(TokioExecutor::new());
        b.pool_idle_timeout(Duration::from_secs(90)).pool_max_idle_per_host(32).pool_timer(TokioTimer::new());
        Self { client: b.build(crate::forward::connector(Duration::from_secs(5))), timeout }
    }
}

impl Default for AuthClient {
    fn default() -> Self {
        Self::new(Duration::from_secs(10))
    }
}

/// Middleware `forwardauth` compilé
pub struct ForwardAuth {
    pub cfg: model::ForwardAuth,
    pub client: AuthClient,
    address: http::Uri,
    response_headers: Vec<HeaderName>,
    response_regex: Option<Regex>,
    request_headers: Vec<HeaderName>,
}

/// En-têtes jamais transmis au serveur d'authentification (saut, corps : la vérification est un GET sans corps)
const NOT_FORWARDED: [&str; 11] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "host",
];

impl ForwardAuth {
    pub fn new(cfg: &model::ForwardAuth, client: &AuthClient) -> Result<Self, String> {
        let address: http::Uri = cfg.address.parse().map_err(|e| format!("invalid address {:?}: {e}", cfg.address))?;
        if address.scheme_str() != Some("http") || address.authority().is_none() {
            return Err(format!("address {:?}: only http://host:port/… is supported", cfg.address));
        }
        let names = |list: &[String]| -> Result<Vec<HeaderName>, String> {
            list.iter()
                .filter(|h| !h.trim().is_empty())
                .map(|h| HeaderName::from_bytes(h.trim().as_bytes()).map_err(|_| format!("invalid header {h:?}")))
                .collect()
        };
        let response_regex = match &cfg.auth_response_headers_regex {
            Some(r) if !r.is_empty() => Some(Regex::new(&format!("(?i){r}")).map_err(|e| format!("invalid regex: {e}"))?),
            _ => None,
        };
        Ok(Self {
            address,
            response_headers: names(&cfg.auth_response_headers)?,
            response_regex,
            request_headers: names(&cfg.auth_request_headers)?,
            cfg: cfg.clone(),
            client: client.clone(),
        })
    }

    pub async fn on_request(&self, req: &mut Request<Body>, ctx: &Ctx, pass: &mut Pass) -> Flow {
        let Some(check) = self.check_request(req, ctx) else {
            tracing::debug!(router = %ctx.router, "forward-auth: unreadable host or address");
            return Flow::Respond(crate::req::text(StatusCode::BAD_REQUEST, "400 Bad Request"));
        };
        let resp = match tokio::time::timeout(self.client.timeout, self.client.client.request(check)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                tracing::warn!(router = %ctx.router, "forward-auth unreachable ({}): {e:#}", self.cfg.address);
                return Flow::Respond(unavailable());
            }
            Err(_) => {
                tracing::warn!(router = %ctx.router, "forward-auth: no answer within {:?} ({})", self.client.timeout, self.cfg.address);
                return Flow::Respond(unavailable());
            }
        };
        if !resp.status().is_success() {
            // Réponse de l'identité rendue au client (302 vers la connexion + cookie d'état, pages, 401…)
            let (mut parts, body) = resp.into_parts();
            crate::forward::strip_hop_headers(&mut parts.headers, false);
            parts.headers.remove(header::CONTENT_LENGTH);
            let bytes = match tokio::time::timeout(self.client.timeout, body.collect()).await {
                Ok(Ok(b)) => b.to_bytes(),
                _ => return Flow::Respond(unavailable()),
            };
            let mut out = Response::from_parts(parts, crate::req::full(bytes));
            out.headers_mut().remove(header::TRANSFER_ENCODING);
            return Flow::Respond(out);
        }
        let h = req.headers_mut();
        for name in &self.response_headers {
            h.remove(name);
            for v in resp.headers().get_all(name) {
                h.append(name.clone(), v.clone());
            }
        }
        if let Some(re) = &self.response_regex {
            for (name, v) in resp.headers() {
                if re.is_match(name.as_str()) {
                    h.remove(name);
                    h.append(name.clone(), v.clone());
                }
            }
        }
        if !self.cfg.add_auth_cookies_to_response.is_empty() {
            for v in resp.headers().get_all(header::SET_COOKIE) {
                let name = v.to_str().ok().and_then(|s| s.split('=').next()).map(str::trim).unwrap_or_default();
                if self.cfg.add_auth_cookies_to_response.iter().any(|c| c == name) {
                    pass.add_response_headers.push((header::SET_COOKIE, v.clone()));
                }
            }
        }
        Flow::Next
    }

    pub fn on_response(&self, resp: &mut Response<Body>) {
        let _ = resp;
    }

    /// Requête de vérification : GET sans corps vers l'adresse, avec les en-têtes du client et les `X-Forwarded-*`,
    /// tous posés ; `None` (refus) si l'un d'eux ne peut pas l'être
    fn check_request(&self, req: &Request<Body>, ctx: &Ctx) -> Option<Request<Empty<Bytes>>> {
        let mut out = Request::new(Empty::new());
        *out.method_mut() = Method::GET;
        *out.uri_mut() = self.address.clone();
        let h = out.headers_mut();
        for (name, v) in req.headers() {
            let allowed = if self.request_headers.is_empty() {
                !NOT_FORWARDED.contains(&name.as_str())
            } else {
                self.request_headers.contains(name)
            };
            if allowed {
                h.append(name.clone(), v.clone());
            }
        }
        if !self.cfg.trust_forward_header {
            for n in ["x-forwarded-proto", "x-forwarded-host", "x-forwarded-uri", "x-forwarded-method", "x-forwarded-for"] {
                h.remove(n);
            }
        }
        if !crate::net::is_cloudflare(ctx.peer_ip) {
            h.remove("cf-connecting-ip");
        }
        let uri = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        for (name, value) in [
            ("x-forwarded-proto", ctx.scheme()),
            ("x-forwarded-host", &forwarded_host(req)?),
            ("x-forwarded-uri", uri),
            ("x-forwarded-method", ctx.method.as_str()),
            ("x-forwarded-for", &ctx.peer_ip.to_canonical().to_string()),
        ] {
            // `to_str` : ASCII imprimable, comme l'identité lit ces en-têtes
            let value = HeaderValue::from_str(value).ok().filter(|v| v.to_str().is_ok())?;
            h.insert(name, value);
        }
        Some(out)
    }
}

/// Hôte jugé par l'identité : celui du routeur (minuscules, sans point final), avec le port s'il a été demandé
fn forwarded_host(req: &Request<Body>) -> Option<String> {
    let host = Some(crate::server::request_host(req)).filter(|h| !h.is_empty())?;
    let port = match req.uri().authority() {
        Some(a) => a.port().map(|p| p.as_str().to_string()),
        None => (req.headers().get(header::HOST)?.to_str().ok()?.rsplit_once(':'))
            .map(|(_, p)| p.to_string())
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
    };
    Some(match port {
        Some(p) => format!("{host}:{p}"),
        None => host,
    })
}

/// Identité injoignable ou trop lente : fermé, avec une page qui invite à réessayer
fn unavailable() -> Response<Body> {
    let mut r = crate::req::text(
        StatusCode::SERVICE_UNAVAILABLE,
        "503 Service Unavailable: sign-in is temporarily unavailable, try again in a few seconds.",
    );
    r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Sites publics fermés temporairement : hôtes dont l'app est en mode `closed` dans l'identité
/// (`GET http://auth:8081/fa/sites`), relus toutes les quelques secondes. Pour ces hôtes, les routeurs sans
/// forward-auth passent d'abord par `GET /fa/check?site=1` (page « fermé », les admins passent après connexion).
pub struct Sites {
    closed: ArcSwap<HashSet<String>>,
    /// Contrôle en mode site (aucun en-tête d'identité recopié vers l'app)
    check: Option<ForwardAuth>,
    url: String,
    cache: PathBuf,
}

#[derive(serde::Deserialize, serde::Serialize, Default)]
struct SitesDoc {
    closed: Vec<String>,
}

impl Sites {
    /// `cache` : dernière liste connue, relue au démarrage (sites gardés fermés si le hub est arrêté à ce moment)
    pub fn new(url: &str, check_url: &str, client: &AuthClient, cache: PathBuf) -> Self {
        let check = (!url.is_empty() && !check_url.is_empty())
            .then(|| ForwardAuth::new(&model::ForwardAuth { address: check_url.into(), ..Default::default() }, client).ok())
            .flatten();
        let initial: HashSet<String> = std::fs::read(&cache)
            .ok()
            .and_then(|b| serde_json::from_slice::<SitesDoc>(&b).ok())
            .map(|d| d.closed.into_iter().collect())
            .unwrap_or_default();
        Self { closed: ArcSwap::from_pointee(initial), check, url: url.to_string(), cache }
    }

    pub fn is_closed(&self, host: &str) -> bool {
        self.check.is_some() && self.closed.load().contains(host)
    }

    pub fn closed(&self) -> Vec<String> {
        let mut v: Vec<String> = self.closed.load().iter().cloned().collect();
        v.sort();
        v
    }

    /// Contrôle d'un site fermé : `Flow::Next` si l'identité laisse passer (admin connecté, ou site rouvert)
    pub async fn check(&self, req: &mut Request<Body>, ctx: &Ctx) -> Flow {
        match &self.check {
            Some(fa) => fa.on_request(req, ctx, &mut Pass::default()).await,
            None => Flow::Next,
        }
    }

    /// Tâche de fond : relit la liste toutes les `every`
    pub async fn run(self: Arc<Self>, client: AuthClient, every: Duration) {
        if self.check.is_none() {
            return;
        }
        let Ok(uri) = self.url.parse::<http::Uri>() else {
            tracing::error!("invalid PROXY_SITES_URL: {}", self.url);
            return;
        };
        let mut failing = false;
        loop {
            match fetch_sites(&client, &uri).await {
                Ok(list) => {
                    if failing {
                        tracing::info!("closed sites list readable again");
                        failing = false;
                    }
                    if *self.closed.load_full() != list {
                        let mut sorted: Vec<&String> = list.iter().collect();
                        sorted.sort();
                        tracing::info!("closed sites: {sorted:?}");
                        let doc = SitesDoc { closed: sorted.into_iter().cloned().collect() };
                        if let Ok(json) = serde_json::to_vec(&doc) {
                            let tmp = self.cache.with_extension("tmp");
                            if std::fs::write(&tmp, json).and_then(|_| std::fs::rename(&tmp, &self.cache)).is_err() {
                                tracing::warn!("closed sites list: cannot write {}", self.cache.display());
                            }
                        }
                        self.closed.store(Arc::new(list));
                    }
                }
                Err(e) => {
                    if !failing {
                        tracing::warn!("closed sites list unreadable ({}), keeping the last one: {e}", self.url);
                        failing = true;
                    }
                }
            }
            tokio::time::sleep(every).await;
        }
    }
}

async fn fetch_sites(client: &AuthClient, uri: &http::Uri) -> Result<HashSet<String>, BoxError> {
    let req = Request::get(uri.clone()).body(Empty::new())?;
    let resp = tokio::time::timeout(client.timeout, client.client.request(req)).await??;
    if !resp.status().is_success() {
        return Err(format!("status {}", resp.status()).into());
    }
    let body = tokio::time::timeout(client.timeout, resp.into_body().collect()).await??.to_bytes();
    let doc: SitesDoc = serde_json::from_slice(&body)?;
    Ok(doc.closed.into_iter().map(|h| h.to_ascii_lowercase()).collect())
}
