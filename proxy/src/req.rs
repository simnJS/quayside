//! Types HTTP communs : corps en flux, contexte d'une requête, réponses générées par le proxy.

use std::net::IpAddr;

use bytes::Bytes;
use http::{HeaderValue, Method, Response, StatusCode, header};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Corps en flux (jamais mis en mémoire en entier) : requête du client, réponse du serveur, ou réponse du proxy
pub type Body = UnsyncBoxBody<Bytes, BoxError>;

pub fn full(data: impl Into<Bytes>) -> Body {
    Full::new(data.into()).map_err(|never| match never {}).boxed_unsync()
}

pub fn empty() -> Body {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

/// Contexte d'une requête, rempli par le serveur avant les middlewares
#[derive(Clone, Debug)]
pub struct Ctx {
    /// IP réelle du client : `CF-Connecting-IP` si le pair TCP est une plage de Cloudflare, sinon le pair
    pub client_ip: IpAddr,
    /// Pair TCP (Cloudflare pour un hôte proxifié)
    pub peer_ip: IpAddr,
    /// Requête reçue en HTTPS
    pub tls: bool,
    /// Hôte demandé : en minuscules, sans port
    pub host: String,
    /// Point d'entrée (`web` ou `websecure`)
    pub entrypoint: &'static str,
    /// Routeur qualifié choisi (`hub@docker`)
    pub router: String,
    /// Méthode de la requête d'origine
    pub method: Method,
    /// En-tête `Origin` de la requête d'origine (CORS, appliqué en phase réponse)
    pub origin: Option<HeaderValue>,
}

impl Ctx {
    /// `https` ou `http`, pour reconstruire l'URL d'origine
    pub fn scheme(&self) -> &'static str {
        if self.tls { "https" } else { "http" }
    }
}

/// Réponse texte générée par le proxy (erreurs, 404…), comme Traefik : `text/plain`, `nosniff`
pub fn text(status: StatusCode, msg: &str) -> Response<Body> {
    let mut r = Response::new(full(format!("{msg}\n")));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    r
}

/// Redirection avec `Location`
pub fn redirect(status: StatusCode, location: &str) -> Response<Body> {
    let mut r = Response::new(empty());
    *r.status_mut() = status;
    if let Ok(v) = HeaderValue::from_str(location) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}
