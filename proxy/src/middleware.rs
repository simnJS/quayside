//! Middlewares de Traefik pris en charge : compilation (regex, mots de passe, en-têtes), puis application en deux
//! phases, avec la sémantique du code de Traefik v3.7 (`pkg/middlewares/...`), sauf les écarts listés plus bas.
//!
//! - Phase requête, dans l'ordre du routeur (`on_request`) : modifie la requête, ou répond tout de suite
//!   (`Flow::Respond` : redirection, 401, préflight CORS, 403, 413, 429…) sans contacter le service.
//! - Phase réponse, en ordre inverse (`on_response`) : appelée par le serveur pour chaque middleware dont la phase
//!   requête a renvoyé `Flow::Next`, sur la réponse du service comme sur une réponse produite par un middleware placé
//!   plus loin. C'est ce que fait Traefik : chaque middleware y enveloppe le `ResponseWriter`
//!   (`middlewares.NewResponseModifier`), donc ses en-têtes de réponse (personnalisés, CORS, sécurité) s'appliquent à
//!   tout ce qui est écrit en aval, y compris une redirection, un 401 ou un préflight d'un middleware suivant. Le
//!   middleware qui répond lui-même ne passe pas par sa propre phase réponse (le préflight CORS d'un `headers` ne
//!   reçoit ni ses `customResponseHeaders` ni ses en-têtes de sécurité : Traefik répond avant d'envelopper).
//!
//! Réponses générées : mêmes statuts et mêmes corps que Traefik (texte du statut à la Go, sans `Content-Type` :
//! Traefik désactive la détection automatique de Go ; vérifié sur Traefik 3.7 pour les redirections).
//!
//! Écarts assumés avec Traefik :
//! - Chemins : la réécriture porte sur le chemin brut transmis (`req.uri()`), encodages conservés ; les préfixes de
//!   `stripprefix` sont comparés au chemin décodé puis retirés du chemin brut, comme Traefik (`encodedPrefixLen`).
//! - Regex : syntaxe de la crate `regex`, très proche de RE2 (Go). Seule différence utile : `\d`, `\w`, `\s`, `\b`
//!   sont Unicode ici et ASCII en Go, ce qui ne change rien sur une URL (ASCII). Une syntaxe refusée → `Err` (503).
//! - `ipallowlist`, `ratelimit`, `inflightreq` : toujours l'IP réelle du client (`ctx.client_ip`, déjà résolue
//!   derrière Cloudflare) ; `ipStrategy` (`depth`, `excludedIPs`) est ignorée (Traefik lirait `X-Forwarded-For`).
//!   `inflightreq` compte par IP (Traefik : par hôte demandé quand `sourceCriterion` est absent).
//! - `redirectscheme` : le schéma est celui de la connexion ; `X-Forwarded-Proto` du client est ignoré (Traefik,
//!   sans `trustedIPs`, l'écrase de toute façon par le vrai schéma).
//! - `buffering` : seulement les limites, sans mise en tampon (tout reste en flux) ; un corps sans `Content-Length`
//!   qui dépasse est coupé en cours de route (erreur de flux) au lieu d'un 413.
//! - `compress` : sans effet (voir `Kind::Noop`) ; `retry` : appliqué par le serveur (`Compiled::retry`).
//! - Middleware invalide, absent, ou option qui rendrait chaque requête en erreur (`replacepath` mal encodé) : `Err`
//!   à la compilation, le routeur répond 503 (fermé) au lieu d'être ignoré.
//! - `headers` : `customRequestHeaders.X-Forwarded-For=` (vide) supprime l'en-tête et pose `NoForwardedFor` dans les
//!   extensions de la requête, pour que le serveur n'en ajoute pas (équivalent de `req.Header[...] = nil` en Go).
//! - Redirections : `Location` = l'URL remplacée telle quelle (Traefik la repasse par `url.Parse` puis `String()`,
//!   ce qui ne change rien pour une URL valide).
//! - Une IPv6 littérale garde ses crochets dans l'URL de `redirectscheme` (Traefik les perdait).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine;
use bytes::Bytes;
use http::header::{self, HeaderMap};
use http::uri::{Authority, PathAndQuery};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body::{Body as _, Frame, SizeHint};
use http_body_util::BodyExt;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use regex::Regex;

use crate::model::{self, Middleware};
use crate::req::{Body, BoxError, Ctx, empty, full, text};

/// Ce dont la compilation a besoin
#[derive(Clone)]
pub struct Env {
    /// Client HTTP du forward-auth (connexions gardées ouvertes)
    pub auth: crate::auth::AuthClient,
}

/// Suite de la chaîne après la phase requête d'un middleware
pub enum Flow {
    /// Continuer (la requête a pu être modifiée)
    Next,
    /// Répondre tout de suite, sans contacter le service ; les middlewares déjà passés appliquent quand même leur
    /// phase réponse, en ordre inverse (comme Traefik pour les en-têtes et le CORS) ; celui qui répond, non
    Respond(Response<Body>),
}

/// État d'une requête qui traverse la chaîne : ce qui doit vivre ou s'appliquer jusqu'à la réponse
#[derive(Default)]
pub struct Pass {
    /// Objets gardés jusqu'à la fin de la réponse (jeton d'`InFlightReq`)
    pub guards: Vec<Box<dyn std::any::Any + Send + Sync>>,
    /// En-têtes à ajouter à la réponse (cookies du forward-auth, `addAuthCookiesToResponse`)
    pub add_response_headers: Vec<(HeaderName, HeaderValue)>,
}

/// Marqueur posé dans les extensions de la requête par un `headers` qui vide `X-Forwarded-For` : le serveur ne doit
/// alors pas ajouter cet en-tête à la requête transmise (comme `req.Header["X-Forwarded-For"] = nil` dans Traefik).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoForwardedFor;

/// Middleware prêt à l'emploi. L'état (seaux de `ratelimit`, compteur d'`inflightreq`) vit dans l'objet : le
/// serveur réutilise le même `Arc` tant que la définition ne change pas.
pub struct Compiled {
    pub name: String,
    kind: Kind,
}

impl std::fmt::Debug for Compiled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compiled").field("name", &self.name).finish_non_exhaustive()
    }
}

/// Forme compilée de chaque type (tout ce qui peut l'être est préparé ici, rien n'est recompilé par requête)
enum Kind {
    ForwardAuth(Box<crate::auth::ForwardAuth>),
    Headers(Box<HeadersMw>),
    /// `redirectregex` et `redirectscheme`
    Redirect(Box<Redirect>),
    BasicAuth(Box<BasicAuth>),
    /// Préfixes (déjà nettoyés des espaces) et leur valeur d'en-tête `X-Forwarded-Prefix`
    StripPrefix(Vec<(String, HeaderValue)>),
    StripPrefixRegex(Vec<Regex>),
    /// Préfixe déjà encodé pour un chemin brut
    AddPrefix(String),
    /// Nouveau chemin brut, déjà validé et encodé
    ReplacePath(String),
    ReplacePathRegex(Box<(Regex, String)>),
    IpAllowList(Vec<IpNet>),
    RateLimit(Box<RateLimit>),
    InFlightReq(InFlight),
    Buffering {
        max_request: Option<u64>,
        max_response: Option<u64>,
    },
    Retry {
        attempts: u32,
        interval: Duration,
    },
    /// Sans effet. `chain` (déplié par `resolve`, jamais appliqué directement) et `compress` : la compression n'est pas
    /// faite ici (passage tel quel). Une compression gzip en flux propre demande les mêmes règles que Traefik
    /// (Accept-Encoding pondéré, types exclus, taille minimale, `Vary`, `Content-Length`, HEAD, Range, SSE, vidage à
    /// chaque morceau).
    Noop,
}

impl Compiled {
    /// Phase requête. `pass.guards` doit vivre jusqu'à la fin du corps de la réponse (jeton d'`inflightreq`).
    pub async fn on_request(&self, req: &mut Request<Body>, ctx: &Ctx, pass: &mut Pass) -> Flow {
        match &self.kind {
            Kind::ForwardAuth(f) => f.on_request(req, ctx, pass).await,
            Kind::Headers(h) => h.on_request(req, ctx),
            Kind::Redirect(r) => r.on_request(req, ctx),
            Kind::BasicAuth(b) => b.on_request(req).await,
            Kind::StripPrefix(prefixes) => strip_prefix(req, prefixes),
            Kind::StripPrefixRegex(regexes) => strip_prefix_regex(req, regexes),
            Kind::AddPrefix(prefix) => {
                let path = format!("{prefix}{}", req.uri().path());
                set_path_or_400(req, &path)
            }
            Kind::ReplacePath(path) => {
                add_replaced_path(req);
                set_path_or_400(req, path)
            }
            Kind::ReplacePathRegex(rr) => replace_path_regex(req, &rr.0, &rr.1),
            Kind::IpAllowList(nets) => {
                let ip = ctx.client_ip.to_canonical();
                if nets.iter().any(|n| n.contains(ip)) { Flow::Next } else { Flow::Respond(plain(StatusCode::FORBIDDEN)) }
            }
            Kind::RateLimit(rl) => rl.on_request(ctx.client_ip.to_canonical()).await,
            Kind::InFlightReq(f) => f.on_request(ctx.client_ip.to_canonical(), pass),
            Kind::Buffering { max_request, .. } => match max_request.filter(|m| *m > 0) {
                Some(max) => limit_request(req, max),
                None => Flow::Next,
            },
            Kind::Retry { .. } | Kind::Noop => Flow::Next,
        }
    }

    /// Phase réponse (en-têtes `headers`, cookies du forward-auth, limite de `buffering`), seulement si `on_request` a
    /// renvoyé `Flow::Next`, en ordre inverse de la chaîne, aussi sur la réponse d'un middleware placé plus loin
    pub fn on_response(&self, resp: &mut Response<Body>, ctx: &Ctx) {
        match &self.kind {
            Kind::ForwardAuth(f) => f.on_response(resp),
            Kind::Headers(h) => h.on_response(resp, ctx),
            Kind::Buffering { max_response: Some(max), .. } if *max > 0 => limit_response(resp, ctx, *max),
            _ => {}
        }
    }

    /// `retry` : (tentatives, intervalle initial), appliqué par le serveur sur échec de connexion au service
    pub fn retry(&self) -> Option<(u32, Duration)> {
        match self.kind {
            Kind::Retry { attempts, interval } => Some((attempts, interval)),
            _ => None,
        }
    }
}

/// Compile un middleware (hors `chain`, déplié par `resolve` : sa forme compilée est sans effet)
pub fn compile(name: &str, def: &Middleware, env: &Env) -> Result<Compiled, String> {
    let kind = match def {
        Middleware::ForwardAuth(f) => Kind::ForwardAuth(Box::new(crate::auth::ForwardAuth::new(f, &env.auth)?)),
        Middleware::Headers(h) => Kind::Headers(Box::new(HeadersMw::new(h)?)),
        Middleware::RedirectRegex { regex, replacement, permanent } => Kind::Redirect(Box::new(Redirect {
            regex: compile_regex("redirectregex", regex)?,
            replacement: replacement.clone(),
            permanent: *permanent,
            scheme: false,
        })),
        Middleware::RedirectScheme { scheme, port, permanent } => {
            Kind::Redirect(Box::new(Redirect::scheme(scheme, port.as_deref(), *permanent)?))
        }
        Middleware::BasicAuth { users, realm, remove_header, header_field } => {
            Kind::BasicAuth(Box::new(BasicAuth::new(users, realm.as_deref(), *remove_header, header_field.as_deref())?))
        }
        Middleware::StripPrefix { prefixes } => Kind::StripPrefix(
            prefixes
                .iter()
                .map(|p| {
                    let p = p.trim();
                    Ok((p.to_string(), header_value("stripprefix", p)?))
                })
                .collect::<Result<_, String>>()?,
        ),
        Middleware::StripPrefixRegex { regex } => {
            Kind::StripPrefixRegex(regex.iter().map(|r| compile_regex("stripprefixregex", r.trim())).collect::<Result<_, _>>()?)
        }
        Middleware::AddPrefix { prefix } => {
            if prefix.is_empty() {
                return Err("addprefix: empty prefix".into());
            }
            // Traefik ajoute le préfixe au chemin décodé : il est donc encodé ici pour le chemin brut. Barre initiale
            // ajoutée ici (`ensureLeadingSlash(prefix + path)` avec un préfixe non vide)
            let prefix = percent_encode(prefix.as_bytes(), PATH_ESCAPE).to_string();
            Kind::AddPrefix(ensure_leading_slash(&prefix).into_owned())
        }
        Middleware::ReplacePath { path } => {
            let path = go_escaped_path(path).map_err(|e| format!("replacepath: invalid path {path:?} ({e})"))?;
            Kind::ReplacePath(ensure_leading_slash(&path).into_owned())
        }
        Middleware::ReplacePathRegex { regex, replacement } => {
            Kind::ReplacePathRegex(Box::new((compile_regex("replacepathregex", regex.trim())?, replacement.trim().to_string())))
        }
        Middleware::Chain { .. } | Middleware::Compress => Kind::Noop,
        Middleware::IpAllowList { source_range, .. } => {
            if source_range.is_empty() {
                return Err("ipallowlist: sourceRange is empty".into());
            }
            Kind::IpAllowList(source_range.iter().map(|r| IpNet::parse(r)).collect::<Result<_, _>>()?)
        }
        Middleware::RateLimit { average, burst, period_ms } => {
            Kind::RateLimit(Box::new(RateLimit::new(*average, *burst, *period_ms)))
        }
        Middleware::InFlightReq { amount } => Kind::InFlightReq(InFlight {
            amount: *amount,
            reject_body: Bytes::from(format!("max connections reached: {amount}")),
            counts: Arc::default(),
        }),
        Middleware::Buffering { max_request_body_bytes, max_response_body_bytes } => {
            Kind::Buffering { max_request: *max_request_body_bytes, max_response: *max_response_body_bytes }
        }
        Middleware::Retry { attempts, initial_interval_ms } => {
            if *attempts == 0 {
                return Err("retry: attempts must be greater than 0".into());
            }
            Kind::Retry { attempts: *attempts, interval: Duration::from_millis(*initial_interval_ms) }
        }
        Middleware::Invalid { reason } => return Err(reason.clone()),
    };
    Ok(Compiled { name: name.to_string(), kind })
}

/// Au-delà, une chaîne dépliée est refusée (chaînes imbriquées qui se multiplient)
const MAX_RESOLVED: usize = 256;

/// Liste des middlewares d'un routeur, chaînes dépliées dans l'ordre (cycle ou middleware absent = erreur)
pub fn resolve(
    names: &[String],
    defs: &BTreeMap<String, Middleware>,
    compiled: &BTreeMap<String, Result<Arc<Compiled>, String>>,
) -> Result<Vec<Arc<Compiled>>, String> {
    fn expand<'a>(
        name: &'a str,
        defs: &'a BTreeMap<String, Middleware>,
        compiled: &BTreeMap<String, Result<Arc<Compiled>, String>>,
        stack: &mut Vec<&'a str>,
        out: &mut Vec<Arc<Compiled>>,
    ) -> Result<(), String> {
        let def = defs.get(name).ok_or_else(|| format!("middleware {name} not found"))?;
        if let Middleware::Chain { middlewares } = def {
            if stack.contains(&name) {
                return Err(format!("chain cycle: {} → {name}", stack.join(" → ")));
            }
            stack.push(name);
            for m in middlewares {
                expand(m, defs, compiled, stack, out)?;
            }
            stack.pop();
            return Ok(());
        }
        match compiled.get(name) {
            Some(Ok(c)) if out.len() < MAX_RESOLVED => out.push(Arc::clone(c)),
            Some(Ok(_)) => return Err(format!("more than {MAX_RESOLVED} middlewares once the chains are expanded")),
            Some(Err(e)) => return Err(format!("middleware {name}: {e}")),
            None => return Err(format!("middleware {name} not compiled")),
        }
        Ok(())
    }

    let mut out = Vec::with_capacity(names.len());
    let mut stack = Vec::new();
    for name in names {
        expand(name, defs, compiled, &mut stack, &mut out)?;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------
// Outils communs

/// Texte d'un statut comme `http.StatusText` de Go (le 413 y a gardé son ancien nom)
fn go_status_text(status: StatusCode) -> &'static str {
    match status {
        StatusCode::PAYLOAD_TOO_LARGE => "Request Entity Too Large",
        _ => status.canonical_reason().unwrap_or(""),
    }
}

/// Réponse « texte du statut » sans `Content-Type`, comme les middlewares de Traefik (`rw.Write(StatusText)`)
fn plain(status: StatusCode) -> Response<Body> {
    let mut r = Response::new(full(go_status_text(status)));
    *r.status_mut() = status;
    r
}

fn compile_regex(kind: &str, src: &str) -> Result<Regex, String> {
    Regex::new(src).map_err(|e| format!("{kind}: invalid regex {src:?} ({e})"))
}

fn header_name(kind: &str, s: &str) -> Result<HeaderName, String> {
    HeaderName::from_bytes(s.as_bytes()).map_err(|_| format!("{kind}: invalid header name {s:?}"))
}

fn header_value(kind: &str, s: &str) -> Result<HeaderValue, String> {
    HeaderValue::from_str(s).map_err(|_| format!("{kind}: invalid header value {s:?}"))
}

/// Comparaison en temps constant (la longueur, elle, n'est pas secrète)
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Hôte tel que demandé (`req.Host` de Go) : `:authority` / forme absolue, sinon l'en-tête `Host`, port compris
fn request_host<B>(req: &Request<B>) -> &str {
    if let Some(a) = req.uri().authority() {
        return a.as_str();
    }
    req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("")
}

fn content_length(h: &HeaderMap) -> Option<u64> {
    h.get(header::CONTENT_LENGTH)?.to_str().ok()?.trim().parse().ok()
}

// ---------------------------------------------------------------------------------------------------------------
// Chemins (stripprefix, stripprefixregex, addprefix, replacepath, replacepathregex)

static X_FORWARDED_PREFIX: HeaderName = HeaderName::from_static("x-forwarded-prefix");
static X_REPLACED_PATH: HeaderName = HeaderName::from_static("x-replaced-path");
static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// Caractères échappés dans un chemin par Go (`shouldEscape`, mode `encodePath`) : tout sauf alphanumériques,
/// `-_.~` et `$&+,/:;=@`
const PATH_ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b'/')
    .remove(b':')
    .remove(b';')
    .remove(b'=')
    .remove(b'@');

fn ensure_leading_slash(s: &str) -> Cow<'_, str> {
    if s.is_empty() || s.starts_with('/') { Cow::Borrowed(s) } else { Cow::Owned(format!("/{s}")) }
}

/// Nombre d'octets du chemin brut qui correspondent à `decoded_len` octets décodés (`encodedPrefixLen` de Traefik)
fn encoded_prefix_len(raw: &str, decoded_len: usize) -> usize {
    let b = raw.as_bytes();
    let (mut i, mut decoded) = (0, 0);
    while i < b.len() && decoded < decoded_len {
        i += if b[i] == b'%' && i + 2 < b.len() { 3 } else { 1 };
        decoded += 1;
    }
    i
}

/// Chemin déjà propre (ce que vérifie Traefik avec `URL.JoinPath()` après une réécriture) : ni `.`, ni `..`, ni
/// segment vide sauf la barre finale
fn is_clean(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else { return false };
    let mut segments = rest.split('/').peekable();
    while let Some(seg) = segments.next() {
        if seg == "." || seg == ".." || (seg.is_empty() && segments.peek().is_some()) {
            return false;
        }
    }
    true
}

/// `url.PathUnescape` de Go : refuse un `%` qui n'est pas suivi de deux chiffres hexadécimaux
fn go_path_unescape(s: &str) -> Result<Cow<'_, [u8]>, String> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                let end = (i + 3).min(b.len());
                return Err(format!("invalid URL escape {:?}", String::from_utf8_lossy(&b[i..end])));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(percent_decode_str(s).into())
}

/// Chemin brut à transmettre pour un `RawPath` donné, comme `URL.EscapedPath()` de Go : gardé tel quel s'il est
/// correctement encodé, sinon réencodé depuis sa forme décodée
fn go_escaped_path(raw: &str) -> Result<String, String> {
    let decoded = go_path_unescape(raw)?;
    let valid = raw.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.~!$&'()*+,;=:@[]%/".contains(&c));
    Ok(if valid { raw.to_string() } else { percent_encode(&decoded, PATH_ESCAPE).to_string() })
}

/// Remplace le chemin brut de la requête (query conservée) ; un chemin vide devient `/` (`URL.RequestURI()` de Go)
fn set_path(req: &mut Request<Body>, path: &str) -> bool {
    let path = if path.is_empty() { "/" } else { path };
    let pq = match req.uri().query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    };
    let Ok(pq) = PathAndQuery::try_from(pq) else { return false };
    let mut parts = req.uri().clone().into_parts();
    parts.path_and_query = Some(pq);
    match Uri::from_parts(parts) {
        Ok(uri) => {
            *req.uri_mut() = uri;
            true
        }
        Err(_) => false,
    }
}

fn bad_request() -> Flow {
    Flow::Respond(text(StatusCode::BAD_REQUEST, go_status_text(StatusCode::BAD_REQUEST)))
}

fn set_path_or_400(req: &mut Request<Body>, path: &str) -> Flow {
    if set_path(req, path) { Flow::Next } else { bad_request() }
}

/// `X-Replaced-Path` : chemin brut avant réécriture (ajouté, comme `Header.Add`)
fn add_replaced_path(req: &mut Request<Body>) {
    if let Ok(v) = HeaderValue::from_str(req.uri().path()) {
        req.headers_mut().append(X_REPLACED_PATH.clone(), v);
    }
}

/// `stripprefix` : premier préfixe qui débute le chemin décodé, retiré du chemin brut ; 400 si le reste n'est pas un
/// chemin propre (`/api/../x` → `/../x`), comme Traefik
fn strip_prefix(req: &mut Request<Body>, prefixes: &[(String, HeaderValue)]) -> Flow {
    let found = {
        let raw = req.uri().path();
        let decoded: Cow<'_, [u8]> = percent_decode_str(raw).into();
        prefixes.iter().find_map(|(prefix, value)| {
            if !decoded.starts_with(prefix.as_bytes()) {
                return None;
            }
            let rest = raw.get(encoded_prefix_len(raw, prefix.len())..)?;
            Some((ensure_leading_slash(rest).into_owned(), value))
        })
    };
    let Some((path, value)) = found else { return Flow::Next };
    if !path.is_empty() && !is_clean(&path) {
        return bad_request();
    }
    req.headers_mut().append(X_FORWARDED_PREFIX.clone(), value.clone());
    set_path_or_400(req, &path)
}

/// `stripprefixregex` : première regex dont la correspondance (sur le chemin décodé) en est le début
fn strip_prefix_regex(req: &mut Request<Body>, regexes: &[Regex]) -> Flow {
    let found = {
        let raw = req.uri().path();
        let decoded: Cow<'_, [u8]> = percent_decode_str(raw).into();
        let Ok(path) = std::str::from_utf8(&decoded) else { return Flow::Next };
        regexes.iter().find_map(|re| {
            let prefix = re.find(path)?.as_str();
            if prefix.is_empty() || !path.starts_with(prefix) {
                return None;
            }
            let rest = raw.get(encoded_prefix_len(raw, prefix.len())..)?;
            Some((ensure_leading_slash(rest).into_owned(), HeaderValue::from_str(prefix).ok()))
        })
    };
    let Some((path, value)) = found else { return Flow::Next };
    if let Some(v) = value {
        req.headers_mut().append(X_FORWARDED_PREFIX.clone(), v);
    }
    if !path.is_empty() && !is_clean(&path) {
        return bad_request();
    }
    set_path_or_400(req, &path)
}

/// `replacepathregex` : sur le chemin brut ; 500 si le résultat est mal encodé, 400 s'il n'est pas propre
fn replace_path_regex(req: &mut Request<Body>, re: &Regex, replacement: &str) -> Flow {
    let replaced = {
        let raw = req.uri().path();
        if !re.is_match(raw) {
            return Flow::Next;
        }
        re.replace_all(raw, replacement).into_owned()
    };
    add_replaced_path(req);
    let path = match go_escaped_path(&replaced) {
        Ok(p) => ensure_leading_slash(&p).into_owned(),
        Err(e) => return Flow::Respond(text(StatusCode::INTERNAL_SERVER_ERROR, &e)),
    };
    if !path.is_empty() && !is_clean(&path) {
        return bad_request();
    }
    set_path_or_400(req, &path)
}

// ---------------------------------------------------------------------------------------------------------------
// redirectregex, redirectscheme

/// Motif de `redirectscheme` (Traefik : `uriPattern`), `\w` et `\d` en ASCII comme en Go
static SCHEME_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(https?://)?(\[[0-9A-Za-z_:.]+\]|[0-9A-Za-z_._-]+)?(:[0-9]+)?(.*)$").expect("redirectscheme pattern")
});

struct Redirect {
    regex: Regex,
    /// Remplacement à la Go (`$1`, `${1}`, `$nom`, `$$`) : même syntaxe que la crate `regex`
    replacement: String,
    permanent: bool,
    /// `redirectscheme` : URL reconstruite sans port par défaut (sinon : `redirectregex`)
    scheme: bool,
}

impl Redirect {
    fn scheme(scheme: &str, port: Option<&str>, permanent: bool) -> Result<Self, String> {
        if scheme.is_empty() {
            return Err("redirectscheme: target scheme missing".into());
        }
        let port = match port {
            Some(p) if !p.is_empty() && !(scheme == "http" && p == "80" || scheme == "https" && p == "443") => {
                format!(":{p}")
            }
            _ => String::new(),
        };
        Ok(Self { regex: SCHEME_PATTERN.clone(), replacement: format!("{scheme}://${{2}}{port}${{4}}"), permanent, scheme: true })
    }

    fn on_request(&self, req: &Request<Body>, ctx: &Ctx) -> Flow {
        let old = if self.scheme { client_request_url(req, ctx) } else { raw_url(req, ctx) };
        // `replace_all` rend la chaîne empruntée quand la regex ne trouve rien (`MatchString` faux chez Traefik)
        let new = match self.regex.replace_all(&old, self.replacement.as_str()) {
            Cow::Borrowed(_) => return Flow::Next,
            Cow::Owned(new) => new,
        };
        if new == old {
            return Flow::Next;
        }
        let Ok(location) = HeaderValue::try_from(new) else {
            return Flow::Respond(plain(StatusCode::INTERNAL_SERVER_ERROR));
        };
        // Traefik : 302/307 (301/308 si permanent), le second pour toute méthode autre que GET (HEAD compris)
        let status = match (self.permanent, req.method() == Method::GET) {
            (false, true) => StatusCode::FOUND,
            (false, false) => StatusCode::TEMPORARY_REDIRECT,
            (true, true) => StatusCode::MOVED_PERMANENTLY,
            (true, false) => StatusCode::PERMANENT_REDIRECT,
        };
        let mut r = plain(status);
        r.headers_mut().insert(header::LOCATION, location);
        Flow::Respond(r)
    }
}

fn path_and_query<B>(req: &Request<B>) -> &str {
    req.uri().path_and_query().map_or("/", |pq| pq.as_str())
}

/// URL d'origine pour `redirectregex` (`rawURL` de Traefik) : schéma de la connexion, hôte tel que demandé (port
/// compris s'il a été envoyé), chemin brut et query
fn raw_url<B>(req: &Request<B>, ctx: &Ctx) -> String {
    let (host, uri) = (request_host(req), path_and_query(req));
    let mut url = String::with_capacity(8 + host.len() + uri.len());
    url.push_str(ctx.scheme());
    url.push_str("://");
    url.push_str(host);
    url.push_str(uri);
    url
}

/// URL d'origine pour `redirectscheme` (`clientRequestURL` de Traefik) : port séparé de l'hôte, retiré s'il est
/// celui par défaut du schéma
fn client_request_url<B>(req: &Request<B>, ctx: &Ctx) -> String {
    let raw_host = request_host(req);
    let scheme = ctx.scheme();
    let (host, port) = match split_host_port(raw_host) {
        Some((h, p)) => (h, p),
        None => (raw_host, None),
    };
    let default_port = matches!((scheme, port), ("http", Some("80")) | ("https", Some("443")));
    let mut url = format!("{scheme}://{host}");
    if let Some(p) = port.filter(|_| !default_port) {
        url.push(':');
        url.push_str(p);
    }
    url.push_str(path_and_query(req));
    url
}

/// `net.SplitHostPort` de Go (simplifié) : `None` sans port. L'IPv6 garde ses crochets (Go les retire, et l'URL
/// redirigée devenait `http://::1/…`)
fn split_host_port(hostport: &str) -> Option<(&str, Option<&str>)> {
    let i = hostport.rfind(':')?;
    let (host, port) = (&hostport[..i], &hostport[i + 1..]);
    let inner = match host.strip_prefix('[') {
        Some(inner) => inner.strip_suffix(']')?,
        None if host.contains(':') => return None,
        None => host,
    };
    if inner.contains(['[', ']']) || port.contains(['[', ']']) {
        return None;
    }
    Some((host, Some(port)))
}

// ---------------------------------------------------------------------------------------------------------------
// headers : en-têtes personnalisés, CORS, sécurité

static TRUE: HeaderValue = HeaderValue::from_static("true");
static STAR: HeaderValue = HeaderValue::from_static("*");
static ORIGIN_VARY: HeaderValue = HeaderValue::from_static("Origin");

enum OriginRule {
    Exact(Box<[u8]>),
    Any,
}

/// `headers` compilé. Dans Traefik, le middleware « Header » (personnalisés + CORS) enveloppe « Secure » : en phase
/// requête, préflight CORS puis en-têtes de requête puis `allowedHosts` ; en phase réponse, en-têtes de sécurité puis
/// en-têtes de réponse personnalisés et CORS (qui gagnent donc sur les premiers).
struct HeadersMw {
    has_cors: bool,
    has_custom: bool,
    /// Valeur `None` : en-tête supprimé
    request: Vec<(HeaderName, Option<HeaderValue>)>,
    /// `customRequestHeaders.Host` non vide : hôte transmis (en-tête `Host` et `:authority`)
    host: Option<(HeaderValue, Option<Authority>)>,
    /// `customRequestHeaders.X-Forwarded-For=` (vide)
    no_forwarded_for: bool,
    response: Vec<(HeaderName, Option<HeaderValue>)>,
    credentials: bool,
    allow_headers: Option<HeaderValue>,
    /// `*` avec credentials : on renvoie `Access-Control-Request-Headers` du client
    allow_headers_echo: bool,
    allow_methods: Option<HeaderValue>,
    allow_methods_echo: bool,
    origins: Vec<OriginRule>,
    origin_regexes: Vec<Regex>,
    /// Absent si vide, ou `*` avec credentials (interdit par la norme : Traefik ne l'envoie pas)
    expose: Option<HeaderValue>,
    max_age: Option<HeaderValue>,
    vary: bool,
    secure: Option<Secure>,
}

struct Secure {
    /// Comparés sans casse à l'hôte demandé, port compris (comme `unrolled/secure`) ; vide = tout hôte
    allowed_hosts: Vec<String>,
    /// `Strict-Transport-Security`, envoyé seulement en HTTPS sauf `forceSTSHeader`
    sts: Option<HeaderValue>,
    force_sts: bool,
    /// En-têtes posés sur toute réponse (frame, nosniff, XSS, CSP, referrer, permissions)
    always: Vec<(HeaderName, HeaderValue)>,
}

fn non_empty(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|s| !s.is_empty())
}

fn non_empty_value(v: Option<&HeaderValue>) -> Option<&HeaderValue> {
    v.filter(|v| !v.is_empty())
}

impl HeadersMw {
    fn new(h: &model::Headers) -> Result<Self, String> {
        const K: &str = "headers";
        let has_custom = !h.custom_request_headers.is_empty() || !h.custom_response_headers.is_empty();
        let has_cors = h.access_control_allow_credentials
            || !h.access_control_allow_headers.is_empty()
            || !h.access_control_allow_methods.is_empty()
            || !h.access_control_allow_origin_list.is_empty()
            || !h.access_control_allow_origin_list_regex.is_empty()
            || !h.access_control_expose_headers.is_empty()
            || h.access_control_max_age.is_some()
            || h.add_vary_header;
        let has_secure = !h.allowed_hosts.is_empty()
            || h.sts_seconds != 0
            || h.sts_include_subdomains
            || h.sts_preload
            || h.force_sts_header
            || h.frame_deny
            || non_empty(&h.custom_frame_options_value).is_some()
            || h.content_type_nosniff
            || h.browser_xss_filter
            || non_empty(&h.custom_browser_xss_value).is_some()
            || non_empty(&h.content_security_policy).is_some()
            || non_empty(&h.content_security_policy_report_only).is_some()
            || non_empty(&h.referrer_policy).is_some()
            || non_empty(&h.permissions_policy).is_some();
        if !has_custom && !has_cors && !has_secure {
            return Err("headers: no option (invalid configuration)".into());
        }

        let mut request = Vec::with_capacity(h.custom_request_headers.len());
        let (mut host, mut no_forwarded_for) = (None, false);
        for (name, value) in &h.custom_request_headers {
            let name = header_name(K, name)?;
            if name == header::HOST {
                // Valeur vide : `Header.Del("Host")` en Go, sans effet sur `req.Host`
                if !value.is_empty() {
                    host = Some((header_value(K, value)?, Authority::try_from(value.as_str()).ok()));
                }
                continue;
            }
            if value.is_empty() && name == X_FORWARDED_FOR {
                no_forwarded_for = true;
            }
            let value = if value.is_empty() { None } else { Some(header_value(K, value)?) };
            request.push((name, value));
        }
        let response = h
            .custom_response_headers
            .iter()
            .map(|(name, value)| {
                let value = if value.is_empty() { None } else { Some(header_value(K, value)?) };
                Ok((header_name(K, name)?, value))
            })
            .collect::<Result<_, String>>()?;

        let credentials = h.access_control_allow_credentials;
        let joined = |list: &[String]| -> Result<Option<HeaderValue>, String> {
            let s = list.join(",");
            if s.is_empty() { Ok(None) } else { header_value(K, &s).map(Some) }
        };
        let has_star = |list: &[String]| list.iter().any(|s| s == "*");
        let expose = if has_star(&h.access_control_expose_headers) && credentials {
            None
        } else {
            joined(&h.access_control_expose_headers)?
        };

        let secure = has_secure
            .then(|| -> Result<Secure, String> {
                let mut always = Vec::new();
                let mut set = |name: HeaderName, value: Option<&str>| -> Result<(), String> {
                    if let Some(v) = value {
                        always.push((name, header_value(K, v)?));
                    }
                    Ok(())
                };
                set(header::X_FRAME_OPTIONS, non_empty(&h.custom_frame_options_value).or(h.frame_deny.then_some("DENY")))?;
                set(header::X_CONTENT_TYPE_OPTIONS, h.content_type_nosniff.then_some("nosniff"))?;
                set(
                    header::X_XSS_PROTECTION,
                    non_empty(&h.custom_browser_xss_value).or(h.browser_xss_filter.then_some("1; mode=block")),
                )?;
                set(header::CONTENT_SECURITY_POLICY, non_empty(&h.content_security_policy))?;
                set(header::CONTENT_SECURITY_POLICY_REPORT_ONLY, non_empty(&h.content_security_policy_report_only))?;
                set(header::REFERRER_POLICY, non_empty(&h.referrer_policy))?;
                set(HeaderName::from_static("permissions-policy"), non_empty(&h.permissions_policy))?;
                let sts = (h.sts_seconds != 0)
                    .then(|| {
                        let mut v = format!("max-age={}", h.sts_seconds);
                        if h.sts_include_subdomains {
                            v.push_str("; includeSubDomains");
                        }
                        if h.sts_preload {
                            v.push_str("; preload");
                        }
                        header_value(K, &v)
                    })
                    .transpose()?;
                Ok(Secure { allowed_hosts: h.allowed_hosts.clone(), sts, force_sts: h.force_sts_header, always })
            })
            .transpose()?;

        Ok(Self {
            has_cors,
            has_custom,
            request,
            host,
            no_forwarded_for,
            response,
            credentials,
            allow_headers: joined(&h.access_control_allow_headers)?,
            allow_headers_echo: has_star(&h.access_control_allow_headers) && credentials,
            allow_methods: joined(&h.access_control_allow_methods)?,
            allow_methods_echo: has_star(&h.access_control_allow_methods) && credentials,
            origins: h
                .access_control_allow_origin_list
                .iter()
                .map(|o| if o == "*" { OriginRule::Any } else { OriginRule::Exact(o.as_bytes().into()) })
                .collect(),
            origin_regexes: h
                .access_control_allow_origin_list_regex
                .iter()
                .map(|r| compile_regex("headers (accessControlAllowOriginListRegex)", r))
                .collect::<Result<_, _>>()?,
            expose,
            max_age: h.access_control_max_age.map(HeaderValue::from),
            vary: h.add_vary_header,
            secure,
        })
    }

    fn on_request(&self, req: &mut Request<Body>, ctx: &Ctx) -> Flow {
        // Préflight : OPTIONS avec Origin et Access-Control-Request-Method, réponse directe (200, corps vide)
        if self.has_cors && req.method() == Method::OPTIONS {
            let h = req.headers();
            let method = non_empty_value(h.get(header::ACCESS_CONTROL_REQUEST_METHOD));
            if let (Some(method), Some(origin)) = (method, non_empty_value(h.get(header::ORIGIN))) {
                return Flow::Respond(self.preflight(h, origin, method));
            }
        }
        if self.has_custom {
            self.apply_request(req);
        }
        if let Some(sec) = &self.secure
            && !sec.allowed_hosts.is_empty()
        {
            let host = request_host(req);
            if !sec.allowed_hosts.iter().any(|a| a.eq_ignore_ascii_case(host)) {
                // `unrolled/secure` : 500 « Bad Host » ; la partie personnalisés/CORS l'enveloppe (pas la sécurité)
                let mut r = text(StatusCode::INTERNAL_SERVER_ERROR, "Bad Host");
                self.apply_response(r.headers_mut(), ctx.origin.as_ref());
                return Flow::Respond(r);
            }
        }
        Flow::Next
    }

    fn on_response(&self, resp: &mut Response<Body>, ctx: &Ctx) {
        if let Some(sec) = &self.secure {
            let h = resp.headers_mut();
            if let Some(sts) = &sec.sts
                && (ctx.tls || sec.force_sts)
            {
                h.insert(header::STRICT_TRANSPORT_SECURITY, sts.clone());
            }
            for (name, value) in &sec.always {
                h.insert(name.clone(), value.clone());
            }
        }
        self.apply_response(resp.headers_mut(), ctx.origin.as_ref());
    }

    fn apply_request(&self, req: &mut Request<Body>) {
        let h = req.headers_mut();
        for (name, value) in &self.request {
            match value {
                Some(v) => {
                    h.insert(name.clone(), v.clone());
                }
                None => {
                    h.remove(name);
                }
            }
        }
        if self.no_forwarded_for {
            req.extensions_mut().insert(NoForwardedFor);
        }
        if let Some((value, authority)) = &self.host {
            req.headers_mut().insert(header::HOST, value.clone());
            if let (Some(a), true) = (authority, req.uri().authority().is_some()) {
                let mut parts = req.uri().clone().into_parts();
                parts.authority = Some(a.clone());
                if let Ok(uri) = Uri::from_parts(parts) {
                    *req.uri_mut() = uri;
                }
            }
        }
    }

    /// `PostRequestModifyResponseHeaders` de Traefik : en-têtes personnalisés, puis CORS d'une requête simple
    fn apply_response(&self, h: &mut HeaderMap, origin: Option<&HeaderValue>) {
        if !self.has_custom && !self.has_cors {
            return;
        }
        for (name, value) in &self.response {
            match value {
                Some(v) => {
                    h.insert(name.clone(), v.clone());
                }
                None => {
                    h.remove(name);
                }
            }
        }
        if let Some(o) = self.match_origin(origin) {
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
        }
        if self.credentials {
            h.insert(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, TRUE.clone());
        }
        if let Some(e) = &self.expose {
            h.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, e.clone());
        }
        if self.vary {
            // Comme Traefik : première valeur de Vary, `,Origin` ajouté sauf si elle vaut exactement « Origin »
            let vary = match h.get(header::VARY) {
                Some(v) if v.as_bytes() == b"Origin" => None,
                Some(v) if !v.is_empty() => HeaderValue::from_bytes(&[v.as_bytes(), &b",Origin"[..]].concat()).ok(),
                _ => Some(ORIGIN_VARY.clone()),
            };
            if let Some(v) = vary {
                h.insert(header::VARY, v);
            }
        }
    }

    fn preflight(&self, req: &HeaderMap, origin: &HeaderValue, method: &HeaderValue) -> Response<Body> {
        let mut r = Response::new(empty());
        let h = r.headers_mut();
        if self.credentials {
            h.insert(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, TRUE.clone());
        }
        if self.allow_headers_echo {
            if let Some(v) = non_empty_value(req.get(header::ACCESS_CONTROL_REQUEST_HEADERS)) {
                h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, v.clone());
            }
        } else if let Some(v) = &self.allow_headers {
            h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, v.clone());
        }
        if self.allow_methods_echo {
            h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, method.clone());
        } else if let Some(v) = &self.allow_methods {
            h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, v.clone());
        }
        if let Some(o) = self.match_origin(Some(origin)) {
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
        }
        if let Some(v) = &self.max_age {
            h.insert(header::ACCESS_CONTROL_MAX_AGE, v.clone());
        }
        if let Some(v) = &self.expose {
            h.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, v.clone());
        }
        h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        r
    }

    /// `matchOrigin` de Traefik : liste (exacte, ou `*` : `*`, ou l'origine elle-même avec credentials), puis regex
    /// (non ancrées). Sans en-tête Origin, l'origine vaut "" (comme `Header.Get` en Go).
    fn match_origin(&self, origin: Option<&HeaderValue>) -> Option<HeaderValue> {
        let bytes = origin.map_or(&b""[..], |o| o.as_bytes());
        let echo = || origin.cloned().unwrap_or_else(|| HeaderValue::from_static(""));
        for rule in &self.origins {
            match rule {
                OriginRule::Exact(e) if **e == *bytes => return Some(echo()),
                OriginRule::Any => return Some(if self.credentials { echo() } else { STAR.clone() }),
                OriginRule::Exact(_) => {}
            }
        }
        let s = std::str::from_utf8(bytes).ok()?;
        self.origin_regexes.iter().any(|re| re.is_match(s)).then(echo)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// basicauth

/// Base64 de `r.BasicAuth()` en Go : alphabet standard avec remplissage, bits de fin non nuls tolérés
const BASIC_B64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

/// Hachage d'un utilisateur, reconnu comme `CheckSecret` de go-http-auth (bibliothèque de Traefik)
enum Secret {
    /// `$<magic>$<sel>$<hash>` : MD5-crypt avec n'importe quel « magic » (`$apr1$` d'Apache, `$1$` de crypt), sel
    /// pris en entier (non tronqué à 8 caractères, comme go-http-auth)
    Md5Crypt { full: Box<[u8]>, magic: Box<[u8]>, salt: Box<[u8]> },
    /// `{SHA}` + base64(SHA-1)
    Sha(Box<[u8]>),
    /// `$2a$`, `$2b$`, `$2x$`, `$2y$`
    Bcrypt(Arc<str>),
    /// Format inconnu (texte en clair…) : aucun mot de passe ne correspond, comme dans Traefik
    Invalid,
}

impl Secret {
    fn parse(hash: &str) -> Secret {
        if let Some(b64) = hash.strip_prefix("{SHA}") {
            return Secret::Sha(b64.as_bytes().into());
        }
        if ["$2a$", "$2b$", "$2x$", "$2y$"].iter().any(|p| hash.starts_with(p)) {
            return Secret::Bcrypt(hash.into());
        }
        // `bytes.SplitN(hash, "$", 4)` doit donner 4 parties, et le hachage refait commence par `$<magic>$`
        let parts: Vec<&str> = hash.splitn(4, '$').collect();
        match parts[..] {
            ["", magic, salt, _] => Secret::Md5Crypt {
                full: hash.as_bytes().into(),
                magic: format!("${magic}$").into_bytes().into(),
                salt: salt.as_bytes().into(),
            },
            _ => Secret::Invalid,
        }
    }

    async fn verify(&self, password: &[u8]) -> bool {
        match self {
            Secret::Md5Crypt { full, magic, salt } => ct_eq(&md5_crypt(password, salt, magic), full),
            Secret::Sha(expected) => {
                use sha1::Digest;
                let digest = sha1::Sha1::digest(password);
                let mut buf = [0u8; 28];
                let n = base64::engine::general_purpose::STANDARD.encode_slice(digest, &mut buf).unwrap_or(0);
                ct_eq(&buf[..n], expected)
            }
            Secret::Bcrypt(hash) => {
                // Coûteux (dizaines de ms) : hors des fils de l'exécuteur
                let (hash, password) = (Arc::clone(hash), password.to_vec());
                tokio::task::spawn_blocking(move || bcrypt::verify(password, &hash).unwrap_or(false)).await.unwrap_or(false)
            }
            Secret::Invalid => false,
        }
    }
}

const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const MD5_CRYPT_SWAPS: [usize; 16] = [12, 6, 0, 13, 7, 1, 14, 8, 2, 15, 9, 3, 5, 10, 4, 11];

/// MD5-crypt (`MD5Crypt` de go-http-auth) : `magic` + sel + `$` + 22 caractères
fn md5_crypt(password: &[u8], salt: &[u8], magic: &[u8]) -> Vec<u8> {
    use md5::{Digest, Md5};
    let mut d = Md5::new();
    d.update(password);
    d.update(magic);
    d.update(salt);

    let mut d2 = Md5::new();
    d2.update(password);
    d2.update(salt);
    d2.update(password);
    let mixin = d2.finalize();
    for i in 0..password.len() {
        d.update([mixin[i % 16]]);
    }
    let mut i = password.len();
    while i != 0 {
        if i & 1 == 0 {
            d.update(&password[..1]);
        } else {
            d.update([0u8]);
        }
        i >>= 1;
    }
    let mut fin = [0u8; 16];
    fin.copy_from_slice(&d.finalize());

    for i in 0..1000 {
        let mut d2 = Md5::new();
        if i & 1 == 0 {
            d2.update(fin);
        } else {
            d2.update(password);
        }
        if i % 3 != 0 {
            d2.update(salt);
        }
        if i % 7 != 0 {
            d2.update(password);
        }
        if i & 1 == 0 {
            d2.update(password);
        } else {
            d2.update(fin);
        }
        fin.copy_from_slice(&d2.finalize());
    }

    let mut out = Vec::with_capacity(magic.len() + salt.len() + 23);
    out.extend_from_slice(magic);
    out.extend_from_slice(salt);
    out.push(b'$');
    let (mut v, mut bits) = (0u32, 0u32);
    for &i in &MD5_CRYPT_SWAPS {
        v |= u32::from(fin[i]) << bits;
        bits += 8;
        while bits > 6 {
            out.push(ITOA64[(v & 0x3f) as usize]);
            v >>= 6;
            bits -= 6;
        }
    }
    out.push(ITOA64[(v & 0x3f) as usize]);
    out
}

struct BasicAuth {
    users: HashMap<Vec<u8>, Secret>,
    /// Utilisateur inconnu : on vérifie quand même contre ce hachage (même durée de réponse), comme Traefik
    not_found: Secret,
    /// `Basic realm="…"` (défaut : `traefik`)
    challenge: HeaderValue,
    remove_header: bool,
    header_field: Option<HeaderName>,
}

impl BasicAuth {
    fn new(users: &[String], realm: Option<&str>, remove_header: bool, header_field: Option<&str>) -> Result<Self, String> {
        let mut map = HashMap::with_capacity(users.len());
        let mut first = None;
        for (i, line) in users.iter().enumerate() {
            let (user, hash) = match line.split(':').collect::<Vec<_>>()[..] {
                [user, hash] => (user, hash),
                _ => return Err(format!("basicauth: user #{i}: user:hash format expected")),
            };
            let secret = Secret::parse(hash);
            if matches!(secret, Secret::Invalid) {
                tracing::warn!("basicauth: unknown hash type for user {user:?}, sign-in impossible");
            }
            first.get_or_insert(hash);
            map.insert(user.as_bytes().to_vec(), secret);
        }
        let Some(first) = first else { return Err("basicauth: no user".into()) };
        let realm = realm.filter(|r| !r.is_empty()).unwrap_or("traefik");
        Ok(Self {
            users: map,
            not_found: Secret::parse(first),
            challenge: header_value("basicauth", &format!("Basic realm=\"{realm}\""))?,
            remove_header,
            header_field: header_field.filter(|f| !f.is_empty()).map(|f| header_name("basicauth", f)).transpose()?,
        })
    }

    async fn on_request(&self, req: &mut Request<Body>) -> Flow {
        let Some((creds, colon)) = basic_credentials(req.headers()) else { return self.unauthorized() };
        let (user, password) = (&creds[..colon], &creds[colon + 1..]);
        let ok = match self.users.get(user) {
            Some(secret) => secret.verify(password).await,
            None => {
                let _ = self.not_found.verify(password).await;
                false
            }
        };
        if !ok {
            return self.unauthorized();
        }
        if let Some(field) = &self.header_field {
            req.headers_mut().remove(field);
            if let Ok(v) = HeaderValue::from_bytes(user) {
                req.headers_mut().insert(field.clone(), v);
            }
        }
        if self.remove_header {
            req.headers_mut().remove(header::AUTHORIZATION);
        }
        Flow::Next
    }

    /// 401 de go-http-auth : `text/plain`, `WWW-Authenticate`, « 401 Unauthorized »
    fn unauthorized(&self) -> Flow {
        let mut r = Response::new(full(&b"401 Unauthorized\n"[..]));
        *r.status_mut() = StatusCode::UNAUTHORIZED;
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        h.insert(header::WWW_AUTHENTICATE, self.challenge.clone());
        Flow::Respond(r)
    }
}

/// `r.BasicAuth()` de Go : `Basic ` (casse ignorée), base64, coupure au premier `:` ; rend (décodé, position du `:`)
fn basic_credentials(h: &HeaderMap) -> Option<(Vec<u8>, usize)> {
    let v = h.get(header::AUTHORIZATION)?.as_bytes();
    if v.len() < 6 || !v[..6].eq_ignore_ascii_case(b"Basic ") {
        return None;
    }
    let decoded = BASIC_B64.decode(&v[6..]).ok()?;
    let colon = decoded.iter().position(|&c| c == b':')?;
    Some((decoded, colon))
}

// ---------------------------------------------------------------------------------------------------------------
// ipallowlist

/// Plage d'adresses (`1.2.3.0/24`, `2001:db8::/32`) ou adresse seule
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    fn parse(s: &str) -> Result<IpNet, String> {
        let s = s.trim();
        let err = || format!("ipallowlist: invalid range {s:?}");
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a.parse::<IpAddr>().map_err(|_| err())?, Some(p.parse::<u8>().map_err(|_| err())?)),
            None => (s.parse::<IpAddr>().map_err(|_| err())?, None),
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(err());
        }
        // IPv4 notée en IPv6 (`::ffff:a.b.c.d`) : comparée comme IPv4, comme Go
        if let IpAddr::V6(v6) = addr
            && let Some(v4) = v6.to_ipv4_mapped()
            && prefix >= 96
        {
            return Ok(IpNet { addr: IpAddr::V4(v4), prefix: prefix - 96 });
        }
        Ok(IpNet { addr, prefix })
    }

    /// `ip` déjà canonique (`to_canonical`)
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                self.prefix == 0 || (u32::from(n) ^ u32::from(a)) >> (32 - u32::from(self.prefix)) == 0
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                self.prefix == 0 || (u128::from(n) ^ u128::from(a)) >> (128 - u32::from(self.prefix)) == 0
            }
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// ratelimit

/// Nombre maximal de seaux gardés (Traefik : `maxSources`)
const MAX_SOURCES: usize = 65536;

/// Seaux à jetons par IP client, comme Traefik (`golang.org/x/time/rate` + réservation) : `average` requêtes par
/// `period`, `burst` d'avance. Une requête un peu en avance attend (au plus `max_delay`), au-delà c'est 429.
struct RateLimit {
    /// Jetons par seconde ; `None` (average = 0) : pas de limite
    rate: Option<f64>,
    burst: f64,
    max_delay: Duration,
    /// Seau oublié après cette durée sans requête (il repart plein), comme le `ttl` de Traefik
    ttl: Duration,
    buckets: Mutex<Buckets>,
}

struct Buckets {
    map: HashMap<IpAddr, Bucket>,
    last_sweep: Instant,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Go,
    Wait(Duration),
    Reject(Duration),
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl RateLimit {
    fn new(average: u64, burst: u64, period_ms: u64) -> Self {
        let period_ms = if period_ms == 0 { 1000 } else { period_ms };
        let rate = (average > 0).then(|| average as f64 * 1000.0 / period_ms as f64);
        // Traefik : 1/(2×rate) (rate tronqué à l'entier), 500 ms sous 1 requête/s
        let max_delay = match rate {
            Some(r) if r < 1.0 => Duration::from_millis(500),
            Some(r) => Duration::from_nanos(1_000_000_000 / (r as u64).saturating_mul(2)),
            None => Duration::ZERO,
        };
        let ttl = 1 + match rate {
            Some(r) if r >= 1.0 => 1,
            Some(r) => (1.0 / r) as u64,
            None => 0,
        };
        Self {
            rate,
            burst: burst.max(1) as f64,
            max_delay,
            ttl: Duration::from_secs(ttl),
            buckets: Mutex::new(Buckets { map: HashMap::new(), last_sweep: Instant::now() }),
        }
    }

    fn take(&self, ip: IpAddr, now: Instant) -> Verdict {
        let Some(rate) = self.rate else { return Verdict::Go };
        let mut b = lock(&self.buckets);
        if now.saturating_duration_since(b.last_sweep) >= self.ttl {
            b.map.retain(|_, k| now.saturating_duration_since(k.last) < self.ttl);
            b.last_sweep = now;
        }
        if b.map.len() >= MAX_SOURCES
            && !b.map.contains_key(&ip)
            && let Some(oldest) = b.map.iter().min_by_key(|(_, k)| k.last).map(|(ip, _)| *ip)
        {
            b.map.remove(&oldest);
        }
        let k = b.map.entry(ip).or_insert(Bucket { tokens: self.burst, last: now });
        let idle = now.saturating_duration_since(k.last);
        k.tokens = if idle >= self.ttl { self.burst } else { (k.tokens + idle.as_secs_f64() * rate).min(self.burst) };
        k.last = now;
        k.tokens -= 1.0;
        if k.tokens >= 0.0 {
            return Verdict::Go;
        }
        let delay = Duration::from_secs_f64(-k.tokens / rate);
        if delay > self.max_delay {
            // Réservation annulée : le jeton est rendu
            k.tokens += 1.0;
            Verdict::Reject(delay)
        } else {
            Verdict::Wait(delay)
        }
    }

    async fn on_request(&self, ip: IpAddr) -> Flow {
        match self.take(ip, Instant::now()) {
            Verdict::Go => Flow::Next,
            Verdict::Wait(delay) => {
                tokio::time::sleep(delay).await;
                Flow::Next
            }
            Verdict::Reject(delay) => {
                let mut r = plain(StatusCode::TOO_MANY_REQUESTS);
                let h = r.headers_mut();
                h.insert(header::RETRY_AFTER, HeaderValue::from(delay.as_secs_f64().ceil() as u64));
                if let Ok(v) = HeaderValue::try_from(go_duration(delay)) {
                    h.insert(HeaderName::from_static("x-retry-in"), v);
                }
                Flow::Respond(r)
            }
        }
    }
}

/// `time.Duration.String()` de Go (`1.5s`, `400ms`, `1m30s`), pour `X-Retry-In`
fn go_duration(d: Duration) -> String {
    fn frac(v: u128, unit: u128, digits: usize) -> String {
        let (int, rem) = (v / unit, v % unit);
        if rem == 0 {
            return int.to_string();
        }
        let rem = format!("{rem:0digits$}");
        format!("{int}.{}", rem.trim_end_matches('0'))
    }
    let ns = d.as_nanos();
    match ns {
        0 => "0s".into(),
        1..1_000 => format!("{ns}ns"),
        1_000..1_000_000 => format!("{}µs", frac(ns, 1_000, 3)),
        1_000_000..1_000_000_000 => format!("{}ms", frac(ns, 1_000_000, 6)),
        _ => {
            let (h, m) = (ns / 3_600_000_000_000, ns / 60_000_000_000 % 60);
            let s = frac(ns % 60_000_000_000, 1_000_000_000, 9);
            match (h, m) {
                (0, 0) => format!("{s}s"),
                (0, m) => format!("{m}m{s}s"),
                (h, m) => format!("{h}h{m}m{s}s"),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// inflightreq

struct InFlight {
    amount: u64,
    /// « max connections reached: N » (oxy `connlimit`)
    reject_body: Bytes,
    counts: Arc<Mutex<HashMap<IpAddr, u64>>>,
}

/// Jeton d'une requête en cours, rendu quand le serveur abandonne `Pass` (fin de la réponse)
struct InFlightToken {
    counts: Arc<Mutex<HashMap<IpAddr, u64>>>,
    ip: IpAddr,
}

impl Drop for InFlightToken {
    fn drop(&mut self) {
        let mut counts = lock(&self.counts);
        if let Some(n) = counts.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

impl InFlight {
    fn on_request(&self, ip: IpAddr, pass: &mut Pass) -> Flow {
        {
            let mut counts = lock(&self.counts);
            let current = counts.get(&ip).copied().unwrap_or(0);
            if current >= self.amount {
                drop(counts);
                let mut r = Response::new(full(self.reject_body.clone()));
                *r.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                return Flow::Respond(r);
            }
            counts.insert(ip, current + 1);
        }
        pass.guards.push(Box::new(InFlightToken { counts: Arc::clone(&self.counts), ip }));
        Flow::Next
    }
}

// ---------------------------------------------------------------------------------------------------------------
// buffering (limites seulement, sans mise en tampon : tout reste en flux)

/// Corps coupé (erreur de flux) dès qu'il dépasse `remaining` octets
struct LimitedBody {
    inner: Body,
    remaining: u64,
    what: &'static str,
    failed: bool,
}

impl http_body::Body for LimitedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        if this.failed {
            return Poll::Ready(None);
        }
        let frame = std::task::ready!(Pin::new(&mut this.inner).poll_frame(cx));
        if let Some(Ok(f)) = &frame
            && let Some(data) = f.data_ref()
        {
            let n = data.len() as u64;
            if n > this.remaining {
                this.failed = true;
                return Poll::Ready(Some(Err(format!("{}: body too large", this.what).into())));
            }
            this.remaining -= n;
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.failed || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

fn limited(body: Body, max: u64, what: &'static str) -> Body {
    LimitedBody { inner: body, remaining: max, what, failed: false }.boxed_unsync()
}

/// `maxRequestBodyBytes` : 413 si `Content-Length` dépasse, sinon corps sans longueur annoncée coupé en flux
fn limit_request(req: &mut Request<Body>, max: u64) -> Flow {
    match content_length(req.headers()) {
        Some(n) if n > max => Flow::Respond(plain(StatusCode::PAYLOAD_TOO_LARGE)),
        Some(_) => Flow::Next,
        None if req.body().is_end_stream() => Flow::Next,
        None => {
            let body = std::mem::replace(req.body_mut(), empty());
            *req.body_mut() = limited(body, max, "buffering.maxRequestBodyBytes");
            Flow::Next
        }
    }
}

/// `maxResponseBodyBytes` : réponse remplacée par un 413 (comme oxy) si `Content-Length` dépasse, sinon coupée en flux
fn limit_response(resp: &mut Response<Body>, ctx: &Ctx, max: u64) {
    let status = resp.status();
    if ctx.method == Method::HEAD
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        return;
    }
    match content_length(resp.headers()) {
        Some(n) if n > max => *resp = plain(StatusCode::PAYLOAD_TOO_LARGE),
        Some(_) => {}
        None if resp.body().is_end_stream() => {}
        None => {
            let body = std::mem::replace(resp.body_mut(), empty());
            *resp.body_mut() = limited(body, max, "buffering.maxResponseBodyBytes");
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use http_body_util::{BodyExt, StreamBody};

    use super::*;
    use crate::model::Headers;

    fn env() -> Env {
        Env { auth: crate::auth::AuthClient::default() }
    }

    fn mw(def: Middleware) -> Compiled {
        match compile("t@docker", &def, &env()) {
            Ok(c) => c,
            Err(e) => panic!("compilation refusée : {e}"),
        }
    }

    fn ctx(tls: bool) -> Ctx {
        Ctx {
            client_ip: "203.0.113.7".parse().unwrap(),
            peer_ip: "172.68.1.1".parse().unwrap(),
            tls,
            host: "example.com".into(),
            entrypoint: if tls { "websecure" } else { "web" },
            router: "r@docker".into(),
            method: Method::GET,
            origin: None,
        }
    }

    fn req(method: Method, uri: &str, host: &str) -> Request<Body> {
        Request::builder().method(method).uri(uri).header(header::HOST, host).body(empty()).unwrap()
    }

    async fn run(m: &Compiled, r: &mut Request<Body>, c: &Ctx) -> Flow {
        m.on_request(r, c, &mut Pass::default()).await
    }

    fn respond(f: Flow) -> Response<Body> {
        match f {
            Flow::Respond(r) => r,
            Flow::Next => panic!("Next inattendu"),
        }
    }

    fn is_next(f: &Flow) -> bool {
        matches!(f, Flow::Next)
    }

    async fn body(r: Response<Body>) -> Bytes {
        r.into_body().collect().await.unwrap().to_bytes()
    }

    fn hdr<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
        h.get(name).map(|v| v.to_str().unwrap())
    }

    fn redirect_regex(regex: &str, replacement: &str, permanent: bool) -> Compiled {
        mw(Middleware::RedirectRegex { regex: regex.into(), replacement: replacement.into(), permanent })
    }

    // --- redirections

    #[tokio::test]
    async fn webmail_redirect() {
        let m = redirect_regex(".*", "https://hub.example.com/mail", false);
        // Mêmes réponses que Traefik 3.7 : 302 en GET, 307 sinon (HEAD compris), texte du statut, pas de type
        for (method, status, text) in
            [(Method::GET, 302, "Found"), (Method::HEAD, 307, "Temporary Redirect"), (Method::POST, 307, "Temporary Redirect")]
        {
            let mut r = req(method, "/x?a=b", "webmail.example.com");
            let resp = respond(run(&m, &mut r, &ctx(true)).await);
            assert_eq!(resp.status().as_u16(), status);
            assert_eq!(hdr(resp.headers(), "location"), Some("https://hub.example.com/mail"));
            assert!(resp.headers().get(header::CONTENT_TYPE).is_none());
            assert_eq!(body(resp).await, text);
        }
    }

    #[tokio::test]
    async fn portfolio_www() {
        let m = redirect_regex(r"^https://example\.com/(.*)", "https://www.example.com/${1}", false);
        let mut r = req(Method::GET, "/blog/a%20b?x=1&y", "example.com");
        let resp = respond(run(&m, &mut r, &ctx(true)).await);
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(hdr(resp.headers(), "location"), Some("https://www.example.com/blog/a%20b?x=1&y"));

        let mut r = req(Method::GET, "/", "example.com");
        let resp = respond(run(&m, &mut r, &ctx(true)).await);
        assert_eq!(hdr(resp.headers(), "location"), Some("https://www.example.com/"));

        // Hôte déjà en www, HTTP, ou port explicite dans Host (Traefik garde le port dans l'URL) : pas de redirection
        for (host, tls) in [("www.example.com", true), ("example.com", false), ("example.com:443", true)] {
            let mut r = req(Method::GET, "/blog", host);
            assert!(is_next(&run(&m, &mut r, &ctx(tls)).await), "{host}");
        }
    }

    #[tokio::test]
    async fn redirect_regex_details() {
        // Permanent : 301 en GET, 308 sinon
        let m = redirect_regex("^http://(.*)", "https://$1", true);
        let mut r = req(Method::GET, "/a", "x.fr");
        assert_eq!(respond(run(&m, &mut r, &ctx(false)).await).status(), StatusCode::MOVED_PERMANENTLY);
        let mut r = req(Method::PUT, "/a", "x.fr");
        let resp = respond(run(&m, &mut r, &ctx(false)).await);
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(hdr(resp.headers(), "location"), Some("https://x.fr/a"));

        // Remplacement à la Go : `$1x` = groupe nommé « 1x » (vide), `$$` = `$`
        let m = redirect_regex("^https://([a-z.]+)/(.*)", "https://n.fr/$1x/${2}$$", false);
        let mut r = req(Method::GET, "/p", "a.fr");
        let resp = respond(run(&m, &mut r, &ctx(true)).await);
        assert_eq!(hdr(resp.headers(), "location"), Some("https://n.fr//p$"));

        // URL identique après remplacement : pas de redirection
        let m = redirect_regex("^(.*)$", "$1", false);
        let mut r = req(Method::GET, "/p", "a.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));

        // HTTP/2 : hôte pris dans :authority
        let m = redirect_regex(r"^https://h2\.fr/", "https://ok.fr/", false);
        let mut r = Request::builder().uri("https://h2.fr/z").body(empty()).unwrap();
        let resp = respond(run(&m, &mut r, &ctx(true)).await);
        assert_eq!(hdr(resp.headers(), "location"), Some("https://ok.fr/z"));

        assert!(
            compile("x", &Middleware::RedirectRegex { regex: "(".into(), replacement: String::new(), permanent: false }, &env())
                .is_err()
        );
    }

    #[tokio::test]
    async fn redirect_scheme() {
        let to_https = |port: Option<&str>, permanent| {
            mw(Middleware::RedirectScheme { scheme: "https".into(), port: port.map(Into::into), permanent })
        };
        let m = to_https(None, true);
        let mut r = req(Method::GET, "/a?b", "x.fr");
        let resp = respond(run(&m, &mut r, &ctx(false)).await);
        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(hdr(resp.headers(), "location"), Some("https://x.fr/a?b"));
        // Port d'origine retiré (par défaut ou non : Traefik ne garde que le port configuré)
        let mut r = req(Method::GET, "/a", "x.fr:8080");
        assert_eq!(hdr(respond(run(&m, &mut r, &ctx(false)).await).headers(), "location"), Some("https://x.fr/a"));
        // Déjà en HTTPS : rien
        let mut r = req(Method::GET, "/a", "x.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        let mut r = req(Method::GET, "/a", "x.fr:443");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        // Port configuré (443 = par défaut, omis)
        let m = to_https(Some("8443"), false);
        let mut r = req(Method::POST, "/a", "x.fr");
        let resp = respond(run(&m, &mut r, &ctx(false)).await);
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(hdr(resp.headers(), "location"), Some("https://x.fr:8443/a"));
        let m = to_https(Some("443"), false);
        let mut r = req(Method::GET, "/a", "x.fr");
        assert_eq!(hdr(respond(run(&m, &mut r, &ctx(false)).await).headers(), "location"), Some("https://x.fr/a"));
        // Vers HTTP
        let m = mw(Middleware::RedirectScheme { scheme: "http".into(), port: None, permanent: false });
        let mut r = req(Method::GET, "/a", "[::1]:443");
        assert_eq!(hdr(respond(run(&m, &mut r, &ctx(true)).await).headers(), "location"), Some("http://[::1]/a"));
        let mut r = req(Method::GET, "/a", "x.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(false)).await));

        assert!(
            compile("x", &Middleware::RedirectScheme { scheme: String::new(), port: None, permanent: false }, &env()).is_err()
        );
    }

    // --- headers

    fn webmail_cors() -> Compiled {
        let list = |s: &str| s.split(',').map(String::from).collect::<Vec<_>>();
        mw(Middleware::Headers(Box::new(Headers {
            access_control_allow_origin_list: list("https://webmail.example.com"),
            access_control_allow_methods: list("GET,POST,PUT,PATCH,DELETE,OPTIONS"),
            access_control_allow_headers: list("Authorization,Content-Type,Accept,X-Requested-With"),
            access_control_expose_headers: list("WWW-Authenticate,Location"),
            access_control_allow_credentials: true,
            access_control_max_age: Some(86400),
            add_vary_header: true,
            ..Headers::default()
        })))
    }

    fn with_origin(mut c: Ctx, origin: &str) -> Ctx {
        c.origin = Some(HeaderValue::from_str(origin).unwrap());
        c
    }

    #[tokio::test]
    async fn webmail_cors_preflight() {
        let m = webmail_cors();
        let mut r = req(Method::OPTIONS, "/jmap", "mail.example.com");
        r.headers_mut().insert(header::ORIGIN, HeaderValue::from_static("https://webmail.example.com"));
        r.headers_mut().insert(header::ACCESS_CONTROL_REQUEST_METHOD, HeaderValue::from_static("POST"));
        r.headers_mut().insert(header::ACCESS_CONTROL_REQUEST_HEADERS, HeaderValue::from_static("authorization"));
        let c = with_origin(ctx(true), "https://webmail.example.com");
        let resp = respond(run(&m, &mut r, &c).await);
        assert_eq!(resp.status(), StatusCode::OK);
        let h = resp.headers();
        assert_eq!(hdr(h, "access-control-allow-origin"), Some("https://webmail.example.com"));
        assert_eq!(hdr(h, "access-control-allow-credentials"), Some("true"));
        assert_eq!(hdr(h, "access-control-allow-methods"), Some("GET,POST,PUT,PATCH,DELETE,OPTIONS"));
        assert_eq!(hdr(h, "access-control-allow-headers"), Some("Authorization,Content-Type,Accept,X-Requested-With"));
        assert_eq!(hdr(h, "access-control-expose-headers"), Some("WWW-Authenticate,Location"));
        assert_eq!(hdr(h, "access-control-max-age"), Some("86400"));
        assert_eq!(hdr(h, "content-length"), Some("0"));
        // Le préflight ne reçoit pas Vary (phase réponse du même middleware non appliquée, comme Traefik)
        assert!(h.get(header::VARY).is_none());
        assert!(body(resp).await.is_empty());

        // Origine non permise : 200 quand même, sans Allow-Origin
        let mut r = req(Method::OPTIONS, "/jmap", "mail.example.com");
        r.headers_mut().insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        r.headers_mut().insert(header::ACCESS_CONTROL_REQUEST_METHOD, HeaderValue::from_static("POST"));
        let resp = respond(run(&m, &mut r, &ctx(true)).await);
        assert!(resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());

        // OPTIONS sans Access-Control-Request-Method, ou sans Origin : requête normale
        let mut r = req(Method::OPTIONS, "/jmap", "mail.example.com");
        r.headers_mut().insert(header::ORIGIN, HeaderValue::from_static("https://webmail.example.com"));
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        let mut r = req(Method::OPTIONS, "/jmap", "mail.example.com");
        r.headers_mut().insert(header::ACCESS_CONTROL_REQUEST_METHOD, HeaderValue::from_static("POST"));
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
    }

    #[tokio::test]
    async fn webmail_cors_response() {
        let m = webmail_cors();
        let c = with_origin(ctx(true), "https://webmail.example.com");
        let mut r = req(Method::POST, "/jmap", "mail.example.com");
        assert!(is_next(&run(&m, &mut r, &c).await));
        let mut resp = Response::new(empty());
        m.on_response(&mut resp, &c);
        let h = resp.headers();
        assert_eq!(hdr(h, "access-control-allow-origin"), Some("https://webmail.example.com"));
        assert_eq!(hdr(h, "access-control-allow-credentials"), Some("true"));
        assert_eq!(hdr(h, "access-control-expose-headers"), Some("WWW-Authenticate,Location"));
        assert_eq!(hdr(h, "vary"), Some("Origin"));
        // Méthodes, en-têtes et max-age : seulement au préflight
        assert!(h.get(header::ACCESS_CONTROL_ALLOW_METHODS).is_none());
        assert!(h.get(header::ACCESS_CONTROL_MAX_AGE).is_none());

        // Autre origine : pas d'Allow-Origin, mais credentials/expose/Vary toujours posés (comme Traefik)
        let c = with_origin(ctx(true), "https://evil.example");
        let mut resp = Response::new(empty());
        resp.headers_mut().insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        m.on_response(&mut resp, &c);
        let h = resp.headers();
        assert!(h.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
        assert_eq!(hdr(h, "access-control-allow-credentials"), Some("true"));
        assert_eq!(hdr(h, "vary"), Some("Accept-Encoding,Origin"));

        // Vary déjà « Origin » : inchangé ; réponse d'un middleware suivant (redirection) : CORS appliqué aussi
        let mut resp = respond(Redirect::on_request(
            &Redirect { regex: Regex::new(".*").unwrap(), replacement: "https://a.fr/".into(), permanent: false, scheme: false },
            &req(Method::GET, "/", "x.fr"),
            &ctx(true),
        ));
        resp.headers_mut().insert(header::VARY, HeaderValue::from_static("Origin"));
        m.on_response(&mut resp, &with_origin(ctx(true), "https://webmail.example.com"));
        assert_eq!(hdr(resp.headers(), "vary"), Some("Origin"));
        assert_eq!(hdr(resp.headers(), "access-control-allow-origin"), Some("https://webmail.example.com"));
    }

    #[tokio::test]
    async fn cors_wildcards() {
        let star = |s: &str| vec![s.to_string()];
        let m = |credentials| {
            mw(Middleware::Headers(Box::new(Headers {
                access_control_allow_origin_list: star("*"),
                access_control_allow_headers: star("*"),
                access_control_allow_methods: star("*"),
                access_control_expose_headers: star("*"),
                access_control_allow_credentials: credentials,
                ..Headers::default()
            })))
        };
        let preflight = || {
            let mut r = req(Method::OPTIONS, "/", "x.fr");
            r.headers_mut().insert(header::ORIGIN, HeaderValue::from_static("https://a.fr"));
            r.headers_mut().insert(header::ACCESS_CONTROL_REQUEST_METHOD, HeaderValue::from_static("PATCH"));
            r.headers_mut().insert(header::ACCESS_CONTROL_REQUEST_HEADERS, HeaderValue::from_static("x-a"));
            r
        };
        // Avec credentials : l'origine et les demandes du client sont renvoyées, expose `*` n'est pas envoyé
        let resp = respond(run(&m(true), &mut preflight(), &ctx(true)).await);
        let h = resp.headers();
        assert_eq!(hdr(h, "access-control-allow-origin"), Some("https://a.fr"));
        assert_eq!(hdr(h, "access-control-allow-methods"), Some("PATCH"));
        assert_eq!(hdr(h, "access-control-allow-headers"), Some("x-a"));
        assert!(h.get(header::ACCESS_CONTROL_EXPOSE_HEADERS).is_none());
        // Sans credentials : `*` tel quel
        let resp = respond(run(&m(false), &mut preflight(), &ctx(true)).await);
        let h = resp.headers();
        assert_eq!(hdr(h, "access-control-allow-origin"), Some("*"));
        assert_eq!(hdr(h, "access-control-allow-methods"), Some("*"));
        assert_eq!(hdr(h, "access-control-expose-headers"), Some("*"));

        // Regex d'origines (non ancrées, comme Go)
        let m = mw(Middleware::Headers(Box::new(Headers {
            access_control_allow_origin_list_regex: vec![r"^https://[a-z]+\.example\.com$".into()],
            ..Headers::default()
        })));
        let mut resp = Response::new(empty());
        m.on_response(&mut resp, &with_origin(ctx(true), "https://hub.example.com"));
        assert_eq!(hdr(resp.headers(), "access-control-allow-origin"), Some("https://hub.example.com"));
        let mut resp = Response::new(empty());
        m.on_response(&mut resp, &with_origin(ctx(true), "https://example.com.evil"));
        assert!(resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    }

    #[tokio::test]
    async fn strip_sso() {
        let names = ["X-Auth-User", "X-Auth-Discord-Id", "X-Auth-Name", "X-Auth-Email", "X-Auth-Groups", "X-Auth-Admin"];
        let m = mw(Middleware::Headers(Box::new(Headers {
            custom_request_headers: names.iter().map(|n| (n.to_string(), String::new())).collect(),
            ..Headers::default()
        })));
        let mut r = req(Method::GET, "/mcp", "game.example.com");
        for n in names {
            let name = HeaderName::from_bytes(n.as_bytes()).unwrap();
            r.headers_mut().append(name.clone(), HeaderValue::from_static("forge"));
            r.headers_mut().append(name, HeaderValue::from_static("deux fois"));
        }
        r.headers_mut().insert("x-autre", HeaderValue::from_static("garde"));
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        for n in names {
            assert!(r.headers().get(n).is_none(), "{n} non supprimé");
        }
        assert_eq!(hdr(r.headers(), "x-autre"), Some("garde"));
        assert!(r.extensions().get::<NoForwardedFor>().is_none());
        // Phase réponse sans effet visible
        let mut resp = Response::new(empty());
        m.on_response(&mut resp, &ctx(true));
        assert!(resp.headers().is_empty());
    }

    #[tokio::test]
    async fn custom_headers() {
        let pairs = |l: &[(&str, &str)]| l.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>();
        let m = mw(Middleware::Headers(Box::new(Headers {
            custom_request_headers: pairs(&[("X-Script", "a"), ("Host", "interne.local"), ("X-Forwarded-For", "")]),
            custom_response_headers: pairs(&[("X-Served-By", "hub"), ("Server", "")]),
            ..Headers::default()
        })));
        let mut r = req(Method::GET, "/", "x.fr");
        r.headers_mut().insert("x-script", HeaderValue::from_static("ancien"));
        r.headers_mut().insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(hdr(r.headers(), "x-script"), Some("a"));
        assert_eq!(hdr(r.headers(), "host"), Some("interne.local"));
        assert!(r.headers().get("x-forwarded-for").is_none());
        assert_eq!(r.extensions().get::<NoForwardedFor>(), Some(&NoForwardedFor));
        // HTTP/2 : :authority réécrite aussi
        let mut r = Request::builder().uri("https://x.fr/a?b").body(empty()).unwrap();
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(r.uri().to_string(), "https://interne.local/a?b");

        let mut resp = Response::new(empty());
        resp.headers_mut().insert(header::SERVER, HeaderValue::from_static("nginx"));
        resp.headers_mut().insert("x-served-by", HeaderValue::from_static("app"));
        m.on_response(&mut resp, &ctx(true));
        assert_eq!(hdr(resp.headers(), "x-served-by"), Some("hub"));
        assert!(resp.headers().get(header::SERVER).is_none());

        let empty_headers = Middleware::Headers(Box::default());
        assert!(compile("x", &empty_headers, &env()).is_err());
        let bad =
            Middleware::Headers(Box::new(Headers { custom_request_headers: pairs(&[("X Bad", "a")]), ..Headers::default() }));
        assert!(compile("x", &bad, &env()).is_err());
    }

    #[tokio::test]
    async fn security_headers() {
        let m = mw(Middleware::Headers(Box::new(Headers {
            sts_seconds: 31536000,
            sts_include_subdomains: true,
            sts_preload: true,
            frame_deny: true,
            content_type_nosniff: true,
            browser_xss_filter: true,
            content_security_policy: Some("default-src 'self'".into()),
            content_security_policy_report_only: Some(String::new()),
            referrer_policy: Some("same-origin".into()),
            permissions_policy: Some("camera=()".into()),
            custom_response_headers: vec![("X-Frame-Options".into(), "SAMEORIGIN".into())],
            ..Headers::default()
        })));
        let mut resp = Response::new(empty());
        resp.headers_mut().insert(header::REFERRER_POLICY, HeaderValue::from_static("unsafe-url"));
        m.on_response(&mut resp, &ctx(true));
        let h = resp.headers();
        assert_eq!(hdr(h, "strict-transport-security"), Some("max-age=31536000; includeSubDomains; preload"));
        // Les en-têtes personnalisés passent après ceux de sécurité (et gagnent)
        assert_eq!(hdr(h, "x-frame-options"), Some("SAMEORIGIN"));
        assert_eq!(hdr(h, "x-content-type-options"), Some("nosniff"));
        assert_eq!(hdr(h, "x-xss-protection"), Some("1; mode=block"));
        assert_eq!(hdr(h, "content-security-policy"), Some("default-src 'self'"));
        assert!(h.get(header::CONTENT_SECURITY_POLICY_REPORT_ONLY).is_none());
        assert_eq!(hdr(h, "referrer-policy"), Some("same-origin"));
        assert_eq!(hdr(h, "permissions-policy"), Some("camera=()"));

        // STS seulement en HTTPS…
        let mut resp = Response::new(empty());
        m.on_response(&mut resp, &ctx(false));
        assert!(resp.headers().get(header::STRICT_TRANSPORT_SECURITY).is_none());
        // … sauf forceSTSHeader ; valeurs personnalisées frame/XSS
        let m = mw(Middleware::Headers(Box::new(Headers {
            sts_seconds: 60,
            force_sts_header: true,
            frame_deny: true,
            custom_frame_options_value: Some("ALLOW-FROM https://a.fr".into()),
            custom_browser_xss_value: Some("0".into()),
            ..Headers::default()
        })));
        let mut resp = Response::new(empty());
        m.on_response(&mut resp, &ctx(false));
        assert_eq!(hdr(resp.headers(), "strict-transport-security"), Some("max-age=60"));
        assert_eq!(hdr(resp.headers(), "x-frame-options"), Some("ALLOW-FROM https://a.fr"));
        assert_eq!(hdr(resp.headers(), "x-xss-protection"), Some("0"));
    }

    #[tokio::test]
    async fn allowed_hosts() {
        let m = mw(Middleware::Headers(Box::new(Headers {
            allowed_hosts: vec!["App.fr".into()],
            custom_response_headers: vec![("X-A".into(), "1".into())],
            frame_deny: true,
            ..Headers::default()
        })));
        let mut r = req(Method::GET, "/", "app.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        // Hôte inconnu, ou port explicite (comparaison avec l'hôte tel que demandé) : 500 « Bad Host »
        for host in ["autre.fr", "app.fr:443"] {
            let mut r = req(Method::GET, "/", host);
            let resp = respond(run(&m, &mut r, &ctx(true)).await);
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
            // En-têtes personnalisés appliqués, pas ceux de sécurité (comme Traefik)
            assert_eq!(hdr(resp.headers(), "x-a"), Some("1"));
            assert!(resp.headers().get(header::X_FRAME_OPTIONS).is_none());
            assert_eq!(body(resp).await, "Bad Host\n");
        }
    }

    // --- basicauth

    const ADMIN_APR1: &str = "admin:$apr1$LQNRXEg3$GtapejVh.0Fe9PcVfjbgu.";

    fn basic(users: &[&str]) -> Middleware {
        Middleware::BasicAuth {
            users: users.iter().map(|s| s.to_string()).collect(),
            realm: None,
            remove_header: false,
            header_field: None,
        }
    }

    fn with_basic(mut r: Request<Body>, user: &str, password: &str) -> Request<Body> {
        let v = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        r.headers_mut().insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Basic {v}")).unwrap());
        r
    }

    #[test]
    fn md5_crypt_vectors() {
        // Produits par `openssl passwd -apr1 -salt Zx3k9QpL 's3cret!'` et `openssl passwd -1 -salt abcdefgh 's3cret!'`
        assert_eq!(md5_crypt(b"s3cret!", b"Zx3k9QpL", b"$apr1$"), b"$apr1$Zx3k9QpL$cavzspyAR/x/PhZVfonwJ1");
        assert_eq!(md5_crypt(b"s3cret!", b"abcdefgh", b"$1$"), b"$1$abcdefgh$CSiVTZddYDOMinbJG4io/1");
        assert!(ct_eq(b"abc", b"abc") && !ct_eq(b"abc", b"abd") && !ct_eq(b"abc", b"ab"));
    }

    #[tokio::test]
    async fn admin_auth() {
        // Hachage de `openssl passwd -apr1 'admin-test-pw'`
        let m = mw(basic(&[ADMIN_APR1]));
        let mut r = with_basic(req(Method::GET, "/", "x.fr"), "admin", "admin-test-pw");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert!(r.headers().get(header::AUTHORIZATION).is_some(), "removeHeader faux : Authorization gardé");

        for (user, password) in [("admin", "mauvais"), ("inconnu", "admin-test-pw"), ("admin", "")] {
            let mut r = with_basic(req(Method::GET, "/", "x.fr"), user, password);
            let resp = respond(run(&m, &mut r, &ctx(true)).await);
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{user}:{password}");
            assert_eq!(hdr(resp.headers(), "www-authenticate"), Some("Basic realm=\"traefik\""));
            assert_eq!(hdr(resp.headers(), "content-type"), Some("text/plain"));
            assert_eq!(body(resp).await, "401 Unauthorized\n");
        }
        // Sans en-tête, schéma autre, base64 invalide, sans `:` : 401
        for value in [None, Some("Bearer abc"), Some("Basic !!!"), Some("Basic YWRtaW4=")] {
            let mut r = req(Method::GET, "/", "x.fr");
            if let Some(v) = value {
                r.headers_mut().insert(header::AUTHORIZATION, HeaderValue::from_static(v));
            }
            assert_eq!(respond(run(&m, &mut r, &ctx(true)).await).status(), StatusCode::UNAUTHORIZED);
        }
        // « basic » en minuscules accepté (comme Go)
        let v = base64::engine::general_purpose::STANDARD.encode("admin:admin-test-pw");
        let mut r = req(Method::GET, "/", "x.fr");
        r.headers_mut().insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("basic {v}")).unwrap());
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));

        // removeHeader, headerField, realm
        let m = mw(Middleware::BasicAuth {
            users: vec![ADMIN_APR1.into()],
            realm: Some("Admin".into()),
            remove_header: true,
            header_field: Some("X-WebAuth-User".into()),
        });
        let mut r = with_basic(req(Method::GET, "/", "x.fr"), "admin", "admin-test-pw");
        r.headers_mut().insert("x-webauth-user", HeaderValue::from_static("forge"));
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert!(r.headers().get(header::AUTHORIZATION).is_none());
        assert_eq!(hdr(r.headers(), "x-webauth-user"), Some("admin"));
        let mut r = req(Method::GET, "/", "x.fr");
        let resp = respond(run(&m, &mut r, &ctx(true)).await);
        assert_eq!(hdr(resp.headers(), "www-authenticate"), Some("Basic realm=\"Admin\""));
    }

    #[tokio::test]
    async fn basicauth_formats() {
        let y = bcrypt::hash_with_result("pw-y", 4).unwrap().format_for_version(bcrypt::Version::TwoY);
        let b = bcrypt::hash_with_result("pw-b", 4).unwrap().format_for_version(bcrypt::Version::TwoB);
        let a = bcrypt::hash_with_result("pw-a", 4).unwrap().format_for_version(bcrypt::Version::TwoA);
        let users = [
            "apr:$apr1$Zx3k9QpL$cavzspyAR/x/PhZVfonwJ1".to_string(),
            "md5:$1$abcdefgh$CSiVTZddYDOMinbJG4io/1".into(),
            "sha:{SHA}YWXIkDPDfrJ6I4yV+0kqTJdT5SE=".into(),
            format!("by:{y}"),
            format!("bb:{b}"),
            format!("ba:{a}"),
            "clair:s3cret!".into(),
        ];
        let m = mw(Middleware::BasicAuth { users: users.to_vec(), realm: None, remove_header: false, header_field: None });
        for (user, good) in
            [("apr", "s3cret!"), ("md5", "s3cret!"), ("sha", "s3cret!"), ("by", "pw-y"), ("bb", "pw-b"), ("ba", "pw-a")]
        {
            let mut r = with_basic(req(Method::GET, "/", "x.fr"), user, good);
            assert!(is_next(&run(&m, &mut r, &ctx(true)).await), "{user}");
            let mut r = with_basic(req(Method::GET, "/", "x.fr"), user, "faux");
            assert!(!is_next(&run(&m, &mut r, &ctx(true)).await), "{user} faux");
        }
        // Mot de passe en clair : jamais accepté (comme Traefik)
        let mut r = with_basic(req(Method::GET, "/", "x.fr"), "clair", "s3cret!");
        assert!(!is_next(&run(&m, &mut r, &ctx(true)).await));
        // Mot de passe contenant `:` : coupure au premier `:` (l'utilisateur ne peut pas en contenir)
        let m = mw(basic(&["u:$apr1$Zx3k9QpL$cavzspyAR/x/PhZVfonwJ1"]));
        let mut r = with_basic(req(Method::GET, "/", "x.fr"), "u", "s3cret!:");
        assert!(!is_next(&run(&m, &mut r, &ctx(true)).await));

        assert!(compile("x", &basic(&[]), &env()).is_err());
        assert!(compile("x", &basic(&["sans-hachage"]), &env()).is_err());
        assert!(compile("x", &basic(&["a:b:c"]), &env()).is_err());
    }

    // --- chemins

    #[tokio::test]
    async fn strip_prefix_mw() {
        let m = mw(Middleware::StripPrefix { prefixes: vec![" /api".into(), "/v2".into()] });
        let cases = [
            ("/api/users?id=1", "/users?id=1", Some("/api")),
            ("/api", "/", Some("/api")),
            ("/apiv1/x", "/v1/x", Some("/api")),
            ("/api/a%2Fb/%C3%A9", "/a%2Fb/%C3%A9", Some("/api")),
            ("/%61pi/x", "/x", Some("/api")),
            ("/v2/x", "/x", Some("/v2")),
            ("/autre", "/autre", None),
        ];
        for (from, to, prefix) in cases {
            let mut r = req(Method::GET, from, "x.fr");
            assert!(is_next(&run(&m, &mut r, &ctx(true)).await), "{from}");
            assert_eq!(r.uri().to_string(), to, "{from}");
            assert_eq!(hdr(r.headers(), "x-forwarded-prefix"), prefix, "{from}");
        }
        // Reste qui n'est pas un chemin propre : 400
        for from in ["/api//x", "/api/../admin", "/api/./x"] {
            let mut r = req(Method::GET, from, "x.fr");
            let resp = respond(run(&m, &mut r, &ctx(true)).await);
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{from}");
        }
        // X-Forwarded-Prefix ajouté (pas remplacé)
        let mut r = req(Method::GET, "/api/x", "x.fr");
        r.headers_mut().insert("x-forwarded-prefix", HeaderValue::from_static("/avant"));
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(r.headers().get_all("x-forwarded-prefix").iter().count(), 2);
    }

    #[tokio::test]
    async fn strip_prefix_regex_mw() {
        let m = mw(Middleware::StripPrefixRegex { regex: vec![r"/users/[0-9]+".into(), "/b".into()] });
        let mut r = req(Method::GET, "/users/42/profile?x", "x.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(r.uri().to_string(), "/profile?x");
        assert_eq!(hdr(r.headers(), "x-forwarded-prefix"), Some("/users/42"));
        // Correspondance qui ne débute pas le chemin : ignorée
        let mut r = req(Method::GET, "/a/users/42", "x.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(r.uri().to_string(), "/a/users/42");
        // Encodages conservés dans le reste
        let mut r = req(Method::GET, "/b/c%2Fd", "x.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(r.uri().to_string(), "/c%2Fd");
        let mut r = req(Method::GET, "/users/1//x", "x.fr");
        assert_eq!(respond(run(&m, &mut r, &ctx(true)).await).status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn add_prefix_mw() {
        let m = mw(Middleware::AddPrefix { prefix: "/api".into() });
        let mut r = req(Method::GET, "/x%2Fy?q=1", "x.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(r.uri().to_string(), "/api/x%2Fy?q=1");
        let m = mw(Middleware::AddPrefix { prefix: "sans slash é".into() });
        let mut r = req(Method::GET, "/x", "x.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(r.uri().to_string(), "/sans%20slash%20%C3%A9/x");
        assert!(compile("x", &Middleware::AddPrefix { prefix: String::new() }, &env()).is_err());
    }

    #[tokio::test]
    async fn replace_path_mw() {
        let m = mw(Middleware::ReplacePath { path: "/nouveau%2Fchemin".into() });
        let mut r = req(Method::GET, "/ancien/a%20b?q", "x.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(r.uri().to_string(), "/nouveau%2Fchemin?q");
        assert_eq!(hdr(r.headers(), "x-replaced-path"), Some("/ancien/a%20b"));
        // Caractères à encoder : encodés depuis la forme décodée (EscapedPath de Go)
        let m = mw(Middleware::ReplacePath { path: "/a b?c".into() });
        let mut r = req(Method::GET, "/x", "x.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(r.uri().path(), "/a%20b%3Fc");
        // Échappement invalide : refusé à la compilation (Traefik : 500 à chaque requête)
        assert!(compile("x", &Middleware::ReplacePath { path: "/a%zz".into() }, &env()).is_err());
    }

    #[tokio::test]
    async fn replace_path_regex_mw() {
        let m = mw(Middleware::ReplacePathRegex { regex: r" ^/foo/(.*) ".into(), replacement: " /bar/$1 ".into() });
        let mut r = req(Method::GET, "/foo/a%2Fb?x=1", "x.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(r.uri().to_string(), "/bar/a%2Fb?x=1");
        assert_eq!(hdr(r.headers(), "x-replaced-path"), Some("/foo/a%2Fb"));
        // Pas de correspondance : rien, pas d'en-tête
        let mut r = req(Method::GET, "/autre", "x.fr");
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert!(r.headers().get("x-replaced-path").is_none());
        // Résultat non propre : 400 ; échappement invalide : 500
        let mut r = req(Method::GET, "/foo/../x", "x.fr");
        assert_eq!(respond(run(&m, &mut r, &ctx(true)).await).status(), StatusCode::BAD_REQUEST);
        let m = mw(Middleware::ReplacePathRegex { regex: "^/foo".into(), replacement: "/%zz".into() });
        let mut r = req(Method::GET, "/foo", "x.fr");
        let resp = respond(run(&m, &mut r, &ctx(true)).await);
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body(resp).await, "invalid URL escape \"%zz\"\n");
    }

    // --- chain

    #[tokio::test]
    async fn chains() {
        let mut defs = BTreeMap::new();
        let names = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        defs.insert("a@docker".to_string(), Middleware::AddPrefix { prefix: "/a".into() });
        defs.insert("b@docker".to_string(), Middleware::AddPrefix { prefix: "/b".into() });
        defs.insert("c@docker".to_string(), Middleware::Compress);
        defs.insert("bad@docker".to_string(), Middleware::Invalid { reason: "unknown type".into() });
        defs.insert("inner@docker".to_string(), Middleware::Chain { middlewares: names(&["b@docker", "c@docker"]) });
        defs.insert(
            "outer@docker".to_string(),
            Middleware::Chain { middlewares: names(&["a@docker", "inner@docker", "a@docker"]) },
        );
        defs.insert("loop1@docker".to_string(), Middleware::Chain { middlewares: names(&["loop2@docker"]) });
        defs.insert("loop2@docker".to_string(), Middleware::Chain { middlewares: names(&["a@docker", "loop1@docker"]) });
        defs.insert("withbad@docker".to_string(), Middleware::Chain { middlewares: names(&["a@docker", "bad@docker"]) });
        defs.insert("missing@docker".to_string(), Middleware::Chain { middlewares: names(&["absent@docker"]) });
        let compiled: BTreeMap<_, _> = defs.iter().map(|(n, d)| (n.clone(), compile(n, d, &env()).map(Arc::new))).collect();
        assert!(compiled["outer@docker"].is_ok(), "une chaîne se compile (sans effet)");

        let got = resolve(&names(&["outer@docker", "b@docker"]), &defs, &compiled).unwrap();
        let order: Vec<_> = got.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(order, ["a@docker", "b@docker", "c@docker", "a@docker", "b@docker"]);
        // Même objet (état partagé) pour un même nom
        assert!(Arc::ptr_eq(&got[0], &got[3]));

        // Appliqués dans l'ordre
        let mut r = req(Method::GET, "/x", "x.fr");
        for m in &got {
            assert!(is_next(&run(m, &mut r, &ctx(true)).await));
        }
        assert_eq!(r.uri().path(), "/b/a/b/a/x");

        let err = resolve(&names(&["loop1@docker"]), &defs, &compiled).unwrap_err();
        assert!(err.contains("cycle"), "{err}");
        let err = resolve(&names(&["withbad@docker"]), &defs, &compiled).unwrap_err();
        assert!(err.contains("bad@docker") && err.contains("unknown type"), "{err}");
        assert!(resolve(&names(&["missing@docker"]), &defs, &compiled).is_err());
        assert!(resolve(&names(&["absent@docker"]), &defs, &compiled).is_err());
        assert!(resolve(&[], &defs, &compiled).unwrap().is_empty());
        // Chaîne sans fin de largeur : refusée
        let mut defs2 = defs.clone();
        let wide = names(&["a@docker"; 20]);
        defs2.insert("w1@docker".into(), Middleware::Chain { middlewares: wide });
        defs2.insert("w2@docker".into(), Middleware::Chain { middlewares: names(&["w1@docker"; 20]) });
        assert!(resolve(&names(&["w2@docker"]), &defs2, &compiled).is_err());
    }

    // --- ipallowlist

    #[tokio::test]
    async fn ip_allowlist() {
        let m = mw(Middleware::IpAllowList {
            source_range: vec!["203.0.113.0/24".into(), "2001:db8::/32".into(), "198.51.100.9".into()],
            depth: 0,
            excluded_ips: vec![],
        });
        let at = |ip: &str| Ctx { client_ip: ip.parse().unwrap(), ..ctx(true) };
        for ip in ["203.0.113.7", "203.0.113.255", "2001:db8::1", "198.51.100.9", "::ffff:203.0.113.8"] {
            assert!(is_next(&run(&m, &mut req(Method::GET, "/", "x.fr"), &at(ip)).await), "{ip}");
        }
        for ip in ["203.0.114.1", "198.51.100.10", "2001:db9::1", "::1"] {
            let resp = respond(run(&m, &mut req(Method::GET, "/", "x.fr"), &at(ip)).await);
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{ip}");
            assert_eq!(body(resp).await, "Forbidden");
        }
        assert_eq!(IpNet::parse("::ffff:10.0.0.0/104").unwrap(), IpNet { addr: Ipv4Addr::new(10, 0, 0, 0).into(), prefix: 8 });
        assert!(IpNet::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        for bad in ["10.0.0.0/33", "abc", "10.0.0.1/x"] {
            assert!(IpNet::parse(bad).is_err(), "{bad}");
        }
        assert!(compile("x", &Middleware::IpAllowList { source_range: vec![], depth: 0, excluded_ips: vec![] }, &env()).is_err());
    }

    // --- ratelimit

    #[test]
    fn rate_limit_buckets() {
        let rl = RateLimit::new(1, 2, 0); // 1 requête/s, 2 d'avance
        assert_eq!(rl.max_delay, Duration::from_millis(500));
        assert_eq!(rl.ttl, Duration::from_secs(2));
        let (ip, other): (IpAddr, IpAddr) = ("203.0.113.7".parse().unwrap(), "203.0.113.8".parse().unwrap());
        let t0 = Instant::now();
        assert_eq!(rl.take(ip, t0), Verdict::Go);
        assert_eq!(rl.take(ip, t0), Verdict::Go);
        assert_eq!(rl.take(ip, t0), Verdict::Reject(Duration::from_secs(1)));
        assert_eq!(rl.take(other, t0), Verdict::Go, "seau par IP");
        // 600 ms plus tard : 0,6 jeton, la requête attend 400 ms (≤ 500 ms)
        assert_eq!(rl.take(ip, t0 + Duration::from_millis(600)), Verdict::Wait(Duration::from_millis(400)));
        // Le seau inactif depuis `ttl` repart plein, et est oublié au nettoyage suivant
        let later = t0 + Duration::from_secs(10);
        assert_eq!(rl.take(ip, later), Verdict::Go);
        assert_eq!(lock(&rl.buckets).map.len(), 1);

        // average = 0 : pas de limite
        let rl = RateLimit::new(0, 0, 0);
        assert!((0..100).all(|_| rl.take(ip, t0) == Verdict::Go));
        // 100 par minute : 1,67/s, attente max 500 ms (1/(2×1))
        let rl = RateLimit::new(100, 1, 60_000);
        assert_eq!(rl.max_delay, Duration::from_millis(500));
        // 1 par minute : ttl de 61 s
        assert_eq!(RateLimit::new(1, 1, 60_000).ttl, Duration::from_secs(61));
        assert_eq!(RateLimit::new(10, 1, 1000).max_delay, Duration::from_millis(50));
    }

    #[tokio::test]
    async fn rate_limit_response() {
        let m = mw(Middleware::RateLimit { average: 1, burst: 1, period_ms: 60_000 });
        assert!(is_next(&run(&m, &mut req(Method::GET, "/", "x.fr"), &ctx(true)).await));
        let resp = respond(run(&m, &mut req(Method::GET, "/", "x.fr"), &ctx(true)).await);
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(hdr(resp.headers(), "retry-after"), Some("60"));
        assert!(hdr(resp.headers(), "x-retry-in").unwrap().ends_with('s'));
        assert_eq!(body(resp).await, "Too Many Requests");
    }

    #[test]
    fn go_durations() {
        let ms = Duration::from_millis;
        assert_eq!(go_duration(Duration::ZERO), "0s");
        assert_eq!(go_duration(Duration::from_nanos(300)), "300ns");
        assert_eq!(go_duration(Duration::from_micros(1500)), "1.5ms");
        assert_eq!(go_duration(ms(400)), "400ms");
        assert_eq!(go_duration(ms(1000)), "1s");
        assert_eq!(go_duration(ms(1500)), "1.5s");
        assert_eq!(go_duration(ms(90_000)), "1m30s");
        assert_eq!(go_duration(ms(60_000)), "1m0s");
        assert_eq!(go_duration(ms(3_600_000)), "1h0m0s");
        assert_eq!(go_duration(Duration::from_nanos(59_999_999_999)), "59.999999999s");
    }

    // --- inflightreq

    #[tokio::test]
    async fn inflight() {
        let m = mw(Middleware::InFlightReq { amount: 2 });
        let (mut p1, mut p2, mut p3) = (Pass::default(), Pass::default(), Pass::default());
        let c = ctx(true);
        assert!(is_next(&m.on_request(&mut req(Method::GET, "/", "x.fr"), &c, &mut p1).await));
        assert!(is_next(&m.on_request(&mut req(Method::GET, "/", "x.fr"), &c, &mut p2).await));
        assert_eq!(p1.guards.len(), 1);
        let resp = respond(m.on_request(&mut req(Method::GET, "/", "x.fr"), &c, &mut p3).await);
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body(resp).await, "max connections reached: 2");
        assert!(p3.guards.is_empty());
        // Autre IP : son propre compteur
        let other = Ctx { client_ip: "198.51.100.1".parse().unwrap(), ..ctx(true) };
        assert!(is_next(&m.on_request(&mut req(Method::GET, "/", "x.fr"), &other, &mut Pass::default()).await));
        // Fin d'une réponse : jeton rendu
        drop(p1);
        assert!(is_next(&m.on_request(&mut req(Method::GET, "/", "x.fr"), &c, &mut p3).await));
        drop((p2, p3));
        let Kind::InFlightReq(f) = &m.kind else { unreachable!() };
        assert!(lock(&f.counts).is_empty());
    }

    // --- buffering

    fn stream_body(chunks: &[&'static str]) -> Body {
        let frames: Vec<Result<Frame<Bytes>, BoxError>> =
            chunks.iter().map(|c| Ok(Frame::data(Bytes::from_static(c.as_bytes())))).collect();
        StreamBody::new(futures_util::stream::iter(frames)).boxed_unsync()
    }

    #[tokio::test]
    async fn buffering_limits() {
        let m = mw(Middleware::Buffering { max_request_body_bytes: Some(10), max_response_body_bytes: Some(10) });
        // Content-Length trop grand : 413 sans contacter le service
        let mut r = req(Method::POST, "/", "x.fr");
        r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("11"));
        let resp = respond(run(&m, &mut r, &ctx(true)).await);
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body(resp).await, "Request Entity Too Large");
        let mut r = req(Method::POST, "/", "x.fr");
        r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        // Sans longueur : coupé en flux au-delà de la limite
        let mut r = req(Method::POST, "/", "x.fr");
        *r.body_mut() = stream_body(&["12345", "678901"]);
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert!(r.into_body().collect().await.is_err());
        let mut r = req(Method::POST, "/", "x.fr");
        *r.body_mut() = stream_body(&["12345", "67890"]);
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), "1234567890");

        // Réponse : 413 si Content-Length dépasse, coupure en flux sinon
        let mut resp = Response::new(full("trop long !"));
        resp.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("11"));
        m.on_response(&mut resp, &ctx(true));
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let mut resp = Response::new(stream_body(&["0123456789", "x"]));
        m.on_response(&mut resp, &ctx(true));
        assert!(resp.into_body().collect().await.is_err());
        // HEAD : pas de corps, pas de limite
        let mut resp = Response::new(empty());
        resp.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("1000"));
        m.on_response(&mut resp, &Ctx { method: Method::HEAD, ..ctx(true) });
        assert_eq!(resp.status(), StatusCode::OK);

        // Sans limite
        let m = mw(Middleware::Buffering { max_request_body_bytes: None, max_response_body_bytes: Some(0) });
        let mut r = req(Method::POST, "/", "x.fr");
        r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("1000000"));
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
    }

    // --- retry, compress, invalid

    #[tokio::test]
    async fn retry_compress_invalid() {
        let m = mw(Middleware::Retry { attempts: 3, initial_interval_ms: 100 });
        assert_eq!(m.retry(), Some((3, Duration::from_millis(100))));
        assert!(is_next(&run(&m, &mut req(Method::GET, "/", "x.fr"), &ctx(true)).await));
        assert!(compile("x", &Middleware::Retry { attempts: 0, initial_interval_ms: 0 }, &env()).is_err());

        let m = mw(Middleware::Compress);
        assert_eq!(m.retry(), None);
        let mut r = req(Method::GET, "/", "x.fr");
        r.headers_mut().insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        assert!(is_next(&run(&m, &mut r, &ctx(true)).await));
        let mut resp = Response::new(full("abc"));
        m.on_response(&mut resp, &ctx(true));
        assert!(resp.headers().is_empty());
        assert_eq!(body(resp).await, "abc");

        let err = compile("x", &Middleware::Invalid { reason: "type plugin non pris en charge".into() }, &env());
        assert_eq!(err.err().as_deref(), Some("type plugin non pris en charge"));
    }

    #[test]
    fn path_helpers() {
        assert!(is_clean("/") && is_clean("/a/b/") && is_clean("/a%2F..%2Fb"));
        assert!(!is_clean("//") && !is_clean("/a//b") && !is_clean("/a/./b") && !is_clean("/..") && !is_clean("a"));
        assert_eq!(encoded_prefix_len("/caf%C3%A9/x", "/café".len()), "/caf%C3%A9".len());
        assert_eq!(encoded_prefix_len("/a%4", 3), 3);
        assert_eq!(go_escaped_path("/a%2Fb").unwrap(), "/a%2Fb");
        assert_eq!(go_escaped_path("/a b").unwrap(), "/a%20b");
        assert!(go_escaped_path("/a%").is_err());
        assert_eq!(split_host_port("a.fr:80"), Some(("a.fr", Some("80"))));
        assert_eq!(split_host_port("[::1]:80"), Some(("[::1]", Some("80"))));
        assert_eq!(split_host_port("a.fr"), None);
        assert_eq!(split_host_port("::1"), None);
    }
}
