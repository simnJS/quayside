//! Forward-auth Traefik, valable sur n'importe quel domaine (example.com, example.org…).
//!
//! 1. Traefik → `GET :8081/fa/check` (X-Forwarded-Host/Uri/Method). Cookie `__Host-idp_fa` valide pour CET hôte
//!    et accès à l'app → 200 + en-têtes d'identité. Sinon 302 vers `https://<émetteur>/fa/start?rd=<url>&s=<empreinte>`
//!    et pose sur l'hôte protégé un cookie d'état `__Host-idp_fa_state` (aléatoire, 10 min).
//! 2. `/fa/start` (émetteur) : connexion si besoin, vérifie l'accès, crée un ticket à usage unique (60 s) lié à
//!    l'hôte et à l'empreinte du cookie d'état, puis 302 vers `https://<hôte>/_id/callback?ticket=…`.
//! 3. `/_id/callback` (routé par Traefik sur tous les hôtes, priorité haute) : exige le cookie d'état du même
//!    navigateur (comparé en temps constant), consomme le ticket, pose le cookie `__Host-idp_fa` sur l'hôte et revient
//!    au chemin d'origine (stocké côté serveur : pas de redirection ouverte).
//!
//! La décision de l'étape 1 est `verify`, indépendante de Traefik : le hub pourra l'appeler en reverse proxy.
//!
//! Mode site (`/fa/check?site=1`, reverse proxy du hub) : un site public (sans verrou) n'est contrôlé que si son app
//! (`Catalog::app_for_site`) est fermée ; même page « fermé » et même passe-droit des admins (session forward-auth de
//! l'hôte, posée par le même parcours `/fa/start` → `/_id/callback`). La liste des hôtes à contrôler est `/fa/sites`.

use axum::extract::{Query, State};
use axum::http::header::{HeaderMap, HeaderName, HeaderValue};
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Json, Redirect, Response};
use axum_extra::extract::cookie::PrivateCookieJar;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use super::login::login_url;
use super::{
    AppState, ClientIp, FA_COOKIE, FA_STATE_COOKIE, cookie_removal, current_session, host_cookie, no_store, pages, request_host,
    safe_next, too_many,
};
use crate::audit::{self, Event};
use crate::config::{FA_SESSION_TTL, FA_STATE_TTL, FA_TICKET_TTL};
use crate::crypto::{b64url, ct_eq, random_token, token_hash};
use crate::db::now;
use crate::model::{ADMINS, Access, App, AppMode, Catalog, User, access, user_by_id, user_groups, valid_host};

/// Chemin décodé une fois et normalisé ; `None` (refus) pour les chemins ambigus (`..`, `\`, NUL, `#` non encodé).
pub fn normalize_path(uri: &str) -> Option<String> {
    let raw = uri.split_once('?').map_or(uri, |(path, _)| path);
    // Un `#` ne fait pas partie d'une adresse de requête : on ne devine pas où le chemin s'arrête
    if raw.contains('#') {
        return None;
    }
    let decoded = percent_encoding::percent_decode_str(raw).decode_utf8().ok()?;
    if !decoded.starts_with('/') || decoded.contains('\\') || decoded.contains('\0') {
        return None;
    }
    // `//` → `/` ; `.` et `..` refusés plutôt que résolus
    let segs: Vec<&str> = decoded.split('/').filter(|s| !s.is_empty()).collect();
    if segs.iter().any(|s| *s == "." || *s == "..") {
        return None;
    }
    let mut out = format!("/{}", segs.join("/"));
    if decoded.ends_with('/') && !segs.is_empty() {
        out.push('/');
    }
    Some(out)
}

/// En-tête `X-Forwarded-*` présent mais inutilisable
struct Unreadable;

/// Valeur d'un en-tête `X-Forwarded-*` : `None` s'il est absent, `Unreadable` s'il est vide, répété ou hors ASCII
/// imprimable. Une valeur illisible n'est jamais remplacée par une valeur par défaut : la requête est refusée.
fn forwarded<'a>(h: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, Unreadable> {
    let mut values = h.get_all(name).iter();
    let Some(v) = values.next() else { return Ok(None) };
    if values.next().is_some() {
        return Err(Unreadable);
    }
    v.to_str().ok().map(str::trim).filter(|v| !v.is_empty()).map(Some).ok_or(Unreadable)
}

/// Hôte de `X-Forwarded-Host` : sans port, en minuscules. Un seul hôte : une liste reste entière, donc inconnue.
pub fn clean_host(raw: &str) -> String {
    let h = raw.trim();
    let h = h.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map(|(h, _)| h).unwrap_or(h);
    h.to_ascii_lowercase()
}

/// Valeur d'en-tête sûre : sans caractères de contrôle (UTF-8 accepté).
fn hv(v: &str) -> HeaderValue {
    let cleaned: String = v.chars().filter(|c| !c.is_control()).collect();
    HeaderValue::from_bytes(cleaned.as_bytes()).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// En-têtes d'identité transmis à l'app (Traefik `authResponseHeaders`).
fn identity_headers(user: &User, groups: &[String]) -> Vec<(HeaderName, HeaderValue)> {
    // Seul un e-mail vérifié par Discord est transmis aux apps (qui peuvent s'en servir comme identité)
    // X-Auth-Discord-Id: only a real Discord ID, empty for an account without Discord
    let email = user.email.as_deref().filter(|_| user.email_verified).unwrap_or_default();
    let n = |s: &'static str| HeaderName::from_static(s);
    vec![
        (n("x-auth-user"), hv(&user.username)),
        (n("x-auth-discord-id"), hv(user.discord().unwrap_or_default())),
        (n("x-auth-name"), hv(&user.name)),
        (n("x-auth-email"), hv(email)),
        (n("x-auth-groups"), hv(&groups.join(","))),
        (n("x-auth-admin"), hv(if groups.iter().any(|g| g == ADMINS) { "true" } else { "false" })),
    ]
}

/// Page « accès refusé » d'un compte connecté
pub fn denied(app: &App, user: &User) -> Response {
    pages::denied(&app.name, &pages::Who::of(user))
}

/// Requête d'un client vers un hôte protégé, telle que la voit le reverse proxy (Traefik aujourd'hui, le hub demain).
pub struct ForwardRequest<'a> {
    /// Hôte demandé, en minuscules et sans port (`clean_host`)
    pub host: &'a str,
    /// Chemin et query d'origine, non décodés
    pub uri: &'a str,
    /// Méthode HTTP, en majuscules
    pub method: &'a str,
    /// `http` seulement si la requête d'origine l'était (sinon `https`)
    pub plain_http: bool,
    /// Mode site : site public, contrôlé seulement si son app est fermée (sinon `Verdict::Open`), jamais d'en-têtes
    /// d'identité. Ne protège rien : à ne jamais utiliser à la place du contrôle normal sur une route verrouillée.
    pub site: bool,
}

/// Décision du forward-auth, sans rien de propre à Traefik.
pub enum Verdict {
    /// Session valide sur cet hôte et accès à l'app : en-têtes d'identité à transmettre à l'app
    /// (le reverse proxy doit d'abord retirer ceux que le client aurait envoyés). En mode site (admin sur un site
    /// fermé) : `headers` vide, le site public n'en attend pas.
    Allow {
        user: Box<User>,
        groups: Vec<String>,
        headers: Vec<(HeaderName, HeaderValue)>,
    },
    /// Pas de session (GET/HEAD) : rediriger vers `location` en posant sur l'hôte le cookie d'état `state`
    Login {
        location: String,
        state: String,
    },
    /// Pas de session et méthode non rejouable après connexion
    Unauthorized,
    /// Connecté mais sans accès à l'app
    Denied {
        app: Box<App>,
        user: Box<User>,
    },
    /// App fermée temporairement (mode `closed`) pour ce visiteur (admins exceptés). Visiteur anonyme en GET/HEAD :
    /// `admin_login` = lien de connexion (comme `Login`), pour qu'un admin puisse passer.
    Closed {
        app: Box<App>,
        admin_login: Option<(String, String)>,
    },
    /// Hôte ou chemin sans app déclarée : fermé par défaut
    NotConfigured,
    /// Mode site : pas d'app fermée pour ce site (site public) : laisser passer, sans en-tête d'identité
    Open,
    /// Chemin ambigu (voir `normalize_path`), ou en mode site hôte qui n'est pas un nom d'hôte : refusé
    BadPath,
    TooMany,
}

/// Vérification forward-auth réutilisable : `jar` = cookies chiffrés de la requête du client
/// (`PrivateCookieJar::from_headers(&headers, state.cookie_key.clone())` hors d'un extracteur axum).
pub async fn verify(s: &AppState, req: &ForwardRequest<'_>, jar: &PrivateCookieJar, ip: Option<std::net::IpAddr>) -> Verdict {
    let host = req.host;
    let cat = s.catalog.get();
    let Some(path) = normalize_path(req.uri) else { return Verdict::BadPath };
    let app = if req.site {
        // Le mode site laisse passer un hôte sans app fermée : il faut d'abord que ce soit un nom d'hôte
        if !valid_host(host) || host.ends_with('.') {
            return Verdict::BadPath;
        }
        let Some(app) = closed_site_app(s, &cat, host, &path) else { return Verdict::Open };
        app
    } else {
        let Some(app) = cat.forward_app(host, &path) else {
            tracing::warn!(%host, "forward-auth: no app for this host");
            return Verdict::NotConfigured;
        };
        app
    };

    if let Some(c) = jar.get(FA_COOKIE) {
        let row: Option<i64> =
            s.db.conn()
                .query_row(
                    "SELECT user_id FROM fa_sessions WHERE id_hash = ? AND host = ? AND expires_at > ?",
                    params![token_hash(c.value()), host, now()],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten();
        if let Some(uid) = row
            && let Ok(Some(user)) = user_by_id(&s.db, uid).await
            && user.is_active
        {
            let groups = user_groups(&s.db, user.id).await.unwrap_or_default();
            return match access(&user, &groups, app) {
                Access::Granted => {
                    let headers = if req.site { Vec::new() } else { identity_headers(&user, &groups) };
                    Verdict::Allow { user: Box::new(user), groups, headers }
                }
                Access::Denied => Verdict::Denied { app: Box::new(app.clone()), user: Box::new(user) },
                Access::Closed => Verdict::Closed { app: Box::new(app.clone()), admin_login: None },
            };
        }
    }

    if !s.limits.forward_fail.check(ip) {
        return Verdict::TooMany;
    }
    let closed = app.mode == AppMode::Closed;
    if req.method == "GET" || req.method == "HEAD" {
        // Cookie d'état posé sur l'hôte protégé : le ticket ne sera accepté que par CE navigateur.
        // Réutilisé s'il existe (onglets / requêtes parallèles).
        let state =
            jar.get(FA_STATE_COOKIE).map(|c| c.value().to_string()).filter(|v| v.len() == 43).unwrap_or_else(random_token);
        let proto = if req.plain_http { "http" } else { "https" };
        let original = format!("{proto}://{host}{}", req.uri);
        let mut start = Url::parse(&s.cfg.url("/fa/start")).expect("issuer URL");
        start.query_pairs_mut().append_pair("rd", &original).append_pair("s", &b64url(&token_hash(&state)));
        let location = start.to_string();
        // Fermée : la page « fermé » pour tous, avec un lien de connexion pour les admins
        if closed {
            return Verdict::Closed { app: Box::new(app.clone()), admin_login: Some((location, state)) };
        }
        return Verdict::Login { location, state };
    }
    if closed {
        return Verdict::Closed { app: Box::new(app.clone()), admin_login: None };
    }
    Verdict::Unauthorized
}

/// Hôte que peut couvrir un site fermé : ni l'émetteur ni un de ses alias (les fermer bloquerait aussi la connexion
/// des admins, et `/_id/` n'y est pas servi).
fn closable_host(s: &AppState, host: &str) -> bool {
    host != s.cfg.issuer_host && !s.cfg.alias_hosts.iter().any(|h| h == host)
}

/// App fermée d'un site (mode site, `/fa/start`) : `app_for_site`, seulement si elle est en mode `closed`.
fn closed_site_app<'a>(s: &AppState, cat: &'a Catalog, host: &str, path: &str) -> Option<&'a App> {
    if !closable_host(s, host) {
        return None;
    }
    cat.app_for_site(host, path).filter(|a| a.mode == AppMode::Closed)
}

/// Hôtes des sites fermés (`Catalog::closed_site_hosts` sans l'émetteur ni ses alias), triés, sans doublon.
pub fn closed_hosts(s: &AppState) -> Vec<String> {
    s.catalog.get().closed_site_hosts().into_iter().filter(|h| closable_host(s, h)).collect()
}

/// `GET :8081/fa/sites` : `{"closed": ["hôte", …]}`, les hôtes que le reverse proxy doit faire contrôler en mode site.
/// Interrogé toutes les quelques secondes : catalogue en mémoire, aucune requête SQL. Sans authentification (rien de
/// secret ; le port interne n'est jamais routé).
pub async fn sites(State(s): State<AppState>) -> Response {
    no_store(Json(json!({ "closed": closed_hosts(&s) })).into_response())
}

/// Page « requête refusée » (400)
fn bad_path() -> Response {
    let t = crate::i18n::ctx().t();
    pages::message(StatusCode::BAD_REQUEST, t.refused_title, t.invalid_path, None)
}

/// `?site=1` exactement : mode site (sinon mode normal, comme Traefik l'appelle)
fn site_mode(uri: &Uri) -> bool {
    uri.query().is_some_and(|q| url::form_urlencoded::parse(q.as_bytes()).any(|(k, v)| k == "site" && v == "1"))
}

/// `GET :8081/fa/check` appelé par Traefik (middleware `sso@docker`, sans `trustForwardHeader` : les
/// `X-Forwarded-*` sont ceux que Traefik a posés, jamais ceux du client). `?site=1` : mode site, pour le reverse
/// proxy du hub sur les hôtes de `/fa/sites` (200 sans en-tête si le site n'est pas fermé).
///
/// `X-Forwarded-Host` et `X-Forwarded-Uri` sont obligatoires ; `X-Forwarded-Method` et `-Proto` peuvent manquer (`GET`,
/// `https`). Dans les deux modes, une valeur illisible (voir `forwarded`) est refusée : 400.
pub async fn check(State(s): State<AppState>, ip: ClientIp, uri: Uri, headers: HeaderMap, jar: PrivateCookieJar) -> Response {
    let Ok(Some(host)) = forwarded(&headers, "x-forwarded-host").map(|h| h.map(clean_host)) else {
        return (StatusCode::BAD_REQUEST, "X-Forwarded-Host is missing or unreadable").into_response();
    };
    let (Ok(Some(original)), Ok(method), Ok(proto)) = (
        forwarded(&headers, "x-forwarded-uri"),
        forwarded(&headers, "x-forwarded-method"),
        forwarded(&headers, "x-forwarded-proto"),
    ) else {
        return bad_path();
    };
    let req = ForwardRequest {
        host: &host,
        uri: original,
        method: &method.unwrap_or("GET").to_ascii_uppercase(),
        plain_http: proto == Some("http"),
        site: site_mode(&uri),
    };
    match verify(&s, &req, &jar, ip.0).await {
        Verdict::Allow { headers, .. } => {
            let mut r = StatusCode::OK.into_response();
            r.headers_mut().extend(headers);
            no_store(r)
        }
        // Traefik renvoie au client les Set-Cookie d'une réponse non-2xx : le cookie d'état arrive sur l'hôte protégé
        Verdict::Login { location, state } => {
            let jar = jar.add(host_cookie(FA_STATE_COOKIE, state, FA_STATE_TTL));
            no_store((jar, (StatusCode::FOUND, [(header::LOCATION, location)])).into_response())
        }
        Verdict::Unauthorized => no_store((StatusCode::UNAUTHORIZED, "Sign-in required").into_response()),
        Verdict::Denied { app, user } => denied(&app, &user),
        Verdict::Closed { app, admin_login: Some((location, state)) } => {
            let jar = jar.add(host_cookie(FA_STATE_COOKIE, state, FA_STATE_TTL));
            (jar, pages::closed(&app.name, app.closed_message.as_deref(), Some(&location))).into_response()
        }
        Verdict::Closed { app, admin_login: None } => pages::closed(&app.name, app.closed_message.as_deref(), None),
        Verdict::NotConfigured => {
            let t = crate::i18n::ctx().t();
            pages::message(StatusCode::FORBIDDEN, t.not_configured_title, t.not_configured_text, None)
        }
        Verdict::BadPath => bad_path(),
        Verdict::Open => no_store(StatusCode::OK.into_response()),
        Verdict::TooMany => too_many(),
    }
}

#[derive(Deserialize)]
pub struct StartQuery {
    rd: Option<String>,
    /// Empreinte du cookie d'état posé sur l'hôte protégé par /fa/check
    s: Option<String>,
}

pub async fn start(State(s): State<AppState>, ip: ClientIp, jar: PrivateCookieJar, Query(q): Query<StartQuery>) -> Response {
    if !s.limits.login.check(ip.0) {
        return too_many();
    }
    let cat = s.catalog.get();
    let target =
        q.rd.as_deref()
            .and_then(|r| Url::parse(r).ok())
            .filter(|u| u.scheme() == "https" && u.username().is_empty() && u.password().is_none() && u.port().is_none());
    let t = crate::i18n::ctx().t();
    let Some(target) = target else { return pages::error(t.invalid_destination) };
    let host = target.host_str().unwrap_or_default().to_ascii_lowercase();
    if !valid_host(&host) {
        return pages::error(t.unknown_destination);
    }
    // Hôte verrouillé, ou site public fermé (connexion des admins depuis la page « fermé ») ; jamais un site ouvert
    let Some(app) =
        normalize_path(target.path()).and_then(|p| cat.forward_app(&host, &p).or_else(|| closed_site_app(&s, &cat, &host, &p)))
    else {
        return pages::error(t.unknown_destination);
    };
    let Some(state_hash) =
        q.s.as_deref().filter(|v| v.len() == 43 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)))
    else {
        let home = format!("https://{host}/");
        return pages::message(StatusCode::BAD_REQUEST, t.incomplete_link_title, t.incomplete_link_text, Some((&home, t.reload)));
    };
    let Some(session) = current_session(&s, &jar).await else {
        let mut next = Url::parse("https://x/fa/start").expect("URL fixe");
        next.query_pairs_mut().append_pair("rd", target.as_str()).append_pair("s", state_hash);
        let next = format!("/fa/start?{}", next.query().unwrap_or_default());
        return no_store(Redirect::to(&login_url(&next, false)).into_response());
    };
    let groups = user_groups(&s.db, session.user.id).await.unwrap_or_default();
    match access(&session.user, &groups, app) {
        Access::Granted => {}
        Access::Denied => {
            audit::log(
                &s.db,
                Event::new("access_denied").user(&session.user.discord_id).app(&app.slug).ip(ip.string().as_deref()),
            )
            .await;
            return denied(app, &session.user);
        }
        Access::Closed => return pages::closed(&app.name, app.closed_message.as_deref(), None),
    }
    let ticket = random_token();
    let mut rd = target.path().to_string();
    if let Some(query) = target.query() {
        rd.push('?');
        rd.push_str(query);
    }
    let r = s.db.conn().execute(
        "INSERT INTO fa_tickets (hash, session_hash, state_hash, host, rd, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        params![token_hash(&ticket), session.hash, state_hash, host, rd, now() + FA_TICKET_TTL],
    );
    if let Err(e) = r {
        tracing::error!("fa_tickets: {e}");
        return pages::internal();
    }
    audit::log(
        &s.db,
        Event::new("authorize")
            .user(&session.user.discord_id)
            .app(&app.slug)
            .ip(ip.string().as_deref())
            .detail(json!({ "host": host })),
    )
    .await;
    let mut cb = Url::parse(&format!("https://{host}/_id/callback")).expect("validated host");
    cb.query_pairs_mut().append_pair("ticket", &ticket);
    no_store((StatusCode::FOUND, [(header::LOCATION, cb.to_string())]).into_response())
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    ticket: Option<String>,
}

pub async fn callback(
    State(s): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    uri: Uri,
    jar: PrivateCookieJar,
    Query(q): Query<CallbackQuery>,
) -> Response {
    if !s.limits.login.check(ip.0) {
        return too_many();
    }
    let Some(host) = request_host(&headers, &uri) else { return pages::not_found() };
    let home = format!("https://{host}/");
    let t = crate::i18n::ctx().t();
    let expired =
        || pages::message(StatusCode::BAD_REQUEST, t.link_expired_title, t.link_expired_text, Some((&home, t.try_again)));
    let Some(ticket) = q.ticket.as_deref() else { return expired() };
    // Le navigateur qui présente le ticket doit être celui qui a lancé la connexion (cookie d'état de cet hôte) :
    // sinon un compte pourrait poser SA session dans le navigateur d'un autre (CSRF de connexion).
    let Some(state) = jar.get(FA_STATE_COOKIE).map(|c| c.value().to_string()) else { return expired() };
    // Usage unique : supprimé à la lecture
    let row: Option<(Vec<u8>, String, String, String, i64)> =
        s.db.conn()
            .query_row(
                "DELETE FROM fa_tickets WHERE hash = ? RETURNING session_hash, state_hash, host, rd, expires_at",
                [token_hash(ticket)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .ok()
            .flatten();
    let Some((session_hash, state_hash, ticket_host, rd, expires_at)) = row else { return expired() };
    if !ct_eq(b64url(&token_hash(&state)).as_bytes(), state_hash.as_bytes()) {
        audit::log(&s.db, Event::new("fa_state_mismatch").ip(ip.string().as_deref()).detail(json!({ "host": host }))).await;
        return expired();
    }
    if ticket_host != host || expires_at < now() {
        return expired();
    }
    let sess: Option<(i64, i64)> =
        s.db.conn()
            .query_row(
                "SELECT user_id, expires_at FROM sessions WHERE id_hash = ? AND expires_at > ?",
                params![session_hash, now()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();
    let Some((user_id, session_expires)) = sess else { return expired() };
    if !matches!(user_by_id(&s.db, user_id).await, Ok(Some(u)) if u.is_active) {
        return expired();
    }
    if let Some(old) = jar.get(FA_COOKIE) {
        let _ = s.db.conn().execute("DELETE FROM fa_sessions WHERE id_hash = ?", [token_hash(old.value())]);
    }
    let token = random_token();
    let t = now();
    let expires = (t + FA_SESSION_TTL).min(session_expires);
    let r = s.db.conn().execute(
        "INSERT INTO fa_sessions (id_hash, session_hash, user_id, host, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        params![token_hash(&token), session_hash, user_id, host, t, expires],
    );
    if let Err(e) = r {
        tracing::error!("fa_sessions: {e}");
        return pages::internal();
    }
    let jar = jar.add(host_cookie(FA_COOKIE, token, expires - t)).remove(cookie_removal(FA_STATE_COOKIE));
    let dest = safe_next(Some(&rd)).unwrap_or_else(|| "/".into());
    no_store((jar, (StatusCode::FOUND, [(header::LOCATION, dest)])).into_response())
}

/// Déconnexion depuis un hôte protégé : supprime la session de l'hôte puis la session principale.
pub async fn logout(State(s): State<AppState>, jar: PrivateCookieJar) -> Response {
    if let Some(c) = jar.get(FA_COOKIE) {
        let _ = s.db.conn().execute("DELETE FROM fa_sessions WHERE id_hash = ?", [token_hash(c.value())]);
    }
    let jar = jar.remove(cookie_removal(FA_COOKIE));
    no_store((jar, Redirect::to(&s.cfg.url("/logout"))).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_normalization() {
        assert_eq!(normalize_path("/admin?x=1").as_deref(), Some("/admin"));
        assert_eq!(normalize_path("/%61dmin/").as_deref(), Some("/admin/"));
        assert_eq!(normalize_path("//admin//x").as_deref(), Some("/admin/x"));
        assert_eq!(normalize_path("/").as_deref(), Some("/"));
        assert!(normalize_path("/a/../admin").is_none());
        assert!(normalize_path("/a/%2e%2e/admin").is_none());
        assert!(normalize_path("/a\\b").is_none());
        assert!(normalize_path("admin").is_none());
        assert!(normalize_path("/a#b").is_none());
        assert_eq!(normalize_path("/caf%C3%A9/?q=%C3%A9").as_deref(), Some("/café/"));
        assert_eq!(normalize_path("/a%23b?x=1#y").as_deref(), Some("/a#b"));
    }

    #[test]
    fn forwarded_values_are_single_and_readable() {
        let read = |values: &[&[u8]]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append("x-forwarded-uri", HeaderValue::from_bytes(v).unwrap());
            }
            forwarded(&h, "x-forwarded-uri").map(|v| v.map(str::to_string)).map_err(|_| ())
        };
        assert_eq!(read(&[]), Ok(None));
        assert_eq!(read(&[b"/caf%C3%A9?q=1"]), Ok(Some("/caf%C3%A9?q=1".into())));
        for bad in [&[&b""[..]][..], &[b" "], &["/é".as_bytes()], &[b"/?x=\xff"], &[b"/", b"/"]] {
            assert_eq!(read(bad), Err(()), "{bad:?}");
        }
    }

    #[test]
    fn header_values_are_sanitized() {
        assert_eq!(hv("Alice\r\nX-Evil: 1").to_str().unwrap(), "AliceX-Evil: 1");
        assert_eq!(hv("Élodie").as_bytes(), "Élodie".as_bytes());
    }

    #[test]
    fn host_cleanup() {
        assert_eq!(clean_host("Roblox.Example.org:443"), "roblox.example.org");
        assert!(!valid_host(&clean_host("a.fr, b.fr")), "une liste n'est pas un hôte");
    }
}
