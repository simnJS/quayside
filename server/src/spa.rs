//! SPA embarquée (web/dist, construite par Vite) : fichiers statiques, et pour toute navigation HTML le même
//! index.html avec les données de la page injectées (premier rendu sans écran vide ni requête de plus).
//! Filet comme `proxy.ts` : sans session valide → /login?next=… ; /admin réservé aux admins → /.

use crate::error::{ApiError, unauthorized};
use crate::i18n::{Lang, lang};
use crate::identity::User;
use crate::oidc::temporary;
use crate::pages::{self, AdminFrame, Outcome, admin_frame, envelope};
use crate::session::current_user;
use crate::state::AppState;
use crate::util::{html_escape, script_json};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::t;

#[derive(RustEmbed)]
#[folder = "../web/dist"]
struct Assets;

/// Texts of web/index.html replaced on the way out
const HTML_LANG: &str = "<html lang=\"en\">";
const HTML_TITLE: &str = "<title>Hub</title>";
const HTML_DATA: &str = "<!--hub-data-->";

fn title_of(st: &AppState, t: Option<&str>) -> String {
    let site = &st.cfg.site_name;
    t.map(|t| format!("{t} · {site}")).unwrap_or_else(|| site.clone())
}

/// Dictionnaire de la SPA pour une langue : chunk Vite `assets/<fr|en>-<empreinte>.js` (import dynamique de
/// `web/src/i18n/<langue>.ts`), préchargé avec la page pour ne pas attendre le script principal
pub fn dictionary(lang: Lang) -> Option<&'static str> {
    static CHUNKS: OnceLock<[Option<String>; 2]> = OnceLock::new();
    let find = |l: Lang| {
        let prefix = format!("assets/{}-", l.code());
        Assets::iter().find(|p| p.starts_with(&prefix) && p.ends_with(".js")).map(|p| p.into_owned())
    };
    let chunks = CHUNKS.get_or_init(|| [find(Lang::Fr), find(Lang::En)]);
    chunks[lang as usize].as_deref()
}

/// index.html avec la langue (`<html lang>`, d'où part la SPA), le titre de la page et les données injectées
/// (`window.__HUB__`)
fn index(st: &AppState, status: StatusCode, title: &str, mut data: Value) -> Response {
    let html = Assets::get("index.html").map(|f| String::from_utf8_lossy(&f.data).into_owned()).unwrap_or_else(|| {
        format!("<!doctype html>{HTML_LANG}<head>{HTML_TITLE}</head><body><div id=\"root\"></div>{HTML_DATA}</body></html>")
    });
    let lang = lang();
    let preload = dictionary(lang).map(|c| format!("<link rel=\"modulepreload\" crossorigin href=\"/{c}\">")).unwrap_or_default();
    let cfg = &st.cfg;
    data["site"] = json!({
        "name": cfg.site_name, "baseDomain": cfg.base_domain, "modules": cfg.modules(),
        "discord": cfg.discord_login, "password": cfg.password_login,
        // Own page of a separate identity server: only the built-in one is known to have it
        "accountUrl": cfg.builtin_identity.then(|| cfg.account_url()),
    });
    let site = html_escape(&cfg.site_name);
    let head = format!(
        "<title>{}</title><meta name=\"description\" content=\"{site} · {}\"><meta property=\"og:site_name\" content=\"{site}\">\
         <meta property=\"og:title\" content=\"{site}\"><meta property=\"og:type\" content=\"website\">{preload}",
        html_escape(title),
        t!("Portail des services", "Services portal"),
    );
    let html = html.replacen(HTML_LANG, &format!("<html lang=\"{}\">", lang.code()), 1).replacen(HTML_TITLE, &head, 1).replacen(
        HTML_DATA,
        &format!("<script>window.__HUB__={}</script>", script_json(&data)),
        1,
    );
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "private, no-cache, no-store, max-age=0, must-revalidate"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "strict-origin-when-cross-origin"),
            (header::X_FRAME_OPTIONS, "DENY"),
        ],
        html,
    )
        .into_response()
}

fn asset(path: &str) -> Option<Response> {
    let file = Assets::get(path)?;
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache = if path.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "public, max-age=3600" };
    Some(
        (
            [
                (header::CONTENT_TYPE, mime.as_ref().to_string()),
                (header::CACHE_CONTROL, cache.to_string()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            ],
            file.data,
        )
            .into_response(),
    )
}

fn login_redirect(path: &str) -> Response {
    if path == "/" {
        return temporary("/login");
    }
    let next = percent_encoding::utf8_percent_encode(path, percent_encoding::NON_ALPHANUMERIC);
    temporary(&format!("/login?next={next}"))
}

/// Toute requête GET hors /api : fichier statique, sinon page de la SPA
pub async fn html(
    State(st): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let path = uri.path();
    let rel = path.trim_start_matches('/');
    if !rel.is_empty() && rel != "index.html" {
        if let Some(r) = asset(rel) {
            return r;
        }
        if rel.starts_with("assets/") {
            return StatusCode::NOT_FOUND.into_response();
        }
    }
    match render(&st, path, &headers, &q).await {
        Ok(r) => r,
        // Erreur avant de connaître l'utilisateur (serveur d'identité injoignable) : message générique
        Err(e) => index(&st, StatusCode::INTERNAL_SERVER_ERROR, &title_of(&st, None), json!({ "error": api_message(e, false) })),
    }
}

/// Message d'une page en échec : détail pour les admins, message générique pour les autres
fn api_message(e: ApiError, admin: bool) -> String {
    match e.public(admin) {
        ApiError::Internal(m) => {
            tracing::error!("page failed: {}", m.log);
            m.shown
        }
        ApiError::BadRequest(m) | ApiError::NotFound(m) | ApiError::Forbidden(m) | ApiError::Status(_, m) => m,
        ApiError::Unauthorized => unauthorized(),
    }
}

/// Données de la page et, pour une page admin, cadre du layout (comptes des sélecteurs, onglets) : les deux lectures en parallèle
async fn load_page(
    st: &AppState,
    me: &User,
    path: &str,
    q: &HashMap<String, String>,
) -> (Result<Outcome, ApiError>, Option<Result<AdminFrame, ApiError>>) {
    if path.starts_with("/admin") && me.is_admin() {
        let (page, frame) = tokio::join!(pages::load(st, me, path, q), admin_frame(st));
        (page, Some(frame))
    } else {
        (pages::load(st, me, path, q).await, None)
    }
}

async fn render(st: &AppState, path: &str, headers: &HeaderMap, q: &HashMap<String, String>) -> Result<Response, ApiError> {
    if path == "/login" {
        if !q.contains_key("error") && current_user(st, headers).await?.is_some() {
            return Ok(temporary("/"));
        }
        // Fresh install: an ordinary sign-in, which the identity server starts with its setup page and ends here
        if !q.contains_key("error") && st.awaiting_setup() {
            let next = q.get("next").map(String::as_str).unwrap_or("/");
            let next = percent_encoding::utf8_percent_encode(next, percent_encoding::NON_ALPHANUMERIC);
            return Ok(temporary(&format!("/api/auth/login?next={next}")));
        }
        return Ok(index(st, StatusCode::OK, &title_of(st, Some(&t!("Connexion", "Sign in"))), json!({ "login": true })));
    }
    let Some(me) = current_user(st, headers).await? else { return Ok(login_redirect(path)) };
    let (loaded, frame) = load_page(st, &me, path, q).await;
    let (loaded, frame) = match (loaded, frame.transpose()) {
        (Ok(l), Ok(f)) => (l, f),
        // Page en échec (agent ou serveur d'identité) : l'en-tête et le layout admin restent affichés
        (loaded, frame) => {
            let shown = frame.as_ref().ok().cloned().flatten();
            let (users, id_lists) = shown.map_or((Value::Null, false), |f| (f.users, f.id_lists));
            let e = match (loaded, frame) {
                (Err(e), _) | (_, Err(e)) => e,
                (Ok(_), Ok(_)) => unreachable!("au moins une des deux lectures a échoué"),
            };
            let error = api_message(e, me.is_admin());
            let data = json!({ "path": path, "search": search(q), "error": error, "me": me, "users": users,
                "idLists": id_lists });
            return Ok(index(st, StatusCode::INTERNAL_SERVER_ERROR, &title_of(st, None), data));
        }
    };
    Ok(match loaded {
        Outcome::Page { title, data, admin } => {
            let t = title_of(st, title.as_deref());
            let page = envelope(st, &me, frame.filter(|_| admin), title, data);
            index(st, StatusCode::OK, &t, json!({ "path": path, "search": search(q), "page": page }))
        }
        Outcome::Redirect(to) => temporary(&to),
        Outcome::NotFound => {
            let data = json!({ "path": path, "search": search(q), "notFound": true, "me": me });
            index(st, StatusCode::NOT_FOUND, &title_of(st, None), data)
        }
        Outcome::Missing => index(
            st,
            StatusCode::NOT_FOUND,
            &t!("404 : page introuvable", "404: This page could not be found."),
            json!({ "path": path, "search": search(q), "notFound": true, "me": me }),
        ),
    })
}

fn search(q: &HashMap<String, String>) -> String {
    if q.is_empty() {
        return String::new();
    }
    let mut keys: Vec<_> = q.iter().collect();
    keys.sort();
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in keys {
        s.append_pair(k, v);
    }
    format!("?{}", s.finish())
}

/// Navigation dans la SPA : `GET /api/page?path=/admin/services&as=…`
pub async fn page_api(State(st): State<AppState>, headers: HeaderMap, Query(mut q): Query<HashMap<String, String>>) -> Response {
    let path = q.remove("path").unwrap_or_else(|| "/".into());
    let no_store = [(header::CACHE_CONTROL, "no-store")];
    let me = match current_user(&st, &headers).await {
        Ok(Some(me)) => me,
        Ok(None) => {
            let to = login_redirect(&path)
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("/login")
                .to_string();
            return (StatusCode::UNAUTHORIZED, no_store, axum::Json(json!({ "error": unauthorized(), "redirect": to })))
                .into_response();
        }
        Err(e) => return e.into_response(),
    };
    let (loaded, frame) = load_page(&st, &me, &path, &q).await;
    let admin = me.is_admin();
    match loaded {
        Ok(Outcome::Page { title, data, admin: admin_page }) => {
            let frame = match frame.transpose() {
                Ok(f) => f.filter(|_| admin_page),
                Err(e) => return e.public(admin).into_response(),
            };
            (no_store, axum::Json(envelope(&st, &me, frame, title, data))).into_response()
        }
        Ok(Outcome::Redirect(to)) => (no_store, axum::Json(json!({ "redirect": to }))).into_response(),
        Ok(Outcome::NotFound | Outcome::Missing) => {
            (StatusCode::NOT_FOUND, no_store, axum::Json(json!({ "notFound": true, "me": me }))).into_response()
        }
        Err(e) => e.public(admin).into_response(),
    }
}

/// Statut HTTP d'un service de l'accueil (carte « En ligne · 42 ms »)
pub async fn status_api(
    State(st): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(slug): axum::extract::Path<String>,
) -> Response {
    let me = match current_user(&st, &headers).await {
        Ok(Some(me)) => me,
        Ok(None) => return ApiError::Unauthorized.into_response(),
        Err(e) => return e.into_response(),
    };
    match pages::service_status(&st, &me, &slug).await {
        Ok(v) => ([(header::CACHE_CONTROL, "no-store")], axum::Json(v)).into_response(),
        Err(e) => e.public(me.is_admin()).into_response(),
    }
}
