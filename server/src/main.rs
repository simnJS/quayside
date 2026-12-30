//! Hub (`PUBLIC_URL`) : SPA React embarquée, connexion OIDC (serveur d'identité intégré ou séparé),
//! administration (accès, mail, stacks, monitoring) par l'agent de l'hôte, CDN perso.
//! Sauf si un serveur d'identité séparé est configuré (`boot`), sert aussi le sien (crate `idp`, `IDP_ISSUER`) sur ses
//! propres écoutes.

mod actions;
mod agent;
mod boot;
mod cache;
mod cdn;
mod cdn_http;
mod config;
mod dav;
#[cfg(test)]
mod e2e;
mod error;
mod hooks;
mod i18n;
mod identity;
mod jwe;
mod mail;
mod mailsrv;
mod oidc;
mod pages;
mod preview;
mod sandbox;
mod session;
mod spa;
mod state;
mod status;
mod util;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use state::AppState;
use std::time::Duration;

/// Écritures depuis le navigateur : même origine obligatoire (comme les server actions de Next). Posé seulement sur
/// les routes du navigateur (`browser_routes`) ; sans en-tête Origin, `Sec-Fetch-Site: same-origin` est accepté.
async fn same_origin(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        let h = |k| req.headers().get(k).and_then(|v: &header::HeaderValue| v.to_str().ok());
        let ok = match h(header::ORIGIN) {
            Some(origin) => origin == st.cfg.public_url,
            None => h(header::HeaderName::from_static("sec-fetch-site")) == Some("same-origin"),
        };
        if !ok {
            return error::ApiError::Status(StatusCode::FORBIDDEN, t!("Origine refusée", "Origin refused")).into_response();
        }
    }
    next.run(req).await
}

/// Routes appelées par la SPA (cookie de session) : protégées contre le CSRF par `same_origin`
fn browser_routes(st: &AppState) -> Router<AppState> {
    let part_limit = DefaultBodyLimit::max(cdn::CHUNK as usize + 1);
    let mut routes = Router::new()
        .route("/api/auth/logout", post(oidc::logout))
        .route("/api/action/{name}", post(actions::dispatch).layer(DefaultBodyLimit::max(4 << 20)));
    if st.cfg.cdn() {
        routes = routes
            .route("/api/cdn/uploads", post(cdn_http::uploads_start))
            .route("/api/cdn/uploads/{u}", get(cdn_http::uploads_parts))
            .route("/api/cdn/uploads/{u}/{part}", put(cdn_http::uploads_part).layer(part_limit))
            .route("/api/cdn/uploads/{u}/complete", post(cdn_http::uploads_complete))
            .route("/api/cdn/files/{id}/gif", post(cdn_http::gif));
    }
    if st.cfg.webmail() {
        // Webmail : proxy JMAP vers Stalwart avec le jeton de l'utilisateur (mail.rs, qui borne lui-même les corps)
        routes = routes
            .route("/api/mail/connect", get(mail::connect))
            .route("/api/mail/callback", get(mail::callback))
            .route("/api/mail/session", get(mail::session))
            .route("/api/mail/jmap", post(mail::api))
            .route("/api/mail/upload/{account}", post(mail::upload))
            .route("/api/mail/download/{account}/{blob}/{name}", get(mail::download))
            .route("/api/mail/events", get(mail::events))
            .route("/api/mail/disconnect", post(mail::disconnect));
    }
    routes.route_layer(middleware::from_fn_with_state(st.clone(), same_origin))
}

/// CDN routes used outside the browser: API token (ShareX), nginx secret, deletion key, WebDAV
fn cdn_routes(st: &AppState) -> Router<AppState> {
    let upload_limit = DefaultBodyLimit::max((st.cfg.cdn_max_bytes as usize).saturating_add(1));
    Router::new()
        .route("/api/cdn/upload", post(cdn_http::upload).layer(upload_limit))
        .route("/api/cdn/hit/{id}", get(cdn_http::hit))
        .route("/api/cdn/share/{id}", get(cdn_http::share))
        .route("/api/cdn/delete/{id}/{key}", get(cdn_http::delete_link))
        .route("/api/cdn/files", get(cdn_http::api_list))
        .route("/api/cdn/files/{id}", get(cdn_http::api_get).patch(cdn_http::api_file_update).delete(cdn_http::api_delete))
        // Lecteur réseau WebDAV (jeton en mot de passe), servi sur `{CDN_PUBLIC_URL}/dav`
        .route("/dav", any(dav::handle))
        .route("/dav/", any(dav::handle))
        .route("/dav/{*rest}", any(dav::handle))
        .route("/api/cdn/folders", get(cdn_http::api_folders).post(cdn_http::api_folder_create))
        .route(
            "/api/cdn/folders/{id}",
            get(cdn_http::api_folder_get).patch(cdn_http::api_folder_update).delete(cdn_http::api_folder_delete),
        )
}

/// A module that is not configured has no route at all (404 from the catch-all)
pub fn app(st: AppState) -> Router {
    let mut routes = Router::new()
        .route("/api/auth/login", get(oidc::login))
        .route("/api/auth/callback", get(oidc::callback))
        .route("/api/page", get(spa::page_api))
        .route("/api/status/{slug}", get(spa::status_api));
    if st.cfg.agent() {
        // Signature HMAC vérifiée par l'agent
        let limit = DefaultBodyLimit::max(hooks::MAX_BODY + 1);
        routes = routes.route("/api/hooks/github/{name}", post(hooks::github).layer(limit));
    }
    if st.cfg.cdn() {
        routes = routes.merge(cdn_routes(&st));
    }
    routes
        .merge(browser_routes(&st))
        .route("/api/{*rest}", axum::routing::any(|| async { error::ApiError::NotFound(t!("Introuvable", "Not found")) }))
        .fallback(get(spa::html))
        .layer(middleware::from_fn_with_state(st.cfg.default_lang, i18n::layer))
        .with_state(st)
}

/// Nettoyage du CDN : 30 s après le démarrage puis toutes les 10 minutes
fn cleanup_task(st: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        match st.cdn().backfill_photos().await {
            Ok((0, 0)) => {}
            Ok((stripped, made)) => {
                tracing::info!("cdn: metadata removed from {stripped} photo(s), {made} upright copies made for Discord")
            }
            Err(e) => tracing::error!("cdn: photo catch-up failed: {e}"),
        }
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        loop {
            tick.tick().await;
            if let Err(e) = st.cdn().cleanup().await {
                tracing::error!("cdn: cleanup failed: {e}");
            }
        }
    });
}

async fn healthcheck(port: u16) -> i32 {
    // Image distroless : pas de curl, le binaire vérifie lui-même qu'il répond (et l'identité, si elle est activée)
    let mut ports = vec![port];
    if boot::builtin_identity(&boot::env) {
        for (var, default) in [("IDP_PUBLIC_LISTEN", 8080), ("IDP_INTERNAL_LISTEN", 8081)] {
            let listen = std::env::var(var).unwrap_or_default();
            ports.push(listen.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(default));
        }
    }
    for p in ports {
        if tokio::net::TcpStream::connect(("127.0.0.1", p)).await.is_err() {
            return 1;
        }
    }
    0
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

fn main() -> std::process::ExitCode {
    // Processus non « dumpable » : un autre processus du même utilisateur (ffmpeg sur un fichier envoyé) ne peut pas
    // lire /proc/1/environ, qui contient les secrets
    // SAFETY: prctl(PR_SET_DUMPABLE) ne touche qu'à un attribut du processus courant
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    // `hub mail …` : serveur mail (crate mail/), dans son propre conteneur, avec son runtime et ses journaux
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("mail") {
        return hub_mail::main(args.collect());
    }
    // `hub proxy …` : reverse proxy (crate proxy/, remplace Traefik), dans son propre conteneur
    if std::env::args().nth(1).as_deref() == Some("proxy") {
        return hub_proxy::main(std::env::args().skip(2).collect());
    }
    match hub_main() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e:?}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn hub_main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_target(false)
        .init();
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        let port = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(3000);
        std::process::exit(healthcheck(port).await);
    }
    // Ligne de commande du serveur d'identité : `docker exec hub /hub idp …`
    if std::env::args().nth(1).as_deref() == Some("idp") {
        return idp::cli::run(&std::env::args().skip(2).collect::<Vec<_>>(), &|| boot::identity_key(&boot::env)).await;
    }
    // Checked before anything starts: a new installation sees every missing variable at once
    let boot::Boot { mut cfg, identity } = boot::Boot::from_vars(&boot::env)?;
    // Identité d'abord : si elle est configurée mais ne démarre pas (base absente, clé illisible), le hub s'arrête
    let (identity, identity_task) = match identity {
        Some(c) => {
            let (state, task) = idp::serve(c, shutdown_signal()).await?;
            boot::provision(&mut cfg, &state).await?;
            (Some(state), Some(task))
        }
        None => (None, None),
    };
    match sandbox::version() {
        _ if !cfg.cdn() => {}
        0 => tracing::warn!("landlock unavailable: ffmpeg will run without a sandbox"),
        v => tracing::info!("ffmpeg confined by landlock (ABI {v})"),
    }
    let port = cfg.port;
    let mut st = AppState::new(cfg)?;
    st.builtin = identity;
    match st.cfg.modules().as_slice() {
        [] => tracing::info!("optional modules: none"),
        on => tracing::info!("optional modules: {}", on.join(", ")),
    }
    if st.cfg.cdn() {
        if st.cfg.cdn_cleanup {
            cleanup_task(st.clone());
        } else {
            tracing::info!("cdn: periodic cleanup disabled (CDN_CLEANUP=0)");
        }
    }
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    tracing::info!("hub listening on :{port}");
    let hub =
        async { axum::serve(listener, app(st)).with_graceful_shutdown(shutdown_signal()).await.map_err(anyhow::Error::from) };
    match identity_task {
        // Une erreur fatale de l'identité arrête aussi le hub (redémarré par Docker)
        Some(task) => {
            tokio::try_join!(hub, async { task.await? })?;
        }
        None => hub.await?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    /// Une requête sur une application neuve (données du CDN dans un dossier temporaire supprimé ensuite)
    async fn send(r: Request<Body>) -> (StatusCode, String, String) {
        let mut cfg = config::Config::test();
        let dir = std::env::temp_dir().join(format!("hub-app-test-{}", cdn::new_id(8)));
        cfg.cdn_dir = dir.clone();
        let res = app(AppState::new(cfg).unwrap()).oneshot(r).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let loc = res.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, loc, String::from_utf8_lossy(&body).into_owned())
    }

    fn get(uri: &str) -> Request<Body> {
        Request::get(uri).body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn filet_de_connexion() {
        assert_eq!(send(get("/")).await.1, "/login");
        assert_eq!(send(get("/admin/mail")).await.1, "/login?next=%2Fadmin%2Fmail");
        let (status, _, body) = send(get("/login")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<title>Connexion · Hub</title>") && body.contains("window.__HUB__="));
        let (status, _, body) = send(get("/api/page?path=/admin/users")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.contains("/login?next=%2Fadmin%2Fusers"));
    }

    #[tokio::test]
    async fn langue_de_l_interface() {
        let req = |uri: &str, headers: &[(&str, &str)]| {
            let mut b = Request::get(uri);
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            b.body(Body::empty()).unwrap()
        };
        let (_, _, body) = send(req("/login", &[("Cookie", "lang=en")])).await;
        assert!(body.contains(r#"<html lang="en">"#) && body.contains("<title>Sign in · Hub</title>"), "{body}");
        // Dictionnaire anglais de la SPA préchargé (présent dès que web/dist est construit)
        if let Some(chunk) = spa::dictionary(i18n::Lang::En) {
            assert!(body.contains(&format!(r#"<link rel="modulepreload" crossorigin href="/{chunk}">"#)), "{body}");
        }
        let (_, _, body) = send(req("/login", &[("Accept-Language", "en-US,en;q=0.9")])).await;
        assert!(body.contains("<title>Sign in · Hub</title>"));
        // Le cookie du sélecteur passe avant le navigateur ; les erreurs JSON suivent la langue
        let (_, _, body) = send(req("/api/page?path=/", &[("Cookie", "lang=fr"), ("Accept-Language", "en")])).await;
        assert!(body.contains("Non connecté"), "{body}");
        let (_, _, body) = send(req("/api/page?path=/", &[("Cookie", "lang=en")])).await;
        assert!(body.contains("Not signed in"), "{body}");
    }

    #[tokio::test]
    async fn origine_et_routes() {
        let post = |uri: &str, origin: Option<&str>| {
            let mut b = Request::post(uri).header("Content-Type", "application/json");
            if let Some(o) = origin {
                b = b.header("Origin", o);
            }
            b.body(Body::from("{}")).unwrap()
        };
        assert_eq!(send(post("/api/action/grantAction", None)).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(post("/api/action/grantAction", Some("https://evil.test"))).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(post("/api/action/grantAction", Some("https://hub.test"))).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(post("/api/auth/logout", None)).await.0, StatusCode::FORBIDDEN);
        // Sans Origin (navigateur qui le retire) : Sec-Fetch-Site same-origin accepté, cross-site refusé
        let fetch_site = |v: &str| Request::post("/api/auth/logout").header("Sec-Fetch-Site", v).body(Body::empty()).unwrap();
        assert_eq!(send(fetch_site("same-origin")).await.0, StatusCode::SEE_OTHER);
        assert_eq!(send(fetch_site("cross-site")).await.0, StatusCode::FORBIDDEN);
        // Routes hors navigateur : pas de contrôle d'origine, mais leur propre secret
        assert_eq!(send(post("/api/hooks/github/inexistante", None)).await.0, StatusCode::BAD_REQUEST);
        let (status, loc, _) = send(post("/api/auth/logout", Some("https://hub.test"))).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert!(
            loc.starts_with("https://id.test/logout?client_id=client&post_logout_redirect_uri=https%3A%2F%2Fhub%2Etest%2Flogin")
        );
        // ShareX : pas d'Origin, jeton exigé
        assert_eq!(send(post("/api/cdn/upload", None)).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(get("/api/inconnue")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(send(get("/api/cdn/hit/abcdefgh.png")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(send(get("/api/cdn/share/abcdefgh")).await.0, StatusCode::NOT_FOUND);
        assert_eq!(send(get("/assets/absent.js")).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn api_cdn_par_jeton() {
        let mut cfg = config::Config::test();
        let dir = std::env::temp_dir().join(format!("hub-app-test-{}", cdn::new_id(8)));
        cfg.cdn_dir = dir.clone();
        cfg.idp_api_url = e2e::members(&["1", "2"]).await.url;
        let st = AppState::new(cfg).unwrap();
        let (moi, autre) = (st.cdn().create_token("1", "a").await.unwrap(), st.cdn().create_token("2", "b").await.unwrap());
        let call = |method: &str, uri: &str, token: Option<&str>, body: &'static str| {
            let mut b = Request::builder().method(method).uri(uri);
            if let Some(t) = token {
                b = b.header("Authorization", format!("Bearer {t}"));
            }
            let app = app(st.clone());
            let req = b.body(Body::from(body)).unwrap();
            async move {
                let res = app.oneshot(req).await.unwrap();
                let status = res.status();
                let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
                (status, serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default())
            }
        };
        let (s, up) = call("POST", "/api/cdn/upload?name=a.png", Some(&moi), "x").await;
        assert_eq!(s, StatusCode::OK, "{up}");
        let id = up["id"].as_str().unwrap().to_string();
        call("POST", "/api/cdn/upload?name=b.txt", Some(&moi), "y").await;

        assert_eq!(call("GET", "/api/cdn/files", None, "").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call("GET", "/api/cdn/files", Some("cdn_faux"), "").await.0, StatusCode::UNAUTHORIZED);
        let (s, l) = call("GET", "/api/cdn/files", Some(&moi), "").await;
        assert_eq!((s, l["count"].as_u64()), (StatusCode::OK, Some(2)));
        let (_, l) = call("GET", &format!("/api/cdn/files?kind=image&token={moi}"), None, "").await;
        assert_eq!(l["files"][0]["id"], id.as_str());
        assert_eq!(l["count"], 1);
        assert_eq!(call("GET", "/api/cdn/files?limit=1", Some(&moi), "").await.1["count"], 1);
        // Un autre jeton ne voit ni ne supprime les fichiers d'un autre propriétaire
        assert_eq!(call("GET", "/api/cdn/files", Some(&autre), "").await.1["count"], 0);
        let one = format!("/api/cdn/files/{id}");
        assert_eq!(call("GET", &one, Some(&autre), "").await.0, StatusCode::NOT_FOUND);
        assert_eq!(call("DELETE", &one, Some(&autre), "").await.0, StatusCode::NOT_FOUND);
        let (s, f) = call("GET", &one, Some(&moi), "").await;
        assert_eq!((s, f["name"].as_str(), f["kind"].as_str()), (StatusCode::OK, Some("a.png"), Some("image")));
        assert!(f["url"].as_str().unwrap().starts_with("https://cdn.test/"));
        let (s, d) = call("DELETE", &one, Some(&moi), "").await;
        assert_eq!((s, d["trashed"].as_bool()), (StatusCode::OK, Some(true)));
        assert_eq!(call("GET", &one, Some(&moi), "").await.0, StatusCode::NOT_FOUND);
        assert_eq!(call("DELETE", &one, Some(&moi), "").await.0, StatusCode::NOT_FOUND);
        assert!(st.cdn().get_trashed(&id).await.unwrap().is_some(), "restaurable depuis la corbeille");
        assert_eq!(call("GET", "/api/cdn/files", Some(&moi), "").await.1["count"], 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn api_dossiers_par_jeton() {
        let mut cfg = config::Config::test();
        let dir = std::env::temp_dir().join(format!("hub-app-test-{}", cdn::new_id(8)));
        cfg.cdn_dir = dir.clone();
        cfg.idp_api_url = e2e::members(&["1", "2"]).await.url;
        let st = AppState::new(cfg).unwrap();
        let (moi, autre) = (st.cdn().create_token("1", "a").await.unwrap(), st.cdn().create_token("2", "b").await.unwrap());
        let call = |method: &str, uri: &str, token: &str, body: String| {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::from(body))
                .unwrap();
            let app = app(st.clone());
            async move {
                let res = app.oneshot(req).await.unwrap();
                let status = res.status();
                let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
                (status, serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default())
            }
        };
        let j = |v: serde_json::Value| v.to_string();
        let (s, photos) = call("POST", "/api/cdn/folders", &moi, j(serde_json::json!({ "name": "Photos" }))).await;
        assert_eq!(s, StatusCode::CREATED, "{photos}");
        let pid = photos["id"].as_str().unwrap().to_string();
        let (s, ete) = call("POST", "/api/cdn/folders", &moi, j(serde_json::json!({ "name": "Été", "parent": pid }))).await;
        assert_eq!((s, ete["parent"].as_str()), (StatusCode::CREATED, Some(pid.as_str())));
        let eid = ete["id"].as_str().unwrap().to_string();
        assert_eq!(
            call("POST", "/api/cdn/folders", &moi, j(serde_json::json!({ "name": "photos" }))).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(call("POST", "/api/cdn/folders", &moi, "pas du json".into()).await.0, StatusCode::BAD_REQUEST);
        // Envoi direct dans un dossier, puis listes
        let (s, up) = call("POST", &format!("/api/cdn/upload?name=a.png&folder={eid}"), &moi, "x".into()).await;
        assert_eq!(s, StatusCode::OK, "{up}");
        let fid = up["id"].as_str().unwrap().to_string();
        assert_eq!(call("POST", "/api/cdn/upload?name=b.png&folder=inconnu123", &moi, "x".into()).await.0, StatusCode::NOT_FOUND);
        call("POST", "/api/cdn/upload?name=c.png", &moi, "x".into()).await;
        let (_, list) = call("GET", "/api/cdn/folders", &moi, String::new()).await;
        assert_eq!((list["count"].as_u64(), list["root_files"].as_i64()), (Some(2), Some(1)));
        let (_, inside) = call("GET", &format!("/api/cdn/files?folder={eid}"), &moi, String::new()).await;
        assert_eq!((inside["count"].as_u64(), inside["files"][0]["folder"].as_str()), (Some(1), Some(eid.as_str())));
        assert_eq!(call("GET", "/api/cdn/files?folder=root", &moi, String::new()).await.1["count"], 1);
        let (s, detail) = call("GET", &format!("/api/cdn/folders/{pid}"), &moi, String::new()).await;
        assert_eq!(
            (s, detail["folders"][0]["id"].as_str(), detail["items"].as_array().map(Vec::len)),
            (StatusCode::OK, Some(eid.as_str()), Some(0))
        );
        // Déplacer / renommer un fichier, renommer / déplacer un dossier
        let (s, f) =
            call("PATCH", &format!("/api/cdn/files/{fid}"), &moi, j(serde_json::json!({ "folder": null, "name": "plage.png" })))
                .await;
        assert_eq!((s, f["folder"].is_null(), f["name"].as_str()), (StatusCode::OK, true, Some("plage.png")));
        let (_, f) = call("PATCH", &format!("/api/cdn/files/{fid}"), &moi, j(serde_json::json!({ "folder": pid }))).await;
        assert_eq!((f["folder"].as_str(), f["name"].as_str()), (Some(pid.as_str()), Some("plage.png")));
        let (s, e) = call(
            "PATCH",
            &format!("/api/cdn/folders/{eid}"),
            &moi,
            j(serde_json::json!({ "name": "Été 2026", "parent": "root" })),
        )
        .await;
        assert_eq!((s, e["name"].as_str(), e["parent"].is_null()), (StatusCode::OK, Some("Été 2026"), true));
        assert_eq!(
            call("PATCH", &format!("/api/cdn/folders/{pid}"), &moi, j(serde_json::json!({ "parent": pid }))).await.0,
            StatusCode::BAD_REQUEST,
            "pas de boucle"
        );
        // Un autre jeton ne voit ni n'utilise les dossiers d'un autre compte
        assert_eq!(call("GET", "/api/cdn/folders", &autre, String::new()).await.1["count"], 0);
        assert_eq!(call("GET", &format!("/api/cdn/folders/{pid}"), &autre, String::new()).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call("DELETE", &format!("/api/cdn/folders/{pid}"), &autre, String::new()).await.0, StatusCode::NOT_FOUND);
        assert_eq!(
            call("PATCH", &format!("/api/cdn/files/{fid}"), &autre, j(serde_json::json!({ "folder": null }))).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call("POST", &format!("/api/cdn/upload?name=x.png&folder={pid}"), &autre, "x".into()).await.0,
            StatusCode::NOT_FOUND
        );
        // Suppression : le fichier remonte à la racine, son lien reste valide
        let (s, d) = call("DELETE", &format!("/api/cdn/folders/{pid}"), &moi, String::new()).await;
        assert_eq!((s, d["contents_moved_to"].is_null()), (StatusCode::OK, true));
        let (s, f) = call("GET", &format!("/api/cdn/files/{fid}"), &moi, String::new()).await;
        assert_eq!((s, f["folder"].is_null()), (StatusCode::OK, true));
        assert_eq!(call("GET", "/api/cdn/folders", &moi, String::new()).await.1["count"], 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lecteur_webdav() {
        use base64::Engine;
        let mut cfg = config::Config::test();
        let dir = std::env::temp_dir().join(format!("hub-app-test-{}", cdn::new_id(8)));
        cfg.cdn_dir = dir.clone();
        cfg.idp_api_url = e2e::members(&["1", "2"]).await.url;
        let st = AppState::new(cfg).unwrap();
        let (moi, autre) = (st.cdn().create_token("1", "a").await.unwrap(), st.cdn().create_token("2", "b").await.unwrap());
        let basic = |t: &str| format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("alice:{t}")));
        let dav = |method: &str, uri: &str, token: Option<&str>, headers: &[(&str, &str)], body: &'static [u8]| {
            let mut b = Request::builder().method(method).uri(uri);
            if let Some(t) = token {
                b = b.header("Authorization", basic(t));
            }
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            let req = b.body(Body::from(body)).unwrap();
            let app = app(st.clone());
            async move {
                let res = app.oneshot(req).await.unwrap();
                let status = res.status();
                let dav_hdr = res.headers().get("dav").map(|v| v.to_str().unwrap().to_string());
                let body = axum::body::to_bytes(res.into_body(), 1 << 22).await.unwrap();
                (status, dav_hdr, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let m = Some(moi.as_str());
        // Découverte sans identifiants (Windows), puis identifiants exigés
        let (s, h, _) = dav("OPTIONS", "/dav/", None, &[], b"").await;
        assert!(s.is_success() && h.is_some_and(|h| h.contains('2')), "{s}");
        assert_eq!(dav("PROPFIND", "/dav/", None, &[("Depth", "1")], b"").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(dav("PROPFIND", "/dav/", Some("cdn_faux"), &[("Depth", "1")], b"").await.0, StatusCode::UNAUTHORIZED);
        // Dossier, puis copie Windows : fichier vide, verrou, contenu (même fichier, même lien)
        assert_eq!(dav("MKCOL", "/dav/Photos%20%C3%A9t%C3%A9", m, &[], b"").await.0, StatusCode::CREATED);
        assert_eq!(dav("MKCOL", "/dav/Photos%20%C3%A9t%C3%A9", m, &[], b"").await.0, StatusCode::METHOD_NOT_ALLOWED);
        // Client en anglais (Accept-Language) : mêmes codes
        let en = ("Accept-Language", "en-US");
        assert_eq!(dav("MKCOL", "/dav/Photos%20%C3%A9t%C3%A9", m, &[en], b"").await.0, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(dav("MKCOL", "/dav/absent/sous", m, &[en], b"").await.0, StatusCode::CONFLICT);
        assert_eq!(dav("PUT", "/dav/absent/x.txt", m, &[en], b"x").await.0, StatusCode::CONFLICT);
        assert_eq!(dav("GET", "/dav/absent.txt", m, &[en], b"").await.0, StatusCode::NOT_FOUND);
        assert_eq!(dav("PROPFIND", "/dav/absent/", m, &[("Depth", "1"), en], b"").await.0, StatusCode::NOT_FOUND);
        assert_eq!(dav("PUT", "/dav/Photos%20%C3%A9t%C3%A9/plage.txt", m, &[], b"").await.0, StatusCode::CREATED);
        let lock = r#"<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;
        assert!(dav("LOCK", "/dav/Photos%20%C3%A9t%C3%A9/plage.txt", m, &[], lock.as_bytes()).await.0.is_success());
        let s = dav("PUT", "/dav/Photos%20%C3%A9t%C3%A9/plage.txt", m, &[], b"sable chaud").await.0;
        assert!(s.is_success(), "{s}");
        let files = st.cdn().list_files(Some("1")).await.unwrap();
        assert_eq!(files.len(), 1, "un seul fichier : le contenu remplace le fichier vide");
        let f = &files[0];
        assert_eq!((f.name.as_str(), f.size, f.folder.is_some()), ("plage.txt", 11, true));
        let (s, _, body) = dav("GET", "/dav/Photos%20%C3%A9t%C3%A9/plage.txt", m, &[], b"").await;
        assert_eq!((s, body.as_str()), (StatusCode::OK, "sable chaud"));
        let (s, _, xml) = dav("PROPFIND", "/dav/Photos%20%C3%A9t%C3%A9/", m, &[("Depth", "1")], b"").await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(xml.contains("plage.txt") && xml.contains("<D:getcontentlength>11<"), "{xml}");
        // Propriétés Windows (dates) acceptées
        let pp = r#"<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:"><D:set><D:prop><Z:Win32LastModifiedTime>Wed, 21 Oct 2026 10:00:00 GMT</Z:Win32LastModifiedTime></D:prop></D:set></D:propertyupdate>"#;
        let (s, _, xml) = dav("PROPPATCH", "/dav/Photos%20%C3%A9t%C3%A9/plage.txt", m, &[], pp.as_bytes()).await;
        assert!(s == StatusCode::MULTI_STATUS && xml.contains("200 OK"), "{s} {xml}");
        // Fichier en ligne depuis longtemps : contenu non modifiable
        st.cdn().update_file(f, None, None).await.unwrap();
        let old = f.id.clone();
        {
            let db = rusqlite::Connection::open(dir.join("cdn.db")).unwrap();
            db.execute("UPDATE files SET created = 0 WHERE id = ?", [&old]).unwrap();
        }
        assert_eq!(dav("PUT", "/dav/Photos%20%C3%A9t%C3%A9/plage.txt", m, &[], b"autre").await.0, StatusCode::FORBIDDEN);
        // Renommer + déplacer : même id, donc même lien public
        let s = dav("MOVE", "/dav/Photos%20%C3%A9t%C3%A9/plage.txt", m, &[("Destination", "http://cdn.test/dav/sable.txt")], b"")
            .await
            .0;
        assert!(s.is_success(), "{s}");
        let f = st.cdn().get_file(&old).await.unwrap().unwrap();
        assert_eq!((f.name.as_str(), f.folder), ("sable.txt", None));
        // Copie : nouveau fichier (nouveau lien)
        let s = dav("COPY", "/dav/sable.txt", m, &[("Destination", "http://cdn.test/dav/Photos%20%C3%A9t%C3%A9/copie.txt")], b"")
            .await
            .0;
        assert!(s.is_success(), "{s}");
        assert_eq!(st.cdn().list_files(Some("1")).await.unwrap().len(), 2);
        // Fichiers système ignorés, jamais publiés
        assert!(dav("PUT", "/dav/desktop.ini", m, &[], b"[.ShellClassInfo]").await.0.is_success());
        assert_eq!(st.cdn().list_files(Some("1")).await.unwrap().len(), 2);
        // Un autre compte ne voit rien
        let (_, _, xml) = dav("PROPFIND", "/dav/", Some(&autre), &[("Depth", "1")], b"").await;
        assert!(!xml.contains("sable.txt") && !xml.contains("Photos"));
        assert_eq!(dav("GET", "/dav/sable.txt", Some(&autre), &[], b"").await.0, StatusCode::NOT_FOUND);
        // Supprimer : corbeille (restaurable), dossier supprimé avec son contenu
        assert!(dav("DELETE", "/dav/sable.txt", m, &[], b"").await.0.is_success());
        assert!(st.cdn().get_trashed(&old).await.unwrap().is_some(), "à la corbeille");
        assert!(dav("DELETE", "/dav/Photos%20%C3%A9t%C3%A9", m, &[], b"").await.0.is_success());
        assert!(st.cdn().list_folders("1").await.unwrap().is_empty());
        assert!(st.cdn().list_files(Some("1")).await.unwrap().is_empty());
        assert_eq!(st.cdn().list_trash(Some("1")).await.unwrap().len(), 2, "tout est restaurable");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn apercu_page_de_partage() {
        let mut cfg = config::Config::test();
        let dir = std::env::temp_dir().join(format!("hub-app-test-{}", cdn::new_id(8)));
        cfg.cdn_dir = dir.clone();
        cfg.idp_api_url = e2e::members(&["1"]).await.url;
        let st = AppState::new(cfg).unwrap();
        let tok = st.cdn().create_token("1", "a").await.unwrap();
        let call = |req: Request<Body>| {
            let app = app(st.clone());
            async move {
                let res = app.oneshot(req).await.unwrap();
                let csp = res.headers().get(header::CONTENT_SECURITY_POLICY).map(|v| v.to_str().unwrap().to_string());
                let body = axum::body::to_bytes(res.into_body(), 1 << 22).await.unwrap();
                (csp, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let upload = |name: &str, body: &'static [u8]| {
            Request::post(format!("/api/cdn/upload?name={name}"))
                .header("Authorization", format!("Bearer {tok}"))
                .body(Body::from(body))
                .unwrap()
        };
        let id = |json: String| serde_json::from_str::<serde_json::Value>(&json).unwrap()["id"].as_str().unwrap().to_string();
        let rs = id(call(upload("main.rs", b"fn main() { println!(\"<b>\"); }")).await.1);
        let (csp, page) = call(get(&format!("/api/cdn/share/{rs}"))).await;
        assert!(page.contains(r#"<main class="wide">"#) && page.contains(r#"<div class="media doc"><pre class="code""#));
        assert!(page.contains(r#"<span class="kw">fn</span>"#) && page.contains("&lt;b&gt;") && !page.contains("<b>"));
        assert!(page.contains("Rust · 1 ligne") && page.contains(r#"og:description" content="fn main() {"#));
        assert!(!csp.unwrap().contains("script-src"), "toujours aucun script autorisé");
        // Binaire inconnu : pas d'aperçu ; texte sans extension connue : aperçu brut
        let bin = id(call(upload("a.zip", b"PK\x03\x04\x00\x00")).await.1);
        assert!(call(get(&format!("/api/cdn/share/{bin}"))).await.1.contains(r#"<div class="file">ZIP</div>"#));
        let txt = id(call(upload("notes.conf2", b"cle = valeur")).await.1);
        assert!(call(get(&format!("/api/cdn/share/{txt}"))).await.1.contains("Texte · 1 ligne"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn connexion_oidc() {
        let (status, loc, _) = send(get("/api/auth/login?next=/admin")).await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        let u = url::Url::parse(&loc).unwrap();
        let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
        assert_eq!(u.as_str().split('?').next(), Some("https://id.test/authorize"));
        assert_eq!(q["redirect_uri"], "https://hub.test/api/auth/callback");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["scope"], "openid profile email");
        // Retour sans le cookie du flux : refusé
        let (_, loc, _) = send(get("/api/auth/callback?code=x&state=y")).await;
        assert!(loc.starts_with("https://hub.test/login?error=Session+de+connexion+expir"), "{loc}");
        let (_, loc, _) = send(get("/api/auth/callback?error=access_denied&error_description=Refus")).await;
        assert_eq!(loc, "https://hub.test/login?error=Refus");
    }

    // --- Connexion OIDC de bout en bout contre un serveur d'identité simulé ----------------------------------

    const KEY_A: &str = include_str!("testdata/test-only-rsa-a.pem");
    const KEY_B: &str = include_str!("testdata/test-only-rsa-b.pem");
    const N_A: &str = "zWn_CLFfGLOPmdZHmdT2OBoaPSSyOwgHgZIQnwbla17hJXTl5jrNr1GXUVd19DN0HPOD75g_ieqd8lt_W0LnQB5BX0uH8gUNTrmbRiE8ImkfZ-LIHilz8pDRBD2BZOpq2B4u1VyFfxkiBWzy3F_aT9XAQ1ILmm3VLwXMIE5pQMjk1w1nOES3wbWhf336ulFeIUE4plUKxXa7hYxX3uHEzXFp9f1KcHUKkNw6nYq2IhrGLOM4yEJEry6k8ZrLxPJNhWLkKIPJS7Kj1GOsJU8kSsYW_7Jz1-41JVuTwTpTJ061aNnRYUqMdZ3Y5EFOaOWt7ha0EklJBtYZf-ZA63WqSw";
    const SUB: &str = "123456789012345678";

    #[derive(Clone, Default)]
    struct Idp {
        nonce: std::sync::Arc<std::sync::Mutex<String>>,
        /// Variante du serveur simulé : "ok", "nonce", "cle", "sub"
        mode: std::sync::Arc<std::sync::Mutex<&'static str>>,
        seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    async fn idp_server(idp: Idp) -> String {
        use axum::extract::Form;
        use jsonwebtoken::{EncodingKey, Header};
        let token = {
            let idp = idp.clone();
            move |headers: axum::http::HeaderMap, Form(f): Form<std::collections::HashMap<String, String>>| {
                let idp = idp.clone();
                async move {
                    let basic = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                    idp.seen.lock().unwrap().push(format!(
                        "{basic} {} {} {} {}",
                        f["grant_type"],
                        f["code"],
                        f["redirect_uri"],
                        f["code_verifier"].len()
                    ));
                    let mode = *idp.mode.lock().unwrap();
                    let nonce = if mode == "nonce" { "autre".to_string() } else { idp.nonce.lock().unwrap().clone() };
                    let now = jwe::now();
                    let claims = serde_json::json!({
                        "iss": "https://id.test", "sub": SUB, "aud": "client", "exp": now + 300, "iat": now, "nonce": nonce,
                    });
                    let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
                    header.kid = Some("k1".into());
                    let pem = if mode == "cle" { KEY_B } else { KEY_A };
                    let id_token =
                        jsonwebtoken::encode(&header, &claims, &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap()).unwrap();
                    axum::Json(serde_json::json!({ "access_token": "at", "token_type": "Bearer", "id_token": id_token }))
                }
            }
        };
        let userinfo = {
            let idp = idp.clone();
            move || {
                let idp = idp.clone();
                async move {
                    let sub = if *idp.mode.lock().unwrap() == "sub" { "111111111111111111" } else { SUB };
                    axum::Json(serde_json::json!({ "sub": sub, "preferred_username": "alice" }))
                }
            }
        };
        let jwks = || async {
            axum::Json(
                serde_json::json!({ "keys": [{ "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1", "n": N_A, "e": "AQAB" }] }),
            )
        };
        let app = Router::new()
            .route("/token", post(token))
            .route("/userinfo", axum::routing::get(userinfo))
            .route("/jwks", axum::routing::get(jwks));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    /// Parcours complet : /api/auth/login → (serveur d'identité) → /api/auth/callback ; renvoie (Location, Set-Cookie)
    async fn login_flow(idp: &Idp, base: &str, iss: &str) -> (String, Vec<String>) {
        let mut cfg = config::Config::test();
        cfg.idp_internal_url = base.to_string();
        let dir = std::env::temp_dir().join(format!("hub-oidc-test-{}", cdn::new_id(8)));
        cfg.cdn_dir = dir.clone();
        let app = app(AppState::new(cfg).unwrap());
        let res = app.clone().oneshot(get("/api/auth/login?next=/admin/users")).await.unwrap();
        let flow = res.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_string();
        let loc = url::Url::parse(res.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        let q: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
        *idp.nonce.lock().unwrap() = q["nonce"].clone();
        let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
        let uri = format!("/api/auth/callback?code=c0de&state={}&iss={}", enc(&q["state"]), enc(iss));
        let req = Request::get(uri).header(header::COOKIE, flow).body(Body::empty()).unwrap();
        let res = app.oneshot(req).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let cookies = res.headers().get_all(header::SET_COOKIE).iter().map(|v| v.to_str().unwrap().to_string()).collect();
        (res.headers()[header::LOCATION].to_str().unwrap().to_string(), cookies)
    }

    #[tokio::test]
    async fn connexion_oidc_bout_en_bout() {
        let idp = Idp::default();
        *idp.mode.lock().unwrap() = "ok";
        let base = idp_server(idp.clone()).await;
        let (loc, cookies) = login_flow(&idp, &base, "https://id.test").await;
        assert_eq!(loc, "https://hub.test/admin/users");
        let session = cookies.iter().find(|c| c.starts_with("hub_session=")).expect("cookie de session");
        assert!(session.contains("HttpOnly") && session.contains("Secure") && session.contains("Max-Age=43200"));
        assert!(cookies.iter().any(|c| c.starts_with("hub_oidc=;")), "cookie du flux effacé");
        let value = session.split(';').next().unwrap().trim_start_matches("hub_session=");
        let claims = jwe::Sealer::new("session-secret").unseal(value).unwrap();
        assert_eq!((claims["discordId"].as_str(), claims["idp"].as_str()), (Some(SUB), Some("rust")));
        // Échange du code : Basic client:secret, code, redirect_uri du hub, code_verifier de 64 caractères
        let seen = idp.seen.lock().unwrap().clone();
        assert_eq!(seen, ["Basic Y2xpZW50OnNlY3JldA== authorization_code c0de https://hub.test/api/auth/callback 64"]);
    }

    #[tokio::test]
    async fn connexion_oidc_refus() {
        for (mode, iss, attendu) in [
            ("ok", "https://evil.test", "%C3%89metteur+inattendu"),
            ("nonce", "https://id.test", "rejou%C3%A9e"),
            ("cle", "https://id.test", "invalide"),
            ("sub", "https://id.test", "Identifiant+de+compte+invalide"),
        ] {
            let idp = Idp::default();
            *idp.mode.lock().unwrap() = mode;
            let base = idp_server(idp.clone()).await;
            let (loc, cookies) = login_flow(&idp, &base, iss).await;
            assert!(loc.starts_with("https://hub.test/login?error=") && loc.contains(attendu), "{mode} : {loc}");
            assert!(!cookies.iter().any(|c| c.starts_with("hub_session=")), "{mode} : pas de session");
        }
    }
    /// Webmail : faux serveur d'identité + faux Stalwart sur un port local, jetons dans un mail.db temporaire
    #[tokio::test]
    async fn webmail_par_le_proxy() {
        use axum::Json;
        use axum::extract::Path as P;
        use axum::http::HeaderMap;
        use serde_json::json;
        fn bearer(h: &HeaderMap) -> String {
            h.get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or("")
                .into()
        }
        let mock = Router::new()
            .route(
                "/api/v1/users/{id}",
                axum::routing::get(|P(id): P<String>| async move {
                    Json(json!({ "discord_id": id, "username": "u", "name": "U", "email": null, "email_verified": false, "avatar": null,
                        "discord_username": null, "is_active": true, "is_admin": false, "groups": [],
                        "attributes": { "mailbox": "alice@test.local" } }))
                }),
            )
            .route(
                "/token",
                post(|body: String| async move {
                    if body.contains("refresh_token=r429") {
                        (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": "rate_limited" }))).into_response()
                    } else if body.contains("grant_type=refresh_token") && body.contains("refresh_token=r1") && body.contains("client_id=stalwart-webui") {
                        Json(json!({ "access_token": "good", "refresh_token": "r2", "expires_in": 3600 })).into_response()
                    } else {
                        (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response()
                    }
                }),
            )
            .route(
                "/jmap/session",
                axum::routing::get(|h: HeaderMap| async move {
                    if bearer(&h) != "good" {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    Json(json!({ "apiUrl": "https://mail.test/jmap/", "downloadUrl": "https://mail.test/d", "uploadUrl": "https://mail.test/u",
                        "eventSourceUrl": "https://mail.test/e", "capabilities": { "urn:ietf:params:jmap:websocket": {} },
                        "accounts": { "e": { "name": "alice@test.local" } } }))
                    .into_response()
                }),
            )
            .route(
                "/jmap/",
                post(|h: HeaderMap, body: String| async move {
                    if bearer(&h) != "good" {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let xff = h.get("x-forwarded-for").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                    Json(json!({ "echo": body, "xff": xff })).into_response()
                }),
            )
            .route("/jmap/download/{a}/{b}/{n}", axum::routing::get(|| async { ([(header::CONTENT_TYPE, "text/html")], "<script>alert(1)</script>") }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let dir = std::env::temp_dir().join(format!("hub-mail-test-{}", cdn::new_id(8)));
        let mut cfg = config::Config::test();
        cfg.cdn_dir = dir.clone();
        cfg.data_dir = Some(dir.join("data"));
        cfg.idp_api_url = format!("{base}/api/v1");
        cfg.idp_internal_url = base.clone();
        cfg.mail_jmap_url = base.clone();
        let st = AppState::new(cfg.clone()).unwrap();
        let user = "123456789012345678";
        let cookie =
            format!("hub_session={}", st.sealer.seal(&json!({ "discordId": user, "username": "u", "idp": "rust" }), 3600));
        let call = |st: AppState, r: Request<Body>| async move {
            let res = app(st).oneshot(r).await.unwrap();
            let status = res.status();
            let hdr = |k: &str| res.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let heads =
                (hdr("content-type"), hdr("content-disposition"), hdr("content-security-policy"), hdr("x-content-type-options"));
            let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
            (status, heads, String::from_utf8_lossy(&body).into_owned())
        };
        let with = |b: axum::http::request::Builder| b.header(header::COOKIE, &cookie).header("Origin", "https://hub.test");

        // Pas de session du hub : 401 ; session mais pas encore de jeton mail : 401 « connect »
        assert_eq!(call(st.clone(), get("/api/mail/session")).await.0, StatusCode::UNAUTHORIZED);
        let (status, _, body) = call(st.clone(), with(Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.contains("\"connect\""), "{body}");

        // Serveur d'identité saturé (429) : erreur passagère, le jeton n'est pas oublié
        st.mail.set_test_token(&st, user, "old", Some("r429"), -10).await;
        for _ in 0..2 {
            let (status, _, body) = call(st.clone(), with(Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        }

        // Jeton expiré : rafraîchi (client public stalwart-webui), session aux URL du proxy, sans WebSocket direct
        st.mail.set_test_token(&st, user, "old", Some("r1"), -10).await;
        let (status, _, body) = call(st.clone(), with(Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let s: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(s["apiUrl"], "/api/mail/jmap");
        assert!(s["capabilities"].get("urn:ietf:params:jmap:websocket").is_none());

        // Requête JMAP relayée avec l'IP réelle du visiteur ; sans Origin : refusée (CSRF)
        let (status, _, body) = call(
            st.clone(),
            with(Request::post("/api/mail/jmap"))
                .header("x-forwarded-for", "203.0.113.7")
                .body(Body::from("{\"using\":[]}"))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("203.0.113.7") && body.contains("using"), "{body}");
        let no_origin = Request::post("/api/mail/jmap").header(header::COOKIE, &cookie).body(Body::from("{}")).unwrap();
        assert_eq!(call(st.clone(), no_origin).await.0, StatusCode::FORBIDDEN);
        // Corps : jamais lu sans session ; au-delà de la limite de Stalwart, refusé
        let anon = Request::post("/api/mail/jmap").header("Origin", "https://hub.test").body(Body::from("{}")).unwrap();
        assert_eq!(call(st.clone(), anon).await.0, StatusCode::UNAUTHORIZED);
        let big = with(Request::post("/api/mail/jmap")).body(Body::from(vec![b' '; mail::MAX_REQUEST + 1])).unwrap();
        assert_eq!(call(st.clone(), big).await.0, StatusCode::PAYLOAD_TOO_LARGE);

        // Fichier HTML : jamais interprété sur l'origine du hub ; image matricielle : affichable
        let (status, (ctype, disp, csp, nosniff), _) = call(
            st.clone(),
            with(Request::get("/api/mail/download/e/Gb1/page.html?accept=text/html&inline=1")).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ctype, "application/octet-stream");
        assert!(disp.starts_with("attachment;") && disp.contains("page.html"), "{disp}");
        assert!(csp.contains("sandbox") && nosniff == "nosniff");
        let (_, (ctype, disp, _, _), _) = call(
            st.clone(),
            with(Request::get("/api/mail/download/e/Gb1/a.png?accept=image/png&inline=1")).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!((ctype.as_str(), disp.as_str()), ("image/png", "inline"));
        let bad = with(Request::get("/api/mail/download/..%2Fx/Gb1/a.png")).body(Body::empty()).unwrap();
        assert_eq!(call(st.clone(), bad).await.0, StatusCode::BAD_REQUEST);

        // Redémarrage du hub : le jeton rafraîchi est relu depuis mail.db (scellé)
        let st2 = AppState::new(cfg).unwrap();
        let (status, _, _) = call(st2.clone(), with(Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK);
        let raw = std::fs::read(dir.join("data/mail.db")).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("good"), "jeton en clair sur disque");

        // Déconnexion : jeton oublié (mémoire et disque)
        let (status, _, _) = call(st2.clone(), with(Request::post("/api/mail/disconnect")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(
            call(st2, with(Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await.0,
            StatusCode::UNAUTHORIZED
        );

        // Lien Mail dans `me` ; webmail coupé (MAIL_CLIENT_ID vide) : ni routes ni page
        let page = |st: AppState| call(st, with(Request::get("/api/page?path=/mail")).body(Body::empty()).unwrap());
        let (status, _, body) = page(st.clone()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["me"]["webmail"], true);
        let mut off = config::Config::test();
        off.idp_api_url = format!("{base}/api/v1");
        off.mail_client_id = String::new();
        off.cdn_dir = dir.join("off");
        let off = AppState::new(off).unwrap();
        assert_eq!(
            call(off.clone(), with(Request::get("/api/mail/connect")).body(Body::empty()).unwrap()).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(page(off).await.0, StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// Faux serveur d'identité des tests du serveur mail du hub : comptes `id → boîte liée` modifiables
    /// (`PUT|DELETE /users/{id}/mailbox`), 999… est admin
    fn idp_mailboxes(boxes: &[(&str, Option<&str>)]) -> Router {
        use axum::Json;
        use axum::extract::{Path as P, State as S};
        use serde_json::{Value, json};
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        type Boxes = Arc<Mutex<HashMap<String, Option<String>>>>;
        let boxes: Boxes = Arc::new(Mutex::new(boxes.iter().map(|(id, m)| (id.to_string(), m.map(str::to_string))).collect()));
        fn user(id: &str, mailbox: &Option<String>) -> Value {
            let groups = if id.starts_with('9') { json!(["admins"]) } else { json!([]) };
            json!({ "discord_id": id, "username": format!("u{id}"), "name": format!("U{}", &id[..1]), "email": null,
                "email_verified": false, "avatar": null, "discord_username": null, "is_active": true, "is_admin": false,
                "groups": groups, "attributes": { "mailbox": mailbox } })
        }
        Router::new()
            .route(
                "/api/v1/users",
                axum::routing::get(|S(b): S<Boxes>| async move {
                    Json(Value::Array(b.lock().unwrap().iter().map(|(id, m)| user(id, m)).collect()))
                }),
            )
            .route(
                "/api/v1/users/{id}",
                axum::routing::get(|S(b): S<Boxes>, P(id): P<String>| async move {
                    match b.lock().unwrap().get(&id) {
                        Some(m) => Json(user(&id, m)).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }),
            )
            .route(
                "/api/v1/users/{id}/mailbox",
                put(|S(b): S<Boxes>, P(id): P<String>, Json(v): Json<Value>| async move {
                    b.lock().unwrap().insert(id, v["mailbox"].as_str().map(str::to_string));
                    Json(json!({}))
                })
                .delete(|S(b): S<Boxes>, P(id): P<String>| async move {
                    b.lock().unwrap().insert(id, None);
                    Json(json!({}))
                }),
            )
            .with_state(boxes)
    }

    const MAIL_SECRET: &str = "secret-du-serveur-mail-0123456789abcdef";

    fn header_of(h: &axum::http::HeaderMap, k: &str) -> String {
        h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
    }

    fn mail_secret_ok(h: &axum::http::HeaderMap) -> bool {
        header_of(h, "authorization") == format!("Bearer {MAIL_SECRET}")
    }

    async fn serve_local(r: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, r).await.unwrap() });
        base
    }

    /// Webmail à plusieurs : chaque compte a sa part des relais, et un corps doit arriver dans son délai
    #[tokio::test]
    async fn webmail_partage_entre_comptes() {
        use futures_util::{FutureExt, stream};
        let mail = Router::new()
            .route("/jmap/", post(|body: axum::body::Bytes| async move { body.len().to_string() }))
            .route("/jmap/upload/{a}/", post(|body: axum::body::Bytes| async move { body.len().to_string() }))
            .route(
                "/jmap/eventsource/",
                axum::routing::get(|| async { Body::from_stream(stream::pending::<std::io::Result<axum::body::Bytes>>()) }),
            )
            .layer(DefaultBodyLimit::disable());
        let mail_base = serve_local(mail).await;
        let (alice, bob) = ("111111111111111111", "222222222222222222");
        let idp_base = serve_local(idp_mailboxes(&[(alice, Some("alice@example.org")), (bob, Some("bob@example.org"))])).await;
        let mut cfg = config::Config::test();
        cfg.idp_api_url = format!("{idp_base}/api/v1");
        cfg.mail_api_url = mail_base;
        cfg.mail_api_secret = MAIL_SECRET.into();
        cfg.mail_hub_domains = vec!["*".into()];
        let mut st = AppState::new(cfg).unwrap();
        let send = |st: &AppState, id: &str, r: axum::http::request::Builder, body: Body| {
            let session = st.sealer.seal(&serde_json::json!({ "discordId": id, "username": "u", "idp": "rust" }), 3600);
            let r = r.header(header::COOKIE, format!("hub_session={session}")).header("Origin", "https://hub.test");
            let answer = app(st.clone()).oneshot(r.body(body).unwrap());
            // Garde-fou : une réponse qui n'arrive pas fait échouer le test au lieu de le bloquer
            tokio::time::timeout(Duration::from_secs(20), answer.map(|r| r.unwrap().status()))
        };
        let jmap = || Request::post("/api/mail/jmap");
        let upload = || Request::post("/api/mail/upload/e");
        let events = || Request::get("/api/mail/events");
        let unfinished = || Body::from_stream(stream::pending::<std::io::Result<axum::body::Bytes>>());
        // Comptes en cache : ensuite, une requête prend sa place dès qu'elle est commencée
        for id in [alice, bob] {
            assert_eq!(send(&st, id, jmap(), Body::from("{}")).await, Ok(StatusCode::OK));
        }

        // De grosses requêtes d'un compte encore en route : ses autres onglets et les autres comptes travaillent
        let mut sending = Vec::new();
        for _ in 0..4 {
            let mut r = Box::pin(send(&st, alice, jmap().header(header::CONTENT_LENGTH, mail::MAX_REQUEST), unfinished()));
            assert!(r.as_mut().now_or_never().is_none());
            if sending.is_empty() {
                let small = jmap().header(header::CONTENT_LENGTH, 2);
                assert_eq!(send(&st, alice, small, Body::from("{}")).await, Ok(StatusCode::OK));
            }
            sending.push(r);
        }
        let large = Body::from(vec![b' '; mail::MAX_REQUEST]);
        assert_eq!(send(&st, bob, jmap(), large).await, Ok(StatusCode::OK));
        drop(sending);

        // Envois et flux d'événements : un nombre par compte, 429 au-delà
        let mut open: Vec<_> = (0..32).map(|_| Box::pin(send(&st, alice, upload(), unfinished()))).collect();
        assert!(open.iter_mut().all(|r| r.as_mut().now_or_never().is_none()));
        assert_eq!(send(&st, alice, upload(), Body::from("x")).await, Ok(StatusCode::TOO_MANY_REQUESTS));
        assert_eq!(send(&st, bob, upload(), Body::from("x")).await, Ok(StatusCode::OK));
        let mut listening: Vec<_> = (0..64).map(|_| Box::pin(send(&st, alice, events(), Body::empty()))).collect();
        assert!(listening.iter_mut().all(|r| r.as_mut().now_or_never().is_none()));
        assert_eq!(send(&st, alice, events(), Body::empty()).await, Ok(StatusCode::TOO_MANY_REQUESTS));
        assert_eq!(send(&st, bob, events(), Body::empty()).await, Ok(StatusCode::OK));
        drop((open, listening));

        // Délai de réception passé : la requête se termine ; un corps déjà là est relayé
        std::sync::Arc::get_mut(&mut st.mail).unwrap().set_no_patience();
        assert_eq!(send(&st, alice, jmap(), unfinished()).await, Ok(StatusCode::BAD_REQUEST));
        assert_eq!(send(&st, alice, upload(), unfinished()).await, Ok(StatusCode::BAD_GATEWAY));
        assert_eq!(send(&st, alice, jmap(), Body::from("{}")).await, Ok(StatusCode::OK));
    }

    /// Webmail vers le serveur mail du hub (`MAIL_API_URL`) : secret dédié, adresse de la boîte, IP du visiteur,
    /// réécriture de la session, envoi et téléchargement relayés ; routage par domaine pendant la bascule
    #[tokio::test]
    async fn webmail_serveur_du_hub() {
        use axum::Json;
        use axum::extract::{Path as P, Query as Q};
        use axum::http::HeaderMap;
        use serde_json::json;
        use std::collections::HashMap;
        let mail = Router::new()
            .route(
                "/jmap/session",
                axum::routing::get(|h: HeaderMap| async move {
                    if !mail_secret_ok(&h) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "secret du hub absent ou faux" })))
                            .into_response();
                    }
                    let user = header_of(&h, "x-hub-user");
                    if user == "nobox@example.org" {
                        let e = json!({ "error": "Aucune boîte mail n'est liée à ton compte." });
                        return (StatusCode::FORBIDDEN, Json(e)).into_response();
                    }
                    Json(json!({ "username": user, "apiUrl": "/jmap/", "uploadUrl": "/jmap/upload/{accountId}/",
                        "downloadUrl": "/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
                        "eventSourceUrl": "/jmap/eventsource/?types={types}&closeafter={closeafter}&ping={ping}",
                        "capabilities": { "urn:ietf:params:jmap:core": {} }, "accounts": { "bg": { "name": user } } }))
                    .into_response()
                }),
            )
            .route(
                "/jmap/",
                post(|h: HeaderMap, body: String| async move {
                    if !mail_secret_ok(&h) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    Json(json!({ "echo": body, "xff": header_of(&h, "x-forwarded-for"), "user": header_of(&h, "x-hub-user") }))
                        .into_response()
                }),
            )
            .route(
                "/jmap/upload/{a}/",
                post(|h: HeaderMap, P(a): P<String>, body: axum::body::Bytes| async move {
                    if !mail_secret_ok(&h) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    Json(json!({ "accountId": a, "blobId": "b0", "type": header_of(&h, "content-type"), "size": body.len(),
                        "user": header_of(&h, "x-hub-user") }))
                    .into_response()
                }),
            )
            .route(
                "/jmap/download/{a}/{b}/{n}",
                axum::routing::get(
                    |h: HeaderMap, P((a, b, n)): P<(String, String, String)>, Q(q): Q<HashMap<String, String>>| async move {
                        if !mail_secret_ok(&h) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let accept = q.get("accept").cloned().unwrap_or_default();
                        ([(header::CONTENT_TYPE, "text/html")], format!("<script>{a}/{b}/{n}/{accept}</script>")).into_response()
                    },
                ),
            )
            .route(
                "/jmap/eventsource/",
                axum::routing::get(|h: HeaderMap, Q(q): Q<HashMap<String, String>>| async move {
                    let data = json!({ "ping": q.get("ping"), "user": header_of(&h, "x-hub-user") });
                    ([(header::CONTENT_TYPE, "text/event-stream")], format!("event: state\ndata: {data}\n\n"))
                }),
            );
        let mail_base = serve_local(mail).await;
        let idp_base = serve_local(idp_mailboxes(&[
            ("111111111111111111", Some("AAA@example.org")),
            ("222222222222222222", Some("bob@example.com")),
            ("333333333333333333", Some("nobox@example.org")),
            ("444444444444444444", None),
        ]))
        .await;
        let mut cfg = config::Config::test();
        cfg.idp_api_url = format!("{idp_base}/api/v1");
        cfg.mail_api_url = mail_base.clone();
        cfg.mail_api_secret = MAIL_SECRET.into();
        cfg.mail_hub_domains = vec!["example.org".into()];
        let st = AppState::new(cfg.clone()).unwrap();
        let cookie = |st: &AppState, id: &str| {
            format!("hub_session={}", st.sealer.seal(&json!({ "discordId": id, "username": "u", "idp": "rust" }), 3600))
        };
        let call = |st: AppState, r: Request<Body>| async move {
            let res = app(st).oneshot(r).await.unwrap();
            let status = res.status();
            let hdr = |k: &str| res.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let heads = (hdr("content-type"), hdr("content-disposition"), hdr("content-security-policy"), hdr("location"));
            let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
            (status, heads, String::from_utf8_lossy(&body).into_owned())
        };
        let req = |st: &AppState, id: &str, b: axum::http::request::Builder| {
            b.header(header::COOKIE, cookie(st, id)).header("Origin", "https://hub.test")
        };
        let (alice, bob, nobox, sans) = ("111111111111111111", "222222222222222222", "333333333333333333", "444444444444444444");

        // Boîte de example.org : serveur du hub, session aux URL du proxy, pas d'OIDC
        let (status, _, body) =
            call(st.clone(), req(&st, alice, Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let s: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!((s["apiUrl"].as_str(), s["username"].as_str()), (Some("/api/mail/jmap"), Some("aaa@example.org")));
        assert_eq!(s["uploadUrl"], "/api/mail/upload/{accountId}");
        assert!(s["eventSourceUrl"].as_str().unwrap().starts_with("/api/mail/events?"));

        // Requête JMAP : corps, IP du visiteur et boîte relayés
        let (status, _, body) = call(
            st.clone(),
            req(&st, alice, Request::post("/api/mail/jmap"))
                .header("x-forwarded-for", "203.0.113.7")
                .body(Body::from("{\"using\":[]}"))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!((v["echo"].as_str(), v["xff"].as_str()), (Some("{\"using\":[]}"), Some("203.0.113.7")));
        assert_eq!(v["user"], "aaa@example.org");
        let big = req(&st, alice, Request::post("/api/mail/jmap")).body(Body::from(vec![b' '; mail::MAX_REQUEST + 1])).unwrap();
        assert_eq!(call(st.clone(), big).await.0, StatusCode::PAYLOAD_TOO_LARGE);

        // Envoi d'une pièce jointe (type et taille relayés) puis téléchargement : jamais interprété sur l'origine du hub
        let (status, _, body) = call(
            st.clone(),
            req(&st, alice, Request::post("/api/mail/upload/bg"))
                .header("Content-Type", "image/png")
                .body(Body::from("abc"))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!((v["accountId"].as_str(), v["type"].as_str(), v["size"].as_u64()), (Some("bg"), Some("image/png"), Some(3)));
        let (status, (ctype, disp, csp, _), body) = call(
            st.clone(),
            req(&st, alice, Request::get("/api/mail/download/bg/b0/page.html?accept=text/html&inline=1"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ctype, "application/octet-stream");
        assert!(disp.starts_with("attachment;") && csp.contains("sandbox"), "{disp} {csp}");
        assert!(body.contains("bg/b0/page.html/text/html"), "{body}");

        // Temps réel : flux EventSource relayé, battement transmis
        let (status, (ctype, ..), body) =
            call(st.clone(), req(&st, alice, Request::get("/api/mail/events?ping=30")).body(Body::empty()).unwrap()).await;
        assert_eq!((status, ctype.as_str()), (StatusCode::OK, "text/event-stream"));
        assert!(body.contains("\"ping\":\"30\"") && body.contains("aaa@example.org"), "{body}");

        // « Réessayer » / reconnexion : retour direct au webmail, sans OIDC
        let (status, (.., loc), _) =
            call(st.clone(), req(&st, alice, Request::get("/api/mail/connect?next=/mail")).body(Body::empty()).unwrap()).await;
        assert_eq!((status, loc.as_str()), (StatusCode::TEMPORARY_REDIRECT, "https://hub.test/mail"));

        // Boîte de example.com : reste sur Stalwart (pas encore de jeton → nouvelle autorisation OIDC)
        let (status, _, body) =
            call(st.clone(), req(&st, bob, Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.contains("\"connect\""), "{body}");

        // Boîte refusée par le serveur mail : 403 lisible, jamais « connect » (pas de boucle de reconnexion)
        let (status, _, body) =
            call(st.clone(), req(&st, nobox, Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("Aucune boîte mail") && !body.contains("connect"), "{body}");

        // Secret faux côté hub : erreur de configuration (502), pas de reconnexion
        let mut wrong = cfg.clone();
        wrong.mail_api_secret = "un-autre-secret-0123456789abcdefghijkl".into();
        let wrong = AppState::new(wrong).unwrap();
        let (status, _, body) =
            call(wrong.clone(), req(&wrong, alice, Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert!(!body.contains("connect"), "{body}");

        // Bascule complète sans client OIDC : tout passe par le serveur du hub ; compte sans boîte → 403
        let mut full = cfg.clone();
        full.mail_hub_domains = vec!["*".into()];
        full.mail_client_id = String::new();
        let full = AppState::new(full).unwrap();
        let (status, _, body) =
            call(full.clone(), req(&full, bob, Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("bob@example.com"));
        let (status, _, body) =
            call(full.clone(), req(&full, sans, Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("Aucune boîte mail"), "{body}");

        // Lien Mail : seulement là où un chemin existe pour la boîte (canari sans client OIDC)
        let mut canary = cfg.clone();
        canary.mail_client_id = String::new();
        let canary = AppState::new(canary).unwrap();
        let webmail = |st: AppState, id: &'static str| {
            let r = req(&st, id, Request::get("/api/page?path=/mail")).body(Body::empty()).unwrap();
            async move {
                let (_, _, body) = call(st, r).await;
                serde_json::from_str::<serde_json::Value>(&body).unwrap()["me"]["webmail"].clone()
            }
        };
        assert_eq!(webmail(canary.clone(), alice).await, true);
        assert_eq!(webmail(canary.clone(), bob).await, false);
        let (status, _, body) =
            call(canary.clone(), req(&canary, bob, Request::get("/api/mail/session")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let _ = std::fs::remove_dir_all(&cfg.cdn_dir);
    }

    /// Gestion des boîtes après la bascule complète (`MAIL_HUB_DOMAINS=*`) : actions de l'onglet Mail envoyées à
    /// l'API de gestion du serveur mail (plus à l'agent), erreurs remontées telles quelles
    #[tokio::test]
    async fn gestion_des_boites_serveur_du_hub() {
        use axum::Json;
        use axum::http::{HeaderMap, Method as M, Uri};
        use serde_json::{Value, json};
        use std::sync::{Arc, Mutex};
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let list = || {
            json!({ "domains": ["example.org", "example.com"], "accounts": [
                { "id": "bh", "emailAddress": "b@example.org", "description": "B", "aliases": [], "members": [], "type": "Group" },
                { "id": "g", "emailAddress": "bob@example.com", "description": "Bob", "aliases": ["postmaster@example.com"],
                  "members": [], "type": "User" }
            ]})
        };
        let record = {
            let seen = seen.clone();
            move |m: M, uri: Uri, h: HeaderMap, body: String| {
                let seen = seen.clone();
                async move {
                    if !mail_secret_ok(&h) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "secret" }))).into_response();
                    }
                    if m == M::GET {
                        return Json(list()).into_response();
                    }
                    seen.lock().unwrap().push(format!("{m} {} {body}", uri.path()));
                    if body.contains("pris@example.com") {
                        let e = json!({ "error": "pris@example.com est déjà utilisée (boîte ou alias)" });
                        return (StatusCode::BAD_REQUEST, Json(e)).into_response();
                    }
                    Json(json!({ "ok": true })).into_response()
                }
            }
        };
        // Disponibilité : pris@ est un alias de bob@, le reste est libre
        let check = |Json(v): Json<Value>| async move {
            let results: Vec<Value> = v["addresses"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| match a.as_str().unwrap() {
                    "pris@example.com" => json!({ "address": a, "status": "taken", "usedBy": "bob@example.com", "via": "alias" }),
                    _ => json!({ "address": a, "status": "free" }),
                })
                .collect();
            Json(json!({ "results": results }))
        };
        let mail = Router::new()
            .route("/admin/accounts", any(record.clone()))
            .route("/admin/accounts/{*rest}", any(record))
            .route("/admin/check", axum::routing::post(check));
        let mail_base = serve_local(mail).await;
        let admin_id = "999999999999999999";
        let idp_base = serve_local(idp_mailboxes(&[
            (admin_id, Some("bob@example.com")),
            ("222222222222222222", Some("bob@example.com")),
            ("555555555555555555", None),
            // Lien resté vers une boîte supprimée
            ("666666666666666666", Some("ancienne@example.com")),
        ]))
        .await;
        let mut cfg = config::Config::test();
        cfg.idp_api_url = format!("{idp_base}/api/v1");
        cfg.mail_api_url = mail_base;
        cfg.mail_api_secret = MAIL_SECRET.into();
        cfg.mail_hub_domains = vec!["*".into()];
        let st = AppState::new(cfg.clone()).unwrap();
        let cookie =
            format!("hub_session={}", st.sealer.seal(&json!({ "discordId": admin_id, "username": "a", "idp": "rust" }), 3600));
        let action = |name: &str, args: Value| {
            let r = Request::post(format!("/api/action/{name}"))
                .header(header::COOKIE, &cookie)
                .header("Origin", "https://hub.test")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({ "args": args }).to_string()))
                .unwrap();
            let st = st.clone();
            async move {
                let res = app(st).oneshot(r).await.unwrap();
                assert_eq!(res.status(), StatusCode::OK);
                let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
                serde_json::from_slice::<Value>(&body).unwrap()
            }
        };
        let last = || seen.lock().unwrap().last().cloned().unwrap_or_default();

        // Onglet Mail : liste lue sur le serveur mail ; la personne dont c'est la boîte est retrouvée
        let page = Request::get("/api/page?path=/admin/mail").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
        let res = app(st.clone()).oneshot(page).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let v: Value = serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
        let boxes = v["data"]["boxes"].as_array().unwrap();
        assert_eq!(boxes.len(), 2);
        assert_eq!(boxes[1]["aliases"], json!(["postmaster@example.com"]));
        assert!(!boxes[1]["people"].as_array().unwrap().is_empty());

        let r = action("mailAliasAction", json!(["g", "Contact@example.com", "add"])).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(last(), r#"POST /admin/accounts/g/aliases {"action":"add","alias":"contact@example.com"}"#);
        // Erreur de l'API : message montré tel quel
        let r = action("mailAliasAction", json!(["g", "pris@example.com", "add"])).await;
        assert_eq!(
            (r["ok"].as_bool(), r["message"].as_str()),
            (Some(false), Some("pris@example.com est déjà utilisée (boîte ou alias)"))
        );

        // Accès : la personne a sa boîte → membre de la boîte d'équipe
        let r = action("mailAccessAction", json!(["b@example.org", "add", "222222222222222222"])).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(last(), r#"POST /admin/accounts/bh/members {"action":"add","member":"bob@example.com"}"#);
        // Sans boîte à elle : la boîte d'équipe vide devient la sienne (conversion par l'API, puis lien au compte)
        let r = action("mailAccessAction", json!(["b@example.org", "add", "555555555555555555"])).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(last(), r#"POST /admin/accounts/bh/type {"type":"User"}"#);
        // Retrait : la personne dont c'est la boîte perd seulement le lien (rien n'est appelé sur le serveur mail)
        let n = seen.lock().unwrap().len();
        let r = action("mailAccessAction", json!(["b@example.org", "remove", "555555555555555555"])).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(seen.lock().unwrap().len(), n);

        // Page : type de chaque boîte et boîte perso de chaque compte (lien vers une boîte qui existe seulement)
        let page = Request::get("/api/page?path=/admin/mail").header(header::COOKIE, &cookie).body(Body::empty()).unwrap();
        let res = app(st.clone()).oneshot(page).await.unwrap();
        let v: Value = serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
        assert_eq!(
            (v["data"]["boxes"][0]["kind"].as_str(), v["data"]["boxes"][1]["kind"].as_str()),
            (Some("team"), Some("personal"))
        );
        assert_eq!(v["data"]["homes"][admin_id], "bob@example.com");
        assert!(v["data"]["homes"].get("666666666666666666").is_none() && v["data"]["homes"].get("555555555555555555").is_none());

        // Disponibilité : verdict du serveur mail, plus les liens restés vers une adresse libre
        let r = action("mailCheckAction", json!([["neuf@example.com", "pris@example.com", "ancienne@example.com"]])).await;
        let res = r["results"].as_array().unwrap();
        assert_eq!(res[0]["status"], "free");
        assert_eq!((res[1]["status"].as_str(), res[1]["usedBy"].as_str()), (Some("taken"), Some("bob@example.com")));
        assert_eq!(
            (res[2]["status"].as_str(), res[2]["linkedTo"]["discordId"].as_str()),
            (Some("linked"), Some("666666666666666666"))
        );

        // Création guidée : perso (liée au compte), d'équipe (membres), partagée (invités), alias sur un autre domaine
        let create = |req: Value| action("mailCreateAction", json!([req]));
        let r =
            create(json!({ "address": "Neuf@example.org", "name": "Neuf", "aliases": ["neuf@example.com", "NEUF@example.com"],
            "kind": "personal", "people": ["555555555555555555"] }))
            .await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(
            last(),
            r#"POST /admin/accounts {"address":"neuf@example.org","aliases":["neuf@example.com"],"name":"Neuf","shared":false}"#
        );
        assert_eq!(
            st.identity.user_fresh("555555555555555555").await.unwrap().unwrap().mailbox.as_deref(),
            Some("neuf@example.org")
        );
        let r = create(json!({ "address": "equipe@example.com", "name": "Équipe", "kind": "team", "people": [admin_id] })).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(
            last(),
            r#"POST /admin/accounts {"address":"equipe@example.com","aliases":[],"members":["bob@example.com"],"name":"Équipe","shared":true}"#
        );
        let r = create(json!({ "address": "factures@example.com", "kind": "shared", "people": ["222222222222222222"] })).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(
            last(),
            r#"POST /admin/accounts {"address":"factures@example.com","aliases":[],"name":"","shared":false,"shares":["bob@example.com"]}"#
        );
        // Le lien resté vers ancienne@ est celui de la personne choisie : elle retrouve sa boîte
        let r = create(json!({ "address": "ancienne@example.com", "kind": "personal", "people": ["666666666666666666"] })).await;
        assert_eq!(r["ok"], true, "{r}");

        // Refus avant toute écriture sur le serveur mail
        let n = seen.lock().unwrap().len();
        for (req, why) in [
            (json!({ "address": "pris@example.com", "kind": "team" }), "déjà un alias de bob@example.com"),
            (json!({ "address": "x@example.com", "aliases": ["pris@example.com"], "kind": "team" }), "pris@example.com"),
            (json!({ "address": "x@gmail.com", "kind": "team" }), "gmail.com n'est pas un domaine"),
            (json!({ "address": "x@example.com", "aliases": ["y@gmail.com"], "kind": "team" }), "gmail.com"),
            (json!({ "address": "Pas une adresse", "kind": "team" }), "Adresse invalide"),
            (
                json!({ "address": "x@example.com", "kind": "personal", "people": [admin_id, "555555555555555555"] }),
                "une seule personne",
            ),
            (
                json!({ "address": "x@example.com", "kind": "personal", "people": ["222222222222222222"] }),
                "a déjà sa boîte perso (bob@example.com)",
            ),
            (
                json!({ "address": "x@example.com", "kind": "team", "people": ["666666666666666666"] }),
                "pas encore de boîte perso",
            ),
            (json!({ "address": "ancienne@example.com", "kind": "team" }), "encore liée au compte de U6"),
            (json!({ "address": "x@example.com", "kind": "shared", "people": ["123"] }), "Compte invalide"),
            (json!({ "address": "x@example.com", "kind": "personal" }), "Choisis la personne"),
            (json!({ "address": "jean.@example.com", "kind": "team" }), "Adresse invalide"),
            (json!({ "address": "x@example.com", "aliases": ["a..b@example.com"], "kind": "team" }), "Alias invalide"),
        ] {
            let r = create(req.clone()).await;
            assert_eq!(r["ok"], false, "{req} → {r}");
            assert!(r["message"].as_str().unwrap().contains(why), "{req} → {r}");
        }
        assert_eq!(seen.lock().unwrap().len(), n, "rien d'écrit");

        let r = action("mailDeleteAction", json!(["b@example.org"])).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(last(), "DELETE /admin/accounts/bh ");
        let _ = std::fs::remove_dir_all(&cfg.cdn_dir);
    }

    // --- Optional modules and installation settings -----------------------------------------------------------------

    const ADMIN: &str = "999999999999999999";

    /// Fake identity server: one admin (`ADMIN`), one member of `app:wiki`, two apps
    async fn idp_with_apps() -> String {
        use serde_json::json;
        let apps = json!([
            { "slug": "wiki", "name": "Wiki", "launch_url": "https://wiki.example.com", "description": null, "kind": "forward" },
            { "slug": "chat", "name": "Chat", "launch_url": "https://chat.example.com", "description": null, "kind": "oidc" }
        ]);
        let member = json!({ "discord_id": "222222222222222222", "username": "u2", "name": "U2", "email": null, "email_verified": false,
            "avatar": null, "discord_username": null, "is_active": true, "is_admin": false, "groups": ["app:wiki"], "attributes": {} });
        let admin = json!({ "discord_id": ADMIN, "username": "u9", "name": "U9", "email": null, "email_verified": false,
            "avatar": null, "discord_username": null, "is_active": true, "is_admin": true, "groups": ["admins"],
            "attributes": { "mailbox": "bob@example.com" } });
        let users = json!([admin, member]);
        let json = |v: serde_json::Value| axum::routing::get(move || async move { axum::Json(v) });
        let r = Router::new()
            .route("/api/v1/apps", json(apps))
            .route("/api/v1/users", json(users))
            .route("/api/v1/users/{id}", json(admin))
            .route("/api/v1/events", json(json!([])));
        serve_local(r).await
    }

    /// Fake host agent on a unix socket. `lists`: answer to `env_lists`, `None` = too old to know it (404)
    fn fake_agent(cfg: &mut config::Config, lists: Option<serde_json::Value>) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
        use serde_json::{Value, json};
        let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let log = seen.clone();
        let handler = move |axum::Json(v): axum::Json<Value>| {
            let (lists, log) = (lists.clone(), log.clone());
            async move {
                let answer = match (v["op"].as_str().unwrap(), lists) {
                    ("env_lists", Some(l)) => l,
                    ("env_list_edit", Some(_)) => {
                        log.lock().unwrap().push(v["args"].to_string());
                        json!({ "ids": [] })
                    }
                    ("stacks", _) => json!({ "stacks": [] }),
                    _ => return (StatusCode::NOT_FOUND, axum::Json(json!({ "error": "unknown operation" }))),
                };
                (StatusCode::OK, axum::Json(answer))
            }
        };
        let path = std::env::temp_dir().join(format!("hub-agent-{}.sock", cdn::new_id(8)));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move { axum::serve(listener, Router::new().route("/", post(handler))).await.unwrap() });
        cfg.agent_socket = path;
        cfg.agent_token = "t".into();
        seen
    }

    /// Request signed in as `ADMIN`
    async fn as_admin(st: &AppState, r: axum::http::request::Builder, body: &str) -> (StatusCode, String) {
        let session = st.sealer.seal(&serde_json::json!({ "discordId": ADMIN, "username": "a", "idp": "rust" }), 3600);
        let r = r.header(header::COOKIE, format!("hub_session={session}")).header(header::ORIGIN, "https://hub.test");
        let res = app(st.clone()).oneshot(r.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    async fn page(st: &AppState, path: &str) -> (StatusCode, serde_json::Value) {
        let (status, body) = as_admin(st, Request::get(format!("/api/page?path={path}")), "").await;
        (status, serde_json::from_str(&body).unwrap_or_default())
    }

    /// `window.__HUB__` of a page
    fn injected(html: &str) -> serde_json::Value {
        let json = html.split("window.__HUB__=").nth(1).and_then(|s| s.split("</script>").next()).expect("injected data");
        serde_json::from_str(json).unwrap()
    }

    /// Neither host agent, CDN nor mail: what does not need them works, the rest does not exist
    #[tokio::test]
    async fn hub_without_optional_modules() {
        let mut cfg = config::Config::test();
        cfg.idp_api_url = format!("{}/api/v1", idp_with_apps().await);
        cfg.agent_token = String::new();
        cfg.cdn_public_url = String::new();
        cfg.mail_client_id = String::new();
        let cdn_dir = cfg.cdn_dir.clone();
        let st = AppState::new(cfg).unwrap();
        assert!(!cdn_dir.exists(), "no CDN folder without a CDN");

        let (status, html) = as_admin(&st, Request::get("/"), "").await;
        assert_eq!(status, StatusCode::OK, "{html}");
        let hub = injected(&html);
        assert_eq!(hub["site"]["modules"], serde_json::json!([]));
        assert_eq!((&hub["page"]["me"]["webmail"], &hub["page"]["data"]["mailboxes"]), (&false.into(), &serde_json::json!([])));

        // Services and Users still manage the identity server's apps and accesses
        let (status, v) = page(&st, "/admin/services").await;
        assert_eq!((status, &v["idLists"]), (StatusCode::OK, &false.into()), "{v}");
        let services = v["data"]["services"].as_array().unwrap();
        assert_eq!(services.len(), 2);
        assert_eq!((&services[1]["name"], &services[1]["stack"]), (&"wiki".into(), &false.into()));
        assert_eq!(services[1]["apps"][0]["members"][0]["discordId"], "222222222222222222");
        for path in ["/", "/admin/users", "/admin/events"] {
            assert_eq!(page(&st, path).await.0, StatusCode::OK, "{path}");
        }
        for path in [
            "/files",
            "/mail",
            "/admin/mail",
            "/admin/lists",
            "/admin/stacks",
            "/admin/stacks/new",
            "/admin/stacks/web",
            "/admin/monitoring",
        ] {
            assert_eq!(page(&st, path).await.0, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(as_admin(&st, Request::get(path), "").await.0, StatusCode::NOT_FOUND, "{path}");
        }
        for path in ["/api/cdn/files", "/api/cdn/share/abcdefgh", "/api/mail/session"] {
            assert_eq!(as_admin(&st, Request::get(path), "").await.0, StatusCode::NOT_FOUND, "{path}");
        }
        for path in ["/api/cdn/upload", "/api/cdn/uploads", "/api/hooks/github/web"] {
            assert_eq!(as_admin(&st, Request::post(path), "{}").await.0, StatusCode::NOT_FOUND, "{path}");
        }
        for name in ["stackOp", "metricsSnapshot", "ghRepos", "appCreate", "envListAction", "cdnDelete", "mailCreateAction"] {
            let (status, body) = as_admin(&st, Request::post(format!("/api/action/{name}")), r#"{"args":[]}"#).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{name}: {body}");
        }
        // Access mode is the identity server's, not the agent's: the action is still there
        let (status, body) = as_admin(&st, Request::post("/api/action/appModeAction"), r#"{"args":["hub","closed",null]}"#).await;
        assert!(status == StatusCode::OK && body.contains("portail"), "{status} {body}");
    }

    #[tokio::test]
    async fn id_lists_follow_the_agent() {
        use serde_json::json;
        let idp = format!("{}/api/v1", idp_with_apps().await);
        let state = |lists: Option<serde_json::Value>| {
            let mut cfg = config::Config::test();
            cfg.idp_api_url = idp.clone();
            let seen = fake_agent(&mut cfg, lists);
            (AppState::new(cfg.clone()).unwrap(), seen, cfg)
        };
        // Agent too old to know `env_lists` (404), or no list configured: tab hidden, the other pages work
        for lists in [None, Some(json!({ "lists": [] }))] {
            let (st, _, cfg) = state(lists);
            let (status, v) = page(&st, "/admin/services").await;
            assert_eq!((status, &v["idLists"]), (StatusCode::OK, &false.into()), "{v}");
            assert_eq!(page(&st, "/admin/lists").await.0, StatusCode::NOT_FOUND);
            let _ = (std::fs::remove_file(&cfg.agent_socket), std::fs::remove_dir_all(&cfg.cdn_dir));
        }
        let (st, seen, cfg) = state(Some(json!({ "lists": [
            { "id": "site", "label": "Site admins", "url": "https://www.example.com/admin", "ids": ["222222222222222222", "old-value"] },
            { "id": "beta", "label": "Beta", "url": null, "ids": [] }
        ]})));
        let (status, v) = page(&st, "/admin/lists").await;
        assert_eq!((status, &v["idLists"]), (StatusCode::OK, &true.into()), "{v}");
        let list = &v["data"]["lists"][0];
        assert_eq!((&list["label"], &list["entries"][0]["name"]), (&"Site admins".into(), &"U2".into()));
        assert_eq!(list["entries"][1], json!({ "id": "old-value", "name": null, "avatar": null }));
        assert_eq!(v["data"]["lists"][1]["url"], json!(null));
        let edit = |args: serde_json::Value| {
            let st = st.clone();
            async move {
                let (_, body) =
                    as_admin(&st, Request::post("/api/action/envListAction"), &json!({ "args": args }).to_string()).await;
                serde_json::from_str::<serde_json::Value>(&body).unwrap()["ok"] == true
            }
        };
        assert!(edit(json!(["site", "add", "333333333333333333"])).await);
        assert!(edit(json!(["site", "remove", "old-value"])).await);
        assert!(!edit(json!(["site", "add", "1,2"])).await, "one valid ID at a time");
        assert_eq!(
            *seen.lock().unwrap(),
            [
                r#"{"action":"add","id":"333333333333333333","list":"site"}"#,
                r#"{"action":"remove","id":"old-value","list":"site"}"#
            ]
        );
        // Agent down: the tab goes, Users stays
        std::fs::remove_file(&cfg.agent_socket).unwrap();
        let (status, v) = page(&st, "/admin/users").await;
        assert_eq!((status, &v["idLists"]), (StatusCode::OK, &false.into()), "{v}");
        let _ = std::fs::remove_dir_all(&cfg.cdn_dir);
    }

    /// `HUB_DEFAULT_LANG` only decides when neither the cookie nor the browser does; site name and domain everywhere
    #[tokio::test]
    async fn default_language_and_site_name() {
        for (default, title, lang) in [(i18n::Lang::En, "Sign in", "en"), (i18n::Lang::Fr, "Connexion", "fr")] {
            let mut cfg = config::Config::test();
            cfg.default_lang = default;
            cfg.site_name = "A & Co".into();
            cfg.base_domain = "example.com".into();
            let dir = cfg.cdn_dir.clone();
            let st = AppState::new(cfg).unwrap();
            let html = |accept: Option<&'static str>| {
                let st = st.clone();
                async move {
                    let mut r = Request::get("/login");
                    if let Some(a) = accept {
                        r = r.header(header::ACCEPT_LANGUAGE, a);
                    }
                    let res = app(st).oneshot(r.body(Body::empty()).unwrap()).await.unwrap();
                    String::from_utf8(axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap()
                }
            };
            let body = html(None).await;
            assert!(body.contains(&format!("<html lang=\"{lang}\">")), "{body}");
            assert!(body.contains(&format!("<title>{title} · A &amp; Co</title>")), "{body}");
            assert!(body.contains(r#"<meta property="og:site_name" content="A &amp; Co">"#), "{body}");
            let site = &injected(&body)["site"];
            assert_eq!((&site["name"], &site["baseDomain"]), (&"A & Co".into(), &"example.com".into()));
            assert!(html(Some("de-DE")).await.contains(title));
            assert!(html(Some("fr")).await.contains("Connexion") && html(Some("en-GB")).await.contains("Sign in"));
            // WebDAV realm; share pages show the CDN's own host
            let res = app(st.clone()).oneshot(get("/dav/")).await.unwrap();
            assert_eq!(res.headers()[header::WWW_AUTHENTICATE], "Basic realm=\"A & Co\", charset=\"UTF-8\"");
            let res = app(st).oneshot(get("/api/cdn/share/abcdefgh")).await.unwrap();
            let share = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
            assert!(String::from_utf8_lossy(&share).contains(" · cdn.test</title>"));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Banc du proxy webmail contre un vrai Stalwart (ignoré en CI) :
    /// BENCH_STALWART=http://ip:8080 BENCH_TOKEN=… cargo test --release -- --ignored banc_webmail --nocapture
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn banc_webmail() {
        use axum::Json;
        use axum::extract::Path as P;
        use serde_json::json;
        use std::time::Instant;
        let (Ok(upstream), Ok(token)) = (std::env::var("BENCH_STALWART"), std::env::var("BENCH_TOKEN")) else {
            eprintln!("BENCH_STALWART / BENCH_TOKEN absents");
            return;
        };
        let mock = Router::new().route(
            "/api/v1/users/{id}",
            axum::routing::get(|P(id): P<String>| async move {
                Json(json!({ "discord_id": id, "username": "u", "name": "U", "email": null, "email_verified": false, "avatar": null,
                    "discord_username": null, "is_active": true, "is_admin": false, "groups": [], "attributes": { "mailbox": "alice@test.local" } }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
        let mut cfg = config::Config::test();
        cfg.idp_api_url = format!("{base}/api/v1");
        cfg.mail_jmap_url = upstream.clone();
        let st = AppState::new(cfg).unwrap();
        let user = "123456789012345678";
        st.mail.set_test_token(&st, user, &token, None, 3600).await;
        let cookie =
            format!("hub_session={}", st.sealer.seal(&json!({ "discordId": user, "username": "u", "idp": "rust" }), 3600));
        let router = app(st.clone());
        let body = json!({ "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [
            ["Email/query", { "accountId": "e", "sort": [{ "property": "receivedAt", "isAscending": false }], "collapseThreads": true, "limit": 50, "calculateTotal": true }, "q"],
            ["Email/get", { "accountId": "e", "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
                "properties": ["id", "threadId", "mailboxIds", "keywords", "from", "to", "subject", "receivedAt", "preview", "hasAttachment", "size"] }, "g"],
            ["Thread/get", { "accountId": "e", "#ids": { "resultOf": "g", "name": "Email/get", "path": "/list/*/threadId" } }, "t"]
        ]}).to_string();
        let direct = reqwest::Client::new();
        let pct = |mut v: Vec<f64>, p: f64| {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[((v.len() as f64 - 1.0) * p).round() as usize]
        };
        let n = 300;
        // Échauffement
        for _ in 0..20 {
            direct
                .post(format!("{upstream}/jmap/"))
                .bearer_auth(&token)
                .body(body.clone())
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap();
        }
        let mut d = Vec::new();
        for _ in 0..n {
            let t = Instant::now();
            let r = direct
                .post(format!("{upstream}/jmap/"))
                .bearer_auth(&token)
                .header("Content-Type", "application/json")
                .body(body.clone())
                .send()
                .await
                .unwrap();
            assert!(r.status().is_success());
            r.bytes().await.unwrap();
            d.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        let mut h = Vec::new();
        let mut size = 0;
        for _ in 0..n {
            let t = Instant::now();
            let req = Request::post("/api/mail/jmap")
                .header(header::COOKIE, &cookie)
                .header("Origin", "https://hub.test")
                .body(Body::from(body.clone()))
                .unwrap();
            let res = router.clone().oneshot(req).await.unwrap();
            assert!(res.status().is_success());
            size = axum::body::to_bytes(res.into_body(), 10 << 20).await.unwrap().len();
            h.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        println!("BANC requête « liste » ({size} octets de réponse), {n} fois :");
        println!("BANC direct Stalwart  p50 {:.2} ms  p95 {:.2} ms", pct(d.clone(), 0.5), pct(d.clone(), 0.95));
        println!("BANC via proxy hub    p50 {:.2} ms  p95 {:.2} ms", pct(h.clone(), 0.5), pct(h.clone(), 0.95));
        println!("BANC surcoût médian   {:.2} ms", pct(h, 0.5) - pct(d, 0.5));
        // Capacité propre du proxy (Stalwart limite le débit par compte) : faux Stalwart qui renvoie la même réponse
        let canned = axum::body::to_bytes(
            router
                .clone()
                .oneshot(
                    Request::post("/api/mail/jmap")
                        .header(header::COOKIE, &cookie)
                        .header("Origin", "https://hub.test")
                        .body(Body::from(body.clone()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
            10 << 20,
        )
        .await
        .unwrap();
        let fake = Router::new().route(
            "/jmap/",
            post(move || {
                let c = canned.clone();
                async move { ([(header::CONTENT_TYPE, "application/json")], c) }
            }),
        );
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake_url = format!("http://{}", l2.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l2, fake).await.unwrap() });
        let mut cfg2 = config::Config::test();
        cfg2.idp_api_url = format!("{base}/api/v1");
        cfg2.mail_jmap_url = fake_url;
        let st2 = AppState::new(cfg2).unwrap();
        st2.mail.set_test_token(&st2, user, "jeton", None, 3600).await;
        let cookie2 =
            format!("hub_session={}", st2.sealer.seal(&json!({ "discordId": user, "username": "u", "idp": "rust" }), 3600));
        let router2 = app(st2);
        let rss = || {
            std::fs::read_to_string("/proc/self/status")
                .unwrap()
                .lines()
                .filter(|l| l.starts_with("VmRSS") || l.starts_with("VmHWM"))
                .map(|l| l.split_whitespace().take(2).collect::<Vec<_>>().join(" "))
                .collect::<Vec<_>>()
                .join(", ")
        };
        println!("BANC mémoire du processus avant charge : {}", rss());
        let t = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..50 {
            let (router, cookie, body) = (router2.clone(), cookie2.clone(), body.clone());
            tasks.push(tokio::spawn(async move {
                for _ in 0..200 {
                    let req = Request::post("/api/mail/jmap")
                        .header(header::COOKIE, &cookie)
                        .header("Origin", "https://hub.test")
                        .body(Body::from(body.clone()))
                        .unwrap();
                    let res = router.clone().oneshot(req).await.unwrap();
                    assert!(res.status().is_success());
                    axum::body::to_bytes(res.into_body(), 10 << 20).await.unwrap();
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let secs = t.elapsed().as_secs_f64();
        println!("BANC capacité du proxy, 50 connexions × 200 requêtes de 29 Ko : {:.0} req/s ({:.2} s)", 10_000.0 / secs, secs);
        println!("BANC mémoire du processus après charge : {}", rss());
    }
}
