//! Mode d'accès par app (privé / fermé temporairement), fermeture des sites publics (mode site du forward-auth) et
//! pages publiques (langue, pages distinctes).

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::*;
use serde_json::json;

const TRAEFIK: &str = "traefik.example.com";

async fn set_mode(h: &Harness, slug: &str, body: serde_json::Value) -> Resp {
    h.api(Method::PATCH, &format!("/apps/{slug}"), Some(body)).await
}

/// Connexion forward-auth complète sur `host` (cookie `__Host-idp_fa` posé dans `b`)
async fn forward_login(h: &Harness, b: &mut Browser, host: &str, discord_id: &str) {
    let r = h.fa_check(b, host, "/", "GET").await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.body);
    h.login(b, discord_id).await;
    let start = b.get(&h.public, &r.location()).await;
    assert!(start.location().contains("/_id/callback?ticket="), "{} {}", start.status, start.body);
    b.get(&h.public, &start.location()).await;
}

#[tokio::test]
async fn admin_api_sets_mode_and_message() {
    let h = Harness::new().await;
    h.seed().await;
    let app = h.api(Method::GET, "/apps/traefik", None).await.json();
    assert_eq!((app["mode"].as_str(), app["closed_message"].is_null()), (Some("private"), true), "privé par défaut");
    let r = set_mode(&h, "traefik", json!({"mode": "closed", "closed_message": "  Back at 6pm  "})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!((r.json()["mode"].as_str(), r.json()["closed_message"].as_str()), (Some("closed"), Some("Back at 6pm")));
    // Message seul : mode inchangé ; null ou vide : plus de message
    let r = set_mode(&h, "traefik", json!({"closed_message": "Maintenance"})).await;
    assert_eq!((r.json()["mode"].as_str(), r.json()["closed_message"].as_str()), (Some("closed"), Some("Maintenance")));
    let r = set_mode(&h, "traefik", json!({"mode": "private", "closed_message": null})).await;
    assert_eq!((r.json()["mode"].as_str(), r.json()["closed_message"].is_null()), (Some("private"), true));
    // Refus : mode inconnu, message trop long ou pas du texte, app inconnue
    assert!(set_mode(&h, "traefik", json!({"mode": "open"})).await.status.is_client_error());
    assert_eq!(set_mode(&h, "traefik", json!({"closed_message": "x".repeat(501)})).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(set_mode(&h, "traefik", json!({"closed_message": 3})).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(set_mode(&h, "inconnue", json!({"mode": "closed"})).await.status, StatusCode::NOT_FOUND);
    // Journal ; table hors migrations sqlx (l'ancien binaire rouvre la base) ; l'app supprimée emporte son mode
    assert!(h.events("admin").await.iter().any(|e| e["detail"]["op"] == "app_update" && e["detail"]["mode"] == "private"));
    let migrations: i64 = h.state.db.conn().query_row("SELECT count(*) FROM _sqlx_migrations", [], |r| r.get(0)).unwrap();
    assert_eq!(migrations, 3);
    set_mode(&h, "traefik", json!({"mode": "closed"})).await;
    assert_eq!(h.api(Method::DELETE, "/apps/traefik", None).await.status, StatusCode::NO_CONTENT);
    let left: i64 = h.state.db.conn().query_row("SELECT count(*) FROM app_modes", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 0, "ON DELETE CASCADE");
}

#[tokio::test]
async fn closed_forward_app_lets_only_admins_in() {
    let h = Harness::new().await;
    h.seed().await;
    // Membre connecté avant la fermeture
    let mut member = Browser::default();
    forward_login(&h, &mut member, TRAEFIK, USER_ID).await;
    assert_eq!(h.fa_check(&mut member, TRAEFIK, "/", "GET").await.status, StatusCode::OK);
    set_mode(&h, "traefik", json!({"mode": "closed", "closed_message": "Back at 6pm"})).await;

    // 1. Membre : page « fermé » (503) avec le message, sans lien de connexion
    let r = h.fa_check(&mut member, TRAEFIK, "/dashboard/", "GET").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.body.contains("Traefik is temporarily closed") && r.body.contains("Back at 6pm"), "{}", r.body);
    assert!(!r.body.contains("/fa/start"), "déjà connecté : pas de lien de connexion");
    assert_eq!(h.fa_check(&mut member, TRAEFIK, "/api", "POST").await.status, StatusCode::SERVICE_UNAVAILABLE);

    // 2. Anonyme : même page, plus un lien de connexion pour les admins (cookie d'état posé comme pour une connexion)
    let mut anon = Browser::default();
    let r = h.fa_check(&mut anon, TRAEFIK, "/dashboard/", "GET").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.body.contains("Administrator? Sign in") && r.body.contains("https://id.test/fa/start?rd="), "{}", r.body);
    assert!(anon.cookie(TRAEFIK, "__Host-idp_fa_state").is_some());
    assert_eq!(h.fa_check(&mut anon, TRAEFIK, "/api", "POST").await.status, StatusCode::SERVICE_UNAVAILABLE);
    // Un compte sans droit qui se connecte voit « fermé » (pas « refusé » : on ne dit rien de ses droits)
    let mut other = Browser::default();
    h.login(&mut other, OTHER_ID).await;
    let start_url =
        r.body.split("href=\"https://id.test/fa/start").nth(1).unwrap().split('"').next().unwrap().replace("&amp;", "&");
    let start = other.get(&h.public, &format!("https://id.test/fa/start{start_url}")).await;
    assert_eq!(start.status, StatusCode::SERVICE_UNAVAILABLE, "{}", start.body);

    // 3. Admin : passe par le lien de la page fermée, puis accès normal avec ses en-têtes
    let mut admin = anon;
    h.login(&mut admin, ADMIN_ID).await;
    let start = admin.get(&h.public, &format!("https://id.test/fa/start{start_url}")).await;
    assert!(start.location().starts_with("https://traefik.example.com/_id/callback?ticket="), "{}", start.body);
    admin.get(&h.public, &start.location()).await;
    let ok = h.fa_check(&mut admin, TRAEFIK, "/dashboard/", "GET").await;
    assert_eq!((ok.status, ok.header("x-auth-admin").as_deref()), (StatusCode::OK, Some("true")));

    // 4. Réouverture : le membre repasse sans se reconnecter
    set_mode(&h, "traefik", json!({"mode": "private"})).await;
    assert_eq!(h.fa_check(&mut member, TRAEFIK, "/", "GET").await.status, StatusCode::OK);
}

#[tokio::test]
async fn closed_oidc_app_refuses_new_logins_and_refresh() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let mut b = Browser::default();
    h.login(&mut b, OTHER_ID).await;
    let authorize = |prompt: &str| {
        format!(
            "https://id.test/authorize?response_type=code&client_id={cid}&redirect_uri=https%3A%2F%2Fhub.test%2Fauth%2Fcallback\
             &scope=openid%20offline_access&state=st&nonce=n{prompt}"
        )
    };
    // Ouvert : code puis jetons (le hub est ouvert à tous)
    let r = b.get(&h.public, &authorize("")).await;
    let code = query_param(&r.location(), "code").expect("code");
    let tok = b
        .send(
            &h.public,
            Method::POST,
            "https://id.test/token",
            Some(form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", "https://hub.test/auth/callback"),
            ])),
            &[("authorization", &basic(&cid, &secret))],
        )
        .await;
    let rt = tok.json()["refresh_token"].as_str().expect("refresh").to_string();

    set_mode(&h, "hub", json!({"mode": "closed"})).await;
    // Connexion : page « fermé » ; prompt=none : erreur OAuth temporarily_unavailable vers le client
    let r = b.get(&h.public, &authorize("")).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.body.contains("Hub is temporarily closed"), "{}", r.body);
    let r = b.get(&h.public, &authorize("&prompt=none")).await;
    assert_eq!(query_param(&r.location(), "error").as_deref(), Some("temporarily_unavailable"));
    // Rafraîchissement refusé tant que c'est fermé, sans brûler le jeton : il resservira à la réouverture
    let body = form(&[("grant_type", "refresh_token"), ("refresh_token", &rt)]);
    let auth = basic(&cid, &secret);
    let r = b.send(&h.public, Method::POST, "https://id.test/token", Some(body.clone()), &[("authorization", &auth)]).await;
    assert_eq!((r.status, r.json()["error"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("temporarily_unavailable")));
    set_mode(&h, "hub", json!({"mode": "private"})).await;
    let r = b.send(&h.public, Method::POST, "https://id.test/token", Some(body), &[("authorization", &auth)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // Un admin, lui, se connecte même fermé
    set_mode(&h, "hub", json!({"mode": "closed"})).await;
    let mut admin = Browser::default();
    h.login(&mut admin, ADMIN_ID).await;
    assert!(query_param(&admin.get(&h.public, &authorize("")).await.location(), "code").is_some());
}

#[tokio::test]
async fn distinct_pages_for_private_denied_and_unknown() {
    let h = Harness::new().await;
    h.seed().await;
    // Visiteur anonyme d'un service privé : l'écran de connexion nomme le service
    let mut anon = Browser::default();
    let r = h.fa_check(&mut anon, TRAEFIK, "/", "GET").await;
    let to_login = anon.get(&h.public, &r.location()).await.location();
    let login = anon.get(&h.public, &format!("https://id.test{to_login}")).await;
    assert!(login.body.contains("<h1>Traefik is private</h1>") && login.body.contains("Private service"), "{}", login.body);
    // L'écran général reste générique ; une app ouverte à tous (le hub) aussi
    let plain = anon.get(&h.public, "https://id.test/login").await;
    assert!(plain.body.contains("<h1>Sign in</h1>"));
    // Connecté sans droit : « accès refusé » avec son compte, son ID à envoyer, retour et déconnexion
    let mut other = Browser::default();
    h.login(&mut other, OTHER_ID).await;
    let r = h.fa_check(&mut other, "roblox.example.org", "/", "GET").await;
    let denied = other.get(&h.public, &r.location()).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    for s in ["Access denied", "Roblox", OTHER_ID, "Signed in as", "Back to the hub", r#"href="/logout""#] {
        assert!(denied.body.contains(s), "{s} absent : {}", denied.body);
    }
    // Compte Discord inconnu : page à part, avec l'ID à envoyer
    let mut stranger = Browser::default();
    let r = h.login(&mut stranger, STRANGER_ID).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("Account not registered") && r.body.contains(STRANGER_ID), "{}", r.body);
}

#[tokio::test]
async fn language_switch_is_remembered_per_host() {
    let h = Harness::new().await;
    h.seed().await;
    let mut b = Browser::default();
    // Anglais par défaut
    assert!(b.get(&h.public, "https://id.test/login").await.body.contains(r#"<html lang="en">"#));
    // Sélecteur sur l'émetteur : cookie d'un an, retour à la page (relative seulement)
    let r = b.get(&h.public, "https://id.test/lang?l=fr&next=%2Flogin").await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/login"));
    assert!(
        r.set_cookies()
            .iter()
            .any(|c| c.starts_with("__Host-idp_lang=fr;") && c.contains("Secure") && c.contains("Max-Age=31536000"))
    );
    let page = b.get(&h.public, "https://id.test/login").await;
    assert!(page.body.contains(r#"<html lang="fr">"#) && page.body.contains("Continuer avec Discord"));
    for evil in ["%2F%2Fevil.test", "https%3A%2F%2Fevil.test", "%2F%5Cevil.test"] {
        let r = b.get(&h.public, &format!("https://id.test/lang?l=fr&next={evil}")).await;
        assert_eq!(r.location(), "/", "{evil}");
    }
    // Sur un hôte protégé : /_id/lang, cookie de CET hôte, et les pages de /fa/check suivent
    set_mode(&h, "traefik", json!({"mode": "closed"})).await;
    let mut anon = Browser::default();
    let en = h.fa_check(&mut anon, TRAEFIK, "/x", "GET").await;
    assert!(
        en.body.contains("Traefik is temporarily closed") && en.body.contains(r#"href="/_id/lang?l=fr&amp;next=%2Fx""#),
        "{}",
        en.body
    );
    let r = anon.get(&h.public, "https://traefik.example.com/_id/lang?l=fr&next=%2Fx").await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/x"));
    let fr = h.fa_check(&mut anon, TRAEFIK, "/x", "GET").await;
    assert!(fr.body.contains("Traefik est temporairement fermé"), "{}", fr.body);
    // Ressources servies par l'émetteur (la page s'affiche sur l'hôte protégé), police avec CORS
    assert!(fr.body.contains("https://id.test/static/pages.css?v="));
    let font = anon.get(&h.public, "https://id.test/static/geist.woff2").await;
    assert_eq!((font.status, font.header("access-control-allow-origin").as_deref()), (StatusCode::OK, Some("*")));
}

// --- Mode site : fermer un site public (reverse proxy du hub) -----------------------------------

const BLOG: &str = "blog.example.com";

/// Site public : app sans verrou, `launch_url` seul (ce qu'il faut pour pouvoir le fermer)
async fn public_site(h: &Harness, slug: &str, launch_url: &str) {
    let r = h.api(Method::POST, "/apps", Some(json!({"slug": slug, "name": "Blog", "launch_url": launch_url}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
}

fn no_identity(r: &Resp) -> bool {
    r.headers.keys().all(|k| !k.as_str().starts_with("x-auth"))
}

/// Lien de connexion des admins sur la page « fermé »
fn admin_link(r: &Resp) -> String {
    let q = r.body.split("href=\"https://id.test/fa/start").nth(1).expect("lien admin").split('"').next().unwrap();
    format!("https://id.test/fa/start{}", q.replace("&amp;", "&"))
}

#[tokio::test]
async fn site_mode_lets_open_sites_through() {
    let h = Harness::new().await;
    h.seed().await;
    public_site(&h, "blog", "https://blog.example.com/").await;
    assert!(h.fa_sites().await.is_empty(), "aucun site fermé");
    let mut anon = Browser::default();
    // Pas d'app, ou app non fermée (site public ou verrou) : 200 vide, sans en-tête d'identité ni cookie
    for (host, uri) in [("www.unknown.test", "/"), (BLOG, "/post/1?x=1"), (TRAEFIK, "/"), ("mail.example.com", "/admin")] {
        for method in ["GET", "POST"] {
            let r = h.fa_site(&mut anon, host, uri, method).await;
            assert_eq!(r.status, StatusCode::OK, "{host}{uri} {method} : {}", r.body);
            assert!(no_identity(&r) && r.set_cookies().is_empty() && r.body.is_empty(), "{host}{uri} {method}");
        }
    }
    // Membre connecté d'un verrou : jamais d'en-tête d'identité en mode site (le mode normal, lui, les donne)
    let mut member = Browser::default();
    forward_login(&h, &mut member, TRAEFIK, USER_ID).await;
    let r = h.fa_site(&mut member, TRAEFIK, "/", "GET").await;
    assert!(r.status == StatusCode::OK && no_identity(&r), "{:?}", r.headers);
    let r = h.fa_check(&mut member, TRAEFIK, "/", "GET").await;
    assert_eq!((r.status, r.header("x-auth-discord-id").as_deref()), (StatusCode::OK, Some(USER_ID)));
    // Mode normal inchangé : un site public n'est pas un hôte verrouillé ; seul `site=1` déclenche le mode site
    assert_eq!(h.fa_check(&mut anon, BLOG, "/", "GET").await.status, StatusCode::FORBIDDEN);
    for q in ["site=0", "site=true", "x=1"] {
        let req = Request::builder()
            .uri(format!("/fa/check?{q}"))
            .header("x-forwarded-host", BLOG)
            .header("x-forwarded-uri", "/")
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&h.internal, req).await.status, StatusCode::FORBIDDEN, "{q}");
    }
    // Pas de connexion forward-auth vers un site ouvert (ni de /_id/ servi sur lui)
    let r = anon.get(&h.public, "https://id.test/fa/start?rd=https%3A%2F%2Fblog.example.com%2F&s=x").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("Unknown destination"), "{}", r.body);
    assert_eq!(anon.get(&h.public, "https://blog.example.com/_id/callback?ticket=x").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn closed_public_site_lets_only_admins_in() {
    let h = Harness::new().await;
    h.seed().await;
    public_site(&h, "blog", "https://blog.example.com/").await;
    set_mode(&h, "blog", json!({"mode": "closed", "closed_message": "Back at 6pm"})).await;
    assert_eq!(h.fa_sites().await, [BLOG]);

    // 1. Anonyme : page « fermé » (503) avec le message et le lien des admins, cookie d'état posé sur le site
    let mut anon = Browser::default();
    let r = h.fa_site(&mut anon, BLOG, "/post/1?x=1", "GET").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.body.contains("Blog is temporarily closed") && r.body.contains("Back at 6pm"), "{}", r.body);
    assert!(r.body.contains("Administrator? Sign in") && no_identity(&r));
    assert!(anon.cookie(BLOG, "__Host-idp_fa_state").is_some());
    let link = admin_link(&r);
    assert_eq!(query_param(&link, "rd").as_deref(), Some("https://blog.example.com/post/1?x=1"));
    assert!(h.fa_site(&mut anon, BLOG, "/", "HEAD").await.body.contains("/fa/start?rd="), "HEAD : lien aussi");
    let post = h.fa_site(&mut anon, BLOG, "/comment", "POST").await;
    assert_eq!(post.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!post.body.contains("/fa/start"), "autre méthode : sans lien");
    // Sélecteur de langue de la page, servi sur le site fermé
    let r = anon.get(&h.public, "https://blog.example.com/_id/lang?l=fr&next=%2Fpost%2F1").await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/post/1"));
    assert!(h.fa_site(&mut anon, BLOG, "/", "GET").await.body.contains("Blog est temporairement fermé"));

    // 2. Compte connecté sans droit d'admin : le lien aboutit à la page « fermé »
    let mut other = Browser::default();
    h.login(&mut other, OTHER_ID).await;
    let start = other.get(&h.public, &link).await;
    assert_eq!(start.status, StatusCode::SERVICE_UNAVAILABLE, "{}", start.body);
    assert!(start.body.contains("Blog is temporarily closed") && start.location().is_empty());

    // 3. Admin : lien → connexion → ticket → /_id/callback sur le site → cookie → passe, sans en-tête d'identité
    let mut admin = anon;
    assert!(admin.get(&h.public, &link).await.location().starts_with("/login?next="));
    h.login(&mut admin, ADMIN_ID).await;
    let start = admin.get(&h.public, &link).await;
    assert!(start.location().starts_with("https://blog.example.com/_id/callback?ticket="), "{} {}", start.status, start.body);
    let cb = admin.get(&h.public, &start.location()).await;
    assert_eq!((cb.status, cb.location().as_str()), (StatusCode::FOUND, "/post/1?x=1"), "{}", cb.body);
    assert!(admin.cookie(BLOG, "__Host-idp_fa").is_some());
    for (uri, method) in [("/post/1", "GET"), ("/comment", "POST")] {
        let ok = h.fa_site(&mut admin, BLOG, uri, method).await;
        assert!(ok.status == StatusCode::OK && no_identity(&ok), "{uri} {method} : {} {:?}", ok.status, ok.headers);
    }
    assert_eq!(h.fa_check(&mut admin, BLOG, "/", "GET").await.status, StatusCode::FORBIDDEN, "mode normal : pas un verrou");

    // 4. Admin destitué, session du site encore valide : fermé, sans lien de connexion
    h.api(Method::PUT, &format!("/users/{OTHER_ID}/groups/admins"), None).await;
    assert!(h.api(Method::DELETE, &format!("/users/{ADMIN_ID}/groups/admins"), None).await.status.is_success());
    let r = h.fa_site(&mut admin, BLOG, "/", "GET").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!r.body.contains("/fa/start") && no_identity(&r));

    // 5. Réouverture : tout le monde passe, le site sort de la liste, plus de connexion forward-auth vers lui
    set_mode(&h, "blog", json!({"mode": "private"})).await;
    assert!(h.fa_sites().await.is_empty());
    assert_eq!(h.fa_site(&mut Browser::default(), BLOG, "/", "GET").await.status, StatusCode::OK);
    assert_eq!(other.get(&h.public, &link).await.status, StatusCode::BAD_REQUEST, "destination inconnue");
    assert_eq!(admin.get(&h.public, "https://blog.example.com/_id/callback?ticket=x").await.status, StatusCode::NOT_FOUND);
}

/// Mode site : seule une requête dont l'hôte et l'adresse sont lisibles peut être déclarée ouverte.
#[tokio::test]
async fn site_mode_needs_a_readable_host_and_address() {
    let h = Harness::new().await;
    h.seed().await;
    set_mode(&h, "mail-admin", json!({"mode": "closed"})).await;
    let host: (&str, &[u8]) = ("x-forwarded-host", b"mail.example.com");
    let uri: (&str, &[u8]) = ("x-forwarded-uri", b"/caf%C3%A9?q=%C3%A9");
    let closed: (&str, &[u8]) = ("x-forwarded-uri", b"/admin/?q=%C3%A9");
    assert_eq!(fa_bytes(&h, "/fa/check?site=1", &[host, uri]).await.status, StatusCode::OK);
    assert_eq!(fa_bytes(&h, "/fa/check?site=1", &[host, closed]).await.status, StatusCode::SERVICE_UNAVAILABLE);
    for headers in [
        &[host][..],
        &[uri],
        &[host, ("x-forwarded-uri", b"")],
        &[host, ("x-forwarded-uri", "/admin/?q=é".as_bytes())],
        &[host, ("x-forwarded-uri", "/é".as_bytes())],
        &[host, ("x-forwarded-uri", b"/#/admin")],
        &[host, uri, closed],
        &[host, host, uri],
        &[("x-forwarded-host", "mail.example.com, é".as_bytes()), uri],
        &[("x-forwarded-host", b"www.example.com, mail.example.com"), closed],
        &[("x-forwarded-host", b"mail.example.com."), closed],
        &[("x-forwarded-host", b"x@mail.example.com"), closed],
        &[host, uri, ("x-forwarded-method", b"\xff")],
        &[host, uri, ("x-forwarded-proto", b"\xff")],
    ] {
        let r = fa_bytes(&h, "/fa/check?site=1", headers).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{headers:?} : {}", r.body);
    }
}

#[tokio::test]
async fn closed_sites_list_for_the_proxy() {
    let h = Harness::new().await;
    h.seed().await;
    // Réponse légère, jamais en cache, sur le port interne seulement
    let req = || Request::builder().uri("/fa/sites").body(Body::empty()).unwrap();
    let r = call(&h.internal, req()).await;
    assert_eq!((r.status, r.json()), (StatusCode::OK, json!({"closed": []})));
    assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
    assert_eq!(call(&h.public, req()).await.status, StatusCode::NOT_FOUND);

    // Membre de traefik connecté avant la fermeture
    let mut member = Browser::default();
    forward_login(&h, &mut member, TRAEFIK, USER_ID).await;
    // Fermés : un site public (deux apps sur son hôte), un verrou sur deux hôtes, un verrou sur un préfixe (avec un
    // `launch_url` sur le même hôte, comme `sso.py add-forward`), une app à l'adresse de l'émetteur
    public_site(&h, "blog", "https://blog.example.com/").await;
    public_site(&h, "blog-bis", "https://blog.example.com/bis").await;
    public_site(&h, "id", "https://id.test/").await;
    let r = h.api(Method::POST, "/apps/traefik/forward", Some(json!({"host": "traefik2.example.com"}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = h.api(Method::PATCH, "/apps/mail-admin", Some(json!({"launch_url": "https://mail.example.com/admin"}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    for slug in ["blog", "blog-bis", "traefik", "mail-admin", "id"] {
        assert_eq!(set_mode(&h, slug, json!({"mode": "closed"})).await.status, StatusCode::OK);
    }
    // Triés, sans doublon, jamais l'émetteur (les admins ne pourraient plus se connecter)
    assert_eq!(h.fa_sites().await, [BLOG, "mail.example.com", TRAEFIK, "traefik2.example.com"]);
    let mut anon = Browser::default();
    assert_eq!(h.fa_site(&mut anon, "id.test", "/", "GET").await.status, StatusCode::OK);

    // Verrou sur un préfixe : seul le préfixe est fermé, le reste de l'hôte reste public
    assert_eq!(h.fa_site(&mut anon, "mail.example.com", "/", "GET").await.status, StatusCode::OK);
    let r = h.fa_site(&mut anon, "mail.example.com", "/admin/x", "GET").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.body.contains("Admin mail is temporarily closed") && r.body.contains("/fa/start?rd="), "{}", r.body);
    // Chemin ambigu : refusé (il pourrait viser le préfixe fermé)
    assert_eq!(h.fa_site(&mut anon, "mail.example.com", "/x/../admin", "GET").await.status, StatusCode::BAD_REQUEST);

    // Verrou fermé, membre connecté : fermé dans les deux modes, sans lien ni en-tête d'identité
    for r in [h.fa_site(&mut member, TRAEFIK, "/", "GET").await, h.fa_check(&mut member, TRAEFIK, "/", "GET").await] {
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!r.body.contains("/fa/start") && no_identity(&r));
    }
    // Mode normal inchangé sur l'hôte du préfixe
    assert_eq!(h.fa_check(&mut anon, "mail.example.com", "/", "GET").await.status, StatusCode::FORBIDDEN);
    assert_eq!(h.fa_check(&mut anon, "mail.example.com", "/admin/x", "GET").await.status, StatusCode::SERVICE_UNAVAILABLE);
    // Suppression d'une app : son hôte sort de la liste, sauf si une autre app fermée le couvre encore
    assert_eq!(h.api(Method::DELETE, "/apps/blog", None).await.status, StatusCode::NO_CONTENT);
    assert_eq!(h.fa_sites().await, [BLOG, "mail.example.com", TRAEFIK, "traefik2.example.com"]);
    assert_eq!(h.api(Method::DELETE, "/apps/blog-bis", None).await.status, StatusCode::NO_CONTENT);
    assert_eq!(h.fa_sites().await, ["mail.example.com", TRAEFIK, "traefik2.example.com"]);
}
