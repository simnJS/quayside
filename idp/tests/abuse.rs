//! Tests d'abus : complètent `tests/flows.rs` (sans le dupliquer) sur les redirections ouvertes, PKCE, codes, refresh,
//! CSRF, fixation de session, liaison à l'hôte, en-têtes falsifiés et limitation de débit.
//!
//! Requêtes « navigateur » : arrivées par Cloudflare (dernier saut X-Forwarded-For = plage Cloudflare, IP du visiteur dans
//! CF-Connecting-IP, neuve à chaque requête). Ces tests restent donc valables après la correction de `ip_from_headers`
//! et ne butent jamais sur la limite par IP, sauf ceux qui la testent (`Via` explicite).
//!
//! Écrits contre l'ancien serveur, avant la fusion, puis repris ici. Ils y ont trouvé deux failles,
//! corrigées dans la crate :
//! - `CF-Connecting-IP` cru venant de n'importe qui : un client direct changeait d'IP à chaque requête, n'était jamais
//!   limité, épuisait seul le plafond global et choisissait l'IP écrite au journal
//!   (`cf_connecting_ip_trusted_only_from_cloudflare`, `net.rs`) ;
//! - code d'autorisation émis avant une déconnexion encore échangeable après, avec un refresh de 30 jours
//!   (`code_minted_before_logout_is_dead_after_it`, `code_grant` de `web/oidc.rs`).
//!
//! `cross_site_get_logout_needs_confirmation` (#[ignore]) : risque accepté (déconnexion forcée par un lien).

mod common;

use std::sync::atomic::{AtomicU32, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::*;
use serde_json::{Value, json};
use url::Url;

const HOME_HOST: &str = "hub.example.com";
const HUB_CB: &str = "https://hub.test/auth/callback";
const MAIL_CB: &str = "https://mail.example.com/login";
const TRAEFIK: &str = "traefik.example.com";
const ROBLOX: &str = "roblox.example.org";
const MAIL_HOST: &str = "mail.example.com";
/// Pair vu par Traefik quand la requête arrive par Cloudflare (plage 173.245.48.0/20)
const CF_EDGE: &str = "173.245.48.1";
/// Client qui contourne Cloudflare (ports 80/443 du VPS ouverts à tous) : c'est lui que Traefik voit
const DIRECT: &str = "203.0.113.50";

// --- Outils ----------------------------------------------------------------------------------

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

static NEXT_IP: AtomicU32 = AtomicU32::new(1);

fn fresh_ip() -> String {
    let n = NEXT_IP.fetch_add(1, Ordering::Relaxed);
    format!("100.{}.{}.{}", 64 + ((n >> 16) & 0x3f), (n >> 8) & 0xff, n & 0xff)
}

/// IP « choisie » n° i (10.x.y.z), pour faire tourner CF-Connecting-IP
fn spoof(i: u32) -> String {
    format!("10.{}.{}.{}", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff)
}

/// Origine réseau d'une requête telle que le serveur la voit : X-Forwarded-For (posé par Traefik) et CF-Connecting-IP.
#[derive(Clone, Copy)]
struct Via<'a> {
    xff: &'a str,
    cf: Option<&'a str>,
}

async fn send_via(
    app: &Router,
    b: &mut Browser,
    method: Method,
    url: &str,
    form: Option<String>,
    headers: &[(&str, &str)],
    via: Via<'_>,
) -> Resp {
    let u = Url::parse(url).unwrap();
    let host = u.host_str().unwrap().to_string();
    let pq = match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_string(),
    };
    let mut rb = Request::builder().method(method).uri(pq).header(header::HOST, &host).header("x-forwarded-for", via.xff);
    if let Some(ip) = via.cf {
        rb = rb.header("cf-connecting-ip", ip);
    }
    if let Some(c) = b.cookie_header(&host) {
        rb = rb.header(header::COOKIE, c);
    }
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    let req = match form {
        Some(f) => rb.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(f)).unwrap(),
        None => rb.body(Body::empty()).unwrap(),
    };
    let r = call(app, req).await;
    b.apply_set_cookies(&host, &r);
    r
}

/// Requête de navigateur arrivée par Cloudflare, IP de visiteur neuve.
async fn send(app: &Router, b: &mut Browser, method: Method, url: &str, form: Option<String>, headers: &[(&str, &str)]) -> Resp {
    let ip = fresh_ip();
    send_via(app, b, method, url, form, headers, Via { xff: CF_EDGE, cf: Some(&ip) }).await
}

async fn get(h: &Harness, b: &mut Browser, url: &str) -> Resp {
    send(&h.public, b, Method::GET, url, None, &[]).await
}

/// Requête brute (en-têtes exactement ceux donnés, chemin non normalisé).
async fn raw(app: &Router, method: Method, uri: &str, headers: &[(&str, &str)]) -> Resp {
    let mut rb = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    call(app, rb.body(Body::empty()).unwrap()).await
}

/// /fa/check appelé directement (comme un conteneur du réseau `proxy`, ou Traefik), en-têtes fournis par l'appelant.
async fn fa_raw(h: &Harness, headers: &[(&str, &str)]) -> Resp {
    let mut all = vec![("x-forwarded-method", "GET"), ("x-forwarded-proto", "https")];
    all.extend_from_slice(headers);
    raw(&h.internal, Method::GET, "/fa/check", &all).await
}

async fn api_raw(h: &Harness, method: Method, path: &str, auth: Option<&str>) -> Resp {
    let mut rb = Request::builder().method(method).uri(format!("/api/v1{path}")).header(header::CONTENT_TYPE, "application/json");
    if let Some(a) = auth {
        rb = rb.header(header::AUTHORIZATION, a);
    }
    call(&h.internal, rb.body(Body::from("{}")).unwrap()).await
}

/// Connexion Discord complète (forcée : jamais de raccourci par une session existante).
async fn login_as(h: &Harness, b: &mut Browser, discord_id: &str) -> Resp {
    let start = get(h, b, &format!("{ISSUER}/login/discord?force=1")).await;
    assert_eq!(start.status, StatusCode::SEE_OTHER, "{}", start.body);
    let cb = h.discord_approve(&start.location(), discord_id, "tester");
    get(h, b, &cb).await
}

async fn logged_in(h: &Harness, discord_id: &str) -> Browser {
    let mut b = Browser::default();
    let r = login_as(h, &mut b, discord_id).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    b
}

/// Session valide sur l'émetteur ? (/login redirige directement si oui)
async fn has_session(h: &Harness, b: &mut Browser) -> bool {
    get(h, b, &format!("{ISSUER}/login")).await.status == StatusCode::SEE_OTHER
}

/// Parcours forward-auth complet pour un navigateur déjà connecté ; renvoie la réponse de /_id/callback.
async fn fa_login(h: &Harness, b: &mut Browser, host: &str, uri: &str) -> Resp {
    let r = h.fa_check(b, host, uri, "GET").await;
    assert_eq!(r.status, StatusCode::FOUND, "fa/check {host}{uri} : {}", r.body);
    let start = get(h, b, &r.location()).await;
    assert_eq!(start.status, StatusCode::FOUND, "fa/start : {}", start.body);
    get(h, b, &start.location()).await
}

fn identity(r: &Resp) -> Option<String> {
    r.header("x-auth-discord-id")
}

fn no_identity_headers(r: &Resp) -> bool {
    r.headers.keys().all(|k| !k.as_str().starts_with("x-auth-"))
}

fn authorize_url(client_id: &str, redirect: &str, scope: &str, extra: &[(&str, &str)]) -> String {
    let mut pairs = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "st-1"),
    ];
    pairs.extend_from_slice(extra);
    format!("{ISSUER}/authorize?{}", form(&pairs))
}

async fn code_for(h: &Harness, b: &mut Browser, url: &str) -> String {
    let r = get(h, b, url).await;
    assert_eq!(r.status, StatusCode::FOUND, "{} {}", r.location(), r.body);
    query_param(&r.location(), "code").unwrap_or_else(|| panic!("pas de code : {}", r.location()))
}

fn code_body<'a>(code: &'a str, redirect: &'a str, extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut v = vec![("grant_type", "authorization_code"), ("code", code), ("redirect_uri", redirect)];
    v.extend_from_slice(extra);
    v
}

async fn token(h: &Harness, body: &[(&str, &str)], auth: Option<&str>) -> Resp {
    let mut b = Browser::default();
    let headers: Vec<(&str, &str)> = auth.map(|a| vec![("authorization", a)]).unwrap_or_default();
    send(&h.public, &mut b, Method::POST, &format!("{ISSUER}/token"), Some(form(body)), &headers).await
}

async fn hub_tokens(h: &Harness, b: &mut Browser, cid: &str, secret: &str, scope: &str) -> Value {
    let code = code_for(h, b, &authorize_url(cid, HUB_CB, scope, &[])).await;
    let r = token(h, &code_body(&code, HUB_CB, &[]), Some(&basic(cid, secret))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json()
}

async fn refresh(h: &Harness, rt: &str, auth: Option<&str>) -> Resp {
    token(h, &[("grant_type", "refresh_token"), ("refresh_token", rt)], auth).await
}

async fn refresh_ok(h: &Harness, rt: &str, auth: &str) -> String {
    let r = refresh(h, rt, Some(auth)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json()["refresh_token"].as_str().unwrap().to_string()
}

fn rt_of(t: &Value) -> String {
    t["refresh_token"].as_str().expect("refresh_token").to_string()
}

fn jwt_claims(t: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(t.split('.').nth(1).unwrap()).unwrap()).unwrap()
}

/// Destination effective d'une redirection, résolue comme un navigateur depuis l'URL demandée ; elle doit rester en
/// https, sans userinfo, sur un des hôtes permis.
fn assert_lands_on(request_url: &str, r: &Resp, hosts: &[&str]) {
    let loc = r.location();
    if loc.is_empty() {
        return;
    }
    let u = Url::parse(request_url).unwrap().join(&loc).unwrap_or_else(|e| panic!("Location illisible {loc:?} : {e}"));
    assert!(
        u.scheme() == "https"
            && u.username().is_empty()
            && u.password().is_none()
            && u.host_str().is_some_and(|h| hosts.contains(&h)),
        "redirection hors de {hosts:?} : {request_url} → {loc}"
    );
}

// --- Redirections ouvertes -------------------------------------------------------------------

const BAD_NEXT: [&str; 23] = [
    "//evil.test",
    "///evil.test",
    "https://evil.test",
    "http://evil.test/",
    "/\\evil.test",
    "\\\\evil.test",
    "\\/evil.test",
    "/\\/evil.test",
    "//evil.test@id.test",
    "https://id.test@evil.test",
    "javascript:alert(1)",
    "/\t/evil.test",
    "/\r\n/evil.test",
    " //evil.test",
    "%2F%2Fevil.test",
    "/%2F%2Fevil.test",
    "/%5C%5Cevil.test",
    "/.//evil.test",
    "/..//evil.test",
    "/%2e%2e//evil.test",
    "evil.test",
    "@evil.test",
    "",
];

/// `next` de /login et /login/discord : immédiat (déjà connecté) et différé (stocké avec le state Discord).
#[tokio::test]
async fn open_redirect_login_next() {
    let h = Harness::new().await;
    h.seed().await;
    let allowed = ["id.test", HOME_HOST];
    let mut b = logged_in(&h, ADMIN_ID).await;
    for next in BAD_NEXT {
        for path in ["/login", "/login/discord"] {
            let url = format!("{ISSUER}{path}?next={}", enc(next));
            let r = get(&h, &mut b, &url).await;
            assert_eq!(r.status, StatusCode::SEE_OTHER, "{url}");
            assert_lands_on(&url, &r, &allowed);
        }
        let mut fresh = Browser::default();
        let start = get(&h, &mut fresh, &format!("{ISSUER}/login/discord?next={}", enc(next))).await;
        assert_eq!(start.status, StatusCode::SEE_OTHER);
        let cb = h.discord_approve(&start.location(), ADMIN_ID, "tester");
        let back = get(&h, &mut fresh, &cb).await;
        assert_eq!(back.status, StatusCode::SEE_OTHER, "{next:?} : {}", back.body);
        assert_lands_on(&cb, &back, &allowed);
    }
    // Page de connexion sans session : destination refusée → bouton sans `next` ; jamais d'injection HTML
    let mut anon = Browser::default();
    let page = get(&h, &mut anon, &format!("{ISSUER}/login?next={}", enc("//evil.test"))).await;
    assert!(page.body.contains("href=\"/login/discord\""), "{}", page.body);
    let page = get(&h, &mut anon, &format!("{ISSUER}/login?next={}", enc("/\"><script>alert(1)</script>"))).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("<script>alert(1)"), "{}", page.body);
    // Alias (auth.example.com) : la redirection 308 reste sur l'émetteur, même avec un chemin `//hôte`
    for path in ["//evil.test/x", "///evil.test", "/\\evil.test"] {
        let r = raw(&h.public, Method::GET, &path.replace('\\', "%5C"), &[("host", "auth.test")]).await;
        assert_eq!(r.status, StatusCode::PERMANENT_REDIRECT, "{path}");
        assert_lands_on("https://auth.test/", &r, &["id.test"]);
    }
}

/// `rd` de /fa/start : seuls les hôtes protégés, en https, sans port ni userinfo, sur un chemin couvert.
#[tokio::test]
async fn open_redirect_fa_start_rd() {
    let h = Harness::new().await;
    h.seed().await;
    let mut admin = logged_in(&h, ADMIN_ID).await;
    let mut anon = Browser::default();
    // Empreinte d'état valide : seul `rd` peut faire échouer /fa/start
    let r = h.fa_check(&mut admin, TRAEFIK, "/", "GET").await;
    let s = query_param(&r.location(), "s").unwrap();
    for rd in [
        "https://evil.test/",
        "https://unknown.example.com/",
        "https://traefik.example.com.evil.test/",
        "https://evil.test/https://traefik.example.com/",
        "https://evil.test/?rd=https://traefik.example.com/",
        "//evil.test/",
        "//traefik.example.com/",
        "/\\evil.test",
        "\\\\evil.test",
        "https:\\\\evil.test\\",
        "https:/evil.test/",
        "https://traefik.example.com@evil.test/",
        "https://evil.test@traefik.example.com/",
        "https://evil.test%2F@traefik.example.com/",
        "https://evil.test%40traefik.example.com/",
        "https://%65vil.test/",
        "https://traefik.example.com%2Eevil.test/",
        "https://traefik.example.com./",
        "javascript:alert(1)//traefik.example.com/",
        "data:text/html,<script>alert(1)</script>",
        "http://traefik.example.com/",
        "https://traefik.example.com:8443/",
        "ftp://traefik.example.com/",
        "https://mail.example.com/",
        "https://mail.example.com/administrateur",
        "%2F%2Fevil.test",
        "",
    ] {
        for (who, b) in [("connecté", &mut admin), ("anonyme", &mut anon)] {
            let r = get(&h, b, &format!("{ISSUER}/fa/start?rd={}&s={s}", enc(rd))).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{who}, rd={rd:?} → {} {}", r.status, r.location());
            assert!(r.location().is_empty(), "{who}, rd={rd:?} → {}", r.location());
        }
    }
    // Variantes acceptées (même hôte après normalisation) : le ticket ne part que vers l'hôte protégé exact
    for rd in ["https://TRAEFIK.example.com/", "https://traefik.example.com:443/x", "https://traefik.example.com/#//evil.test"] {
        let r = get(&h, &mut admin, &format!("{ISSUER}/fa/start?rd={}&s={s}", enc(rd))).await;
        assert_eq!(r.status, StatusCode::FOUND, "rd={rd:?} : {}", r.body);
        assert!(r.location().starts_with("https://traefik.example.com/_id/callback?ticket="), "rd={rd:?} → {}", r.location());
    }
}

/// `rd` stocké avec le ticket et relu par /_id/callback : la redirection finale reste sur l'hôte protégé.
#[tokio::test]
async fn open_redirect_after_forward_auth_callback() {
    let h = Harness::new().await;
    h.seed().await;
    let mut b = logged_in(&h, ADMIN_ID).await;
    // Chemin d'origine choisi par l'attaquant (lien envoyé à la victime), tel que Traefik le transmet
    for uri in [
        "//evil.test/",
        "///evil.test/x",
        "/\\evil.test/",
        "/.//evil.test/",
        "/%2F%2Fevil.test/",
        "/%5C%5Cevil.test/",
        "/%2F/evil.test/",
        "/%09/evil.test",
        "/x?next=//evil.test",
    ] {
        b.clear(TRAEFIK);
        let r = h.fa_check(&mut b, TRAEFIK, uri, "GET").await;
        if r.status != StatusCode::FOUND {
            assert!(r.location().is_empty(), "{uri} → {}", r.location());
            continue; // chemin ambigu refusé dès la vérification
        }
        assert!(r.location().starts_with(&format!("{ISSUER}/fa/start?")), "{uri} → {}", r.location());
        let start = get(&h, &mut b, &r.location()).await;
        if start.status != StatusCode::FOUND {
            assert!(start.location().is_empty(), "{uri} → {}", start.location());
            continue;
        }
        assert!(start.location().starts_with(&format!("https://{TRAEFIK}/_id/callback?ticket=")), "{}", start.location());
        let cb = get(&h, &mut b, &start.location()).await;
        assert_eq!(cb.status, StatusCode::FOUND, "{uri} : {}", cb.body);
        assert_lands_on(&start.location(), &cb, &[TRAEFIK]);
    }
    // `rd` fabriqué directement (sans /fa/check) : même règle au retour
    for rd in [
        "https://traefik.example.com//evil.test/",
        "https://traefik.example.com/\\evil.test",
        "https://traefik.example.com/x/..//evil.test",
        "https://traefik.example.com/\t/evil.test",
    ] {
        b.clear(TRAEFIK);
        let r = h.fa_check(&mut b, TRAEFIK, "/", "GET").await;
        let s = query_param(&r.location(), "s").unwrap();
        let start = get(&h, &mut b, &format!("{ISSUER}/fa/start?rd={}&s={s}", enc(rd))).await;
        assert_eq!(start.status, StatusCode::FOUND, "{rd:?} : {}", start.body);
        let cb = get(&h, &mut b, &start.location()).await;
        assert_eq!(cb.status, StatusCode::FOUND, "{rd:?} : {}", cb.body);
        assert_lands_on(&start.location(), &cb, &[TRAEFIK]);
    }
}

/// `post_logout_redirect_uri` : correspondance exacte (ou regex du client), et seulement pour un client désigné sans ambiguïté.
#[tokio::test]
async fn open_redirect_post_logout() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    h.mail_client().await;
    let mut b = Browser::default();
    let logout =
        |client: &str, uri: &str| format!("{ISSUER}/logout?client_id={client}&post_logout_redirect_uri={}&state=s1", enc(uri));
    // Témoin : l'adresse enregistrée est suivie
    let ok = get(&h, &mut b, &logout("hub", "https://hub.test/")).await;
    assert_eq!(ok.status, StatusCode::FOUND);
    assert_eq!(ok.location(), "https://hub.test/?state=s1");
    for uri in [
        "https://hub.test",
        "https://HUB.test/",
        "https://hub.test/?x=1",
        "https://hub.test/#x",
        "https://hub.test:443/",
        "https://hub.test:8443/",
        "https://hub.test/evil",
        "https://hub.test//evil.test/",
        "https://hub.test.evil.test/",
        "https://evil.test/",
        "https://evil.test/?https://hub.test/",
        "https://hub.test@evil.test/",
        "https://evil.test@hub.test/",
        "//evil.test/",
        "/\\evil.test",
        "javascript:alert(1)",
        "http://hub.test/",
        "",
    ] {
        let r = get(&h, &mut b, &logout("hub", uri)).await;
        assert_eq!(r.status, StatusCode::OK, "{uri:?} → {}", r.location());
        assert!(r.location().is_empty(), "{uri:?} → {}", r.location());
    }
    for uri in [
        "https://evil.test/",
        "https://mail.example.com.evil.test/",
        "https://mail.example.com@evil.test/",
        "https://evil.test/https://mail.example.com/",
        "https://evil.test/#https://mail.example.com/",
        "http://mail.example.com/x",
        "https://mail.example.com:8443/x",
    ] {
        let r = get(&h, &mut b, &logout("stalwart-webui", uri)).await;
        assert!(r.location().is_empty(), "regex : {uri:?} → {}", r.location());
    }
    // Client absent, contesté (id_token_hint d'un autre client) ou jeton forgé (alg none) : aucune redirection
    let mut user = logged_in(&h, ADMIN_ID).await;
    let idt = hub_tokens(&h, &mut user, &cid, &secret, "openid").await["id_token"].as_str().unwrap().to_string();
    let payload = idt.split('.').nth(1).unwrap();
    let forged = format!("{}.{payload}.", idp::crypto::b64url(br#"{"alg":"none","typ":"JWT"}"#));
    for url in [
        format!("{ISSUER}/logout?post_logout_redirect_uri={}", enc("https://hub.test/")),
        format!(
            "{ISSUER}/logout?id_token_hint={idt}&client_id=stalwart-webui&post_logout_redirect_uri={}",
            enc("https://mail.example.com/x")
        ),
        format!("{ISSUER}/logout?id_token_hint={forged}&post_logout_redirect_uri={}", enc("https://hub.test/")),
    ] {
        let r = get(&h, &mut b, &url).await;
        assert!(r.location().is_empty(), "{url} → {}", r.location());
    }
    // POST (formulaire) : mêmes règles
    let body = form(&[("client_id", "hub"), ("post_logout_redirect_uri", "https://evil.test/")]);
    let r = send(&h.public, &mut b, Method::POST, &format!("{ISSUER}/logout"), Some(body), &[]).await;
    assert!(r.location().is_empty(), "{}", r.location());
}

/// `redirect_uri` de /authorize : comparaison exacte, vérifiée avant toute redirection (y compris d'erreur, prompt=none).
#[tokio::test]
async fn authorize_redirect_uri_variants_refused() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, _) = h.hub_client().await;
    h.mail_client().await;
    let mut b = logged_in(&h, ADMIN_ID).await;
    let mut anon = Browser::default();
    let ok = get(&h, &mut b, &authorize_url(&cid, HUB_CB, "openid", &[])).await;
    assert!(ok.location().starts_with("https://hub.test/auth/callback?code="), "témoin : {}", ok.location());
    for bad in [
        "https://hub.test/auth/callback/",
        "https://HUB.test/auth/callback",
        "https://hub.test/Auth/callback",
        "HTTPS://hub.test/auth/callback",
        "https://hub.test:443/auth/callback",
        "https://hub.test:8443/auth/callback",
        "https://hub.test/auth/callback?x=1",
        "https://hub.test/auth/callback?",
        "https://hub.test/auth/callback#",
        "https://hub.test/auth/callbac",
        "https://hub.test/auth/",
        "https://hub.test/auth/callback/x",
        "https://hub.test/auth/callback.evil.test",
        "https://hub.test/auth/callback%2F..%2F..%2Fevil",
        "https://hub.test.evil.test/auth/callback",
        "https://evil.test/https://hub.test/auth/callback",
        "https://hub.test@evil.test/auth/callback",
        "https://evil.test@hub.test/auth/callback",
        "http://hub.test/auth/callback",
        "https://hub.test/auth/%63allback",
        "https://hub.test/auth/callback%00",
        "https://hub.test/auth/callback ",
        " https://hub.test/auth/callback",
        "//hub.test/auth/callback",
        "/auth/callback",
        "",
    ] {
        let invalid_type = form(&[("response_type", "token"), ("client_id", &cid), ("redirect_uri", bad), ("scope", "openid")]);
        for (who, url, anonymous) in [
            ("connecté", authorize_url(&cid, bad, "openid", &[]), false),
            ("connecté, response_type invalide", format!("{ISSUER}/authorize?{invalid_type}"), false),
            ("anonyme, prompt=none", authorize_url(&cid, bad, "openid", &[("prompt", "none")]), true),
        ] {
            let br = if anonymous { &mut anon } else { &mut b };
            let r = get(&h, br, &url).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{who} : {bad:?} → {}", r.location());
            assert!(r.location().is_empty(), "{who} : {bad:?} → {}", r.location());
        }
    }
    // Client inconnu, redirect_uri absente
    let r = get(&h, &mut b, &authorize_url("inconnu", "https://evil.test/cb", "openid", &[])).await;
    assert!(r.status == StatusCode::BAD_REQUEST && r.location().is_empty());
    let r = get(
        &h,
        &mut b,
        &format!("{ISSUER}/authorize?{}", form(&[("response_type", "code"), ("client_id", &cid), ("scope", "openid")])),
    )
    .await;
    assert!(r.status == StatusCode::BAD_REQUEST && r.location().is_empty());
    // Client à regex (stalwart-webui) : la regex est ancrée sur l'URL brute, hôte suivi de `/`
    let (_, ch) = pkce_pair();
    for bad in [
        "https://MAIL.example.com/x",
        "https://mail.example.com:8443/x",
        "https://mail.example.com:443/x",
        "https://mail.example.com@evil.test/x",
        "https://evil.test@mail.example.com/x",
        "https://mail.example.com%2F@evil.test/",
        "https://mail.example.com\\@evil.test/",
        "https://mail.example.com/x#y",
        "https://mail.example.com",
        "https://webmail.example.com.evil.test/x",
        "https://mail.example.com/x\n",
        "http://mail.example.com/x",
    ] {
        let url = authorize_url("stalwart-webui", bad, "openid", &[("code_challenge", &ch), ("code_challenge_method", "S256")]);
        let r = get(&h, &mut b, &url).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad:?} → {}", r.location());
        assert!(r.location().is_empty());
    }
}

// --- PKCE ------------------------------------------------------------------------------------

#[tokio::test]
async fn pkce_downgrades_and_mixups_refused() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    h.mail_client().await;
    let mut b = logged_in(&h, USER_ID).await;
    let az = |extra: &[(&str, &str)]| authorize_url("stalwart-webui", MAIL_CB, "openid email", extra);
    let (v1, c1) = pkce_pair();

    // 1. Challenge refusé dès /authorize (erreur renvoyée au client enregistré, aucun code)
    let short = "a".repeat(42);
    let long = "a".repeat(129);
    let bad_chars = format!("{}+/=", "a".repeat(43));
    let cases: [&[(&str, &str)]; 6] = [
        &[("code_challenge", &short), ("code_challenge_method", "S256")],
        &[("code_challenge", &long), ("code_challenge_method", "S256")],
        &[("code_challenge", &bad_chars), ("code_challenge_method", "S256")],
        &[("code_challenge", &c1), ("code_challenge_method", "s256")],
        &[("code_challenge", &c1)], // méthode absente = plain selon la RFC 7636
        &[("code_challenge_method", "S256")],
    ];
    for extra in cases {
        let r = get(&h, &mut b, &az(extra)).await;
        assert_eq!(r.status, StatusCode::FOUND, "{extra:?}");
        assert_eq!(query_param(&r.location(), "error").as_deref(), Some("invalid_request"), "{extra:?} → {}", r.location());
        assert!(query_param(&r.location(), "code").is_none());
    }

    // 2. Verifier d'un autre code (même client, même compte) : refusé ; l'échec consomme le code (pas de second essai)
    let (v2, c2) = pkce_pair();
    let code1 = code_for(&h, &mut b, &az(&[("code_challenge", &c1), ("code_challenge_method", "S256")])).await;
    let code2 = code_for(&h, &mut b, &az(&[("code_challenge", &c2), ("code_challenge_method", "S256")])).await;
    let public = |v: &'static str| ("client_id", v);
    let r = token(&h, &code_body(&code2, MAIL_CB, &[public("stalwart-webui"), ("code_verifier", &v1)]), None).await;
    assert_eq!(r.json()["error"], "invalid_grant", "{}", r.body);
    let r = token(&h, &code_body(&code2, MAIL_CB, &[public("stalwart-webui"), ("code_verifier", &v2)]), None).await;
    assert_eq!(r.json()["error"], "invalid_grant", "code brûlé par l'essai raté : {}", r.body);
    let r = token(&h, &code_body(&code1, MAIL_CB, &[public("stalwart-webui"), ("code_verifier", &v1)]), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    // 3. Verifier de 42 caractères dont l'empreinte correspond au challenge : refusé (43 minimum, RFC 7636 §4.1)
    let v42 = "b".repeat(42);
    let c42 = idp::crypto::b64url(&idp::crypto::sha256(v42.as_bytes()));
    let code = code_for(&h, &mut b, &az(&[("code_challenge", &c42), ("code_challenge_method", "S256")])).await;
    let r = token(&h, &code_body(&code, MAIL_CB, &[public("stalwart-webui"), ("code_verifier", &v42)]), None).await;
    assert_eq!(r.json()["error"], "invalid_grant");

    // 4. Client confidentiel (hub, PKCE facultatif)
    let auth = basic(&cid, &secret);
    // verifier présenté pour un code émis sans challenge : rétrogradation refusée
    let code = code_for(&h, &mut b, &authorize_url(&cid, HUB_CB, "openid", &[])).await;
    let r = token(&h, &code_body(&code, HUB_CB, &[("code_verifier", &v1)]), Some(&auth)).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    // code émis avec challenge : le secret ne dispense pas du verifier
    let (_, c3) = pkce_pair();
    let code = code_for(
        &h,
        &mut b,
        &authorize_url(&cid, HUB_CB, "openid", &[("code_challenge", &c3), ("code_challenge_method", "S256")]),
    )
    .await;
    let r = token(&h, &code_body(&code, HUB_CB, &[]), Some(&auth)).await;
    assert_eq!(r.json()["error"], "invalid_grant");

    // 5. Client confidentiel avec require_pkce
    let r = h.api(Method::POST, "/apps", Some(json!({"slug": "strict", "name": "Strict", "open_to_all": true}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let r = h
        .api(
            Method::PUT,
            "/apps/strict/oidc",
            Some(json!({"client_id": "strict", "redirect_uris": ["https://strict.test/cb"], "require_pkce": true})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let strict = basic("strict", r.json()["oidc"]["client_secret"].as_str().unwrap());
    let cb = "https://strict.test/cb";
    let r = get(&h, &mut b, &authorize_url("strict", cb, "openid", &[])).await;
    assert_eq!(query_param(&r.location(), "error").as_deref(), Some("invalid_request"), "{}", r.location());
    let (v4, c4) = pkce_pair();
    let with_pkce = authorize_url("strict", cb, "openid", &[("code_challenge", &c4), ("code_challenge_method", "S256")]);
    let code = code_for(&h, &mut b, &with_pkce).await;
    assert_eq!(token(&h, &code_body(&code, cb, &[]), Some(&strict)).await.json()["error"], "invalid_grant");
    let code = code_for(&h, &mut b, &with_pkce).await;
    let r = token(&h, &code_body(&code, cb, &[("code_verifier", &v4)]), Some(&strict)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

// --- Codes -----------------------------------------------------------------------------------

/// flows.rs vérifie qu'un client NON authentifié ne peut pas échanger le code d'un autre ; ici le client est
/// parfaitement authentifié (hub avec son secret) : le code reste lié à son client.
#[tokio::test]
async fn code_cannot_be_redeemed_by_another_authenticated_client() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    h.mail_client().await;
    let mut b = logged_in(&h, USER_ID).await;
    let auth = basic(&cid, &secret);
    let (v, c) = pkce_pair();
    let pkce = [("code_challenge", c.as_str()), ("code_challenge_method", "S256")];
    // Code du client public présenté par le hub authentifié (avec le bon verifier)
    let code = code_for(&h, &mut b, &authorize_url("stalwart-webui", MAIL_CB, "openid email offline_access", &pkce)).await;
    let r = token(&h, &code_body(&code, MAIL_CB, &[("code_verifier", &v)]), Some(&auth)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(r.json()["error"], "invalid_grant");
    // Code brûlé : le client légitime ne peut plus l'échanger, rejeu journalisé
    let r = token(&h, &code_body(&code, MAIL_CB, &[("client_id", "stalwart-webui"), ("code_verifier", &v)]), None).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    assert!(!h.events("code_replay").await.is_empty());
    // Code du hub présenté par le client public
    let code = code_for(&h, &mut b, &authorize_url(&cid, HUB_CB, "openid", &[])).await;
    let r = token(&h, &code_body(&code, HUB_CB, &[("client_id", "stalwart-webui"), ("code_verifier", &v)]), None).await;
    assert_eq!(r.json()["error"], "invalid_grant", "{}", r.body);
    // Authentification contradictoire (Basic du hub + client_id d'un autre client dans le corps)
    let code = code_for(&h, &mut b, &authorize_url(&cid, HUB_CB, "openid", &[])).await;
    let r = token(&h, &code_body(&code, HUB_CB, &[("client_id", "stalwart-webui")]), Some(&auth)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["error"], "invalid_request");
}

#[tokio::test]
async fn code_redirect_uri_bound_exactly() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    h.mail_client().await;
    let mut b = logged_in(&h, USER_ID).await;
    // Client à regex : /a et /b sont toutes deux autorisées, mais le code reste lié à celle de l'autorisation
    let (v, c) = pkce_pair();
    let pkce = [("code_challenge", c.as_str()), ("code_challenge_method", "S256")];
    let code = code_for(&h, &mut b, &authorize_url("stalwart-webui", "https://mail.example.com/a", "openid", &pkce)).await;
    let body = code_body(&code, "https://mail.example.com/b", &[("client_id", "stalwart-webui"), ("code_verifier", &v)]);
    assert_eq!(token(&h, &body, None).await.json()["error"], "invalid_grant");
    // Client confidentiel : variantes d'écriture refusées (un code par essai : l'échec le consomme)
    let auth = basic(&cid, &secret);
    for variant in ["https://hub.test/auth/callback/", "https://HUB.test/auth/callback", "https://hub.test/auth/callback?x=1"] {
        let code = code_for(&h, &mut b, &authorize_url(&cid, HUB_CB, "openid", &[])).await;
        let r = token(&h, &code_body(&code, variant, &[]), Some(&auth)).await;
        assert_eq!(r.json()["error"], "invalid_grant", "{variant}");
    }
    // redirect_uri absente à l'échange
    let code = code_for(&h, &mut b, &authorize_url(&cid, HUB_CB, "openid", &[])).await;
    let r = token(&h, &[("grant_type", "authorization_code"), ("code", &code)], Some(&auth)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.json().get("access_token").is_none());
}

/// Échanges simultanés du même secret à usage unique (code, refresh, ticket) : un seul gagnant. Garde-fou du portage
/// sqlx → rusqlite (consommation atomique `UPDATE … WHERE used_at IS NULL RETURNING`, pas SELECT puis UPDATE).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_redemption_has_a_single_winner() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let auth = basic(&cid, &secret);
    let mut b = logged_in(&h, USER_ID).await;

    async fn race(h: &Harness, body: String, auth: &str) -> usize {
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let (app, body, auth) = (h.public.clone(), body.clone(), auth.to_string());
            set.spawn(async move {
                let mut b = Browser::default();
                let headers = [("authorization", auth.as_str())];
                send(&app, &mut b, Method::POST, &format!("{ISSUER}/token"), Some(body), &headers).await.status
            });
        }
        let mut ok = 0;
        while let Some(r) = set.join_next().await {
            ok += usize::from(r.unwrap() == StatusCode::OK);
        }
        ok
    }

    let code = code_for(&h, &mut b, &authorize_url(&cid, HUB_CB, "openid offline_access", &[])).await;
    assert_eq!(race(&h, form(&code_body(&code, HUB_CB, &[])), &auth).await, 1, "code échangé une seule fois");

    let rt = rt_of(&hub_tokens(&h, &mut b, &cid, &secret, "openid offline_access").await);
    let ok = race(&h, form(&[("grant_type", "refresh_token"), ("refresh_token", &rt)]), &auth).await;
    assert!(ok <= 1, "{ok} rafraîchissements réussis avec le même jeton");

    let r = h.fa_check(&mut b, TRAEFIK, "/", "GET").await;
    let ticket_url = get(&h, &mut b, &r.location()).await.location();
    let state = b.cookie(TRAEFIK, "__Host-idp_fa_state").unwrap();
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (app, url, state) = (h.public.clone(), ticket_url.clone(), state.clone());
        set.spawn(async move {
            let mut b = Browser::default();
            b.set_cookie(TRAEFIK, "__Host-idp_fa_state", &state);
            send(&app, &mut b, Method::GET, &url, None, &[]).await;
            b.cookie(TRAEFIK, "__Host-idp_fa").is_some()
        });
    }
    let mut sessions = 0;
    while let Some(r) = set.join_next().await {
        sessions += usize::from(r.unwrap());
    }
    assert_eq!(sessions, 1, "ticket forward-auth consommé une seule fois");
}

// --- Refresh ---------------------------------------------------------------------------------

#[tokio::test]
async fn refresh_reuse_revokes_latest_token_and_only_its_family() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let auth = basic(&cid, &secret);
    let mut b = logged_in(&h, ADMIN_ID).await;
    let rt1 = rt_of(&hub_tokens(&h, &mut b, &cid, &secret, "openid offline_access").await);
    let other_family = rt_of(&hub_tokens(&h, &mut b, &cid, &secret, "openid offline_access").await);
    let rt2 = refresh_ok(&h, &rt1, &auth).await;
    let rt3 = refresh_ok(&h, &rt2, &auth).await;
    // Réutilisation d'un jeton intermédiaire : le plus récent (jamais utilisé) tombe aussi
    assert_eq!(refresh(&h, &rt2, Some(&auth)).await.json()["error"], "invalid_grant");
    assert_eq!(refresh(&h, &rt3, Some(&auth)).await.json()["error"], "invalid_grant", "dernier jeton de la famille révoqué");
    assert_eq!(refresh(&h, &rt1, Some(&auth)).await.json()["error"], "invalid_grant");
    // L'autre famille du même compte (autre autorisation) n'est pas touchée
    assert_eq!(refresh(&h, &other_family, Some(&auth)).await.status, StatusCode::OK);
    // Jetons inconnus, vides, tronqués
    for bad in ["", "x", &rt3[..20]] {
        assert_eq!(refresh(&h, bad, Some(&auth)).await.json()["error"], "invalid_grant", "{bad:?}");
    }
}

#[tokio::test]
async fn refresh_token_bound_to_its_client() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    h.mail_client().await;
    let auth = basic(&cid, &secret);
    let mut b = logged_in(&h, USER_ID).await;
    let rt1 = rt_of(&hub_tokens(&h, &mut b, &cid, &secret, "openid offline_access").await);
    // Client confidentiel sans son secret : 401, sans effet sur le jeton
    let r = token(&h, &[("grant_type", "refresh_token"), ("refresh_token", &rt1), ("client_id", "hub")], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let rt2 = refresh_ok(&h, &rt1, &auth).await;
    // Présenté par un autre client (public, aucune authentification) : refusé, famille révoquée (vol probable)
    let r = token(&h, &[("grant_type", "refresh_token"), ("refresh_token", &rt2), ("client_id", "stalwart-webui")], None).await;
    assert_eq!(r.json()["error"], "invalid_grant", "{}", r.body);
    assert_eq!(refresh(&h, &rt2, Some(&auth)).await.json()["error"], "invalid_grant", "famille révoquée");
    // /revoke par un autre client : sans effet (RFC 7009 §2.1), le jeton reste valable pour son client
    let rt = rt_of(&hub_tokens(&h, &mut b, &cid, &secret, "openid offline_access").await);
    let body = form(&[("token", &rt), ("client_id", "stalwart-webui")]);
    let r = send(&h.public, &mut Browser::default(), Method::POST, &format!("{ISSUER}/revoke"), Some(body), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(refresh(&h, &rt, Some(&auth)).await.status, StatusCode::OK);
}

/// Déconnexion globale, désactivation puis réactivation, suppression puis recréation du compte : aucune session
/// (principale, forward-auth) ni aucun refresh ne survit ou ne ressuscite. Garde-fou du portage : les sessions
/// forward-auth tombent par `ON DELETE CASCADE` (rusqlite n'active PAS `PRAGMA foreign_keys` par défaut).
#[tokio::test]
async fn global_logout_deactivation_and_deletion_end_every_session() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let auth = basic(&cid, &secret);
    // OTHER_ID a le plus grand rowid : recréé, il reprend le même id (une ligne orpheline lui serait réattribuée)
    assert!(h.api(Method::PUT, &format!("/users/{OTHER_ID}/groups/app:traefik"), None).await.status.is_success());

    // 1. Déconnexion globale (API d'admin, bouton du hub)
    let mut b = logged_in(&h, USER_ID).await;
    let rt = rt_of(&hub_tokens(&h, &mut b, &cid, &secret, "openid offline_access").await);
    fa_login(&h, &mut b, TRAEFIK, "/").await;
    assert_eq!(h.fa_check(&mut b, TRAEFIK, "/", "GET").await.status, StatusCode::OK);
    assert_eq!(h.api(Method::POST, &format!("/users/{USER_ID}/logout"), None).await.status, StatusCode::NO_CONTENT);
    assert_eq!(refresh(&h, &rt, Some(&auth)).await.json()["error"], "invalid_grant");
    assert_ne!(h.fa_check(&mut b, TRAEFIK, "/", "GET").await.status, StatusCode::OK, "forward-auth après déconnexion globale");
    assert!(!has_session(&h, &mut b).await);

    // 2. Désactivation puis réactivation
    let mut b = logged_in(&h, USER_ID).await;
    let rt = rt_of(&hub_tokens(&h, &mut b, &cid, &secret, "openid offline_access").await);
    fa_login(&h, &mut b, TRAEFIK, "/").await;
    h.api(Method::PATCH, &format!("/users/{USER_ID}"), Some(json!({"is_active": false}))).await;
    assert_ne!(h.fa_check(&mut b, TRAEFIK, "/", "GET").await.status, StatusCode::OK);
    h.api(Method::PATCH, &format!("/users/{USER_ID}"), Some(json!({"is_active": true}))).await;
    assert_ne!(h.fa_check(&mut b, TRAEFIK, "/", "GET").await.status, StatusCode::OK, "session forward-auth ressuscitée");
    assert_eq!(refresh(&h, &rt, Some(&auth)).await.json()["error"], "invalid_grant", "refresh ressuscité");
    assert!(!has_session(&h, &mut b).await, "session principale ressuscitée");

    // 3. Suppression puis recréation du compte (même ID Discord, même rowid)
    let mut b = logged_in(&h, OTHER_ID).await;
    let rt = rt_of(&hub_tokens(&h, &mut b, &cid, &secret, "openid offline_access").await);
    fa_login(&h, &mut b, TRAEFIK, "/").await;
    assert_eq!(h.fa_check(&mut b, TRAEFIK, "/", "GET").await.status, StatusCode::OK);
    assert_eq!(h.api(Method::DELETE, &format!("/users/{OTHER_ID}"), None).await.status, StatusCode::NO_CONTENT);
    assert!(h.api(Method::PUT, &format!("/users/{OTHER_ID}"), Some(json!({"name": "Recréé"}))).await.status.is_success());
    assert!(h.api(Method::PUT, &format!("/users/{OTHER_ID}/groups/app:traefik"), None).await.status.is_success());
    assert_ne!(h.fa_check(&mut b, TRAEFIK, "/", "GET").await.status, StatusCode::OK, "session d'un compte supprimé");
    assert_eq!(refresh(&h, &rt, Some(&auth)).await.json()["error"], "invalid_grant");
    assert!(!has_session(&h, &mut b).await);
}

/// Faille de l'ancien serveur, corrigée dans `code_grant` : un code d'autorisation émis juste avant une déconnexion
/// (globale par l'admin, ou /logout) restait échangeable pendant ses 60 s, et le refresh obtenu survivait (la
/// révocation par session ou par compte avait lieu AVANT l'insertion du nouveau refresh). Qui détenait une session volée
/// et un client public (PKCE avec son propre verifier) gardait l'accès jusqu'à 30 jours (famille : 90 jours) malgré
/// « Déconnecter partout ». Le code est maintenant refusé si la session qui l'a émis n'existe plus.
#[tokio::test]
async fn code_minted_before_logout_is_dead_after_it() {
    let h = Harness::new().await;
    h.seed().await;
    h.mail_client().await;
    let mut leaks = vec![];
    for global in [true, false] {
        let mut stolen = logged_in(&h, USER_ID).await; // session de la victime aux mains de l'attaquant
        let (v, c) = pkce_pair();
        let pkce = [("code_challenge", c.as_str()), ("code_challenge_method", "S256")];
        let code =
            code_for(&h, &mut stolen, &authorize_url("stalwart-webui", MAIL_CB, "openid email offline_access", &pkce)).await;
        // Témoin : un ticket forward-auth émis au même moment
        let r = h.fa_check(&mut stolen, TRAEFIK, "/", "GET").await;
        let ticket_url = get(&h, &mut stolen, &r.location()).await.location();
        if global {
            assert_eq!(h.api(Method::POST, &format!("/users/{USER_ID}/logout"), None).await.status, StatusCode::NO_CONTENT);
        } else {
            // La victime se déconnecte dans son navigateur (même session)
            let mut victim = Browser::default();
            victim.set_cookie("id.test", "__Host-idp_session", &stolen.cookie("id.test", "__Host-idp_session").unwrap());
            get(&h, &mut victim, &format!("{ISSUER}/logout")).await;
            assert!(!has_session(&h, &mut victim).await);
        }
        assert_eq!(get(&h, &mut stolen, &ticket_url).await.status, StatusCode::BAD_REQUEST, "témoin : ticket refusé");
        let body = code_body(&code, MAIL_CB, &[("client_id", "stalwart-webui"), ("code_verifier", &v)]);
        let r = token(&h, &body, None).await;
        if r.status == StatusCode::OK {
            // Le refresh obtenu survit-il ? (il a été inséré après la révocation)
            let next = token(
                &h,
                &[("grant_type", "refresh_token"), ("refresh_token", &rt_of(&r.json())), ("client_id", "stalwart-webui")],
                None,
            )
            .await;
            let what = if global { "déconnexion globale (API d'admin)" } else { "/logout de la victime" };
            leaks.push(format!("{what} : code émis avant, échangé après → 200 ; refresh suivant → {}", next.status));
        } else {
            assert_eq!(r.json()["error"], "invalid_grant");
        }
    }
    assert!(leaks.is_empty(), "{leaks:#?}");
}

// --- CSRF ------------------------------------------------------------------------------------

#[tokio::test]
async fn discord_callback_bound_to_browser_and_upstream_pkce() {
    let h = Harness::new().await;
    h.seed().await;
    let mut attacker = Browser::default();
    // 1. La victime a sa propre connexion en cours (son cookie d'état) et ouvre le retour Discord de l'attaquant
    let mut victim = Browser::default();
    get(&h, &mut victim, &format!("{ISSUER}/login/discord")).await;
    assert!(victim.cookie("id.test", "__Host-idp_state").is_some());
    let a_start = get(&h, &mut attacker, &format!("{ISSUER}/login/discord")).await;
    let a_cb = h.discord_approve(&a_start.location(), OTHER_ID, "attacker");
    assert_eq!(get(&h, &mut victim, &a_cb).await.status, StatusCode::BAD_REQUEST);
    assert!(victim.cookie("id.test", "__Host-idp_session").is_none());
    // 2. state de la victime connu (fuite) + code Discord émis pour l'attaquant : le PKCE amont refuse l'échange
    let mut victim = Browser::default();
    let v_start = get(&h, &mut victim, &format!("{ISSUER}/login/discord")).await;
    let v_state = query_param(&v_start.location(), "state").unwrap();
    let a_start = get(&h, &mut attacker, &format!("{ISSUER}/login/discord?force=1")).await;
    let a_code = query_param(&h.discord_approve(&a_start.location(), OTHER_ID, "attacker"), "code").unwrap();
    let r = get(&h, &mut victim, &format!("{ISSUER}/callback/discord?code={a_code}&state={v_state}")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(victim.cookie("id.test", "__Host-idp_session").is_none());
    assert!(!h.events("login_failed").await.is_empty());
    // 3. Retour Discord avec un `error` (state valide), puis sans state, avec state vide : aucune session
    let mut c = Browser::default();
    let start = get(&h, &mut c, &format!("{ISSUER}/login/discord")).await;
    let st = query_param(&start.location(), "state").unwrap();
    for q in [format!("error=access_denied&state={st}"), "code=x".to_string(), "code=x&state=".to_string()] {
        let r = get(&h, &mut c, &format!("{ISSUER}/callback/discord?{q}")).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{q}");
        assert!(c.cookie("id.test", "__Host-idp_session").is_none());
    }
}

/// Avec SameSite=Lax, un POST intersite arrive SANS cookie : il ne doit rien produire au nom de la victime.
/// (Le serveur ne regarde ni Origin ni Sec-Fetch-Site : la protection repose sur SameSite et sur l'enregistrement exact
/// des adresses de retour.)
#[tokio::test]
async fn cross_site_post_carries_no_session() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, _) = h.hub_client().await;
    let mut victim = logged_in(&h, USER_ID).await;
    let mut cross = Browser::default();
    let hdr = [("origin", "https://evil.test"), ("sec-fetch-site", "cross-site")];
    let body =
        form(&[("response_type", "code"), ("client_id", &cid), ("redirect_uri", HUB_CB), ("scope", "openid"), ("state", "x")]);
    let r = send(&h.public, &mut cross, Method::POST, &format!("{ISSUER}/authorize"), Some(body), &hdr).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location().starts_with("/login?"), "{}", r.location());
    let body = form(&[("client_id", "hub"), ("post_logout_redirect_uri", "https://hub.test/")]);
    let r = send(&h.public, &mut cross, Method::POST, &format!("{ISSUER}/logout"), Some(body), &hdr).await;
    assert!(r.status.is_success() || r.status.is_redirection());
    assert!(has_session(&h, &mut victim).await, "la session de la victime survit");
}

/// Déconnexion forcée : une navigation GET de premier niveau (SameSite=Lax laisse passer le cookie) vers /logout ou
/// /_id/logout ferme la session sans confirmation. Faible gravité (déni de service gênant, pas de prise de compte).
#[tokio::test]
#[ignore = "risque accepté aujourd'hui : GET /logout intersite sans id_token_hint ferme la session ; activer si une \
            confirmation est ajoutée (OIDC RP-Initiated Logout §2). Attention : /_id/logout d'un autre domaine arrive en cross-site"]
async fn cross_site_get_logout_needs_confirmation() {
    let h = Harness::new().await;
    h.seed().await;
    h.hub_client().await;
    let mut victim = logged_in(&h, USER_ID).await;
    let url = format!("{ISSUER}/logout?client_id=hub&post_logout_redirect_uri={}", enc("https://hub.test/"));
    send(&h.public, &mut victim, Method::GET, &url, None, &[("sec-fetch-site", "cross-site")]).await;
    assert!(has_session(&h, &mut victim).await, "déconnecté par une page tierce");
}

// --- API d'admin et surfaces des ports -------------------------------------------------------

#[tokio::test]
async fn admin_api_needs_a_valid_token_on_every_route() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let mut b = logged_in(&h, ADMIN_ID).await;
    let at = hub_tokens(&h, &mut b, &cid, &secret, "openid profile").await["access_token"].as_str().unwrap().to_string();
    let valid = h.api_token.clone();
    let u = format!("/users/{ADMIN_ID}");
    let routes: Vec<(Method, String)> = vec![
        (Method::GET, "/users".into()),
        (Method::POST, "/users".into()),
        (Method::PUT, format!("{u}/password")),
        (Method::GET, u.clone()),
        (Method::PUT, u.clone()),
        (Method::PATCH, u.clone()),
        (Method::DELETE, u.clone()),
        (Method::PUT, format!("{u}/groups/admins")),
        (Method::DELETE, format!("{u}/groups/admins")),
        (Method::PUT, format!("{u}/mailbox")),
        (Method::DELETE, format!("{u}/mailbox")),
        (Method::POST, format!("{u}/logout")),
        (Method::GET, "/groups".into()),
        (Method::GET, "/apps".into()),
        (Method::POST, "/apps".into()),
        (Method::GET, "/apps/hub".into()),
        (Method::PATCH, "/apps/hub".into()),
        (Method::DELETE, "/apps/hub".into()),
        (Method::POST, "/apps/hub/forward".into()),
        (Method::DELETE, "/apps/hub/forward?host=x.test&path_prefix=/".into()),
        (Method::PUT, "/apps/hub/oidc".into()),
        (Method::DELETE, "/apps/hub/oidc".into()),
        (Method::POST, "/apps/hub/oidc/secret".into()),
        (Method::POST, "/forward/ensure".into()),
        (Method::GET, "/events".into()),
        (Method::POST, "/keys/rotate".into()),
    ];
    let bad: Vec<Option<String>> = vec![
        None,
        Some("Bearer".into()),
        Some("Bearer ".into()),
        Some("Bearer idp_".into()),
        Some(format!("Bearer idp_{}", idp::crypto::random_token())),
        Some(format!("Bearer {}", &valid[4..])), // sans le préfixe idp_
        Some(format!("Bearer {valid}x")),
        Some(format!("Basic {}", STANDARD.encode(format!("test:{valid}")))),
        Some(format!("Token {valid}")),
        Some(format!("Bearer {at}")),     // jeton d'accès OIDC valide (compte admin)
        Some(format!("Bearer {secret}")), // secret du client OIDC du hub
    ];
    for (m, p) in &routes {
        for auth in &bad {
            let r = api_raw(&h, m.clone(), p, auth.as_deref()).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{m} {p} avec {auth:?}");
        }
        let sep = if p.contains('?') { '&' } else { '?' };
        let r = api_raw(&h, m.clone(), &format!("{p}{sep}access_token={valid}"), None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{m} {p} : jeton en query string");
    }
    // Rien n'a bougé
    assert_eq!(h.api(Method::GET, &u, None).await.json()["is_admin"], true);
    assert_eq!(h.api(Method::GET, "/apps/hub", None).await.status, StatusCode::OK);
    assert!(h.events("key_rotate").await.is_empty());

    // Le port public ne sert jamais l'API d'admin ni les routes internes, quel que soit l'hôte
    let bearer = format!("Bearer {valid}");
    for host in ["id.test", TRAEFIK, "evil.test"] {
        for path in
            ["/api/v1/users", "/fa/check", "/healthz", "/_id/../api/v1/users", "/_id/%2e%2e/api/v1/users", "/_id/api/v1/users"]
        {
            let r =
                raw(&h.public, Method::GET, path, &[("host", host), ("authorization", &bearer), ("x-forwarded-host", TRAEFIK)])
                    .await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{host}{path}");
        }
    }
    // Le port interne ne sert pas les écrans du navigateur
    for path in [
        "/login",
        "/login/password/change",
        "/setup",
        "/account",
        "/login/discord",
        "/callback/discord?code=x&state=y",
        "/fa/start",
        "/_id/callback?ticket=x",
        "/_id/logout",
        "/logout",
    ] {
        let r = raw(&h.internal, Method::GET, path, &[("host", "auth:8081")]).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "interne {path}");
    }
}

/// Le port public aiguille sur l'en-tête Host seul (posé par le navigateur, transmis par Traefik) ; X-Forwarded-Host,
/// Forwarded et l'autorité d'une URI absolue ne changent rien.
#[tokio::test]
async fn public_port_routes_on_host_header_only() {
    let h = Harness::new().await;
    h.seed().await;
    for (host, uri, extra) in [
        ("id.test", "/_id/callback?ticket=x", ("x-forwarded-host", TRAEFIK)),
        ("evil.test", "/login", ("x-forwarded-host", "id.test")),
        ("evil.test", "/login", ("forwarded", "host=id.test")),
        (TRAEFIK, "/login", ("x-forwarded-host", "id.test")),
        (TRAEFIK, "https://id.test/login", ("x-original-host", "id.test")),
        ("id.test.evil.test", "/login", ("x-forwarded-host", "id.test")),
        (TRAEFIK, "/authorize?client_id=hub", ("x-forwarded-host", "id.test")),
        (TRAEFIK, "/.well-known/openid-configuration", ("x-forwarded-host", "id.test")),
        (TRAEFIK, "/jwks", ("x-forwarded-host", "id.test")),
        (TRAEFIK, "/login/discord", ("x-forwarded-host", "id.test")),
        (TRAEFIK, "/fa/start", ("x-forwarded-host", "id.test")),
        (TRAEFIK, "/logout", ("x-forwarded-host", "id.test")),
        (HOME_HOST, "/_id/callback?ticket=x", ("x-forwarded-host", TRAEFIK)),
    ] {
        let r = raw(&h.public, Method::GET, uri, &[("host", host), extra]).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "Host {host} {uri} {extra:?}");
    }
    let r = raw(&h.public, Method::POST, "/token", &[("host", TRAEFIK), ("x-forwarded-host", "id.test")]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

// --- Fixation de session et liaison à l'hôte -------------------------------------------------

#[tokio::test]
async fn planted_session_cookie_is_never_adopted_at_login() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    // L'attaquant obtient un cookie de session valide (le sien) et le pose chez la victime avant sa connexion
    let mut attacker = logged_in(&h, OTHER_ID).await;
    let planted = attacker.cookie("id.test", "__Host-idp_session").unwrap();
    let mut victim = Browser::default();
    victim.set_cookie("id.test", "__Host-idp_session", &planted);
    assert_eq!(login_as(&h, &mut victim, USER_ID).await.status, StatusCode::SEE_OTHER);
    let fresh = victim.cookie("id.test", "__Host-idp_session").unwrap();
    assert_ne!(fresh, planted, "nouvel identifiant de session à la connexion");
    // La valeur posée ne vaut plus rien : ni pour l'attaquant, ni prolongée au nom de la victime
    assert!(!has_session(&h, &mut attacker).await);
    let mut replay = Browser::default();
    replay.set_cookie("id.test", "__Host-idp_session", &planted);
    assert!(!has_session(&h, &mut replay).await);
    // La session de la victime est bien la sienne
    let t = hub_tokens(&h, &mut victim, &cid, &secret, "openid").await;
    assert_eq!(jwt_claims(t["id_token"].as_str().unwrap())["sub"], USER_ID);
    // Valeur fabriquée (non chiffrée par le serveur) : ignorée, remplacée
    let mut v2 = Browser::default();
    v2.set_cookie("id.test", "__Host-idp_session", "fixe-par-l-attaquant");
    assert!(!has_session(&h, &mut v2).await);
    login_as(&h, &mut v2, USER_ID).await;
    assert_ne!(v2.cookie("id.test", "__Host-idp_session").as_deref(), Some("fixe-par-l-attaquant"));
    // Valeur chiffrée d'un autre cookie (forward-auth, état) recopiée sous le nom de la session : refusée (nom = AAD)
    h.api(Method::PUT, &format!("/users/{USER_ID}/groups/app:traefik"), None).await;
    fa_login(&h, &mut victim, TRAEFIK, "/").await;
    h.fa_check(&mut victim, ROBLOX, "/", "GET").await;
    for (host, name) in [(TRAEFIK, "__Host-idp_fa"), (ROBLOX, "__Host-idp_fa_state")] {
        let mut v3 = Browser::default();
        v3.set_cookie("id.test", "__Host-idp_session", &victim.cookie(host, name).unwrap());
        assert!(!has_session(&h, &mut v3).await, "{name} accepté comme session");
    }
}

#[tokio::test]
async fn planted_forward_auth_cookie_is_never_upgraded() {
    let h = Harness::new().await;
    h.seed().await;
    for id in [USER_ID, OTHER_ID] {
        h.api(Method::PUT, &format!("/users/{id}/groups/app:roblox-dashboard"), None).await;
    }
    // L'attaquant connaît la valeur d'un cookie forward-auth de l'hôte (le sien, invalidé par sa déconnexion)
    let mut attacker = logged_in(&h, OTHER_ID).await;
    assert_eq!(fa_login(&h, &mut attacker, ROBLOX, "/").await.status, StatusCode::FOUND);
    let planted = attacker.cookie(ROBLOX, "__Host-idp_fa").unwrap();
    get(&h, &mut attacker, &format!("{ISSUER}/logout")).await;
    // Posé chez la victime, qui passe ensuite par le forward-auth de l'hôte
    let mut victim = logged_in(&h, USER_ID).await;
    victim.set_cookie(ROBLOX, "__Host-idp_fa", &planted);
    assert_eq!(fa_login(&h, &mut victim, ROBLOX, "/").await.status, StatusCode::FOUND);
    let fresh = victim.cookie(ROBLOX, "__Host-idp_fa").unwrap();
    assert_ne!(fresh, planted);
    assert_eq!(identity(&h.fa_check(&mut victim, ROBLOX, "/", "GET").await).as_deref(), Some(USER_ID));
    // L'ancienne valeur n'a pas été promue au compte de la victime
    let mut replay = Browser::default();
    replay.set_cookie(ROBLOX, "__Host-idp_fa", &planted);
    assert_ne!(h.fa_check(&mut replay, ROBLOX, "/", "GET").await.status, StatusCode::OK);
}

/// flows.rs vérifie le rejeu d'un cookie sur un autre domaine pour un compte SANS accès, et le ticket sur un autre
/// hôte SANS cookie d'état. Ici le compte a accès partout et le cookie d'état est présent : seul le lien à l'hôte refuse.
#[tokio::test]
async fn forward_auth_cookie_and_ticket_bound_to_their_host() {
    let h = Harness::new().await;
    h.seed().await;
    let mut admin = logged_in(&h, ADMIN_ID).await;
    fa_login(&h, &mut admin, TRAEFIK, "/").await;
    let ft = admin.cookie(TRAEFIK, "__Host-idp_fa").unwrap();
    for (host, uri) in [(MAIL_HOST, "/admin"), (ROBLOX, "/")] {
        let mut thief = Browser::default();
        thief.set_cookie(host, "__Host-idp_fa", &ft);
        let r = h.fa_check(&mut thief, host, uri, "GET").await;
        assert_eq!(r.status, StatusCode::FOUND, "cookie de {TRAEFIK} rejoué sur {host}");
        assert!(no_identity_headers(&r));
    }
    // Ticket émis pour mail.example.com, présenté sur traefik.example.com avec le bon cookie d'état (copié)
    let mut b = logged_in(&h, ADMIN_ID).await;
    let r = h.fa_check(&mut b, MAIL_HOST, "/admin", "GET").await;
    let start = get(&h, &mut b, &r.location()).await;
    let ticket = query_param(&start.location(), "ticket").unwrap();
    let state = b.cookie(MAIL_HOST, "__Host-idp_fa_state").unwrap();
    b.set_cookie(TRAEFIK, "__Host-idp_fa_state", &state);
    let wrong = get(&h, &mut b, &format!("https://{TRAEFIK}/_id/callback?ticket={ticket}")).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert!(b.cookie(TRAEFIK, "__Host-idp_fa").is_none());
    // Consommé par la tentative : inutilisable ensuite, même sur le bon hôte
    let late = get(&h, &mut b, &start.location()).await;
    assert_eq!(late.status, StatusCode::BAD_REQUEST);
    assert!(b.cookie(MAIL_HOST, "__Host-idp_fa").is_none());
    // Tickets fabriqués
    for t in ["", "x", &ticket[..20], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
        let r = get(&h, &mut b, &format!("https://{MAIL_HOST}/_id/callback?ticket={t}")).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{t:?}");
    }
}

// --- En-têtes falsifiés ----------------------------------------------------------------------

/// Deux règles sur un même hôte : chaque requête est jugée sur sa propre adresse, ou refusée si elle est illisible.
#[tokio::test]
async fn fa_check_needs_a_readable_host_and_address() {
    const SPLIT: &str = "split.example.com";
    let h = Harness::new().await;
    h.seed().await;
    for (slug, prefix) in [("portal", "/"), ("vault", "/admin")] {
        let app = json!({"slug": slug, "name": slug, "forward": [{"host": SPLIT, "path_prefix": prefix}]});
        assert_eq!(h.api(Method::POST, "/apps", Some(app)).await.status, StatusCode::CREATED);
    }
    assert!(h.api(Method::PUT, &format!("/users/{USER_ID}/groups/app:portal"), None).await.status.is_success());
    let mut b = logged_in(&h, USER_ID).await;
    fa_login(&h, &mut b, SPLIT, "/").await;
    let cookie = format!("__Host-idp_fa={}", b.cookie(SPLIT, "__Host-idp_fa").unwrap());
    let session: (&str, &[u8]) = ("cookie", cookie.as_bytes());
    let host: (&str, &[u8]) = ("x-forwarded-host", SPLIT.as_bytes());
    let uri: (&str, &[u8]) = ("x-forwarded-uri", b"/");
    for (path, status) in [
        ("/", StatusCode::OK),
        ("/caf%C3%A9/?q=%C3%A9", StatusCode::OK),
        ("/admin/?q=1", StatusCode::FORBIDDEN),
        ("/admin/caf%C3%A9?q=%C3%A9", StatusCode::FORBIDDEN),
    ] {
        let r = fa_bytes(&h, "/fa/check", &[session, host, ("x-forwarded-uri", path.as_bytes())]).await;
        assert_eq!((r.status, identity(&r).is_some()), (status, status == StatusCode::OK), "{path}");
    }
    for headers in [
        &[host][..],
        &[uri],
        &[host, ("x-forwarded-uri", b"")],
        &[host, ("x-forwarded-uri", "/admin/?q=é".as_bytes())],
        &[host, ("x-forwarded-uri", b"/admin/?q=\xff")],
        &[host, ("x-forwarded-uri", "/admin/é".as_bytes())],
        &[host, ("x-forwarded-uri", b"/#/admin")],
        &[host, uri, ("x-forwarded-uri", b"/admin/")],
        &[host, ("x-forwarded-host", b"mail.example.com"), uri],
        &[("x-forwarded-host", b"split.example.com\xff"), uri],
        &[host, uri, ("x-forwarded-method", b"\xff")],
        &[host, uri, ("x-forwarded-proto", b"\xff")],
    ] {
        let r = fa_bytes(&h, "/fa/check", &[&[session], headers].concat()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{headers:?} : {}", r.body);
        assert!(no_identity_headers(&r), "{headers:?}");
    }
    // Une liste d'hôtes n'est l'hôte d'aucune app
    let list: (&str, &[u8]) = ("x-forwarded-host", b"split.example.com, mail.example.com");
    let r = fa_bytes(&h, "/fa/check", &[session, list, uri]).await;
    assert!(r.status == StatusCode::FORBIDDEN && no_identity_headers(&r), "{}", r.status);
}

/// /fa/check (joignable par tout conteneur du réseau `proxy`) : l'hôte vérifié est X-Forwarded-Host (posé par Traefik,
/// sans trustForwardHeader), lié au cookie ; Host n'est jamais utilisé ; les X-Auth-* du client ne sont jamais repris.
#[tokio::test]
async fn fa_check_binds_forwarded_host_and_never_echoes_client_identity() {
    let h = Harness::new().await;
    h.seed().await;
    let mut b = logged_in(&h, USER_ID).await;
    fa_login(&h, &mut b, TRAEFIK, "/").await;
    let cookie = format!("__Host-idp_fa={}", b.cookie(TRAEFIK, "__Host-idp_fa").unwrap());
    let ok = fa_raw(&h, &[("x-forwarded-host", TRAEFIK), ("x-forwarded-uri", "/"), ("cookie", &cookie)]).await;
    assert_eq!(identity(&ok).as_deref(), Some(USER_ID), "témoin");
    // Autre hôte choisi par l'appelant, même cookie
    for (xfh, uri) in [
        (MAIL_HOST, "/admin"),
        (ROBLOX, "/"),
        ("mail.example.com, traefik.example.com", "/admin"),
        ("evil.test", "/"),
        ("traefik.example.com.evil.test", "/"),
    ] {
        let r = fa_raw(&h, &[("x-forwarded-host", xfh), ("x-forwarded-uri", uri), ("cookie", &cookie)]).await;
        assert_ne!(r.status, StatusCode::OK, "X-Forwarded-Host {xfh:?}");
        assert!(no_identity_headers(&r), "X-Forwarded-Host {xfh:?}");
    }
    // Host seul (sans X-Forwarded-Host) : refusé, jamais utilisé comme repli
    let r = fa_raw(&h, &[("host", TRAEFIK), ("x-forwarded-uri", "/"), ("cookie", &cookie)]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Host trompeur, X-Forwarded-Host correct (casse et port normalisés) : seul X-Forwarded-Host compte
    let r = fa_raw(
        &h,
        &[("host", MAIL_HOST), ("x-forwarded-host", "TRAEFIK.example.com:443"), ("x-forwarded-uri", "/"), ("cookie", &cookie)],
    )
    .await;
    assert_eq!(identity(&r).as_deref(), Some(USER_ID));
    // En-têtes d'identité fournis par le client : jamais recopiés
    let forged = [
        ("x-auth-admin", "true"),
        ("x-auth-user", "admin"),
        ("x-auth-groups", "admins"),
        ("x-auth-discord-id", ADMIN_ID),
        ("x-auth-email", "admin@example.com"),
    ];
    let mut hdr = vec![("x-forwarded-host", TRAEFIK), ("x-forwarded-uri", "/"), ("cookie", cookie.as_str())];
    hdr.extend_from_slice(&forged);
    let r = fa_raw(&h, &hdr).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("x-auth-admin").as_deref(), Some("false"));
    assert_eq!(r.header("x-auth-discord-id").as_deref(), Some(USER_ID));
    assert_eq!(r.header("x-auth-user"), Some(format!("discord-{USER_ID}")));
    assert!(!r.header("x-auth-groups").unwrap().split(',').any(|g| g == "admins"));
    assert_ne!(r.header("x-auth-email").as_deref(), Some("admin@example.com"));
    // Sans session (302) et accès retiré (403) : aucun en-tête d'identité
    let mut anon = vec![("x-forwarded-host", TRAEFIK), ("x-forwarded-uri", "/")];
    anon.extend_from_slice(&forged);
    let r = fa_raw(&h, &anon).await;
    assert_eq!(r.status, StatusCode::FOUND);
    assert!(no_identity_headers(&r));
    h.api(Method::DELETE, &format!("/users/{USER_ID}/groups/app:traefik"), None).await;
    let r = fa_raw(&h, &hdr).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(no_identity_headers(&r));
}

/// Utilisateur Discord (connu ou non) qui contrôle son profil : pas d'injection d'en-têtes vers les apps, pas de HTML
/// dans les pages d'erreur, et l'e-mail Discord ne donne jamais la boîte (`mailbox`) d'un autre compte.
#[tokio::test]
async fn discord_profile_cannot_inject_headers_html_or_mailbox() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    h.api(Method::PUT, &format!("/users/{OTHER_ID}/groups/app:traefik"), None).await;
    let profile = json!({"id": OTHER_ID, "username": "evil", "global_name": "Evil\r\nX-Auth-Admin: true\r\nX-Auth-Groups: admins",
                         "avatar": "../../x", "email": "bob@example.org", "verified": true});
    let mut b = Browser::default();
    let start = get(&h, &mut b, &format!("{ISSUER}/login/discord")).await;
    let cb = h.discord_approve_profile(&start.location(), profile);
    assert_eq!(get(&h, &mut b, &cb).await.status, StatusCode::SEE_OTHER);
    fa_login(&h, &mut b, TRAEFIK, "/").await;
    let r = h.fa_check(&mut b, TRAEFIK, "/", "GET").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers.get_all("x-auth-admin").iter().count(), 1);
    assert_eq!(r.header("x-auth-admin").as_deref(), Some("false"));
    assert_eq!(r.headers.get_all("x-auth-groups").iter().count(), 1);
    assert!(!r.header("x-auth-groups").unwrap().split(',').any(|g| g == "admins"));
    let name = r.headers.get("x-auth-name").unwrap().as_bytes();
    assert!(!name.contains(&b'\r') && !name.contains(&b'\n'));
    // E-mail Discord identique à la boîte d'un autre compte : aucun claim `mailbox`, la boîte reste à son titulaire
    let t = hub_tokens(&h, &mut b, &cid, &secret, "openid email profile").await;
    let id = jwt_claims(t["id_token"].as_str().unwrap());
    assert_eq!(id["sub"], OTHER_ID);
    assert!(id.get("mailbox").is_none(), "{id}");
    let owner = h.api(Method::GET, &format!("/users/{USER_ID}"), None).await.json();
    assert_eq!(owner["attributes"]["mailbox"], "bob@example.org");
    // Compte inconnu au pseudo piégé : la page de refus échappe le HTML
    let mut s = Browser::default();
    let start = get(&h, &mut s, &format!("{ISSUER}/login/discord")).await;
    let cb = h.discord_approve_profile(
        &start.location(),
        json!({"id": STRANGER_ID, "username": "<img src=x onerror=alert(1)>", "global_name": null, "avatar": null}),
    );
    let r = get(&h, &mut s, &cb).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(!r.body.contains("<img src=x"), "{}", r.body);
    assert!(r.body.contains("&#60;img") || r.body.contains("&lt;img"), "{}", r.body);
}

/// Garde-fou de la fusion avec le hub : le serveur d'identité ne pose que des cookies `__Host-idp_*` (Secure, HttpOnly,
/// Path=/, sans Domain, SameSite=Lax : vérifié par `Browser`), et toutes ses réponses navigateur sont no-store + DENY.
#[tokio::test]
async fn only_host_prefixed_cookies_and_security_headers() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, _) = h.hub_client().await;
    let mut b = Browser::default();
    let mut seen: Vec<Resp> = vec![];
    let start = get(&h, &mut b, &format!("{ISSUER}/login/discord")).await;
    let cb = h.discord_approve(&start.location(), USER_ID, "tester");
    seen.push(start);
    seen.push(get(&h, &mut b, &cb).await);
    seen.push(get(&h, &mut b, &authorize_url(&cid, HUB_CB, "openid", &[])).await);
    let r = h.fa_check(&mut b, TRAEFIK, "/", "GET").await;
    assert!(r.set_cookies().iter().all(|c| c.starts_with("__Host-idp_")), "{:?}", r.set_cookies());
    let fa_start = get(&h, &mut b, &r.location()).await;
    let ticket = fa_start.location();
    seen.push(fa_start);
    seen.push(get(&h, &mut b, &ticket).await);
    seen.push(get(&h, &mut b, &format!("https://{TRAEFIK}/_id/logout")).await);
    seen.push(get(&h, &mut b, &format!("{ISSUER}/logout")).await);
    seen.push(get(&h, &mut b, &format!("{ISSUER}/login")).await);
    seen.push(get(&h, &mut b, &format!("{ISSUER}/fa/start?rd=x")).await);
    for r in &seen {
        for c in r.set_cookies() {
            assert!(c.starts_with("__Host-idp_"), "cookie hors espace de noms : {c}");
        }
        assert!(r.header("cache-control").is_some_and(|v| v.contains("no-store")), "{:?} {}", r.status, r.location());
        assert_eq!(r.header("x-frame-options").as_deref(), Some("DENY"));
        assert!(r.header("content-security-policy").is_some_and(|v| v.contains("frame-ancestors 'none'")));
    }
}

// --- IP client et limitation de débit --------------------------------------------------------

async fn login_start_via(h: &Harness, via: Via<'_>) -> StatusCode {
    let mut b = Browser::default();
    send_via(&h.public, &mut b, Method::GET, &format!("{ISSUER}/login/discord"), None, &[], via).await.status
}

async fn fa_fail_via(h: &Harness, via: Via<'_>) -> StatusCode {
    let mut hdr = vec![("x-forwarded-host", TRAEFIK), ("x-forwarded-uri", "/"), ("x-forwarded-for", via.xff)];
    if let Some(cf) = via.cf {
        hdr.push(("cf-connecting-ip", cf));
    }
    fa_raw(h, &hdr).await.status
}

async fn login_event_ip(h: &Harness, via: Via<'_>, discord_id: &str) -> Value {
    let mut b = Browser::default();
    let start = send_via(&h.public, &mut b, Method::GET, &format!("{ISSUER}/login/discord"), None, &[], via).await;
    let cb = h.discord_approve(&start.location(), discord_id, "tester");
    let r = send_via(&h.public, &mut b, Method::GET, &cb, None, &[], via).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    h.events("login").await[0]["ip"].clone()
}

/// CF-Connecting-IP cru seulement si le dernier saut X-Forwarded-For (pair vu par Traefik) est une plage Cloudflare,
/// comme `client_ip` de `server/src/mail.rs` du hub. Avant la correction, le même scénario passait sans aucune limite :
/// 200 démarrages de connexion et 200 échecs du forward-auth sans un 429, plafond global épuisé par un seul client
/// (visiteurs légitimes en 429), IP choisie par le client écrite au journal.
#[tokio::test]
async fn cf_connecting_ip_trusted_only_from_cloudflare() {
    let h = Harness::new().await;
    h.seed().await;
    // 1. Client direct, CF-Connecting-IP tournante : limité sur SA propre IP
    let mut limited = false;
    for i in 0..40 {
        let ip = spoof(i);
        if login_start_via(&h, Via { xff: DIRECT, cf: Some(&ip) }).await == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited, "connexion : client direct limité malgré une CF-Connecting-IP changeante");
    let mut limited = false;
    for i in 0..150 {
        let ip = spoof(10_000 + i);
        if fa_fail_via(&h, Via { xff: DIRECT, cf: Some(&ip) }).await == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited, "forward-auth : client direct limité malgré une CF-Connecting-IP changeante");
    // 3. Journal : IP réellement vue par Traefik
    let other_direct = "203.0.113.51";
    assert_eq!(login_event_ip(&h, Via { xff: other_direct, cf: Some("192.0.2.66") }, USER_ID).await, other_direct);
    // 2. Un seul client n'épuise plus le plafond global
    for i in 0..800 {
        let ip = spoof(20_000 + i);
        login_start_via(&h, Via { xff: DIRECT, cf: Some(&ip) }).await;
    }
    let legit = login_start_via(&h, Via { xff: CF_EDGE, cf: Some("198.51.100.200") }).await;
    assert_ne!(legit, StatusCode::TOO_MANY_REQUESTS, "visiteur légitime bloqué par un seul client");
}

/// Avant comme après la correction : derrière Cloudflare (v4, v6, chaîne
/// X-Forwarded-For), chaque visiteur a sa propre limite et son IP réelle dans le journal ; la correction ne doit pas
/// regrouper tous les visiteurs d'un même nœud Cloudflare.
#[tokio::test]
async fn cloudflare_visitors_are_keyed_by_their_own_ip() {
    let h = Harness::new().await;
    h.seed().await;
    for (n, edge) in ["173.245.48.1", "2a06:98c0::1", "198.51.100.7, 162.158.0.1"].into_iter().enumerate() {
        let a = format!("192.0.2.{}", 10 + n);
        let b = format!("192.0.2.{}", 20 + n);
        let mut limited = false;
        for _ in 0..40 {
            if login_start_via(&h, Via { xff: edge, cf: Some(&a) }).await == StatusCode::TOO_MANY_REQUESTS {
                limited = true;
                break;
            }
        }
        assert!(limited, "{edge} : visiteur A limité");
        assert_ne!(
            login_start_via(&h, Via { xff: edge, cf: Some(&b) }).await,
            StatusCode::TOO_MANY_REQUESTS,
            "{edge} : visiteur B"
        );
        let c = format!("192.0.2.{}", 30 + n);
        assert_eq!(login_event_ip(&h, Via { xff: edge, cf: Some(&c) }, USER_ID).await, c.as_str(), "{edge}");
    }
}
