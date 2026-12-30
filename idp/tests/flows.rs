//! Tests d'intégration des flux complets et des cas d'attaque.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use serde_json::{Value, json};

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn authorize_url(client_id: &str, redirect: &str, scope: &str, extra: &[(&str, &str)]) -> String {
    let mut pairs = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "st-123"),
    ];
    pairs.extend_from_slice(extra);
    format!("{ISSUER}/authorize?{}", form(&pairs))
}

/// /authorize → (connexion Discord si besoin) → redirection vers le client ; renvoie l'URL de retour.
async fn run_authorize(h: &Harness, b: &mut Browser, url: &str, discord_id: &str) -> Resp {
    let r = b.get(&h.public, url).await;
    if r.status != StatusCode::SEE_OTHER || !r.location().starts_with("/login") {
        return r;
    }
    // Écran de connexion → bouton Discord
    let page = b.get(&h.public, &format!("{ISSUER}{}", r.location())).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Continue with Discord"));
    let href = page.body.split("href=\"/login/discord").nth(1).unwrap().split('"').next().unwrap().replace("&amp;", "&");
    let start = b.get(&h.public, &format!("{ISSUER}/login/discord{href}")).await;
    assert_eq!(start.status, StatusCode::SEE_OTHER);
    let cb = h.discord_approve(&start.location(), discord_id, "tester");
    let back = b.get(&h.public, &cb).await;
    assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.body);
    assert!(back.location().starts_with("https://id.test/authorize?"), "{}", back.location());
    b.get(&h.public, &back.location()).await
}

async fn code_for(h: &Harness, b: &mut Browser, url: &str, discord_id: &str) -> String {
    let r = run_authorize(h, b, url, discord_id).await;
    assert_eq!(r.status, StatusCode::FOUND, "{} {}", r.location(), r.body);
    assert_eq!(query_param(&r.location(), "state").as_deref(), Some("st-123"));
    assert_eq!(query_param(&r.location(), "iss").as_deref(), Some(ISSUER));
    query_param(&r.location(), "code").expect("code")
}

async fn token(h: &Harness, b: &mut Browser, body: &[(&str, &str)], auth: Option<&str>) -> Resp {
    let mut headers = vec![];
    if let Some(a) = auth {
        headers.push(("authorization", a));
    }
    b.send(&h.public, Method::POST, &format!("{ISSUER}/token"), Some(form(body)), &headers).await
}

async fn jwks(h: &Harness, b: &mut Browser) -> JwkSet {
    serde_json::from_str(&b.get(&h.public, &format!("{ISSUER}/jwks")).await.body).unwrap()
}

fn verify(set: &JwkSet, token: &str, aud: &str) -> Result<Value, jsonwebtoken::errors::Error> {
    let header = jsonwebtoken::decode_header(token)?;
    let jwk = set.find(header.kid.as_deref().unwrap()).expect("kid publié");
    let mut v = Validation::new(Algorithm::RS256);
    v.set_audience(&[aud]);
    v.set_issuer(&[ISSUER]);
    jsonwebtoken::decode::<Value>(token, &DecodingKey::from_jwk(jwk)?, &v).map(|d| d.claims)
}

async fn userinfo(h: &Harness, b: &mut Browser, token: &str) -> Resp {
    let auth = format!("Bearer {token}");
    b.send(&h.public, Method::GET, &format!("{ISSUER}/userinfo"), None, &[("authorization", &auth)]).await
}

#[tokio::test]
async fn discovery_and_jwks() {
    let h = Harness::new().await;
    let mut b = Browser::default();
    let d = b.get(&h.public, &format!("{ISSUER}/.well-known/openid-configuration")).await.json();
    assert_eq!(d["issuer"], ISSUER);
    assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(d["id_token_signing_alg_values_supported"], json!(["RS256"]));
    let set = jwks(&h, &mut b).await;
    assert_eq!(set.keys.len(), 1);
    assert!(set.keys[0].common.key_id.is_some());
    // Alias (auth.example.com après la bascule) → émetteur
    let r = b.get(&h.public, "https://auth.test/.well-known/openid-configuration").await;
    assert_eq!(r.status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(r.location(), format!("{ISSUER}/.well-known/openid-configuration"));
    // Hôte inconnu : rien n'est servi
    assert_eq!(b.get(&h.public, "https://random.test/login").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn confidential_client_full_flow() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let mut b = Browser::default();
    let url = authorize_url(&cid, "https://hub.test/auth/callback", "openid profile email", &[("nonce", "n-42")]);
    let code = code_for(&h, &mut b, &url, OTHER_ID).await;
    // Compte sans aucun groupe : le hub est ouvert à tout compte existant
    assert!(b.cookie("id.test", "__Host-idp_session").is_some());

    let r = token(
        &h,
        &mut b,
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://hub.test/auth/callback")],
        Some(&basic(&cid, &secret)),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
    let t = r.json();
    assert_eq!(t["token_type"], "Bearer");
    assert_eq!(t["expires_in"], 3600);
    assert!(t.get("refresh_token").is_none(), "pas d'offline_access → pas de refresh token");

    let set = jwks(&h, &mut b).await;
    let id = verify(&set, t["id_token"].as_str().unwrap(), "hub").unwrap();
    assert_eq!(id["sub"], OTHER_ID);
    assert_eq!(id["nonce"], "n-42");
    assert_eq!(id["name"], "tester G", "nom Discord mis à jour à la connexion");
    let at = t["access_token"].as_str().unwrap();
    let expected_at_hash = idp::crypto::b64url(&idp::crypto::sha256(at.as_bytes())[..16]);
    assert_eq!(id["at_hash"], expected_at_hash);
    let access = verify(&set, at, "hub").unwrap();
    assert_eq!(access["client_id"], "hub");
    assert!(access["exp"].as_i64().unwrap() - access["iat"].as_i64().unwrap() == 3600);

    let ui = userinfo(&h, &mut b, at).await;
    assert_eq!(ui.status, StatusCode::OK, "{}", ui.body);
    assert_eq!(ui.json()["sub"], OTHER_ID);
    assert_eq!(ui.json()["email"], "tester@example.com");

    // client_secret_post marche aussi ; mauvais secret refusé
    let code2 = code_for(&h, &mut b, &url, OTHER_ID).await;
    let bad = token(
        &h,
        &mut b,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code2),
            ("redirect_uri", "https://hub.test/auth/callback"),
            ("client_id", "hub"),
            ("client_secret", "faux"),
        ],
        None,
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad.json()["error"], "invalid_client");
    let nosecret = token(
        &h,
        &mut b,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code2),
            ("redirect_uri", "https://hub.test/auth/callback"),
            ("client_id", "hub"),
        ],
        None,
    )
    .await;
    assert_eq!(nosecret.status, StatusCode::UNAUTHORIZED, "client confidentiel sans secret refusé");
}

#[tokio::test]
async fn replayed_code_is_rejected_and_revokes_tokens() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let mut b = Browser::default();
    let url = authorize_url(&cid, "https://hub.test/auth/callback", "openid offline_access", &[]);
    let code = code_for(&h, &mut b, &url, ADMIN_ID).await;
    let body =
        [("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", "https://hub.test/auth/callback")];
    let first = token(&h, &mut b, &body, Some(&basic(&cid, &secret))).await;
    assert_eq!(first.status, StatusCode::OK);
    let rt = first.json()["refresh_token"].as_str().unwrap().to_string();
    let again = token(&h, &mut b, &body, Some(&basic(&cid, &secret))).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(again.json()["error"], "invalid_grant");
    // Le refresh token obtenu avec ce code est révoqué
    let r = token(&h, &mut b, &[("grant_type", "refresh_token"), ("refresh_token", &rt)], Some(&basic(&cid, &secret))).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    assert!(!h.events("code_replay").await.is_empty());
}

#[tokio::test]
async fn expired_code_is_rejected() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let mut b = Browser::default();
    let code = code_for(&h, &mut b, &authorize_url(&cid, "https://hub.test/auth/callback", "openid", &[]), ADMIN_ID).await;
    h.state.db.conn().execute("UPDATE auth_codes SET expires_at = expires_at - 61", []).unwrap();
    let r = token(
        &h,
        &mut b,
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://hub.test/auth/callback")],
        Some(&basic(&cid, &secret)),
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn public_client_requires_pkce_s256() {
    let h = Harness::new().await;
    h.seed().await;
    h.mail_client().await;
    let mut b = Browser::default();
    let redirect = "https://webmail.example.com/api/auth/callback";
    // Connexion préalable (session sur l'émetteur)
    assert_eq!(h.login(&mut b, USER_ID).await.status, StatusCode::SEE_OTHER);

    // Sans PKCE
    let r = b.get(&h.public, &authorize_url("stalwart-webui", redirect, "openid email", &[])).await;
    assert_eq!(r.status, StatusCode::FOUND);
    assert_eq!(query_param(&r.location(), "error").as_deref(), Some("invalid_request"));
    assert!(r.location().starts_with(redirect));
    // Méthode plain refusée
    let (verifier, challenge) = pkce_pair();
    let r = b
        .get(
            &h.public,
            &authorize_url(
                "stalwart-webui",
                redirect,
                "openid email",
                &[("code_challenge", &verifier), ("code_challenge_method", "plain")],
            ),
        )
        .await;
    assert_eq!(query_param(&r.location(), "error").as_deref(), Some("invalid_request"));

    // S256 : verifier faux, puis absent, puis bon (le code est à usage unique : un code par essai)
    let url = authorize_url(
        "stalwart-webui",
        redirect,
        "openid email profile offline_access",
        &[("code_challenge", &challenge), ("code_challenge_method", "S256")],
    );
    let code = code_for(&h, &mut b, &url, USER_ID).await;
    let (wrong, _) = pkce_pair();
    let r = token(
        &h,
        &mut b,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", redirect),
            ("client_id", "stalwart-webui"),
            ("code_verifier", &wrong),
        ],
        None,
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
    let code = code_for(&h, &mut b, &url, USER_ID).await;
    let r = token(
        &h,
        &mut b,
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", redirect), ("client_id", "stalwart-webui")],
        None,
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
    let code = code_for(&h, &mut b, &url, USER_ID).await;
    let r = token(
        &h,
        &mut b,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", redirect),
            ("client_id", "stalwart-webui"),
            ("code_verifier", &verifier),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let t = r.json();
    assert!(t["refresh_token"].is_string());
    // Claims attendus par Stalwart : aud=stalwart-webui, mailbox dans le scope email
    let set = jwks(&h, &mut b).await;
    let access = verify(&set, t["access_token"].as_str().unwrap(), "stalwart-webui").unwrap();
    assert_eq!(access["mailbox"], "bob@example.org");
    assert_eq!(access["aud"], "stalwart-webui");
    assert!(access["preferred_username"].is_string() && access["name"].is_string() && access["email"].is_string());
    let ui = userinfo(&h, &mut b, t["access_token"].as_str().unwrap()).await.json();
    assert_eq!(ui["mailbox"], "bob@example.org");
}

#[tokio::test]
async fn redirect_uri_tampering() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    h.mail_client().await;
    let mut b = Browser::default();
    assert_eq!(h.login(&mut b, ADMIN_ID).await.status, StatusCode::SEE_OTHER);
    // URI non enregistrée : page d'erreur, AUCUNE redirection
    for bad in [
        "https://hub.test/auth/callback/../evil",
        "https://hub.test/auth/callback2",
        "https://evil.test/auth/callback",
        "https://hub.test/auth/callback#frag",
    ] {
        let r = b.get(&h.public, &authorize_url(&cid, bad, "openid", &[])).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
        assert!(r.location().is_empty(), "{bad}");
    }
    let (_, challenge) = pkce_pair();
    for bad in
        ["https://mail.example.com.evil.test/x", "https://evil.test/?https://mail.example.com/", "http://mail.example.com/x"]
    {
        let r = b
            .get(
                &h.public,
                &authorize_url(
                    "stalwart-webui",
                    bad,
                    "openid",
                    &[("code_challenge", &challenge), ("code_challenge_method", "S256")],
                ),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    // redirect_uri modifiée entre /authorize et /token
    let code = code_for(&h, &mut b, &authorize_url(&cid, "https://hub.test/auth/callback", "openid", &[]), ADMIN_ID).await;
    let r = token(
        &h,
        &mut b,
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://hub.test/other")],
        Some(&basic(&cid, &secret)),
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn code_bound_to_its_client() {
    let h = Harness::new().await;
    h.seed().await;
    h.hub_client().await;
    h.mail_client().await;
    let mut b = Browser::default();
    let (verifier, challenge) = pkce_pair();
    let code = code_for(
        &h,
        &mut b,
        &authorize_url(
            "stalwart-webui",
            "https://mail.example.com/login",
            "openid email",
            &[("code_challenge", &challenge), ("code_challenge_method", "S256")],
        ),
        USER_ID,
    )
    .await;
    // Échangé par un autre client : refusé
    let r = b
        .send(
            &h.public,
            Method::POST,
            &format!("{ISSUER}/token"),
            Some(form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", "https://mail.example.com/login"),
                ("code_verifier", &verifier),
                ("client_id", "hub"),
            ])),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refresh_rotation_and_reuse_detection() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let mut b = Browser::default();
    let code = code_for(
        &h,
        &mut b,
        &authorize_url(&cid, "https://hub.test/auth/callback", "openid profile offline_access", &[]),
        ADMIN_ID,
    )
    .await;
    let auth = basic(&cid, &secret);
    let t = token(
        &h,
        &mut b,
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://hub.test/auth/callback")],
        Some(&auth),
    )
    .await
    .json();
    let rt1 = t["refresh_token"].as_str().unwrap().to_string();

    let r2 = token(&h, &mut b, &[("grant_type", "refresh_token"), ("refresh_token", &rt1)], Some(&auth)).await;
    assert_eq!(r2.status, StatusCode::OK, "{}", r2.body);
    let rt2 = r2.json()["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(rt1, rt2, "rotation à chaque usage");

    // Scope élargi refusé
    let wide =
        token(&h, &mut b, &[("grant_type", "refresh_token"), ("refresh_token", &rt2), ("scope", "openid email")], Some(&auth))
            .await;
    assert_eq!(wide.json()["error"], "invalid_scope");

    // Réutilisation de rt1 (déjà tourné) → toute la famille est révoquée, rt2 compris
    let reuse = token(&h, &mut b, &[("grant_type", "refresh_token"), ("refresh_token", &rt1)], Some(&auth)).await;
    assert_eq!(reuse.json()["error"], "invalid_grant");
    let after = token(&h, &mut b, &[("grant_type", "refresh_token"), ("refresh_token", &rt2)], Some(&auth)).await;
    assert_eq!(after.json()["error"], "invalid_grant", "famille révoquée");
    let ev = h.events("refresh_reuse").await;
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["discord_id"], ADMIN_ID);
}

#[tokio::test]
async fn forged_expired_and_misused_tokens() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let mut b = Browser::default();
    let code =
        code_for(&h, &mut b, &authorize_url(&cid, "https://hub.test/auth/callback", "openid profile", &[]), ADMIN_ID).await;
    let t = token(
        &h,
        &mut b,
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://hub.test/auth/callback")],
        Some(&basic(&cid, &secret)),
    )
    .await
    .json();
    let at = t["access_token"].as_str().unwrap();
    assert_eq!(userinfo(&h, &mut b, at).await.status, StatusCode::OK);

    // Charge utile modifiée (sub d'un autre compte) : signature invalide
    let parts: Vec<&str> = at.split('.').collect();
    let mut claims: Value =
        serde_json::from_slice(&base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, parts[1]).unwrap())
            .unwrap();
    claims["sub"] = json!(USER_ID);
    let forged = format!("{}.{}.{}", parts[0], idp::crypto::b64url(claims.to_string().as_bytes()), parts[2]);
    assert_eq!(userinfo(&h, &mut b, &forged).await.status, StatusCode::UNAUTHORIZED);
    // alg=none
    let none = format!("{}.{}.", idp::crypto::b64url(br#"{"alg":"none","typ":"at+jwt"}"#), parts[1]);
    assert_eq!(userinfo(&h, &mut b, &none).await.status, StatusCode::UNAUTHORIZED);
    // HS256 avec la clé publique comme secret (confusion d'algorithme)
    let hs = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(Algorithm::HS256),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(b"x"),
    )
    .unwrap();
    assert_eq!(userinfo(&h, &mut b, &hs).await.status, StatusCode::UNAUTHORIZED);
    // Expiré (signé par nos clés)
    let mut old = claims.clone();
    old["sub"] = json!(ADMIN_ID);
    old["exp"] = json!(idp::db::now() - 120);
    let expired = h.state.keys.sign("at+jwt", &old).unwrap();
    assert_eq!(userinfo(&h, &mut b, &expired).await.status, StatusCode::UNAUTHORIZED);
    // Autre émetteur
    let mut other = claims.clone();
    other["sub"] = json!(ADMIN_ID);
    other["iss"] = json!("https://evil.test");
    assert_eq!(userinfo(&h, &mut b, &h.state.keys.sign("at+jwt", &other).unwrap()).await.status, StatusCode::UNAUTHORIZED);
    // ID token présenté comme jeton d'accès
    assert_eq!(userinfo(&h, &mut b, t["id_token"].as_str().unwrap()).await.status, StatusCode::UNAUTHORIZED);
    // Mauvaise audience : un service qui exige aud=stalwart-webui refuse le jeton du hub
    let set = jwks(&h, &mut b).await;
    assert!(verify(&set, at, "stalwart-webui").is_err());
    assert!(verify(&set, at, "hub").is_ok());
}

#[tokio::test]
async fn unknown_discord_account_is_refused() {
    let h = Harness::new().await;
    h.seed().await;
    let mut b = Browser::default();
    let r = h.login(&mut b, STRANGER_ID).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains(STRANGER_ID));
    assert!(b.cookie("id.test", "__Host-idp_session").is_none());
    let ev = h.events("login_failed").await;
    assert_eq!(ev[0]["discord_id"], STRANGER_ID);
    // Compte désactivé : refusé aussi
    h.api(Method::PATCH, &format!("/users/{OTHER_ID}"), Some(json!({"is_active": false}))).await;
    let mut b2 = Browser::default();
    assert_eq!(h.login(&mut b2, OTHER_ID).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn login_state_csrf() {
    let h = Harness::new().await;
    h.seed().await;
    let mut victim = Browser::default();
    let mut attacker = Browser::default();
    // L'attaquant démarre une connexion et fait suivre son URL de retour à la victime
    let start = attacker.get(&h.public, &format!("{ISSUER}/login/discord")).await;
    let cb = h.discord_approve(&start.location(), ADMIN_ID, "attacker");
    let r = victim.get(&h.public, &cb).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(victim.cookie("id.test", "__Host-idp_session").is_none());
    // state inconnu même avec cookie fabriqué : le cookie est chiffré, une valeur forgée est ignorée
    victim.set_cookie("id.test", "__Host-idp_state", "forged");
    let r = victim.get(&h.public, &format!("{ISSUER}/callback/discord?code=x&state=forged")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Rejeu du retour Discord légitime : state déjà consommé
    let ok = attacker.get(&h.public, &cb).await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER);
    let start2 = attacker.get(&h.public, &format!("{ISSUER}/login/discord?force=1")).await;
    let _ = start2;
    let replay = attacker.get(&h.public, &cb).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn prompt_none_and_login() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, _) = h.hub_client().await;
    let mut b = Browser::default();
    let r = b.get(&h.public, &authorize_url(&cid, "https://hub.test/auth/callback", "openid", &[("prompt", "none")])).await;
    assert_eq!(r.status, StatusCode::FOUND);
    assert_eq!(query_param(&r.location(), "error").as_deref(), Some("login_required"));
    // prompt=login avec une session : reconnexion forcée, sans boucle
    h.login(&mut b, ADMIN_ID).await;
    let r = b.get(&h.public, &authorize_url(&cid, "https://hub.test/auth/callback", "openid", &[("prompt", "login")])).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location().contains("force=1"));
    assert!(!r.location().contains("prompt"), "prompt=login retiré du retour : {}", r.location());
}

#[tokio::test]
async fn access_denied_without_group() {
    let h = Harness::new().await;
    h.seed().await;
    h.mail_client().await;
    let mut b = Browser::default();
    let (_, challenge) = pkce_pair();
    let url = authorize_url(
        "stalwart-webui",
        "https://mail.example.com/x",
        "openid",
        &[("code_challenge", &challenge), ("code_challenge_method", "S256")],
    );
    // OTHER_ID n'a pas app:mail
    let r = run_authorize(&h, &mut b, &url, OTHER_ID).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.location().is_empty());
}

#[tokio::test]
async fn forward_auth_two_domains() {
    let h = Harness::new().await;
    h.seed().await;
    let mut b = Browser::default();

    // 1. Pas de cookie → redirection vers l'émetteur
    let r = h.fa_check(&mut b, "traefik.example.com", "/dashboard/?x=1", "GET").await;
    assert_eq!(r.status, StatusCode::FOUND);
    assert_eq!(query_param(&r.location(), "rd").as_deref(), Some("https://traefik.example.com/dashboard/?x=1"));
    // POST sans session : 401, pas de redirection
    assert_eq!(h.fa_check(&mut b, "traefik.example.com", "/api", "POST").await.status, StatusCode::UNAUTHORIZED);

    // 2. /fa/start → connexion → ticket → callback sur l'hôte protégé
    let start = b.get(&h.public, &r.location()).await;
    assert!(start.location().starts_with("/login?next="));
    h.login(&mut b, USER_ID).await;
    let start = b.get(&h.public, &r.location()).await;
    assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
    assert!(start.location().starts_with("https://traefik.example.com/_id/callback?ticket="));
    let cb = b.get(&h.public, &start.location()).await;
    assert_eq!(cb.status, StatusCode::FOUND, "{}", cb.body);
    assert_eq!(cb.location(), "/dashboard/?x=1");
    let fa_cookie = b.cookie("traefik.example.com", "__Host-idp_fa").expect("cookie posé sur l'hôte protégé");

    // 3. Requête authentifiée : 200 + en-têtes d'identité, sans aucun ancien en-tête Authentik
    let ok = h.fa_check(&mut b, "traefik.example.com", "/dashboard/", "GET").await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.header("x-auth-user").as_deref(), Some(format!("discord-{USER_ID}").as_str()));
    assert!(ok.headers.keys().all(|k| !k.as_str().starts_with("x-authentik")));
    assert_eq!(ok.header("x-auth-discord-id").as_deref(), Some(USER_ID));
    assert!(ok.header("x-auth-groups").unwrap().contains("app:traefik"));

    // 4. Rejeu du ticket refusé
    let replay = b.get(&h.public, &start.location()).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);

    // 5. Le cookie d'un hôte ne vaut pas sur un autre hôte (autre domaine)
    let mut thief = Browser::default();
    thief.set_cookie("roblox.example.org", "__Host-idp_fa", &fa_cookie);
    assert_eq!(h.fa_check(&mut thief, "roblox.example.org", "/", "GET").await.status, StatusCode::FOUND);

    // 6. Second domaine : USER_ID n'a pas app:roblox-dashboard → refus explicite
    let r = h.fa_check(&mut b, "roblox.example.org", "/", "GET").await;
    let denied = b.get(&h.public, &r.location()).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    // … puis accès accordé par le hub : même parcours, cookie propre à ce domaine
    h.api(Method::PUT, &format!("/users/{USER_ID}/groups/app:roblox-dashboard"), None).await;
    let start = b.get(&h.public, &r.location()).await;
    assert!(start.location().starts_with("https://roblox.example.org/_id/callback?ticket="));
    b.get(&h.public, &start.location()).await;
    assert_ne!(b.cookie("roblox.example.org", "__Host-idp_fa"), Some(fa_cookie.clone()));
    assert_eq!(h.fa_check(&mut b, "roblox.example.org", "/", "GET").await.status, StatusCode::OK);

    // 7. Ticket émis pour un hôte, présenté sur un autre : refusé
    let r = h.fa_check(&mut Browser::default(), "mail.example.com", "/admin", "GET").await;
    let mut admin = Browser::default();
    h.login(&mut admin, ADMIN_ID).await;
    let start = admin.get(&h.public, &r.location()).await;
    let ticket = query_param(&start.location(), "ticket").unwrap();
    let wrong = admin.get(&h.public, &format!("https://traefik.example.com/_id/callback?ticket={ticket}")).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);

    // 8. Accès retiré : refusé dès la requête suivante
    h.api(Method::DELETE, &format!("/users/{USER_ID}/groups/app:traefik"), None).await;
    assert_eq!(h.fa_check(&mut b, "traefik.example.com", "/", "GET").await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn forward_auth_fails_closed() {
    let h = Harness::new().await;
    h.seed().await;
    let mut b = Browser::default();
    // Hôte non déclaré
    assert_eq!(h.fa_check(&mut b, "unknown.example.com", "/", "GET").await.status, StatusCode::FORBIDDEN);
    // Préfixe : /admin protégé, /administrateur ne correspond à aucune app → refus
    assert_eq!(h.fa_check(&mut b, "mail.example.com", "/administrateur", "GET").await.status, StatusCode::FORBIDDEN);
    assert_eq!(h.fa_check(&mut b, "mail.example.com", "/admin/x", "GET").await.status, StatusCode::FOUND);
    // Chemins ambigus
    assert_eq!(h.fa_check(&mut b, "mail.example.com", "/x/../admin", "GET").await.status, StatusCode::BAD_REQUEST);
    // Cookie forgé ignoré
    let mut forged = Browser::default();
    forged.set_cookie("traefik.example.com", "__Host-idp_fa", "AAAA");
    assert_eq!(h.fa_check(&mut forged, "traefik.example.com", "/", "GET").await.status, StatusCode::FOUND);
    // /fa/start vers un hôte non protégé : pas de redirection ouverte
    let mut c = Browser::default();
    let r = c.get(&h.public, &format!("{ISSUER}/fa/start?rd={}", enc("https://evil.test/"))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // /_id/ servi seulement sur les hôtes protégés
    assert_eq!(c.get(&h.public, "https://evil.test/_id/callback?ticket=x").await.status, StatusCode::NOT_FOUND);
    assert_eq!(c.get(&h.public, &format!("{ISSUER}/_id/callback?ticket=x")).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn logout_ends_everything() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let mut b = Browser::default();
    let code =
        code_for(&h, &mut b, &authorize_url(&cid, "https://hub.test/auth/callback", "openid offline_access", &[]), USER_ID).await;
    let t = token(
        &h,
        &mut b,
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://hub.test/auth/callback")],
        Some(&basic(&cid, &secret)),
    )
    .await
    .json();
    let r = h.fa_check(&mut b, "traefik.example.com", "/", "GET").await;
    let start = b.get(&h.public, &r.location()).await;
    b.get(&h.public, &start.location()).await;
    assert_eq!(h.fa_check(&mut b, "traefik.example.com", "/", "GET").await.status, StatusCode::OK);

    // Déconnexion OIDC avec id_token_hint et retour autorisé
    let url = format!(
        "{ISSUER}/logout?id_token_hint={}&post_logout_redirect_uri={}&state=s1",
        t["id_token"].as_str().unwrap(),
        enc("https://hub.test/")
    );
    let out = b.get(&h.public, &url).await;
    assert_eq!(out.status, StatusCode::FOUND);
    assert_eq!(out.location(), "https://hub.test/?state=s1");
    assert!(b.cookie("id.test", "__Host-idp_session").is_none());
    // Session forward-auth et refresh token tombent avec la session
    assert_eq!(h.fa_check(&mut b, "traefik.example.com", "/", "GET").await.status, StatusCode::FOUND);
    let rt = t["refresh_token"].as_str().unwrap();
    let r = token(&h, &mut b, &[("grant_type", "refresh_token"), ("refresh_token", rt)], Some(&basic(&cid, &secret))).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    // Retour non enregistré : pas de redirection
    let out =
        b.get(&h.public, &format!("{ISSUER}/logout?client_id=hub&post_logout_redirect_uri={}", enc("https://evil.test/"))).await;
    assert_eq!(out.status, StatusCode::OK);
}

#[tokio::test]
async fn deactivation_cuts_access() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let mut b = Browser::default();
    let code =
        code_for(&h, &mut b, &authorize_url(&cid, "https://hub.test/auth/callback", "openid offline_access", &[]), USER_ID).await;
    let t = token(
        &h,
        &mut b,
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://hub.test/auth/callback")],
        Some(&basic(&cid, &secret)),
    )
    .await
    .json();
    h.api(Method::PATCH, &format!("/users/{USER_ID}"), Some(json!({"is_active": false}))).await;
    assert_eq!(userinfo(&h, &mut b, t["access_token"].as_str().unwrap()).await.status, StatusCode::UNAUTHORIZED);
    let r = token(
        &h,
        &mut b,
        &[("grant_type", "refresh_token"), ("refresh_token", t["refresh_token"].as_str().unwrap())],
        Some(&basic(&cid, &secret)),
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn admin_api() {
    let h = Harness::new().await;
    // Jeton obligatoire
    assert_eq!(h.api_as(None, Method::GET, "/users", None).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.api_as(Some("idp_faux"), Method::GET, "/users", None).await.status, StatusCode::UNAUTHORIZED);
    h.seed().await;
    let users = h.api(Method::GET, "/users", None).await.json();
    assert_eq!(users.as_array().unwrap().len(), 3);
    let admin = h.api(Method::GET, &format!("/users/{ADMIN_ID}"), None).await.json();
    assert_eq!(admin["is_admin"], true);
    // Groupe d'une app inexistante refusé ; ID Discord invalide refusé
    assert_eq!(h.api(Method::PUT, &format!("/users/{USER_ID}/groups/app:nope"), None).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(h.api(Method::PUT, "/users/abc", None).await.status, StatusCode::BAD_REQUEST);
    // Une boîte = un compte
    let r = h.api(Method::PUT, &format!("/users/{OTHER_ID}/mailbox"), Some(json!({"mailbox": "bob@example.org"}))).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    // Verrou en un clic : réutilise l'app de l'hôte, sinon la crée
    let a = h
        .api(Method::POST, "/forward/ensure", Some(json!({"host": "traefik.example.com", "slug": "x", "name": "X"})))
        .await
        .json();
    assert_eq!(a["slug"], "traefik");
    let a = h
        .api(Method::POST, "/forward/ensure", Some(json!({"host": "new.example.com", "slug": "traefik", "name": "Nouveau"})))
        .await
        .json();
    assert_eq!(a["slug"], "traefik-new");
    assert_eq!(a["kind"], "forward");
    // La regex renvoyée par l'API est celle saisie, réutilisable telle quelle dans un PUT
    h.mail_client().await;
    let mail = h.api(Method::GET, "/apps/mail", None).await.json()["oidc"].clone();
    assert_eq!(mail["redirect_regex"], r"^https://(mail\.example\.com|mail\.example\.org|webmail\.example\.com)/.*$");
    let again = json!({"public": true, "redirect_uris": mail["redirect_uris"], "redirect_regex": mail["redirect_regex"], "cors_origins": ["https://mail.example.com"]});
    assert_eq!(h.api(Method::PUT, "/apps/mail/oidc", Some(again)).await.status, StatusCode::OK);
    // Regex de redirection sans https refusée
    let r = h
        .api(Method::PUT, "/apps/mail/oidc", Some(json!({"public": true, "redirect_uris": [], "redirect_regex": "^http://.*$"})))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Journal des actions d'admin
    assert!(!h.events("admin").await.is_empty());
    // Suppression d'une app : son groupe part avec elle ; une nouvelle app au même slug repart sans membres
    assert!(h.api(Method::PUT, &format!("/users/{USER_ID}/groups/app:traefik-new"), None).await.status.is_success());
    assert_eq!(h.api(Method::DELETE, "/apps/traefik-new", None).await.status, StatusCode::NO_CONTENT);
    let groups = h.api(Method::GET, "/groups", None).await.json();
    assert!(groups.as_array().unwrap().iter().all(|g| g["name"] != "app:traefik-new"));
    let r = h.api(Method::POST, "/apps", Some(json!({"slug": "traefik-new", "name": "Réutilisé"}))).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let u = h.api(Method::GET, &format!("/users/{USER_ID}"), None).await.json();
    assert!(u["groups"].as_array().unwrap().iter().all(|g| g != "app:traefik-new"), "pas d'accès hérité");
    // Suppression d'un compte : sessions et accès disparaissent
    assert_eq!(h.api(Method::DELETE, &format!("/users/{OTHER_ID}"), None).await.status, StatusCode::NO_CONTENT);
    assert_eq!(h.api(Method::GET, &format!("/users/{OTHER_ID}"), None).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn key_rotation_keeps_old_tokens_valid() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let mut b = Browser::default();
    let code = code_for(&h, &mut b, &authorize_url(&cid, "https://hub.test/auth/callback", "openid", &[]), ADMIN_ID).await;
    let t = token(
        &h,
        &mut b,
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://hub.test/auth/callback")],
        Some(&basic(&cid, &secret)),
    )
    .await
    .json();
    let old_kid = jsonwebtoken::decode_header(t["access_token"].as_str().unwrap()).unwrap().kid.unwrap();
    let r = h.api(Method::POST, "/keys/rotate", None).await;
    let new_kid = r.json()["kid"].as_str().unwrap().to_string();
    assert_ne!(old_kid, new_kid);
    let set = jwks(&h, &mut b).await;
    assert_eq!(set.keys.len(), 2, "ancienne clé encore publiée");
    assert_eq!(userinfo(&h, &mut b, t["access_token"].as_str().unwrap()).await.status, StatusCode::OK);
    let code = code_for(&h, &mut b, &authorize_url(&cid, "https://hub.test/auth/callback", "openid", &[]), ADMIN_ID).await;
    let t2 = token(
        &h,
        &mut b,
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://hub.test/auth/callback")],
        Some(&basic(&cid, &secret)),
    )
    .await
    .json();
    assert_eq!(jsonwebtoken::decode_header(t2["id_token"].as_str().unwrap()).unwrap().kid.unwrap(), new_kid);
}

#[tokio::test]
async fn security_headers_and_rate_limit() {
    let h = Harness::new().await;
    let mut b = Browser::default();
    let r = b.get(&h.public, &format!("{ISSUER}/login")).await;
    assert!(r.header("content-security-policy").unwrap().contains("frame-ancestors 'none'"));
    assert_eq!(r.header("referrer-policy").as_deref(), Some("no-referrer"));
    assert_eq!(r.header("x-frame-options").as_deref(), Some("DENY"));
    // Limitation de débit sur le démarrage de connexion (même IP)
    let mut limited = false;
    for _ in 0..40 {
        if b.get(&h.public, &format!("{ISSUER}/login/discord")).await.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited);
}

#[tokio::test]
async fn duplicate_parameters_rejected() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, _) = h.hub_client().await;
    let mut b = Browser::default();
    let url = format!("{}&client_id=other", authorize_url(&cid, "https://hub.test/auth/callback", "openid", &[]));
    assert_eq!(b.get(&h.public, &url).await.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn cors_limited_to_client_origins() {
    let h = Harness::new().await;
    h.seed().await;
    h.mail_client().await;
    let mut b = Browser::default();
    let preflight = |origin: &'static str| {
        [("origin", origin), ("access-control-request-method", "POST"), ("access-control-request-headers", "content-type")]
    };
    let ok =
        b.send(&h.public, Method::OPTIONS, &format!("{ISSUER}/token"), None, &preflight("https://webmail.example.com")).await;
    assert_eq!(ok.header("access-control-allow-origin").as_deref(), Some("https://webmail.example.com"));
    let ko = b.send(&h.public, Method::OPTIONS, &format!("{ISSUER}/token"), None, &preflight("https://evil.test")).await;
    assert!(ko.header("access-control-allow-origin").is_none());
    // Discovery et JWKS : publics
    let d = b.send(&h.public, Method::GET, &format!("{ISSUER}/jwks"), None, &[("origin", "https://evil.test")]).await;
    assert_eq!(d.header("access-control-allow-origin").as_deref(), Some("*"));
}

/// CSRF de connexion : un compte A ne peut pas poser SA session forward-auth dans le navigateur d'un compte B
/// en lui faisant ouvrir son lien de retour (ticket lié au cookie d'état du navigateur qui a lancé la connexion).
#[tokio::test]
async fn forward_auth_ticket_bound_to_browser() {
    let h = Harness::new().await;
    h.seed().await;
    let host = "roblox.example.org";
    for id in [USER_ID, OTHER_ID] {
        h.api(Method::PUT, &format!("/users/{id}/groups/app:roblox-dashboard"), None).await;
    }
    let identity = |r: &Resp| r.header("x-auth-discord-id");

    // Victime : session forward-auth normale sur l'hôte partagé
    let mut victim = Browser::default();
    let r = h.fa_check(&mut victim, host, "/", "GET").await;
    assert!(victim.cookie(host, "__Host-idp_fa_state").is_some(), "cookie d'état posé sur l'hôte protégé");
    assert!(query_param(&r.location(), "s").is_some());
    h.login(&mut victim, USER_ID).await;
    let start = victim.get(&h.public, &r.location()).await;
    victim.get(&h.public, &start.location()).await;
    assert!(victim.cookie(host, "__Host-idp_fa_state").is_none(), "cookie d'état supprimé après usage");
    let victim_fa = victim.cookie(host, "__Host-idp_fa").unwrap();
    assert_eq!(identity(&h.fa_check(&mut victim, host, "/", "GET").await).as_deref(), Some(USER_ID));

    // Attaquant : ticket pour SON compte, sans suivre la redirection
    let mut attacker = Browser::default();
    let r = h.fa_check(&mut attacker, host, "/settings", "GET").await;
    h.login(&mut attacker, OTHER_ID).await;
    let evil = attacker.get(&h.public, &r.location()).await.location();
    assert!(evil.starts_with(&format!("https://{host}/_id/callback?ticket=")));

    // 1. Ouvert par la victime (pas de cookie d'état) : refusé, session de la victime intacte
    let res = victim.get(&h.public, &evil).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(victim.cookie(host, "__Host-idp_fa"), Some(victim_fa.clone()));
    assert_eq!(identity(&h.fa_check(&mut victim, host, "/", "GET").await).as_deref(), Some(USER_ID));

    // 2. Victime avec une connexion en cours (son propre cookie d'état) : empreinte différente → refusé
    let mut victim2 = Browser::default();
    h.fa_check(&mut victim2, host, "/", "GET").await;
    let r = h.fa_check(&mut attacker, host, "/", "GET").await;
    let evil2 = attacker.get(&h.public, &r.location()).await.location();
    let res = victim2.get(&h.public, &evil2).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(victim2.cookie(host, "__Host-idp_fa").is_none());
    assert_eq!(h.events("fa_state_mismatch").await.len(), 1);

    // 3. Empreinte choisie par l'attaquant : la victime n'a pas le cookie correspondant
    let forged_s = idp::crypto::b64url(&idp::crypto::token_hash("valeur-choisie-par-l-attaquant"));
    let url = format!("{ISSUER}/fa/start?rd={}&s={forged_s}", enc(&format!("https://{host}/")));
    let evil3 = attacker.get(&h.public, &url).await.location();
    assert_eq!(victim.get(&h.public, &evil3).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(victim.cookie(host, "__Host-idp_fa"), Some(victim_fa));

    // 4. Sans empreinte : refusé avant toute création de ticket
    let r = attacker.get(&h.public, &format!("{ISSUER}/fa/start?rd={}", enc(&format!("https://{host}/")))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.location().is_empty());

    // 5. Le parcours légitime reste possible pour l'attaquant dans SON navigateur (ticket du point 1 non consommé)
    let own = attacker.get(&h.public, &evil).await;
    assert_eq!(own.status, StatusCode::FOUND, "{}", own.body);
    assert_eq!(identity(&h.fa_check(&mut attacker, host, "/", "GET").await).as_deref(), Some(OTHER_ID));
}

/// Le hub échange son code sur le port interne (http://auth:8081/token), sans Cloudflare.
#[tokio::test]
async fn back_channel_on_internal_port() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;
    let mut b = Browser::default();
    let code =
        code_for(&h, &mut b, &authorize_url(&cid, "https://hub.test/auth/callback", "openid profile", &[]), ADMIN_ID).await;
    let body = form(&[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://hub.test/auth/callback")]);
    let auth = basic(&cid, &secret);
    let mut internal = Browser::default();
    let r = internal.send(&h.internal, Method::POST, "http://auth:8081/token", Some(body), &[("authorization", &auth)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let at = format!("Bearer {}", r.json()["access_token"].as_str().unwrap());
    let ui = internal.send(&h.internal, Method::GET, "http://auth:8081/userinfo", None, &[("authorization", &at)]).await;
    assert_eq!(ui.json()["sub"], ADMIN_ID);
    assert_eq!(internal.get(&h.internal, "http://auth:8081/jwks").await.status, StatusCode::OK);
    // /authorize et l'écran de connexion restent réservés au port public
    assert_eq!(internal.get(&h.internal, "http://auth:8081/authorize").await.status, StatusCode::NOT_FOUND);
}

async fn user_json(h: &Harness, id: &str) -> Value {
    h.api(Method::GET, &format!("/users/{id}"), None).await.json()
}

/// Profil Discord recopié à chaque connexion : avatar (animé, par défaut), e-mail absent / non vérifié / vérifié.
#[tokio::test]
async fn discord_profile_avatar_and_email() {
    let h = Harness::new().await;
    h.seed().await;
    let (cid, secret) = h.hub_client().await;

    // 1. Pas d'avatar ni d'e-mail (nouveau pseudo) : connexion acceptée, avatar par défaut de Discord
    let mut b = Browser::default();
    let r = h
        .login_profile(
            &mut b,
            json!({"id": OTHER_ID, "username": "nouveau", "global_name": null, "avatar": null, "discriminator": "0"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let u = user_json(&h, OTHER_ID).await;
    let idx = (111111111111111111u64 >> 22) % 6;
    assert_eq!(u["avatar"], format!("https://cdn.discordapp.com/embed/avatars/{idx}.png"));
    assert_eq!(u["attributes"]["avatar"], u["avatar"]);
    assert!(u["email"].is_null());
    assert_eq!(u["email_verified"], false);
    assert_eq!(u["name"], "nouveau", "sans global_name : pseudo");

    // 2. Avatar animé + e-mail non vérifié
    let mut b2 = Browser::default();
    let anim = json!({"id": USER_ID, "username": "anim", "global_name": "Anim", "avatar": "a_deadbeef",
                      "email": "Anim@Example.com", "verified": false});
    h.login_profile(&mut b2, anim.clone()).await;
    let u = user_json(&h, USER_ID).await;
    let gif = format!("https://cdn.discordapp.com/avatars/{USER_ID}/a_deadbeef.gif?size=256");
    assert_eq!(u["avatar"], gif);
    assert_eq!(u["email"], "anim@example.com");
    assert_eq!(u["email_verified"], false);
    // Claims : picture, email + email_verified=false ; mailbox inchangé (Stalwart s'identifie avec lui)
    let code =
        code_for(&h, &mut b2, &authorize_url(&cid, "https://hub.test/auth/callback", "openid profile email", &[]), USER_ID).await;
    let t = token(
        &h,
        &mut b2,
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://hub.test/auth/callback")],
        Some(&basic(&cid, &secret)),
    )
    .await
    .json();
    let ui = userinfo(&h, &mut b2, t["access_token"].as_str().unwrap()).await.json();
    assert_eq!(ui["picture"], gif);
    assert_eq!(ui["email"], "anim@example.com");
    assert_eq!(ui["email_verified"], false);
    assert_eq!(ui["mailbox"], "bob@example.org");
    // Forward-auth : un e-mail non vérifié n'est jamais transmis aux apps
    let r = h.fa_check(&mut b2, "traefik.example.com", "/", "GET").await;
    let start = b2.get(&h.public, &r.location()).await;
    b2.get(&h.public, &start.location()).await;
    let ok = h.fa_check(&mut b2, "traefik.example.com", "/", "GET").await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.header("x-auth-email").as_deref(), Some(""));

    // 3. Reconnexion, e-mail désormais vérifié : mis à jour, transmis
    let mut verified = anim.clone();
    verified["verified"] = json!(true);
    h.login_profile(&mut Browser::default(), verified).await;
    assert_eq!(user_json(&h, USER_ID).await["email_verified"], true);
    let ok = h.fa_check(&mut b2, "traefik.example.com", "/", "GET").await;
    assert_eq!(ok.header("x-auth-email").as_deref(), Some("anim@example.com"));

    // 4. Reconnexion sans e-mail (absent côté Discord) : l'e-mail connu est gardé ; avatar statique repris
    h.login_profile(&mut Browser::default(), json!({"id": USER_ID, "username": "anim", "avatar": "0f0f", "discriminator": "0"}))
        .await;
    let u = user_json(&h, USER_ID).await;
    assert_eq!(u["email"], "anim@example.com");
    assert_eq!(u["email_verified"], true);
    assert_eq!(u["avatar"], format!("https://cdn.discordapp.com/avatars/{USER_ID}/0f0f.png?size=256"));
    assert_eq!(u["attributes"]["mailbox"], "bob@example.org");
}
