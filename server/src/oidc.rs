//! Connexion OIDC « code + PKCE » vers le serveur d'identité (`IDP_ISSUER`).
//! state, verifier et nonce dans le cookie chiffré `hub_oidc` (10 min, path /api/auth) ; échange du code et
//! userinfo par le réseau Docker interne ; id_token vérifié (RS256 par JWKS, iss, aud, exp, nonce), sub = identifiant stable du
//! compte (ID Discord, ou `local-…` pour un compte local).

use crate::session::{FLOW_COOKIE, SESSION_COOKIE, SESSION_IDP, SESSION_MAX_AGE, clear_cookie, cookie, set_cookie};
use crate::state::AppState;
use crate::t;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    SystemRandom::new().fill(&mut buf).expect("aléa système");
    B64.encode(buf)
}

fn redirect(status: StatusCode, location: &str, cookies: &[String]) -> Response {
    let mut res = (status, [(header::LOCATION, location.to_string())]).into_response();
    for c in cookies {
        res.headers_mut().append(header::SET_COOKIE, HeaderValue::from_str(c).expect("cookie"));
    }
    res
}

/// Redirection 307 (comme NextResponse.redirect)
pub fn temporary(location: &str) -> Response {
    redirect(StatusCode::TEMPORARY_REDIRECT, location, &[])
}

#[derive(Deserialize)]
pub struct LoginQuery {
    next: Option<String>,
}

pub async fn login(State(st): State<AppState>, Query(q): Query<LoginQuery>) -> Response {
    let state = random_token(32);
    let nonce = random_token(32);
    let verifier = random_token(48);
    let challenge = B64.encode(digest(&SHA256, verifier.as_bytes()));
    let mut url = url::Url::parse(&st.cfg.authorize_url()).expect("URL d'autorisation");
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &st.cfg.client_id)
        .append_pair("redirect_uri", &st.cfg.redirect_uri())
        .append_pair("scope", "openid profile email")
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    let next = q.next.filter(|n| n.starts_with('/') && !n.starts_with("//")).unwrap_or_else(|| "/".into());
    let flow = st.sealer.seal(&json!({ "state": state, "verifier": verifier, "nonce": nonce, "next": next }), 600);
    redirect(StatusCode::TEMPORARY_REDIRECT, url.as_str(), &[set_cookie(FLOW_COOKIE, &flow, "/api/auth", 600)])
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

fn fail(st: &AppState, reason: &str) -> Response {
    let mut url = url::Url::parse(&format!("{}/login", st.cfg.public_url)).expect("URL publique");
    url.query_pairs_mut().append_pair("error", reason);
    redirect(StatusCode::TEMPORARY_REDIRECT, url.as_str(), &[clear_cookie(FLOW_COOKIE, "/api/auth")])
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct IdClaims {
    sub: String,
    nonce: Option<String>,
}

pub async fn callback(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<CallbackQuery>) -> Response {
    let flow = cookie(&headers, FLOW_COOKIE).and_then(|c| st.sealer.unseal(c));
    if let Some(e) = &q.error {
        return fail(&st, q.error_description.as_deref().filter(|d| !d.is_empty()).unwrap_or(e));
    }
    let Some(flow) = flow else {
        return fail(&st, &t!("Session de connexion expirée, réessaie.", "Sign-in session expired, try again."));
    };
    let get = |k: &str| flow.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return fail(&st, &t!("Session de connexion expirée, réessaie.", "Sign-in session expired, try again."));
    };
    if state != get("state") || state.is_empty() {
        return fail(&st, &t!("Session de connexion expirée, réessaie.", "Sign-in session expired, try again."));
    }
    // RFC 9207 : l'émetteur renvoyé avec le code doit être le nôtre
    if let Some(iss) = &q.iss
        && iss.trim_end_matches('/') != st.cfg.oidc_issuer.trim_end_matches('/')
    {
        return fail(&st, &t!("Émetteur inattendu", "Unexpected issuer"));
    }

    let basic = STANDARD.encode(format!("{}:{}", st.cfg.client_id, st.cfg.client_secret));
    let res = st
        .http
        .post(format!("{}/token", st.cfg.idp_internal_url))
        .header(header::AUTHORIZATION, format!("Basic {basic}"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", st.cfg.redirect_uri().as_str()),
            ("code_verifier", get("verifier").as_str()),
        ])
        .send()
        .await;
    let tokens = match res {
        Ok(r) if r.status().is_success() => match r.json::<TokenResponse>().await {
            Ok(t) => t,
            Err(_) => {
                return fail(
                    &st,
                    &t!("Réponse d'identité incomplète (id_token absent)", "Incomplete identity response (no id_token)"),
                );
            }
        },
        Ok(r) => return fail(&st, &t!("Échange du code refusé ({})", "Code exchange refused ({})", r.status().as_u16())),
        Err(_) => return fail(&st, &t!("Échange du code refusé (injoignable)", "Code exchange refused (unreachable)")),
    };
    let Some(id_token) = tokens.id_token else {
        return fail(&st, &t!("Réponse d'identité incomplète (id_token absent)", "Incomplete identity response (no id_token)"));
    };
    let claims = match st.jwks.verify(&st, &id_token).await {
        Ok(c) => c,
        Err(_) => {
            return fail(
                &st,
                &t!("Réponse d'identité invalide (signature ou contenu)", "Invalid identity response (signature or content)"),
            );
        }
    };
    let nonce = get("nonce");
    if nonce.is_empty() || claims.nonce.as_deref() != Some(nonce.as_str()) {
        return fail(&st, &t!("Réponse d'identité rejouée (nonce)", "Replayed identity response (nonce)"));
    }

    let info = st.http.get(format!("{}/userinfo", st.cfg.idp_internal_url)).bearer_auth(&tokens.access_token).send().await;
    let info: Value = match info {
        Ok(r) if r.status().is_success() => r.json().await.unwrap_or(Value::Null),
        _ => return fail(&st, &t!("Profil indisponible", "Profile unavailable")),
    };
    // sub (vérifié dans l'id_token) = identifiant stable du compte
    if info.get("sub").and_then(Value::as_str) != Some(claims.sub.as_str()) || !crate::util::is_account_id(&claims.sub) {
        return fail(&st, &t!("Identifiant de compte invalide", "Invalid account ID"));
    }
    let username = info.get("preferred_username").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or(&claims.sub);
    let session = st.sealer.seal(&json!({ "discordId": claims.sub, "username": username, "idp": SESSION_IDP }), SESSION_MAX_AGE);
    let next = get("next");
    let next = if next.starts_with('/') && !next.starts_with("//") { next } else { "/".into() };
    redirect(
        StatusCode::TEMPORARY_REDIRECT,
        &format!("{}{next}", st.cfg.public_url),
        &[clear_cookie(FLOW_COOKIE, "/api/auth"), set_cookie(SESSION_COOKIE, &session, "/", SESSION_MAX_AGE)],
    )
}

/// POST uniquement : un lien ou une image d'un autre site ne peut pas déconnecter l'utilisateur
pub async fn logout(State(st): State<AppState>) -> Response {
    redirect(StatusCode::SEE_OTHER, &st.cfg.logout_url(), &[clear_cookie(SESSION_COOKIE, "/")])
}

/// Clés publiques du serveur d'identité : rechargées quand un `kid` inconnu apparaît (au plus toutes les 30 s)
#[derive(Default)]
pub struct Jwks {
    keys: RwLock<(Option<Instant>, HashMap<String, DecodingKey>)>,
}

impl Jwks {
    async fn refresh(&self, st: &AppState) -> anyhow::Result<()> {
        let set: JwkSet =
            st.http.get(format!("{}/jwks", st.cfg.idp_internal_url)).send().await?.error_for_status()?.json().await?;
        let mut keys = HashMap::new();
        for jwk in &set.keys {
            if let (Some(kid), Ok(k)) = (jwk.common.key_id.clone(), DecodingKey::from_jwk(jwk)) {
                keys.insert(kid, k);
            }
        }
        *self.keys.write().await = (Some(Instant::now()), keys);
        Ok(())
    }

    async fn verify(&self, st: &AppState, token: &str) -> anyhow::Result<IdClaims> {
        let kid = jsonwebtoken::decode_header(token)?.kid.ok_or_else(|| anyhow::anyhow!("no kid"))?;
        let known = self.keys.read().await.1.contains_key(&kid);
        let stale = self.keys.read().await.0.is_none_or(|t| t.elapsed() > Duration::from_secs(30));
        if !known && stale {
            self.refresh(st).await?;
        }
        let keys = self.keys.read().await;
        let key = keys.1.get(&kid).ok_or_else(|| anyhow::anyhow!("unknown key"))?;
        let mut v = Validation::new(Algorithm::RS256);
        v.set_issuer(&[st.cfg.oidc_issuer.as_str()]);
        v.set_audience(&[st.cfg.client_id.as_str()]);
        v.leeway = 5;
        Ok(jsonwebtoken::decode::<IdClaims>(token, key, &v)?.claims)
    }
}
