//! Session : cookie `hub_session` (JWE) avec l'identifiant du compte (`discordId`, nom historique) ; droits relus chez le serveur d'identité à chaque
//! requête (jamais plus vieux que `RIGHTS_MAX_AGE`).

use crate::error::ApiError;
use crate::identity::{IdpError, User};
use crate::state::AppState;
use axum::http::HeaderMap;

pub const SESSION_COOKIE: &str = "hub_session";
pub const FLOW_COOKIE: &str = "hub_oidc";
pub const SESSION_MAX_AGE: i64 = 60 * 60 * 12;
/// Marque des sessions ouvertes par le serveur d'identité ; les cookies de l'ancien fournisseur ne sont pas repris
pub const SESSION_IDP: &str = "rust";

pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

struct Session {
    account: String,
    /// Secondes Unix
    opened_at: i64,
}

fn session(state: &AppState, headers: &HeaderMap) -> Option<Session> {
    let claims = state.sealer.unseal(cookie(headers, SESSION_COOKIE)?)?;
    if claims.get("idp")?.as_str()? != SESSION_IDP {
        return None;
    }
    let account = claims.get("discordId")?.as_str()?.to_string();
    Some(Session { account, opened_at: claims.get("iat")?.as_i64()? })
}

/// Identifiant du compte de la session, si le cookie est valide (sans appel au serveur d'identité)
pub fn session_discord_id(state: &AppState, headers: &HeaderMap) -> Option<String> {
    session(state, headers).map(|s| s.account)
}

/// Compte de la session avec ses droits du moment. `None` : pas de session valide, compte inactif, ou session d'avant la
/// dernière fermeture de toutes celles du compte (mot de passe changé, compte désactivé…).
pub async fn session_account(state: &AppState, headers: &HeaderMap) -> Result<Option<User>, IdpError> {
    let Some(s) = session(state, headers) else { return Ok(None) };
    let user = state.identity.account(&s.account).await?;
    Ok(user.filter(|u| u.sessions_ended_at.is_none_or(|ended| s.opened_at >= ended)))
}

/// `session_account` ; une erreur du serveur d'identité remonte (page d'erreur, pas /login), sans détail : on ne sait pas
/// encore à qui on parle
pub async fn current_user(state: &AppState, headers: &HeaderMap) -> Result<Option<User>, ApiError> {
    session_account(state, headers).await.map_err(|e| ApiError::from(e).public(false))
}

/// En-tête Set-Cookie (HttpOnly, Secure, SameSite=Lax)
pub fn set_cookie(name: &str, value: &str, path: &str, max_age: i64) -> String {
    format!("{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax")
}

pub fn clear_cookie(name: &str, path: &str) -> String {
    format!("{name}=; Path={path}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Lax")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderValue, header};
    use serde_json::json;

    fn signed_in(st: &AppState, id: &str) -> HeaderMap {
        let session = st.sealer.seal(&json!({ "discordId": id, "username": "u", "idp": SESSION_IDP }), SESSION_MAX_AGE);
        HeaderMap::from_iter([(header::COOKIE, HeaderValue::from_str(&format!("{SESSION_COOKIE}={session}")).unwrap())])
    }

    /// The person signed in has the rights the identity server gives now; without its answer, nobody is signed in
    #[tokio::test]
    async fn the_session_follows_the_rights_of_the_account() {
        let idp = crate::e2e::members(&["1"]).await;
        let mut cfg = crate::config::Config::test();
        cfg.idp_api_url = idp.url();
        let st = AppState::new(cfg).unwrap();
        let headers = signed_in(&st, "1");
        idp.set("1", json!({ "groups": ["admins"] }));
        assert!(current_user(&st, &headers).await.unwrap().unwrap().is_admin());

        idp.set("1", json!({ "groups": [] }));
        st.identity.let_rights_expire();
        assert!(!current_user(&st, &headers).await.unwrap().unwrap().is_admin());

        idp.down(true);
        st.identity.let_rights_expire();
        let Err(ApiError::Internal(e)) = current_user(&st, &headers).await else { panic!("an error is expected") };
        assert_eq!(e.shown, crate::error::server_error().shown);

        idp.down(false);
        idp.set("1", json!({ "is_active": false, "groups": ["admins"] }));
        assert!(current_user(&st, &headers).await.unwrap().is_none());
        assert!(current_user(&st, &HeaderMap::new()).await.unwrap().is_none());
    }

    /// Ending the sessions of an account ends those of the hub, not the ones opened since
    #[tokio::test]
    async fn a_session_is_over_once_those_of_the_account_were_ended() {
        let idp = crate::e2e::members(&["1"]).await;
        let mut cfg = crate::config::Config::test();
        cfg.idp_api_url = idp.url();
        let st = AppState::new(cfg).unwrap();
        let before = crate::jwe::now();
        let headers = signed_in(&st, "1");
        for (ended, open) in [(json!(null), true), (json!(before - 60), true), (json!(before), true), (json!(before + 60), false)]
        {
            idp.set("1", json!({ "groups": ["app:cdn"], "sessions_ended_at": ended }));
            st.identity.invalidate();
            assert_eq!(current_user(&st, &headers).await.unwrap().is_some(), open, "{ended}");
        }
    }
}
