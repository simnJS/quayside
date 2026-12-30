//! Webhook GitHub « push » d'une app : public, mais la signature HMAC (secret connu du seul serveur) est vérifiée
//! par l'agent avant tout déploiement.

use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::time::Duration;

pub const MAX_BODY: usize = 2_000_000;

fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 40
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub async fn github(
    State(st): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !valid_name(&name) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "inconnu" }))).into_response();
    }
    if body.len() > MAX_BODY {
        return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({ "error": "trop gros" }))).into_response();
    }
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).map(str::to_string);
    let args = json!({
        "name": name, "body": String::from_utf8_lossy(&body), "signature": h("x-hub-signature-256"), "event": h("x-github-event"),
    });
    match st.agent.call::<Value>("app_webhook", args, Duration::from_secs(20)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            let status = if e.is("invalid_signature", |m| m.contains("signature")) {
                StatusCode::UNAUTHORIZED
            } else if e.is("unknown_app", |m| m == "inconnu") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, Json(json!({ "error": e.text.shown }))).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn noms() {
        assert!(super::valid_name("mon-app") && super::valid_name("a1"));
        assert!(
            !super::valid_name("-a") && !super::valid_name("A") && !super::valid_name("") && !super::valid_name(&"a".repeat(41))
        );
    }
}
