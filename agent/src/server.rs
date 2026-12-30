//! Serveur HTTP sur le socket unix : `POST /` `{"op": "...", "args": {...}}` + `Authorization: Bearer <HUB_AGENT_TOKEN>`
//! (voir `Config::token`). Réponse 200 JSON, 401/404/400
//! `{"error": "...", "code": "..."}` ; textes dans la langue de `Accept-Language` (voir `i18n`).

use crate::Agent;
use crate::config::conf;
use crate::error::{OpError, err};
use crate::i18n::{self, Lang};
use crate::ops;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::sync::Arc;
use subtle::ConstantTimeEq;

pub fn router(agent: Arc<Agent>) -> Router {
    Router::new().fallback(handle).layer(DefaultBodyLimit::max(64 * 1024 * 1024)).with_state(agent)
}

fn reply(code: StatusCode, body: Value) -> Response {
    (code, [(header::CONTENT_TYPE, "application/json")], body.to_string()).into_response()
}

fn error(status: StatusCode, e: OpError) -> Response {
    let text = if e.0.is_empty() { i18n::t!("erreur", "error") } else { e.0 };
    reply(status, json!({ "error": text, "code": e.1 }))
}

/// Sans jeton configuré, tout est refusé.
fn authorized(headers: &HeaderMap) -> bool {
    let Some(token) = conf().token() else {
        return false;
    };
    let expected = format!("Bearer {token}");
    let got = headers.get(header::AUTHORIZATION).map(|v| v.as_bytes()).unwrap_or_default();
    got.len() == expected.len() && bool::from(got.ct_eq(expected.as_bytes()))
}

/// Toute la réponse est dans la langue de la requête
async fn handle(State(agent): State<Arc<Agent>>, method: Method, headers: HeaderMap, body: Bytes) -> Response {
    let lang = Lang::from_headers(&headers);
    i18n::scope(lang, answer(agent, lang, method, headers, body)).await
}

async fn answer(agent: Arc<Agent>, lang: Lang, method: Method, headers: HeaderMap, body: Bytes) -> Response {
    if method != Method::POST {
        return error(
            StatusCode::NOT_IMPLEMENTED,
            OpError::new("unsupported_method", format!("Unsupported method ('{method}')")),
        );
    }
    if !authorized(&headers) {
        return error(StatusCode::UNAUTHORIZED, err!(unauthorized, "non autorisé", "unauthorized"));
    }
    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return error(StatusCode::BAD_REQUEST, OpError::new("invalid_request", e.to_string())),
    };
    let Some(req) = req.as_object() else {
        return error(
            StatusCode::BAD_REQUEST,
            err!(invalid_request, "requête invalide (objet JSON attendu)", "invalid request (JSON object expected)"),
        );
    };
    let op = req.get("op").and_then(Value::as_str).unwrap_or("");
    let args = match req.get("args") {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(v) if !crate::py::truthy(v) => serde_json::Map::new(),
        Some(_) => return error(StatusCode::BAD_REQUEST, OpError::new("invalid_request", "argument after ** must be a mapping")),
    };
    // Tâche à part : si le hub coupe la connexion (délai côté client), l'opération va quand même au bout
    // (un `docker compose up` ou une conversion de boîte ne s'arrête pas au milieu), comme les threads Python
    let op = op.to_string();
    let task = tokio::spawn(i18n::scope(lang, async move { ops::dispatch(&agent, &op, args).await }));
    match task.await {
        Err(e) => {
            error(StatusCode::INTERNAL_SERVER_ERROR, err!(internal, "opération interrompue : {e}", "operation interrupted: {e}"))
        }
        Ok(None) => error(StatusCode::NOT_FOUND, err!(unknown_operation, "opération inconnue", "unknown operation")),
        Ok(Some(Ok(v))) => reply(StatusCode::OK, v),
        Ok(Some(Err(e))) => error(StatusCode::BAD_REQUEST, e),
    }
}
