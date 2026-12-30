//! Réponses d'erreur JSON des endpoints, et résultat des actions (`ActionResult` de la version Next).

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::json;

use crate::i18n::Text;
use crate::{t, tl};

#[derive(Debug)]
pub enum ApiError {
    /// Pas de session valide
    Unauthorized,
    /// Connecté mais pas admin (ou pas d'accès au CDN)
    Forbidden(String),
    NotFound(String),
    BadRequest(String),
    Internal(Text),
    /// Statut et message choisis par l'appelant (routes du CDN)
    Status(StatusCode, String),
}

/// Message montré à la place d'une erreur interne pour qui n'est pas admin (URL internes, détails de l'agent)
pub fn server_error() -> Text {
    tl!(
        "Erreur côté serveur (agent ou serveur d'identité injoignable).",
        "Server-side error (host agent or identity server unreachable)."
    )
}

pub fn unauthorized() -> String {
    t!("Non connecté", "Not signed in")
}

impl ApiError {
    pub fn bad(msg: impl Into<String>) -> Self {
        Self::BadRequest(msg.into())
    }

    /// Erreur interne masquée pour les non-admins (détail gardé dans les logs)
    pub fn public(self, admin: bool) -> Self {
        match self {
            ApiError::Internal(m) if !admin => {
                tracing::error!("request failed: {}", m.log);
                ApiError::Internal(server_error())
            }
            e => e,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, unauthorized()),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, m),
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, m),
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            ApiError::Status(s, m) => (s, m),
            ApiError::Internal(m) => {
                tracing::error!("request failed: {}", m.log);
                (StatusCode::INTERNAL_SERVER_ERROR, m.shown)
            }
        };
        (status, [("Cache-Control", "no-store")], Json(json!({ "error": msg }))).into_response()
    }
}

impl From<crate::identity::IdpError> for ApiError {
    fn from(e: crate::identity::IdpError) -> Self {
        ApiError::Internal(e.0)
    }
}

impl From<crate::agent::AgentError> for ApiError {
    fn from(e: crate::agent::AgentError) -> Self {
        ApiError::Internal(e.text)
    }
}

/// Database and file errors are logged where they happen (cdn.rs), in English
impl From<crate::cdn::CdnError> for ApiError {
    fn from(e: crate::cdn::CdnError) -> Self {
        ApiError::Internal(Text { shown: e.0, log: "CDN operation refused or failed".into() })
    }
}

/// Résultat d'une action d'administration : toujours HTTP 200, `ok: false` + message en cas d'échec
#[derive(Serialize, Debug, Default)]
pub struct ActionResult {
    pub ok: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
    /// Temporary password of an account, shown once (never logged, never stored)
    #[serde(rename = "temporaryPassword", skip_serializing_if = "Option::is_none")]
    pub temporary_password: Option<String>,
}

impl ActionResult {
    pub fn ok(message: impl Into<String>) -> Self {
        Self { ok: true, message: message.into(), ..Default::default() }
    }
}

/// Erreur métier d'une action (message montré tel quel dans le toast)
#[derive(Debug)]
pub struct Fail(pub String);

impl<E: std::fmt::Display> From<E> for Fail {
    fn from(e: E) -> Self {
        Fail(e.to_string())
    }
}

pub fn fail<T>(msg: impl Into<String>) -> Result<T, Fail> {
    Err(Fail(msg.into()))
}

/// Comme `guarded` : une erreur devient `{ok: false, message}`
pub fn action(r: Result<ActionResult, Fail>) -> Json<ActionResult> {
    Json(r.unwrap_or_else(|Fail(message)| ActionResult { ok: false, message, ..Default::default() }))
}
