//! Erreur d'opération : renvoyée au hub en 400 `{"error": "<texte>", "code": "<code>"}`. Le texte est dans la langue de
//! la requête ; le code (`snake_case`) est stable : c'est lui que le hub compare.

use std::fmt;

/// Texte, puis code
#[derive(Debug, Clone, PartialEq)]
pub struct OpError(pub String, pub &'static str);

pub type Res<T> = Result<T, OpError>;

impl OpError {
    pub fn new(code: &'static str, text: impl Into<String>) -> Self {
        OpError(text.into(), code)
    }

    /// Erreur que le hub n'a pas à distinguer (texte d'une commande, d'une bibliothèque…)
    pub fn failed(text: impl Into<String>) -> Self {
        OpError::new("failed", text)
    }
}

impl fmt::Display for OpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OpError {}

/// `err!(unknown_stack, "stack inconnue", "unknown stack")` : code, texte français, texte anglais (et arguments).
macro_rules! err {
    ($code:ident, $fr:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        $crate::error::OpError::new(stringify!($code), $crate::i18n::t!($fr, $en $(, $arg)*))
    };
}
pub(crate) use err;

/// Sort de la fonction avec une erreur : `bail!(code, "français", "anglais")` comme `err!`, ou `bail!("...")` pour un
/// texte qui n'a pas de traduction (code `failed`).
macro_rules! bail {
    ($code:ident, $($t:tt)*) => {
        return Err($crate::error::err!($code, $($t)*))
    };
    ($($t:tt)*) => {
        return Err($crate::error::OpError::failed(format!($($t)*)))
    };
}
pub(crate) use bail;

impl From<std::io::Error> for OpError {
    fn from(e: std::io::Error) -> Self {
        OpError::new("internal", e.to_string())
    }
}

impl From<serde_json::Error> for OpError {
    fn from(e: serde_json::Error) -> Self {
        OpError::new("internal", e.to_string())
    }
}

impl From<rusqlite::Error> for OpError {
    fn from(e: rusqlite::Error) -> Self {
        err!(internal, "SQLite : {e}", "SQLite: {e}")
    }
}

impl From<reqwest::Error> for OpError {
    fn from(e: reqwest::Error) -> Self {
        // Sans l'URL : elle peut contenir un secret (webhook Discord)
        OpError::failed(e.without_url().to_string())
    }
}

impl From<bollard::errors::Error> for OpError {
    fn from(e: bollard::errors::Error) -> Self {
        match e {
            bollard::errors::Error::DockerResponseServerError { message, .. } => OpError::new("docker_error", message),
            other => err!(docker_error, "Docker : {other}", "Docker: {other}"),
        }
    }
}

impl From<tokio::task::JoinError> for OpError {
    fn from(e: tokio::task::JoinError) -> Self {
        err!(internal, "tâche interrompue : {e}", "task interrupted: {e}")
    }
}
