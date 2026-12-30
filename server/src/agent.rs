//! Agent privilégié de l'hôte (scripts/hub-agent.py, puis l'agent Rust) : socket unix monté dans le conteneur,
//! `POST /` `{"op", "args"}` + `Authorization: Bearer <HUB_AGENT_TOKEN>`, réponse JSON (200) ou {"error", "code"} (4xx), dans la
//! langue de la requête servie (`Accept-Language`).

use crate::i18n::Text;
use crate::tl;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
#[error("{}", .text.shown)]
pub struct AgentError {
    pub text: Text,
    /// Stable code of the refusal (`unknown_stack`…), absent from an older agent or mail server
    pub code: Option<String>,
}

impl From<Text> for AgentError {
    fn from(text: Text) -> Self {
        Self { text, code: None }
    }
}

impl AgentError {
    /// Refusal written by the agent or the mail server: `{"error": "<text>", "code": "<code>"}`
    pub fn answered(body: &Value) -> Option<Self> {
        let text = body.get("error")?.as_str()?.to_string().into();
        Some(Self { text, code: body.get("code").and_then(Value::as_str).map(str::to_string) })
    }

    /// Is it this refusal? By its code; `old` recognises the French text of an agent that sends no code
    pub fn is(&self, code: &str, old: impl Fn(&str) -> bool) -> bool {
        match &self.code {
            Some(c) => c == code,
            None => old(&self.text.shown),
        }
    }
}

#[derive(Clone)]
pub struct Agent {
    socket: PathBuf,
    token: String,
}

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

impl Agent {
    pub fn new(socket: PathBuf, token: String) -> Self {
        Self { socket, token }
    }

    pub async fn call<T: DeserializeOwned>(&self, op: &str, args: Value, timeout: Duration) -> Result<T, AgentError> {
        self.call_known(op, args, timeout)
            .await?
            .ok_or_else(|| AgentError::from(tl!("agent : opération inconnue ({op})", "host agent: unknown operation ({op})")))
    }

    /// Like `call`, for an operation an older agent may not know: `None` when it answers 404
    pub async fn call_known<T: DeserializeOwned>(
        &self,
        op: &str,
        args: Value,
        timeout: Duration,
    ) -> Result<Option<T>, AgentError> {
        let v = tokio::time::timeout(timeout, self.raw(op, args))
            .await
            .map_err(|_| AgentError::from(tl!("agent : délai dépassé", "host agent: timed out")))??;
        v.map(serde_json::from_value)
            .transpose()
            .map_err(|e| AgentError::from(tl!("agent : réponse inattendue ({e})", "host agent: unexpected response ({e})")))
    }

    pub async fn value(&self, op: &str, args: Value) -> Result<Value, AgentError> {
        self.call(op, args, DEFAULT_TIMEOUT).await
    }

    /// `None`: 404, operation unknown to this agent
    async fn raw(&self, op: &str, args: Value) -> Result<Option<Value>, AgentError> {
        if self.token.is_empty() {
            return Err(AgentError::from(tl!("agent de l'hôte non configuré", "host agent not configured")));
        }
        let stream = tokio::net::UnixStream::connect(&self.socket)
            .await
            .map_err(|e| AgentError::from(tl!("agent injoignable : {e}", "host agent unreachable: {e}")))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| AgentError::from(tl!("agent injoignable : {e}", "host agent unreachable: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let body = serde_json::to_vec(&json!({ "op": op, "args": args })).expect("JSON");
        let req = hyper::Request::post("/")
            .header("Host", "hub-agent")
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .header("Accept-Language", crate::i18n::lang().code())
            .header("Content-Length", body.len())
            .body(Full::new(Bytes::from(body)))
            .expect("requête");
        let res = sender
            .send_request(req)
            .await
            .map_err(|e| AgentError::from(tl!("agent injoignable : {e}", "host agent unreachable: {e}")))?;
        let status = res.status();
        let data =
            res.into_body().collect().await.map_err(|e| AgentError::from(tl!("agent : {e}", "host agent: {e}")))?.to_bytes();
        let json: Value = serde_json::from_slice(&data).map_err(|_| {
            AgentError::from(tl!("agent : réponse invalide ({})", "host agent: invalid response ({})", status.as_u16()))
        })?;
        if status == hyper::StatusCode::OK {
            Ok(Some(json))
        } else if status == hyper::StatusCode::NOT_FOUND {
            Ok(None)
        } else {
            Err(AgentError::answered(&json)
                .unwrap_or_else(|| tl!("agent : HTTP {}", "host agent: HTTP {}", status.as_u16()).into()))
        }
    }
}

// --- Réponses de l'agent lues par le serveur (les autres champs passent tels quels à la SPA) ------------------

/// Boîte Stalwart (`mail_list`) : `type` User (boîte d'une personne) ou Group (boîte d'équipe)
#[derive(Deserialize, Clone, Debug)]
pub struct MailAccount {
    pub id: String,
    #[serde(rename = "emailAddress")]
    pub email_address: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(rename = "type", default)]
    pub kind: String,
}

#[derive(Deserialize, Debug)]
pub struct MailList {
    pub accounts: Vec<MailAccount>,
    #[serde(default)]
    pub domains: Vec<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(default)]
pub struct StackRouter {
    pub name: String,
    pub hosts: Vec<String>,
    pub paths: Vec<String>,
    pub middlewares: Vec<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(default)]
pub struct StackContainer {
    pub state: String,
}

#[derive(Deserialize, Default, Debug)]
#[serde(default)]
pub struct StackPort {
    pub published: String,
    pub protocol: String,
}

/// Stack de `stacks` : conteneurs, routeurs Traefik, ports publiés
#[derive(Deserialize, Default, Debug)]
#[serde(default, rename_all = "camelCase")]
pub struct Stack {
    pub name: String,
    pub containers: Vec<StackContainer>,
    pub routers: Vec<StackRouter>,
    pub ports: Vec<StackPort>,
    pub sso_locked: bool,
}

#[derive(Deserialize, Debug)]
pub struct Stacks {
    pub stacks: Vec<Stack>,
}

/// Comma-separated ID list kept in a stack's `.env` (`env_lists`), configured on the agent's side
#[derive(Deserialize, Debug)]
pub struct EnvList {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub ids: Vec<String>,
}

#[derive(Deserialize, Debug)]
pub struct EnvLists {
    pub lists: Vec<EnvList>,
}
