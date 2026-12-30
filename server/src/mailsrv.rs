//! Gestion des boîtes mail : chez Stalwart par l'agent de l'hôte (`mail_*`), ou, après la bascule complète
//! (`MAIL_HUB_DOMAINS=*`), sur le serveur mail du hub par son API interne (`/admin/*`, `MAIL_API_SECRET`).
//! Mêmes opérations, mêmes arguments et mêmes réponses (`MailList`…) dans les deux cas : `actions.rs` et
//! `pages.rs` ne voient pas la différence.

use crate::agent::AgentError;
use crate::state::AppState;
use crate::tl;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::time::Duration;

/// Opération de gestion des boîtes (noms des opérations de l'agent)
pub async fn call<T: DeserializeOwned>(st: &AppState, op: &str, args: Value, timeout: Duration) -> Result<T, AgentError> {
    if !st.cfg.mail_full() {
        return st.agent.call(op, args, timeout).await;
    }
    let v = tokio::time::timeout(timeout, admin(st, op, &args, timeout))
        .await
        .map_err(|_| AgentError::from(tl!("serveur mail : délai dépassé", "mail server: timed out")))??;
    serde_json::from_value(v)
        .map_err(|e| AgentError::from(tl!("serveur mail : réponse inattendue ({e})", "mail server: unexpected response ({e})")))
}

pub async fn value(st: &AppState, op: &str, args: Value) -> Result<Value, AgentError> {
    call(st, op, args, crate::agent::DEFAULT_TIMEOUT).await
}

fn seg(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// Traduction d'une opération de l'agent en appel de l'API de gestion du serveur mail
async fn admin(st: &AppState, op: &str, args: &Value, timeout: Duration) -> Result<Value, AgentError> {
    let s = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
    let action = || if s("action") == "remove" { "remove" } else { "add" };
    let (method, path, body) = match op {
        "mail_list" => (Method::GET, "/admin/accounts".to_string(), None),
        "mail_create" => (Method::POST, "/admin/accounts".into(), Some(args.clone())),
        // Disponibilité d'adresses (formulaire de création) : pas d'équivalent chez l'agent
        "mail_check" => (Method::POST, "/admin/check".into(), Some(json!({ "addresses": args["addresses"] }))),
        "mail_alias" => (
            Method::POST,
            format!("/admin/accounts/{}/aliases", seg(&s("account_id"))),
            Some(json!({ "alias": s("alias"), "action": action() })),
        ),
        "mail_group_member" => (
            Method::POST,
            format!("/admin/accounts/{}/members", seg(&s("group_id"))),
            Some(json!({ "member": s("member").to_lowercase(), "action": action() })),
        ),
        "mail_share" => (
            Method::POST,
            format!("/admin/accounts/{}/shares", seg(&s("account_id"))),
            Some(json!({ "member": s("member").to_lowercase(), "action": action() })),
        ),
        // L'agent prenait l'adresse : l'API prend l'identifiant du compte
        "mail_to_user" => {
            let address = s("address").to_lowercase();
            let list = request(st, Method::GET, "/admin/accounts", None, timeout).await?;
            let id = list
                .get("accounts")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .find(|a| a.get("emailAddress").and_then(Value::as_str).map(str::to_lowercase).as_deref() == Some(&address))
                .and_then(|a| a.get("id").and_then(Value::as_str))
                .ok_or_else(|| AgentError::from(tl!("boîte {address} introuvable", "mailbox {address} not found")))?
                .to_string();
            (Method::POST, format!("/admin/accounts/{}/type", seg(&id)), Some(json!({ "type": "User" })))
        }
        "mail_delete" => (Method::DELETE, format!("/admin/accounts/{}", seg(&s("account_id"))), None),
        _ => return Err(AgentError::from(tl!("opération mail inconnue : {op}", "unknown mail operation: {op}"))),
    };
    request(st, method, &path, body, timeout).await
}

/// Appel JSON de l'API interne ; une erreur `{"error": …}` remonte telle quelle (message montré à l'admin)
async fn request(st: &AppState, method: Method, path: &str, body: Option<Value>, timeout: Duration) -> Result<Value, AgentError> {
    let mut rb = st
        .http
        .request(method, format!("{}{path}", st.cfg.mail_api_url))
        .bearer_auth(&st.cfg.mail_api_secret)
        .header("Accept-Language", crate::i18n::lang().code())
        .timeout(timeout);
    if let Some(b) = body {
        rb = rb.json(&b);
    }
    let res =
        rb.send().await.map_err(|e| AgentError::from(tl!("serveur mail injoignable : {e}", "mail server unreachable: {e}")))?;
    let status = res.status();
    let v: Value = res.json().await.map_err(|_| {
        AgentError::from(tl!("serveur mail : réponse invalide ({})", "mail server: invalid response ({})", status.as_u16()))
    })?;
    if status.is_success() {
        Ok(v)
    } else {
        Err(AgentError::answered(&v)
            .unwrap_or_else(|| tl!("serveur mail : HTTP {}", "mail server: HTTP {}", status.as_u16()).into()))
    }
}
