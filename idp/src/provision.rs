//! First-run provisioning, called by the hub binary at each start: its own OIDC client and admin API token, so that the
//! installer does not create them by hand.
//!
//! The database only stores digests of secrets, so what is generated here is also kept sealed (AES-256-GCM, key derived
//! from `IDP_SECRET_KEY`) in `hub_credentials`: each call returns the same values. A client that already exists and was
//! not created here (hand-made, with its `OIDC_CLIENT_SECRET`) is never touched.

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::json;
use url::Url;

use crate::audit::{self, Event};
use crate::crypto::{Sealer, ct_eq, random_token, token_hash};
use crate::db::now;
use crate::model::app_group;
use crate::web::AppState;

/// Name of the hub's API token (`api-token list`); not `hub`, which hand-made installs already use.
pub const API_TOKEN_NAME: &str = "hub-auto";

/// Paths of the hub under its public URL (`server/src/config.rs`)
const CALLBACK_PATH: &str = "/api/auth/callback";
const LOGOUT_PATH: &str = "/login";

/// No `Debug`: holds secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct HubCredentials {
    pub client_id: String,
    /// `None`: the client existed before and was not created here; keep using the configured `OIDC_CLIENT_SECRET`
    pub client_secret: Option<String>,
    /// For `Authorization: Bearer` on `/api/v1`
    pub api_token: String,
}

fn sealed(c: &Connection, sealer: &Sealer, name: &str) -> Result<Option<String>> {
    let row: Option<Vec<u8>> =
        c.query_row("SELECT sealed FROM hub_credentials WHERE name = ?", [name], |r| r.get(0)).optional()?;
    row.map(|b| {
        let plain = sealer.open(name.as_bytes(), &b).with_context(|| format!("hub credential {name}"))?;
        String::from_utf8(plain).context("hub credential")
    })
    .transpose()
}

fn seal(c: &Connection, sealer: &Sealer, name: &str, value: &str) -> Result<()> {
    c.execute(
        "INSERT INTO hub_credentials (name, sealed, created_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(name) DO UPDATE SET sealed = ?2, created_at = ?3",
        params![name, sealer.seal(name.as_bytes(), value.as_bytes())?, now()],
    )?;
    Ok(())
}

/// `uris` with the one ending in `path` replaced by `wanted` (the hub's public URL may change); others kept.
fn with_uri(uris: &str, path: &str, wanted: &str) -> String {
    let mut list: Vec<String> = serde_json::from_str(uris).unwrap_or_default();
    list.retain(|u| u != wanted && Url::parse(u).map(|x| x.path() != path).unwrap_or(true));
    list.insert(0, wanted.to_string());
    json!(list).to_string()
}

/// Makes sure the hub's app and OIDC client `client_id` (usually `hub`) and its API token exist, for a hub served at
/// `public_url`. Idempotent; safe to call at every start.
pub async fn ensure_hub(s: &AppState, public_url: &str, client_id: &str) -> Result<HubCredentials> {
    let public_url = public_url.trim_end_matches('/');
    let url = Url::parse(public_url).context("PUBLIC_URL is not a valid URL")?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1"));
    if !(url.scheme() == "https" || url.scheme() == "http" && local) || url.path() != "/" || url.query().is_some() {
        bail!("PUBLIC_URL must be an https origin (https://host), without a path");
    }
    if !crate::model::valid_slug(client_id) || client_id == crate::model::ADMINS {
        bail!("invalid OIDC client id ([a-z0-9-]+)");
    }
    let (redirect, logout) = (format!("{public_url}{CALLBACK_PATH}"), format!("{public_url}{LOGOUT_PATH}"));
    let sealer = Sealer::new(&s.cfg.secret_key, "hub-credentials");
    let secret_name = format!("oidc:{client_id}");
    let mut created: Vec<&str> = vec![];

    let creds = {
        let mut c = s.db.conn();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let client: Option<(Option<Vec<u8>>, String, String)> = tx
            .query_row(
                "SELECT secret_hash, redirect_uris, post_logout_uris FROM oidc_clients WHERE client_id = ?",
                [client_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let ours = sealed(&tx, &sealer, &secret_name)?;
        let client_secret = match (client, ours) {
            (Some((_, uris, _)), None) => {
                if !serde_json::from_str::<Vec<String>>(&uris).unwrap_or_default().contains(&redirect) {
                    tracing::warn!(client_id, "existing OIDC client left as is, but {redirect} is not among its redirect URIs");
                }
                None
            }
            (Some((hash, uris, logouts)), Some(secret)) => {
                // Secret changed through the API since: a new one, rather than putting the old one back
                let secret = if hash.is_some_and(|h| ct_eq(&h, &token_hash(&secret))) { secret } else { new_secret() };
                seal(&tx, &sealer, &secret_name, &secret)?;
                tx.execute(
                    "UPDATE oidc_clients SET secret_hash = ?, redirect_uris = ?, post_logout_uris = ? WHERE client_id = ?",
                    params![
                        token_hash(&secret),
                        with_uri(&uris, CALLBACK_PATH, &redirect),
                        with_uri(&logouts, LOGOUT_PATH, &logout),
                        client_id
                    ],
                )?;
                Some(secret)
            }
            (None, _) => {
                // Open to every account: the hub itself decides what each one sees
                tx.execute(
                    "INSERT INTO apps (slug, name, launch_url, open_to_all, created_at) VALUES (?, ?, ?, 1, ?)
                     ON CONFLICT(slug) DO NOTHING",
                    params![client_id, s.cfg.site_name, public_url, now()],
                )?;
                tx.execute(
                    "INSERT INTO groups (name, created_at) VALUES (?, ?) ON CONFLICT DO NOTHING",
                    params![app_group(client_id), now()],
                )?;
                let app: i64 = tx.query_row("SELECT id FROM apps WHERE slug = ?", [client_id], |r| r.get(0))?;
                let other: bool =
                    tx.query_row("SELECT EXISTS (SELECT 1 FROM oidc_clients WHERE app_id = ?)", [app], |r| r.get(0))?;
                if other {
                    bail!("app {client_id} already has an OIDC client with another client_id: set OIDC_CLIENT_ID to it");
                }
                let secret = new_secret();
                seal(&tx, &sealer, &secret_name, &secret)?;
                tx.execute(
                    "INSERT INTO oidc_clients (client_id, app_id, secret_hash, redirect_uris, post_logout_uris, require_pkce, created_at)
                     VALUES (?, ?, ?, ?, ?, 1, ?)",
                    params![
                        client_id,
                        app,
                        token_hash(&secret),
                        json!([redirect]).to_string(),
                        json!([logout]).to_string(),
                        now()
                    ],
                )?;
                created.push("oidc_client");
                Some(secret)
            }
        };

        // API token: reused only while its digest is still registered (a revoked token never comes back)
        let known = sealed(&tx, &sealer, API_TOKEN_NAME)?;
        let valid = match &known {
            Some(t) => tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM api_tokens WHERE name = ? AND hash = ?)",
                params![API_TOKEN_NAME, token_hash(t)],
                |r| r.get(0),
            )?,
            None => false,
        };
        let api_token = match known {
            Some(t) if valid => t,
            _ => {
                let t = format!("idp_{}", random_token());
                seal(&tx, &sealer, API_TOKEN_NAME, &t)?;
                tx.execute(
                    "INSERT INTO api_tokens (name, hash, created_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT(name) DO UPDATE SET hash = ?2, created_at = ?3, last_used = NULL",
                    params![API_TOKEN_NAME, token_hash(&t), now()],
                )?;
                created.push("api_token");
                t
            }
        };
        tx.commit()?;
        HubCredentials { client_id: client_id.to_string(), client_secret, api_token }
    };
    s.catalog.reload(&s.db).await?;
    if !created.is_empty() {
        audit::log(&s.db, Event::new("admin").detail(json!({ "op": "provision", "by": "hub", "created": created }))).await;
    }
    Ok(creds)
}

fn new_secret() -> String {
    format!("{}{}", random_token(), random_token())
}
