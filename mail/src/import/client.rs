//! Client JMAP de Stalwart pour la migration (clé d'API admin, qui ouvre tous les comptes : `accountId` = id
//! Stalwart). Objets de gestion `x:Domain` / `x:Account` (capacité `urn:stalwart:jmap`, comme stalwart-cli et
//! l'agent du hub), JMAP mail de chaque compte, téléchargement et envoi de blobs.
//!
//! La clé n'est jamais journalisée ni affichée : elle ne sort de cette structure que dans l'en-tête
//! `Authorization` (marqué sensible par reqwest). Pas de `Debug`.

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::time::Duration;
use tokio::sync::Semaphore;

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";
pub const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
pub const ADMIN: &str = "urn:stalwart:jmap";

/// Essais par requête (429, 5xx, réseau)
const ATTEMPTS: u32 = 6;
/// Pages d'`Email/query` demandées (le serveur peut en rendre moins)
const QUERY_PAGE: usize = 500;

pub struct Client {
    http: reqwest::Client,
    base: String,
    key: String,
    /// Requêtes simultanées (Stalwart en accepte 4 par compte)
    sem: Semaphore,
    /// `maxObjectsInGet` de la session (taille des lots de /get)
    pub page: usize,
    retry_base: Duration,
}

#[derive(Clone, Debug)]
pub struct SrcAlias {
    pub local: String,
    pub domain_id: String,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub struct SrcAccount {
    pub id: String,
    pub group: bool,
    pub address: String,
    pub name: String,
    pub aliases: Vec<SrcAlias>,
    /// Boîtes d'équipe dont ce compte est membre
    pub member_of: Vec<String>,
    /// Octets, 0 = pas de quota chez Stalwart
    pub quota: i64,
}

#[derive(Clone, Debug)]
pub struct SrcMailbox {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub role: Option<String>,
    pub sort_order: i64,
    pub total_emails: i64,
    /// Comptes avec qui ce dossier est partagé
    pub share_with: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SrcEmail {
    pub id: String,
    pub blob_id: String,
    pub thread_id: String,
    pub mailbox_ids: Vec<String>,
    pub keywords: Vec<String>,
    pub received_at: i64,
    pub size: i64,
}

#[derive(Clone, Debug)]
pub struct SrcIdentity {
    pub id: String,
    pub name: String,
    pub email: String,
    pub reply_to: Option<Value>,
    pub bcc: Option<Value>,
    pub text_signature: String,
    pub html_signature: String,
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

/// Clés à `true` d'un objet JMAP (`{"a": true}`) ou éléments d'une liste (`["a"]`)
fn set_of(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Object(m)) => {
            m.iter().filter(|(_, x)| !matches!(x, Value::Bool(false) | Value::Null)).map(|(k, _)| k.clone()).collect()
        }
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        _ => vec![],
    }
}

/// Date JMAP (RFC 3339) → secondes UTC
pub fn parse_date(s: &str) -> Option<i64> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok().map(|d| d.unix_timestamp())
}

pub fn format_date(t: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(t)
        .ok()
        .and_then(|d| d.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

/// Quota d'un compte Stalwart : nombre direct, ou valeur d'octets d'un objet de quotas
fn quota_of(a: &Value) -> i64 {
    let num = |v: &Value| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)).filter(|n| *n > 0);
    if let Some(n) = a.get("quota").and_then(num) {
        return n;
    }
    for k in ["quota", "quotas"] {
        if let Some(Value::Object(m)) = a.get(k) {
            for name in ["maxDiskQuota", "diskQuota", "storage", "octets", "maxStorage", "mail"] {
                if let Some(n) = m.get(name).and_then(num) {
                    return n;
                }
            }
        }
    }
    0
}

pub fn parse_account(a: &Value, domains: &std::collections::HashMap<String, String>) -> Option<SrcAccount> {
    let id = s(a, "id");
    if id.is_empty() {
        return None;
    }
    let mut address = s(a, "emailAddress").trim().to_ascii_lowercase();
    if address.is_empty() {
        let local = s(a, "name");
        let domain = domains.get(&s(a, "domainId"))?;
        address = format!("{local}@{domain}").to_ascii_lowercase();
    }
    let aliases_raw: Vec<Value> = match a.get("aliases") {
        Some(Value::Object(m)) => m.values().cloned().collect(),
        Some(Value::Array(l)) => l.clone(),
        _ => vec![],
    };
    let aliases = aliases_raw
        .iter()
        .map(|x| SrcAlias {
            local: s(x, "name").trim().to_ascii_lowercase(),
            domain_id: x.get("domainId").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| s(a, "domainId")),
            enabled: x.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        })
        .filter(|x| !x.local.is_empty())
        .collect();
    Some(SrcAccount {
        group: a.get("@type").and_then(Value::as_str) == Some("Group"),
        address,
        name: s(a, "description").trim().to_string(),
        aliases,
        member_of: set_of(a.get("memberGroupIds")),
        quota: quota_of(a),
        id,
    })
}

impl Client {
    /// Ouvre la session JMAP (taille des pages) ; `concurrency` requêtes au plus en même temps
    pub async fn connect(base: &str, key: String, concurrency: usize, retry_base: Duration) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent("hub-mail-import")
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(300))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let mut c = Self {
            http,
            base: base.trim_end_matches('/').to_string(),
            key,
            sem: Semaphore::new(concurrency.clamp(1, 4)),
            page: 200,
            retry_base,
        };
        let session: Value = serde_json::from_slice(&c.fetch("JMAP session", |h, b| h.get(format!("{b}/jmap/session"))).await?)
            .context("unreadable JMAP session")?;
        if let Some(n) =
            session.pointer(&format!("/capabilities/{}/maxObjectsInGet", CORE.replace('/', "~1"))).and_then(Value::as_u64)
        {
            c.page = (n as usize).clamp(1, 500);
        }
        Ok(c)
    }

    /// Requête avec nouveaux essais (429, 5xx, coupure) ; le corps entier est lu sous le même permis
    async fn fetch(&self, what: &str, build: impl Fn(&reqwest::Client, &str) -> reqwest::RequestBuilder) -> Result<Bytes> {
        let _permit = self.sem.acquire().await.map_err(|_| anyhow!("client closed"))?;
        let mut delay = self.retry_base;
        let mut last = String::new();
        for attempt in 1..=ATTEMPTS {
            let r = build(&self.http, &self.base).bearer_auth(&self.key).send().await;
            let mut wait = delay;
            match r {
                Ok(res) if res.status().is_success() => match res.bytes().await {
                    Ok(b) => return Ok(b),
                    Err(e) => last = format!("read interrupted ({})", e.without_url()),
                },
                Ok(res)
                    if res.status() == reqwest::StatusCode::UNAUTHORIZED || res.status() == reqwest::StatusCode::FORBIDDEN =>
                {
                    bail!("{what}: access denied by Stalwart (HTTP {}), wrong API key?", res.status().as_u16())
                }
                Ok(res) if res.status() == reqwest::StatusCode::TOO_MANY_REQUESTS || res.status().is_server_error() => {
                    last = format!("HTTP {}", res.status().as_u16());
                    if let Some(s) =
                        res.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok())
                    {
                        wait = wait.max(Duration::from_secs(s.min(60)));
                    }
                }
                Ok(res) => bail!("{what}: HTTP {}", res.status().as_u16()),
                Err(e) => last = e.without_url().to_string(),
            }
            if attempt < ATTEMPTS {
                tokio::time::sleep(wait).await;
                delay = (delay * 2).min(Duration::from_secs(10));
            }
        }
        bail!("{what}: giving up after {ATTEMPTS} attempts ({last})")
    }

    /// Requête JMAP : arguments de réponse de chaque appel, dans l'ordre ; erreur si l'un échoue
    pub async fn jmap(&self, using: &[&str], calls: Vec<(String, Value)>) -> Result<Vec<Value>> {
        let names: Vec<String> = calls.iter().map(|(m, _)| m.clone()).collect();
        let body = json!({
            "using": using,
            "methodCalls": calls.into_iter().enumerate().map(|(i, (m, a))| json!([m, a, i.to_string()])).collect::<Vec<_>>(),
        });
        let what = names.join(" + ");
        let raw = self.fetch(&what, |h, b| h.post(format!("{b}/jmap/")).json(&body)).await?;
        let v: Value = serde_json::from_slice(&raw).with_context(|| format!("{what}: unreadable response"))?;
        let mut out = Vec::new();
        for r in v.get("methodResponses").and_then(Value::as_array).into_iter().flatten() {
            let name = r.get(0).and_then(Value::as_str).unwrap_or("");
            let args = r.get(1).cloned().unwrap_or(Value::Null);
            if name == "error" {
                bail!("{what}: JMAP error {} {}", s(&args, "type"), s(&args, "description"));
            }
            out.push(args);
        }
        if out.len() != names.len() {
            bail!("{what}: {} responses for {} calls", out.len(), names.len());
        }
        Ok(out)
    }

    /// Tous les objets de gestion `x:<object>` (toutes propriétés), par pages (ancre sur le dernier id)
    pub async fn objects(&self, object: &str) -> Result<Vec<Value>> {
        let (q, g) = (format!("x:{object}/query"), format!("x:{object}/get"));
        let page = self.page;
        let mut args = json!({ "filter": {}, "limit": page, "calculateTotal": true });
        let mut out: Vec<Value> = Vec::new();
        let mut seen = HashSet::new();
        let mut total: Option<usize> = None;
        loop {
            let r = self
                .jmap(
                    &[CORE, ADMIN],
                    vec![
                        (q.clone(), args.clone()),
                        (g.clone(), json!({ "#ids": { "resultOf": "0", "name": q, "path": "/ids" }, "properties": null })),
                    ],
                )
                .await?;
            total = total.or_else(|| r[0].get("total").and_then(Value::as_u64).map(|t| t as usize));
            let rows: Vec<Value> = r[1].get("list").and_then(Value::as_array).cloned().unwrap_or_default();
            let n = r[0].get("ids").and_then(Value::as_array).map_or(0, Vec::len);
            let last =
                r[0].get("ids").and_then(Value::as_array).and_then(|l| l.last()).and_then(Value::as_str).map(str::to_string);
            for row in rows {
                if seen.insert(s(&row, "id")) {
                    out.push(row);
                }
            }
            // Page pleine, ou moins d'objets que le total annoncé (pages plafonnées par le serveur) : suite
            match last {
                Some(id) if n >= page || total.is_some_and(|t| out.len() < t) => {
                    args = json!({ "filter": {}, "limit": page, "anchor": id, "anchorOffset": 1 })
                }
                _ => return Ok(out),
            }
        }
    }

    pub async fn mailboxes(&self, account: &str) -> Result<Vec<SrcMailbox>> {
        let r = self
            .jmap(
                &[CORE, MAIL],
                vec![(
                    "Mailbox/get".into(),
                    json!({ "accountId": account, "properties": ["id", "name", "parentId", "role", "sortOrder", "totalEmails", "shareWith"] }),
                )],
            )
            .await?;
        Ok(r[0]
            .get("list")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|m| SrcMailbox {
                id: s(m, "id"),
                name: s(m, "name"),
                parent_id: m.get("parentId").and_then(Value::as_str).map(str::to_string),
                role: m.get("role").and_then(Value::as_str).map(str::to_ascii_lowercase),
                sort_order: m.get("sortOrder").and_then(Value::as_i64).unwrap_or(0),
                total_emails: m.get("totalEmails").and_then(Value::as_i64).unwrap_or(0),
                share_with: match m.get("shareWith") {
                    Some(Value::Object(o)) => o.iter().filter(|(_, v)| !v.is_null()).map(|(k, _)| k.clone()).collect(),
                    _ => vec![],
                },
            })
            .filter(|m| !m.id.is_empty())
            .collect())
    }

    /// Ids de tous les messages d'un compte (par position ; le serveur peut plafonner la page)
    pub async fn email_ids(&self, account: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut pos = 0usize;
        loop {
            let r = self
                .jmap(
                    &[CORE, MAIL],
                    vec![(
                        "Email/query".into(),
                        json!({ "accountId": account, "position": pos, "limit": QUERY_PAGE, "calculateTotal": true }),
                    )],
                )
                .await?;
            let ids: Vec<String> = r[0]
                .get("ids")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            let total = r[0].get("total").and_then(Value::as_u64).map(|t| t as usize);
            if ids.is_empty() {
                break;
            }
            pos += ids.len();
            for id in ids {
                if seen.insert(id.clone()) {
                    out.push(id);
                }
            }
            // Sans total, on continue jusqu'à une page vide (le serveur peut plafonner la taille des pages)
            if total.is_some_and(|t| pos >= t) {
                break;
            }
        }
        Ok(out)
    }

    /// Métadonnées d'un lot de messages ; ids inconnus de Stalwart à part (`notFound`)
    pub async fn emails(&self, account: &str, ids: &[String]) -> Result<(Vec<SrcEmail>, Vec<String>)> {
        let r = self
            .jmap(
                &[CORE, MAIL],
                vec![(
                    "Email/get".into(),
                    json!({ "accountId": account, "ids": ids,
                            "properties": ["id", "blobId", "threadId", "mailboxIds", "keywords", "receivedAt", "size"] }),
                )],
            )
            .await?;
        let list = r[0]
            .get("list")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|e| SrcEmail {
                id: s(e, "id"),
                blob_id: s(e, "blobId"),
                thread_id: s(e, "threadId"),
                mailbox_ids: set_of(e.get("mailboxIds")),
                keywords: set_of(e.get("keywords")),
                received_at: e.get("receivedAt").and_then(Value::as_str).and_then(parse_date).unwrap_or(0),
                size: e.get("size").and_then(Value::as_i64).unwrap_or(0),
            })
            .filter(|e| !e.id.is_empty() && !e.blob_id.is_empty())
            .collect();
        let not_found = r[0]
            .get("notFound")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        Ok((list, not_found))
    }

    pub async fn identities(&self, account: &str) -> Result<Vec<SrcIdentity>> {
        let r = self.jmap(&[CORE, MAIL, SUBMISSION], vec![("Identity/get".into(), json!({ "accountId": account }))]).await?;
        Ok(r[0]
            .get("list")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|i| SrcIdentity {
                id: s(i, "id"),
                name: s(i, "name"),
                email: s(i, "email").trim().to_ascii_lowercase(),
                reply_to: i.get("replyTo").filter(|v| !v.is_null()).cloned(),
                bcc: i.get("bcc").filter(|v| !v.is_null()).cloned(),
                text_signature: s(i, "textSignature"),
                html_signature: s(i, "htmlSignature"),
            })
            .filter(|i| !i.id.is_empty() && !i.email.is_empty())
            .collect())
    }

    /// Message brut (blob)
    pub async fn download(&self, account: &str, blob: &str) -> Result<Bytes> {
        let enc = |x: &str| percent_encoding::utf8_percent_encode(x, percent_encoding::NON_ALPHANUMERIC).to_string();
        let path = format!("/jmap/download/{}/{}/m.eml?accept=message/rfc822", enc(account), enc(blob));
        self.fetch(&format!("downloading blob {blob}"), |h, b| h.get(format!("{b}{path}"))).await
    }

    /// Envoi d'un brut (retour arrière) : id du blob chez Stalwart
    pub async fn upload(&self, account: &str, raw: Bytes) -> Result<String> {
        let enc = percent_encoding::utf8_percent_encode(account, percent_encoding::NON_ALPHANUMERIC).to_string();
        let r = self
            .fetch("uploading a message", |h, b| {
                h.post(format!("{b}/jmap/upload/{enc}/")).header("Content-Type", "message/rfc822").body(raw.clone())
            })
            .await?;
        let v: Value = serde_json::from_slice(&r).context("unreadable upload response")?;
        let id = s(&v, "blobId");
        if id.is_empty() {
            bail!("uploading a message: no blobId in the response");
        }
        Ok(id)
    }

    /// `Email/import` d'un blob envoyé : id du message créé (ou déjà présent, `alreadyExists`)
    pub async fn import_email(
        &self,
        account: &str,
        blob: &str,
        mailbox: &str,
        keywords: &[String],
        received_at: i64,
    ) -> Result<String> {
        let kw: Map<String, Value> = keywords.iter().map(|k| (k.clone(), Value::Bool(true))).collect();
        let r = self
            .jmap(
                &[CORE, MAIL],
                vec![(
                    "Email/import".into(),
                    json!({ "accountId": account, "emails": { "r": {
                        "blobId": blob, "mailboxIds": { mailbox: true }, "keywords": kw, "receivedAt": format_date(received_at) } } }),
                )],
            )
            .await?;
        if let Some(id) = r[0].pointer("/created/r/id").and_then(Value::as_str) {
            return Ok(id.to_string());
        }
        let err = r[0].pointer("/notCreated/r").cloned().unwrap_or(Value::Null);
        if s(&err, "type") == "alreadyExists"
            && let Some(id) = err.get("existingId").and_then(Value::as_str)
        {
            return Ok(id.to_string());
        }
        bail!("Email/import refused: {} {}", s(&err, "type"), s(&err, "description"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lecture_des_comptes() {
        let domains = [("b".to_string(), "example.com".to_string())].into_iter().collect();
        let a = parse_account(
            &json!({ "id": "g", "@type": "User", "name": "alice", "domainId": "b", "description": "Alice",
                     "aliases": { "0": { "name": "Postmaster", "domainId": "b", "enabled": true } },
                     "memberGroupIds": { "l": true, "x": false }, "quota": 1000 }),
            &domains,
        )
        .unwrap();
        assert_eq!(a.address, "alice@example.com");
        assert_eq!(a.aliases[0].local, "postmaster");
        assert_eq!(a.member_of, vec!["l"]);
        assert_eq!(a.quota, 1000);
        assert!(!a.group);
        let g = parse_account(
            &json!({ "id": "q", "@type": "Group", "emailAddress": "C@x.fr", "memberGroupIds": ["l", "s"] }),
            &domains,
        )
        .unwrap();
        assert!(g.group && g.address == "c@x.fr" && g.member_of == vec!["l", "s"] && g.quota == 0);
        assert_eq!(quota_of(&json!({ "quotas": { "maxDiskQuota": 5 } })), 5);
        assert_eq!(parse_date("2026-10-16T12:00:00Z"), Some(1_792_152_000));
        assert_eq!(format_date(1_792_152_000), "2026-10-16T12:00:00Z");
    }
}
