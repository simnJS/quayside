//! Gestion des boîtes pour le hub (API interne `/admin/*`, secret du hub) et en ligne de commande
//! (`docker exec mail /hub mail account list`…). Remplace les opérations `mail_*` de l'agent de l'hôte : la liste
//! garde la forme de `mail_list` (`MailList` côté hub).
//!
//! Routes (JSON, erreurs `{"error": texte, "code": code stable}`) :
//! - `GET /admin/accounts` ; `POST /admin/accounts` `{address, name, aliases, shared, members, shares}` ;
//! - `POST /admin/check` `{addresses}` : disponibilité d'adresses (boîte ou alias à créer) ;
//! - `POST /admin/accounts/{id}/aliases|members|shares` `{alias|member, action: add|remove}` ;
//! - `POST /admin/accounts/{id}/type` `{type: User|Group}` ; `DELETE /admin/accounts/{id}` (sauvegarde .eml d'abord) ;
//! - `GET|POST /admin/domains`, `POST /admin/domains/{nom}/dkim` `{prefix}`, `GET /admin/dns`.

use crate::SharedCtx;
use crate::config::Config;
use crate::dkim::DnsRecord;
use crate::i18n::{Refusal, refusal, refuse, t};
use crate::store::account::{self, Account, Kind, NewAccount};
use crate::store::{Store, email};
use anyhow::{Context, Result, anyhow, bail};
use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::path::{Path as FsPath, PathBuf};

#[derive(Debug)]
pub enum AdminError {
    Bad(Refusal),
    NotFound(Refusal),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for AdminError {
    /// Refus métier (`refuse!` du stockage) → 400, avec son code ; panne de SQLite ou du disque → 500
    fn from(e: anyhow::Error) -> Self {
        if e.chain().any(|c| c.is::<rusqlite::Error>() || c.is::<std::io::Error>() || c.is::<tokio::task::JoinError>()) {
            AdminError::Internal(e)
        } else {
            let code = e.chain().find_map(|c| c.downcast_ref::<Refusal>()).map_or("invalid_request", |r| r.code);
            AdminError::Bad(Refusal { code, text: format!("{e:#}") })
        }
    }
}

impl std::fmt::Display for AdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdminError::Bad(r) | AdminError::NotFound(r) => f.write_str(&r.text),
            AdminError::Internal(e) => f.write_str(&t!("erreur interne : {e:#}", "internal error: {e:#}")),
        }
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            AdminError::Bad(r) => (StatusCode::BAD_REQUEST, r.code),
            AdminError::NotFound(r) => (StatusCode::NOT_FOUND, r.code),
            AdminError::Internal(e) => {
                tracing::error!("admin: {e:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal")
            }
        };
        crate::serve::deny(status, Refusal { code, text: self.to_string() })
    }
}

type Res<T> = std::result::Result<T, AdminError>;

fn bad<T>(r: Refusal) -> Res<T> {
    Err(AdminError::Bad(r))
}

/// `add` → vrai, `remove` → faux
fn action(a: &str) -> Res<bool> {
    match a {
        "add" => Ok(true),
        "remove" => Ok(false),
        _ => bad(refusal!(unknown_action, "action inconnue : {a} (add ou remove)", "unknown action: {a} (add or remove)")),
    }
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::User => "User",
        Kind::Group => "Group",
    }
}

// --- Opérations (communes à l'API et à la ligne de commande) ---------------------------------------------------

/// Liste au format `mail_list` de l'agent : `members` = membres d'une boîte d'équipe, invités d'une boîte de personne
pub fn list(c: &rusqlite::Connection) -> Result<Value> {
    let mut accounts = Vec::new();
    for a in account::all(c)? {
        let members = match a.kind {
            Kind::Group => account::members_of(c, &a.id)?,
            Kind::User => account::grantees_of(c, &a.id)?,
        };
        accounts.push(json!({
            "id": a.id,
            "name": a.address.split('@').next().unwrap_or(""),
            "emailAddress": a.address,
            "description": if a.name.is_empty() { Value::Null } else { a.name.clone().into() },
            "aliases": account::aliases_of(c, &a.id)?,
            "members": members.into_iter().map(|m| m.address).collect::<Vec<_>>(),
            "type": kind_name(a.kind),
        }));
    }
    Ok(json!({ "accounts": accounts, "domains": account::domains(c)? }))
}

async fn existing(store: &Store, id: &str) -> Res<Account> {
    let i = id.to_string();
    let found = store.read(move |c| account::by_id(c, &i)).await?;
    found.ok_or_else(|| AdminError::NotFound(refusal!(unknown_mailbox, "boîte {id} introuvable", "mailbox {id} not found")))
}

#[derive(Deserialize)]
pub struct CreateReq {
    pub address: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub shared: bool,
    /// Boîte d'équipe : adresses des boîtes perso de ses membres (voient et envoient)
    #[serde(default)]
    pub members: Vec<String>,
    /// Boîte de personne : adresses des boîtes perso avec qui elle est partagée (voient et rangent, sans envoyer)
    #[serde(default)]
    pub shares: Vec<String>,
}

/// Alias sans domaine : celui de la boîte (comme l'agent)
fn full_alias(alias: &str, address: &str) -> String {
    let a = alias.trim().to_ascii_lowercase();
    if a.contains('@') { a } else { format!("{a}@{}", account::domain_of(address)) }
}

/// Crée une boîte (d'équipe si `shared`) avec ses alias, ses membres ou ses partages, en une transaction : un refus
/// (alias pris, membre sans boîte perso…) ne laisse rien derrière lui
pub async fn create(store: &Store, cfg: &Config, r: CreateReq) -> Res<Value> {
    let address = r.address.trim().to_ascii_lowercase();
    let quota = i64::try_from(cfg.default_quota).unwrap_or(i64::MAX);
    let kind = if r.shared { Kind::Group } else { Kind::User };
    let a = store
        .write(move |tx| {
            let a = account::create(tx, NewAccount { id: None, address: &address, kind, name: &r.name, quota })?;
            for al in r.aliases.iter().map(|x| x.trim()).filter(|x| !x.is_empty()) {
                account::add_alias(tx, &a.id, &full_alias(al, &a.address))?;
            }
            for m in &r.members {
                account::set_member(tx, &a.id, &personal_box(tx, m)?.id, true)?;
            }
            for s in &r.shares {
                account::set_share(tx, &a.id, &personal_box(tx, s)?.id, true)?;
            }
            Ok(a)
        })
        .await?;
    Ok(json!({ "address": a.address, "id": a.id }))
}

/// Disponibilité d'une adresse pour une nouvelle boîte ou un alias, avec les règles de `account::create` et
/// `add_alias` : `free`, `invalid`, `unknownDomain`, ou `taken` avec la boîte qui la reçoit déjà (`usedBy`) et comment
/// (`via` : `box` son adresse, `alias`, `plus` sous-adresse `nom+…@` d'une adresse prise)
pub fn check(c: &rusqlite::Connection, address: &str) -> Result<Value> {
    let a = address.trim().to_ascii_lowercase();
    if !account::valid_address(&a) {
        return Ok(json!({ "address": a, "status": "invalid" }));
    }
    if !account::is_local_domain(c, account::domain_of(&a))? {
        return Ok(json!({ "address": a, "status": "unknownDomain" }));
    }
    let Some(id) = account::resolve(c, &a)? else { return Ok(json!({ "address": a, "status": "free" })) };
    let used_by = account::by_id(c, &id)?.map(|b| b.address).unwrap_or_default();
    let via = if used_by == a {
        "box"
    } else if account::aliases_of(c, &id)?.contains(&a) {
        "alias"
    } else {
        "plus"
    };
    Ok(json!({ "address": a, "status": "taken", "usedBy": used_by, "via": via }))
}

/// Adresses vérifiées par appel de `POST /admin/check` (le formulaire du hub en envoie une poignée)
const CHECK_MAX: usize = 50;

pub async fn alias(store: &Store, id: &str, alias: &str, act: &str) -> Res<()> {
    let on = action(act)?;
    if alias.trim().is_empty() {
        return bad(refusal!(invalid_alias, "alias vide", "empty alias"));
    }
    let a = existing(store, id).await?;
    let full = full_alias(alias, &a.address);
    store
        .write(move |tx| if on { account::add_alias(tx, &a.id, &full) } else { account::remove_alias(tx, &a.id, &full) })
        .await?;
    Ok(())
}

/// Boîte de personne d'un membre (ou invité), d'après son adresse principale
fn personal_box(c: &rusqlite::Connection, member: &str) -> Result<Account> {
    let m = member.trim().to_ascii_lowercase();
    match account::by_address(c, &m)? {
        Some(a) if a.kind == Kind::User => Ok(a),
        _ => refuse!(
            no_personal_mailbox,
            "aucune boîte personnelle {m} : lier d'abord une boîte à cet ID Discord",
            "no personal mailbox {m}: link a mailbox to this Discord ID first"
        ),
    }
}

async fn user_box(store: &Store, member: &str) -> Res<Account> {
    let m = member.to_string();
    Ok(store.read(move |c| personal_box(c, &m)).await?)
}

pub async fn member(store: &Store, id: &str, member: &str, act: &str) -> Res<()> {
    let on = action(act)?;
    let g = existing(store, id).await?;
    if g.kind != Kind::Group {
        return bad(refusal!(not_a_team_mailbox, "{} n'est pas une boîte d'équipe", "{} is not a team mailbox", g.address));
    }
    let m = user_box(store, member).await?;
    store.write(move |tx| account::set_member(tx, &g.id, &m.id, on)).await?;
    Ok(())
}

pub async fn share(store: &Store, id: &str, member: &str, act: &str) -> Res<()> {
    let on = action(act)?;
    let a = existing(store, id).await?;
    if a.kind != Kind::User {
        return bad(refusal!(
            not_a_personal_mailbox,
            "{} est une boîte d'équipe : ajoute un membre plutôt qu'un partage",
            "{} is a team mailbox: add a member instead of a share",
            a.address
        ));
    }
    let m = user_box(store, member).await?;
    if m.id == a.id {
        return bad(refusal!(
            own_mailbox,
            "{} est déjà la boîte de cette personne",
            "{} is already the mailbox of this person",
            a.address
        ));
    }
    store.write(move |tx| account::set_share(tx, &a.id, &m.id, on)).await?;
    Ok(())
}

pub async fn set_type(store: &Store, id: &str, kind: &str) -> Res<()> {
    let kind = match kind.to_ascii_lowercase().as_str() {
        "user" => Kind::User,
        "group" => Kind::Group,
        _ => return bad(refusal!(unknown_type, "type inconnu : {kind} (User ou Group)", "unknown type: {kind} (User or Group)")),
    };
    let a = existing(store, id).await?;
    if a.kind != kind {
        store.write(move |tx| account::set_kind(tx, &a.id, kind)).await?;
    }
    Ok(())
}

/// Sauvegarde complète d'une boîte : un `.eml` par message + `index.json` (dossiers, mots-clés, dates), dossier 700.
/// Renvoie le dossier et le nombre de messages.
pub fn backup(store: &Store, data_dir: &FsPath, a: &Account) -> Result<(PathBuf, usize)> {
    use std::os::unix::fs::PermissionsExt;
    struct Row {
        id: i64,
        blob: String,
        received_at: i64,
        size: i64,
        subject: Option<String>,
        mailboxes: Vec<String>,
        keywords: Vec<String>,
    }
    let id = a.id.clone();
    let (mailboxes, rows) = store.read_sync(|c| {
        let mut st =
            c.prepare("SELECT id, name, parent_id, role, sort_order FROM mailboxes WHERE account_id = ?1 ORDER BY id")?;
        let mailboxes: Vec<Value> = st
            .query_map([&id], |r| {
                Ok(json!({
                    "id": crate::ids::mailbox(r.get(0)?),
                    "name": r.get::<_, String>(1)?,
                    "parentId": r.get::<_, Option<i64>>(2)?.map(crate::ids::mailbox),
                    "role": r.get::<_, Option<String>>(3)?,
                    "sortOrder": r.get::<_, i64>(4)?,
                }))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut st = c.prepare("SELECT id, blob, received_at, size, subject FROM emails WHERE account_id = ?1 ORDER BY id")?;
        let mut rows: Vec<Row> = st
            .query_map([&id], |r| {
                Ok(Row {
                    id: r.get(0)?,
                    blob: r.get(1)?,
                    received_at: r.get(2)?,
                    size: r.get(3)?,
                    subject: r.get(4)?,
                    mailboxes: vec![],
                    keywords: vec![],
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        for row in &mut rows {
            row.mailboxes = email::mailboxes(c, row.id)?.into_iter().map(crate::ids::mailbox).collect();
            row.keywords = email::keywords(c, row.id)?.into_iter().collect();
        }
        Ok((mailboxes, rows))
    })?;
    let root = data_dir.join("backups");
    std::fs::create_dir_all(&root)?;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
    let stamp = time::OffsetDateTime::now_utc()
        .format(time::macros::format_description!("[year][month][day]-[hour][minute][second]"))
        .context("date")?;
    let mut dir = root.join(format!("{stamp}-{}", a.address));
    for n in 2.. {
        if !dir.exists() {
            break;
        }
        dir = root.join(format!("{stamp}-{}-{n}", a.address));
    }
    std::fs::create_dir(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let mut emails = Vec::new();
    for r in &rows {
        let file = format!("{}.eml", crate::ids::email(r.id));
        std::io::copy(&mut store.blobs().open_file(&r.blob)?, &mut std::fs::File::create(dir.join(&file))?)?;
        let received = time::OffsetDateTime::from_unix_timestamp(r.received_at)
            .ok()
            .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok());
        emails.push(json!({
            "id": crate::ids::email(r.id), "file": file, "blob": r.blob, "receivedAt": received, "size": r.size,
            "subject": r.subject, "mailboxIds": r.mailboxes, "keywords": r.keywords,
        }));
    }
    let index = json!({
        "account": { "id": a.id, "emailAddress": a.address, "type": kind_name(a.kind), "name": a.name, "quota": a.quota },
        "mailboxes": mailboxes,
        "emails": emails,
    });
    std::fs::write(dir.join("index.json"), serde_json::to_vec_pretty(&index)?)?;
    if let Ok(d) = std::fs::File::open(&dir) {
        let _ = d.sync_all();
    }
    Ok((dir, rows.len()))
}

/// Supprime une boîte après sa sauvegarde (sans sauvegarde, rien n'est supprimé)
pub async fn remove(store: &Store, data_dir: &FsPath, id: &str) -> Res<PathBuf> {
    let a = existing(store, id).await?;
    let (s, d, acc) = (store.clone(), data_dir.to_path_buf(), a.clone());
    let (dir, n) =
        crate::i18n::blocking(move || backup(&s, &d, &acc)).await.map_err(|e| AdminError::Internal(e.into()))?.map_err(|e| {
            let c = t!("sauvegarde impossible, rien n'est supprimé", "the backup failed, nothing is deleted");
            AdminError::Internal(e.context(c))
        })?;
    let n = n as i64;
    store
        .write(move |tx| {
            // Un message arrivé pendant la sauvegarde n'y serait pas : on s'arrête
            let now: i64 = tx.query_row("SELECT count(*) FROM emails WHERE account_id = ?1", [&a.id], |r| r.get(0))?;
            if now != n {
                refuse!(
                    mailbox_changed,
                    "nouveaux messages arrivés pendant la sauvegarde, réessaie",
                    "new messages arrived during the backup, try again"
                );
            }
            account::delete(tx, &a.id)
        })
        .await?;
    tracing::info!("mailbox {id} deleted, backup in {}", dir.display());
    Ok(dir)
}

pub async fn add_domain(store: &Store, name: &str) -> Res<String> {
    let n = name.trim().to_ascii_lowercase();
    let nn = n.clone();
    store.write(move |tx| account::add_domain(tx, &nn)).await?;
    Ok(n)
}

pub async fn dkim_new(store: &Store, domain: &str, prefix: &str) -> Res<Vec<DnsRecord>> {
    let d = domain.trim().to_ascii_lowercase();
    if prefix.is_empty()
        || prefix.len() > 20
        || !prefix.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return bad(refusal!(
            invalid_selector,
            "préfixe de sélecteur invalide ([a-z0-9-], 20 caractères au plus)",
            "invalid selector prefix ([a-z0-9-], 20 characters at most)"
        ));
    }
    let dd = d.clone();
    if !store.read(move |c| account::is_local_domain(c, &dd)).await? {
        return Err(AdminError::NotFound(refusal!(unknown_domain, "domaine {d} inconnu", "unknown domain {d}")));
    }
    let p = prefix.to_string();
    Ok(store.write(move |tx| crate::dkim::generate(tx, &d, &p)).await?)
}

/// MX d'un domaine : le nom de `MAIL_TLS_HOSTS` qui en fait partie (`mail.example.org` for `example.org`), sinon le premier
fn mx_for<'a>(cfg: &'a Config, domain: &str) -> Option<&'a str> {
    cfg.tls_hosts.iter().find(|h| h.ends_with(&format!(".{domain}"))).or(cfg.tls_hosts.first()).map(String::as_str)
}

/// Enregistrements DNS attendus pour chaque domaine (+ DKIM des clés actives)
pub fn dns(c: &rusqlite::Connection, cfg: &Config) -> Result<Vec<DnsRecord>> {
    let rec = |name: String, kind: &str, value: String| DnsRecord { name, kind: kind.into(), value };
    let sts = crate::web::mta_sts_id(cfg);
    let mut out = Vec::new();
    for d in account::domains(c)? {
        if let Some(mx) = mx_for(cfg, &d) {
            out.push(rec(d.clone(), "MX", format!("10 {mx}")));
        }
        out.push(rec(d.clone(), "TXT", "v=spf1 mx -all".into()));
        out.push(rec(format!("_dmarc.{d}"), "TXT", format!("v=DMARC1; p=reject; rua=mailto:postmaster@{d}")));
        out.push(rec(format!("_mta-sts.{d}"), "TXT", format!("v=STSv1; id={sts}")));
        out.push(rec(format!("_smtp._tls.{d}"), "TXT", format!("v=TLSRPTv1; rua=mailto:postmaster@{d}")));
    }
    out.extend(crate::dkim::records(c)?);
    Ok(out)
}

// --- API HTTP ---------------------------------------------------------------------------------------------------

async fn auth(State(ctx): State<SharedCtx>, req: Request, next: Next) -> Response {
    if !crate::serve::check_secret(&ctx.cfg, req.headers()) {
        return crate::serve::unauthorized();
    }
    next.run(req).await
}

fn body<T: DeserializeOwned>(b: &Bytes) -> Res<T> {
    serde_json::from_slice(b).map_err(|e| AdminError::Bad(refusal!(invalid_json, "JSON invalide : {e}", "invalid JSON: {e}")))
}

#[derive(Deserialize)]
struct ActionReq {
    #[serde(default)]
    alias: String,
    #[serde(default)]
    member: String,
    #[serde(default = "add")]
    action: String,
}

fn add() -> String {
    "add".into()
}

#[derive(Deserialize)]
struct CheckReq {
    addresses: Vec<String>,
}

#[derive(Deserialize)]
struct TypeReq {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct DomainReq {
    name: String,
}

#[derive(Deserialize, Default)]
struct DkimReq {
    #[serde(default)]
    prefix: Option<String>,
}

fn ok() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn h_list(State(ctx): State<SharedCtx>) -> Res<Json<Value>> {
    Ok(Json(ctx.store.read(list).await?))
}

async fn h_create(State(ctx): State<SharedCtx>, b: Bytes) -> Res<Json<Value>> {
    Ok(Json(create(&ctx.store, &ctx.cfg, body(&b)?).await?))
}

async fn h_check(State(ctx): State<SharedCtx>, b: Bytes) -> Res<Json<Value>> {
    let r: CheckReq = body(&b)?;
    if r.addresses.len() > CHECK_MAX {
        return bad(refusal!(
            too_many_addresses,
            "{CHECK_MAX} adresses au plus par vérification",
            "at most {CHECK_MAX} addresses per check"
        ));
    }
    let results = ctx.store.read(move |c| r.addresses.iter().map(|a| check(c, a)).collect::<Result<Vec<_>>>()).await?;
    Ok(Json(json!({ "results": results })))
}

async fn h_alias(State(ctx): State<SharedCtx>, Path(id): Path<String>, b: Bytes) -> Res<Json<Value>> {
    let r: ActionReq = body(&b)?;
    alias(&ctx.store, &id, &r.alias, &r.action).await?;
    Ok(ok())
}

async fn h_member(State(ctx): State<SharedCtx>, Path(id): Path<String>, b: Bytes) -> Res<Json<Value>> {
    let r: ActionReq = body(&b)?;
    member(&ctx.store, &id, &r.member, &r.action).await?;
    Ok(ok())
}

async fn h_share(State(ctx): State<SharedCtx>, Path(id): Path<String>, b: Bytes) -> Res<Json<Value>> {
    let r: ActionReq = body(&b)?;
    share(&ctx.store, &id, &r.member, &r.action).await?;
    Ok(ok())
}

async fn h_type(State(ctx): State<SharedCtx>, Path(id): Path<String>, b: Bytes) -> Res<Json<Value>> {
    let r: TypeReq = body(&b)?;
    set_type(&ctx.store, &id, &r.kind).await?;
    Ok(ok())
}

async fn h_delete(State(ctx): State<SharedCtx>, Path(id): Path<String>) -> Res<Json<Value>> {
    let dir = remove(&ctx.store, &ctx.cfg.data_dir, &id).await?;
    Ok(Json(json!({ "ok": true, "backup": dir.display().to_string() })))
}

async fn h_domains(State(ctx): State<SharedCtx>) -> Res<Json<Value>> {
    Ok(Json(json!({ "domains": ctx.store.read(account::domains).await? })))
}

async fn h_add_domain(State(ctx): State<SharedCtx>, b: Bytes) -> Res<Json<Value>> {
    let r: DomainReq = body(&b)?;
    Ok(Json(json!({ "name": add_domain(&ctx.store, &r.name).await? })))
}

async fn h_dkim(State(ctx): State<SharedCtx>, Path(name): Path<String>, b: Bytes) -> Res<Json<Value>> {
    let r: DkimReq = if b.iter().all(u8::is_ascii_whitespace) { DkimReq::default() } else { body(&b)? };
    let prefix = r.prefix.unwrap_or_else(|| "hub".into());
    Ok(Json(json!({ "records": dkim_new(&ctx.store, &name, &prefix).await? })))
}

async fn h_dns(State(ctx): State<SharedCtx>) -> Res<Json<Value>> {
    let cfg = ctx.cfg.clone();
    Ok(Json(json!({ "records": ctx.store.read(move |c| dns(c, &cfg)).await? })))
}

/// File d'envoi (état, pour le hub et le diagnostic)
async fn h_queue(State(ctx): State<SharedCtx>) -> Res<Json<Value>> {
    Ok(Json(json!({ "queue": ctx.store.read(crate::queue::list).await? })))
}

/// `POST /admin/queue/{id}/retry|cancel`
async fn h_queue_action(State(ctx): State<SharedCtx>, Path((id, action)): Path<(i64, String)>) -> Res<Json<Value>> {
    let n = match action.as_str() {
        "retry" => ctx.store.write(move |tx| crate::queue::retry_now(tx, id)).await?,
        "cancel" => ctx.store.write(move |tx| crate::queue::cancel(tx, id)).await?,
        _ => return bad(refusal!(unknown_action, "action inconnue (retry ou cancel)", "unknown action (retry or cancel)")),
    };
    ctx.queue.wake();
    Ok(Json(json!({ "ok": true, "recipients": n })))
}

pub fn router(ctx: SharedCtx) -> Router {
    Router::new()
        .route("/admin/accounts", get(h_list).post(h_create))
        .route("/admin/accounts/{id}", delete(h_delete))
        .route("/admin/check", post(h_check))
        .route("/admin/accounts/{id}/aliases", post(h_alias))
        .route("/admin/accounts/{id}/members", post(h_member))
        .route("/admin/accounts/{id}/shares", post(h_share))
        .route("/admin/accounts/{id}/type", post(h_type))
        .route("/admin/domains", get(h_domains).post(h_add_domain))
        .route("/admin/domains/{name}/dkim", post(h_dkim))
        .route("/admin/dns", get(h_dns))
        .route("/admin/queue", get(h_queue))
        .route("/admin/queue/{id}/{action}", post(h_queue_action))
        .route_layer(middleware::from_fn_with_state(ctx.clone(), auth))
        .layer(middleware::from_fn(crate::i18n::layer))
        .with_state(ctx)
}

// --- Ligne de commande ------------------------------------------------------------------------------------------

/// Valeur d'une option `--nom valeur`, retirée de `args`
fn take_opt(args: &mut Vec<String>, name: &str) -> Result<Option<String>> {
    let Some(i) = args.iter().position(|a| a == name) else { return Ok(None) };
    if i + 1 >= args.len() {
        bail!("missing value after {name}");
    }
    let v = args.remove(i + 1);
    args.remove(i);
    Ok(Some(v))
}

fn take_flag(args: &mut Vec<String>, name: &str) -> bool {
    let i = args.iter().position(|a| a == name);
    if let Some(i) = i {
        args.remove(i);
    }
    i.is_some()
}

fn records_text(recs: &[DnsRecord]) -> String {
    let w = recs.iter().map(|r| r.name.len()).max().unwrap_or(0);
    recs.iter().map(|r| format!("{:<w$}  {:<4} {}\n", r.name, r.kind, r.value)).collect()
}

fn err(e: AdminError) -> anyhow::Error {
    anyhow!("{e}")
}

/// Exécute une commande de gestion sur `store` ; renvoie le texte à afficher
pub async fn run_cli(store: &Store, cfg: &Config, cmd: &str, args: Vec<String>) -> Result<String> {
    let mut args = args;
    let words: Vec<String> = args.clone();
    let w: Vec<&str> = words.iter().map(String::as_str).collect();
    match (cmd, w.as_slice()) {
        ("dns", []) => {
            if cfg.tls_hosts.is_empty() {
                bail!("set MAIL_HOSTNAME (the same as the server): the MX records and the MTA-STS policy need it");
            }
            let cfg = cfg.clone();
            let recs = store.read(move |c| dns(c, &cfg)).await?;
            Ok(format!(
                "{}\nmta-sts.<domain>: A record to this server, served over HTTPS by the reverse proxy (public web listener).\n",
                records_text(&recs)
            ))
        }
        ("domain", ["list"]) => Ok(store.read(account::domains).await?.join("\n") + "\n"),
        ("domain", ["add", d]) => Ok(format!("domain {} added\n", add_domain(store, d).await.map_err(err)?)),
        ("dkim", ["list"]) => {
            let keys = store.read(crate::dkim::keys).await?;
            let mut out = records_text(&store.read(crate::dkim::records).await?);
            for k in keys {
                out.push_str(&format!("{} {}: {}\n", k.domain, k.selector, k.state));
            }
            Ok(out)
        }
        ("queue", []) => {
            let q = store.read(crate::queue::list).await?;
            let mut out = String::new();
            for m in &q {
                out.push_str(&format!(
                    "#{} {} → {} bytes, {}\n",
                    m["id"],
                    m["from"].as_str().unwrap_or(""),
                    m["size"],
                    m["subject"].as_str().unwrap_or("")
                ));
                for r in m["recipients"].as_array().into_iter().flatten() {
                    out.push_str(&format!(
                        "    {} {} (attempts: {}){}\n",
                        r["rcpt"].as_str().unwrap_or(""),
                        r["status"].as_str().unwrap_or(""),
                        r["attempts"],
                        r["lastError"].as_str().map(|e| format!(": {e}")).unwrap_or_default()
                    ));
                }
            }
            Ok(if out.is_empty() { "queue empty\n".into() } else { out })
        }
        ("queue", [act @ ("retry" | "cancel"), id]) => {
            let id: i64 = id.parse().map_err(|_| anyhow!("invalid queue number"))?;
            let n = if *act == "retry" {
                store.write(move |tx| crate::queue::retry_now(tx, id)).await?
            } else {
                store.write(move |tx| crate::queue::cancel(tx, id)).await?
            };
            Ok(format!(
                "queue entry #{id}: {n} recipient(s) {}\n",
                if *act == "retry" { "to retry (next time the sender wakes up)" } else { "cancelled" }
            ))
        }
        ("dkim", ["new", ..]) => {
            let prefix = take_opt(&mut args, "--prefix")?.unwrap_or_else(|| "hub".into());
            let [_, d] = args.as_slice() else { bail!("usage: dkim new <domain> [--prefix hub]") };
            let recs = dkim_new(store, d, &prefix).await.map_err(err)?;
            Ok(format!("{}\nPublish these TXT records before the signature is enabled.\n", records_text(&recs)))
        }
        ("account", ["list"]) => {
            let v = store.read(list).await?;
            let mut out = String::new();
            for a in v["accounts"].as_array().into_iter().flatten() {
                let s = |k: &str| a[k].as_str().unwrap_or("").to_string();
                let l = |k: &str| a[k].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
                let who = if s("type") == "Group" { "members" } else { "guests" };
                out.push_str(&format!("{:<6} {:<5} {:<32} {}", s("id"), s("type"), s("emailAddress"), s("description")));
                if !l("aliases").is_empty() {
                    out.push_str(&format!("  alias: {}", l("aliases")));
                }
                if !l("members").is_empty() {
                    out.push_str(&format!("  {who}: {}", l("members")));
                }
                out.push('\n');
            }
            Ok(out)
        }
        ("account", ["show", addr]) => {
            let addr = addr.to_ascii_lowercase();
            let (a, aliases, members, boxes) = store
                .read(move |c| {
                    let a = account::by_address(c, &addr)?.ok_or_else(|| anyhow!("mailbox {addr} not found"))?;
                    let members = match a.kind {
                        Kind::Group => account::members_of(c, &a.id)?,
                        Kind::User => account::grantees_of(c, &a.id)?,
                    };
                    let mut st = c.prepare(
                        "SELECT m.name, m.role, (SELECT count(*) FROM email_mailboxes em WHERE em.mailbox_id = m.id)
                         FROM mailboxes m WHERE m.account_id = ?1 ORDER BY m.sort_order, m.name",
                    )?;
                    let boxes: Vec<(String, Option<String>, i64)> =
                        st.query_map([&a.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
                    Ok((a.clone(), account::aliases_of(c, &a.id)?, members, boxes))
                })
                .await?;
            let mut out = format!(
                "{} ({}, id {})\nname: {}\nused: {} bytes{}\n",
                a.address,
                kind_name(a.kind),
                a.id,
                a.name,
                a.used,
                if a.quota > 0 { format!(" of {}", a.quota) } else { String::new() }
            );
            out.push_str(&format!("aliases: {}\n", aliases.join(", ")));
            let who = if a.kind == Kind::Group { "members" } else { "guests" };
            out.push_str(&format!("{who}: {}\n", members.iter().map(|m| m.address.as_str()).collect::<Vec<_>>().join(", ")));
            for (name, role, n) in boxes {
                out.push_str(&format!("  {name}{}: {n}\n", role.map(|r| format!(" [{r}]")).unwrap_or_default()));
            }
            Ok(out)
        }
        ("account", ["create", ..]) => {
            let name = take_opt(&mut args, "--name")?.unwrap_or_default();
            let shared = take_flag(&mut args, "--group");
            let [_, address] = args.as_slice() else { bail!("usage: account create <address> [--group] [--name …]") };
            let r = create(
                store,
                cfg,
                CreateReq { address: address.clone(), name, aliases: vec![], shared, members: vec![], shares: vec![] },
            )
            .await
            .map_err(err)?;
            Ok(format!("mailbox {} created (id {})\n", r["address"].as_str().unwrap_or(""), r["id"].as_str().unwrap_or("")))
        }
        ("account", ["alias", act @ ("add" | "remove"), addr, al]) => {
            let addr = addr.to_ascii_lowercase();
            let a = store.read(move |c| account::by_address(c, &addr)).await?.ok_or_else(|| anyhow!("mailbox not found"))?;
            alias(store, &a.id, al, act).await.map_err(err)?;
            Ok(format!("alias {}: {act}\n", full_alias(al, &a.address)))
        }
        ("account", ["delete", addr]) => {
            let addr = addr.to_ascii_lowercase();
            let a = store.read(move |c| account::by_address(c, &addr)).await?.ok_or_else(|| anyhow!("mailbox not found"))?;
            let dir = remove(store, &cfg.data_dir, &a.id).await.map_err(err)?;
            Ok(format!("mailbox {} deleted, backup: {}\n", a.address, dir.display()))
        }
        _ => bail!(
            "unknown command: {cmd} {}\n  dns | domain list | domain add <d> | dkim list | dkim new <d> [--prefix hub] | dkim check <d>\n  queue | queue retry|cancel <no.>\n  account list | show <address> | create <address> [--group] [--name …] | alias add|remove <mailbox> <alias> | delete <address>",
            words.join(" ")
        ),
    }
}

pub async fn cli(cfg: Config, cmd: &str, args: Vec<String>) -> Result<()> {
    // Vérification DNS des clés DKIM : il faut le résolveur du serveur
    if let ("dkim", [check, domain]) = (cmd, args.iter().map(String::as_str).collect::<Vec<_>>().as_slice())
        && *check == "check"
    {
        let ctx = crate::serve::context(cfg)?;
        for k in crate::dkim::check(&ctx, domain).await? {
            println!(
                "{} {}: {} ({})",
                k.selector,
                k.algorithm,
                k.state,
                if k.published { "published" } else { "not in the DNS" }
            );
        }
        return Ok(());
    }
    let store = Store::open(&cfg.data_dir)?;
    print!("{}", run_cli(&store, &cfg, cmd, args).await?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testing::TempDir;
    use axum::body::Body;
    use axum::http::{Request, header};
    use tower::ServiceExt;

    /// Copie des structures que lit le hub (`server/src/agent.rs`)
    #[derive(Deserialize, Debug)]
    struct MailAccount {
        id: String,
        #[serde(rename = "emailAddress")]
        email_address: String,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        aliases: Vec<String>,
        #[serde(default)]
        members: Vec<String>,
        #[serde(rename = "type", default)]
        kind: String,
    }

    #[derive(Deserialize, Debug)]
    struct MailList {
        accounts: Vec<MailAccount>,
        #[serde(default)]
        domains: Vec<String>,
    }

    struct T {
        ctx: SharedCtx,
        _d: TempDir,
    }

    fn setup() -> T {
        let d = TempDir::new("admin");
        let ctx = crate::serve::context(Config::test(&d.0)).unwrap();
        ctx.store
            .write_sync(|tx| {
                account::add_domain(tx, "test.local")?;
                account::add_domain(tx, "autre.local")
            })
            .unwrap();
        T { ctx, _d: d }
    }

    impl T {
        async fn call(&self, method: &str, uri: &str, secret: bool, body: Value) -> (StatusCode, Value) {
            self.call_in(None, method, uri, secret, body).await
        }

        /// `lang` : en-tête `Accept-Language` du hub, absent s'il est plus ancien
        async fn call_in(&self, lang: Option<&str>, method: &str, uri: &str, secret: bool, body: Value) -> (StatusCode, Value) {
            let mut b = Request::builder().method(method).uri(uri);
            if let Some(l) = lang {
                b = b.header(header::ACCEPT_LANGUAGE, l);
            }
            if secret {
                b = b.header(header::AUTHORIZATION, format!("Bearer {}", self.ctx.cfg.api_secret));
            }
            let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
            let res = router(self.ctx.clone()).oneshot(b.body(body).unwrap()).await.unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
            (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
        }

        async fn list(&self) -> MailList {
            let (s, v) = self.call("GET", "/admin/accounts", true, Value::Null).await;
            assert_eq!(s, StatusCode::OK);
            for a in v["accounts"].as_array().unwrap() {
                let mut keys: Vec<&str> = a.as_object().unwrap().keys().map(String::as_str).collect();
                keys.sort();
                assert_eq!(keys, ["aliases", "description", "emailAddress", "id", "members", "name", "type"]);
            }
            serde_json::from_value(v).unwrap()
        }
    }

    #[tokio::test]
    async fn api_de_gestion() {
        let t = setup();
        // Secret absent ou faux : 401 partout
        assert_eq!(t.call("GET", "/admin/accounts", false, Value::Null).await.0, StatusCode::UNAUTHORIZED);
        let req = Request::get("/admin/dns").header(header::AUTHORIZATION, "Bearer faux").body(Body::empty()).unwrap();
        assert_eq!(router(t.ctx.clone()).oneshot(req).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(t.call("DELETE", "/admin/accounts/x", false, Value::Null).await.0, StatusCode::UNAUTHORIZED);

        // Création : personne, équipe (alias sans domaine = domaine de la boîte), refus
        let (s, a) = t
            .call("POST", "/admin/accounts", true, json!({ "address": "Alice@Test.Local", "name": "Alice", "aliases": [] }))
            .await;
        assert_eq!(s, StatusCode::OK, "{a}");
        assert_eq!(a["address"], "alice@test.local");
        let alice = a["id"].as_str().unwrap().to_string();
        let bob = t.call("POST", "/admin/accounts", true, json!({ "address": "bob@test.local" })).await.1["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (s, g) = t
            .call(
                "POST",
                "/admin/accounts",
                true,
                json!({ "address": "equipe@test.local", "name": "Équipe", "aliases": ["contact"], "shared": true }),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{g}");
        let grp = g["id"].as_str().unwrap().to_string();
        let (s, e) = t.call("POST", "/admin/accounts", true, json!({ "address": "contact@test.local" })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(e["error"].as_str().unwrap().contains("déjà utilisée"), "{e}");
        assert_eq!(
            t.call("POST", "/admin/accounts", true, json!({ "address": "x@inconnu.fr" })).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(t.call("POST", "/admin/accounts", true, json!({ "pas": "d'adresse" })).await.0, StatusCode::BAD_REQUEST);

        // Alias, membre, partage
        let uri = |id: &str, what: &str| format!("/admin/accounts/{id}/{what}");
        assert_eq!(
            t.call("POST", &uri(&alice, "aliases"), true, json!({ "alias": "postmaster", "action": "add" })).await.0,
            StatusCode::OK
        );
        assert_eq!(t.call("POST", &uri(&alice, "aliases"), true, json!({ "alias": "a@autre.local" })).await.0, StatusCode::OK);
        assert_eq!(
            t.call("POST", &uri(&bob, "aliases"), true, json!({ "alias": "postmaster", "action": "add" })).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            t.call("POST", &uri(&alice, "aliases"), true, json!({ "alias": "x", "action": "zap" })).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(t.call("POST", &uri("nope", "aliases"), true, json!({ "alias": "x" })).await.0, StatusCode::NOT_FOUND);
        assert_eq!(
            t.call("POST", &uri(&grp, "members"), true, json!({ "member": "Bob@test.local", "action": "add" })).await.0,
            StatusCode::OK
        );
        let (s, e) =
            t.call("POST", &uri(&grp, "members"), true, json!({ "member": "inconnu@test.local", "action": "add" })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(e["error"].as_str().unwrap().contains("aucune boîte personnelle"));
        assert_eq!(
            t.call("POST", &uri(&alice, "members"), true, json!({ "member": "bob@test.local" })).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            t.call("POST", &uri(&alice, "shares"), true, json!({ "member": "bob@test.local", "action": "add" })).await.0,
            StatusCode::OK
        );
        assert_eq!(
            t.call("POST", &uri(&grp, "shares"), true, json!({ "member": "bob@test.local" })).await.0,
            StatusCode::BAD_REQUEST
        );

        let l = t.list().await;
        assert_eq!(l.domains, ["autre.local", "test.local"]);
        let by = |addr: &str| l.accounts.iter().find(|a| a.email_address == addr).unwrap();
        let (a, g, b) = (by("alice@test.local"), by("equipe@test.local"), by("bob@test.local"));
        assert_eq!((a.id.as_str(), a.kind.as_str(), a.description.as_deref()), (alice.as_str(), "User", Some("Alice")));
        assert_eq!(a.aliases, ["a@autre.local", "postmaster@test.local"]);
        assert_eq!(a.members, ["bob@test.local"], "invités de la boîte d'une personne");
        assert_eq!(
            (g.kind.as_str(), g.aliases.clone(), g.members.clone()),
            ("Group", vec!["contact@test.local".to_string()], vec!["bob@test.local".to_string()])
        );
        assert_eq!(b.description, None);
        // Le webmail de bob voit sa boîte, l'équipe et le partage d'alice
        let login = t.ctx.store.read_sync(|c| account::login(c, "bob@test.local")).unwrap().unwrap();
        assert_eq!(login.accounts.len(), 3);

        // Retrait, type
        assert_eq!(
            t.call("POST", &uri(&alice, "aliases"), true, json!({ "alias": "a@autre.local", "action": "remove" })).await.0,
            StatusCode::OK
        );
        assert_eq!(t.call("POST", &uri(&grp, "type"), true, json!({ "type": "User" })).await.0, StatusCode::OK);
        assert_eq!(t.call("POST", &uri(&grp, "type"), true, json!({ "type": "Robot" })).await.0, StatusCode::BAD_REQUEST);
        let l = t.list().await;
        let g = l.accounts.iter().find(|a| a.email_address == "equipe@test.local").unwrap();
        assert_eq!((g.kind.as_str(), g.members.clone()), ("User", vec!["bob@test.local".to_string()]), "membres devenus invités");
        assert_eq!(l.accounts.iter().find(|a| a.id == alice).unwrap().aliases, ["postmaster@test.local"]);

        // Domaines, DNS
        assert_eq!(t.call("POST", "/admin/domains", true, json!({ "name": "Nouveau.Fr" })).await.1["name"], "nouveau.fr");
        assert_eq!(t.call("POST", "/admin/domains", true, json!({ "name": "pas un domaine" })).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(t.call("GET", "/admin/domains", true, Value::Null).await.1["domains"].as_array().unwrap().len(), 3);
        assert_eq!(t.call("POST", "/admin/domains/inconnu.fr/dkim", true, Value::Null).await.0, StatusCode::NOT_FOUND);
        assert_eq!(
            t.call("POST", "/admin/domains/test.local/dkim", true, json!({ "prefix": "Pas/Bon" })).await.0,
            StatusCode::BAD_REQUEST
        );
        let (s, d) = t.call("GET", "/admin/dns", true, Value::Null).await;
        assert_eq!(s, StatusCode::OK);
        let recs = d["records"].as_array().unwrap();
        let has = |name: &str, kind: &str, value: &str| {
            recs.iter().any(|r| r["name"] == name && r["type"] == kind && r["value"].as_str().unwrap().starts_with(value))
        };
        assert!(has("test.local", "MX", "10 mail.test"));
        assert!(has("test.local", "TXT", "v=spf1 mx -all"));
        assert!(has("_dmarc.test.local", "TXT", "v=DMARC1; p=reject; rua=mailto:postmaster@test.local"));
        assert!(has("_mta-sts.nouveau.fr", "TXT", "v=STSv1; id="));
        assert!(has("_smtp._tls.autre.local", "TXT", "v=TLSRPTv1; rua=mailto:postmaster@autre.local"));
    }

    #[tokio::test]
    async fn langue_et_codes() {
        let t = setup();
        let alice = t.call("POST", "/admin/accounts", true, json!({ "address": "alice@test.local" })).await.1;
        let uri = format!("/admin/accounts/{}/members", alice["id"].as_str().unwrap());
        let taken = json!({ "address": "alice@test.local" });
        // (méthode, route, secret, corps, statut, code, français, anglais) ; sans en-tête : français
        for (method, uri, secret, body, status, code, fr, en) in [
            (
                "GET",
                "/admin/accounts",
                false,
                Value::Null,
                401,
                "unauthorized",
                "secret du hub absent ou faux",
                "missing or wrong hub secret",
            ),
            (
                "POST",
                "/admin/accounts",
                true,
                taken,
                400,
                "address_taken",
                "alice@test.local est déjà utilisée (boîte ou alias)",
                "alice@test.local is already in use (mailbox or alias)",
            ),
            (
                "POST",
                "/admin/accounts",
                true,
                json!({ "address": "x@inconnu.fr" }),
                400,
                "unknown_domain",
                "domaine inconnu : inconnu.fr",
                "unknown domain: inconnu.fr",
            ),
            (
                "DELETE",
                "/admin/accounts/zz",
                true,
                Value::Null,
                404,
                "unknown_mailbox",
                "boîte zz introuvable",
                "mailbox zz not found",
            ),
            (
                "POST",
                uri.as_str(),
                true,
                json!({ "member": "bob@test.local" }),
                400,
                "not_a_team_mailbox",
                "alice@test.local n'est pas une boîte d'équipe",
                "alice@test.local is not a team mailbox",
            ),
            (
                "POST",
                "/admin/queue/1/zap",
                true,
                Value::Null,
                400,
                "unknown_action",
                "action inconnue (retry ou cancel)",
                "unknown action (retry or cancel)",
            ),
        ] {
            for (lang, text) in [(None, fr), (Some("fr"), fr), (Some("en"), en)] {
                let (s, v) = t.call_in(lang, method, uri, secret, body.clone()).await;
                assert_eq!((s.as_u16(), v), (status, json!({ "error": text, "code": code })), "{method} {uri} {lang:?}");
            }
        }
        // Une panne garde le statut 500, avec son code
        t.ctx.store.write_sync(|tx| Ok(tx.execute_batch("DROP TABLE aliases")?)).unwrap();
        let (s, v) = t.call_in(Some("en"), "GET", "/admin/accounts", true, Value::Null).await;
        assert_eq!((s.as_u16(), v["code"].as_str()), (500, Some("internal")), "{v}");
        assert!(v["error"].as_str().unwrap().starts_with("internal error: "), "{v}");
    }

    #[tokio::test]
    async fn disponibilite_et_creation_en_une_fois() {
        let t = setup();
        let ok = |(s, v): (StatusCode, Value)| {
            assert_eq!(s, StatusCode::OK, "{v}");
            v
        };
        ok(t.call("POST", "/admin/accounts", true, json!({ "address": "alice@test.local", "aliases": ["postmaster"] })).await);
        ok(t.call("POST", "/admin/accounts", true, json!({ "address": "bob@test.local" })).await);

        // Disponibilité : libre, prise (boîte, alias, sous-adresse), invalide, domaine inconnu
        let v = ok(t
            .call(
                "POST",
                "/admin/check",
                true,
                json!({ "addresses": ["Contact@Test.Local", "alice@test.local", "postmaster@test.local", "alice+x@test.local",
                    ".a@test.local", "x@inconnu.fr", "a.@test.local", "a..b@test.local"] }),
            )
            .await);
        let r = v["results"].as_array().unwrap();
        assert_eq!(r[0], json!({ "address": "contact@test.local", "status": "free" }));
        assert_eq!(r[1], json!({ "address": "alice@test.local", "status": "taken", "usedBy": "alice@test.local", "via": "box" }));
        assert_eq!(r[2]["via"], "alias");
        assert_eq!((r[3]["usedBy"].as_str(), r[3]["via"].as_str()), (Some("alice@test.local"), Some("plus")));
        assert_eq!((r[4]["status"].as_str(), r[5]["status"].as_str()), (Some("invalid"), Some("unknownDomain")));
        assert_eq!(
            (r[6]["status"].as_str(), r[7]["status"].as_str()),
            (Some("invalid"), Some("invalid")),
            "point au bord, deux points"
        );
        assert_eq!(t.call("POST", "/admin/check", false, json!({ "addresses": [] })).await.0, StatusCode::UNAUTHORIZED);
        let many: Vec<String> = (0..=CHECK_MAX).map(|i| format!("a{i}@test.local")).collect();
        assert_eq!(t.call("POST", "/admin/check", true, json!({ "addresses": many })).await.0, StatusCode::BAD_REQUEST);

        // Équipe avec membres et alias sur deux domaines, partagée avec invités
        ok(t.call(
            "POST",
            "/admin/accounts",
            true,
            json!({ "address": "equipe@test.local", "shared": true, "aliases": ["hello", "equipe@autre.local"],
                    "members": ["Alice@test.local", "bob@test.local"] }),
        )
        .await);
        ok(t.call("POST", "/admin/accounts", true, json!({ "address": "factures@test.local", "shares": ["bob@test.local"] }))
            .await);
        let l = t.list().await;
        let by = |addr: &str| l.accounts.iter().find(|a| a.email_address == addr).unwrap();
        let g = by("equipe@test.local");
        assert_eq!((g.kind.as_str(), g.aliases.clone()), ("Group", vec!["equipe@autre.local".into(), "hello@test.local".into()]));
        assert_eq!(g.members, ["alice@test.local", "bob@test.local"]);
        assert_eq!(
            (by("factures@test.local").kind.as_str(), by("factures@test.local").members.clone()),
            ("User", vec!["bob@test.local".into()])
        );
        let login = t.ctx.store.read_sync(|c| account::login(c, "bob@test.local")).unwrap().unwrap();
        assert_eq!(login.accounts.len(), 3, "sa boîte, l'équipe, le partage");

        // Un refus n'importe où annule tout : ni boîte, ni alias
        for bad in [
            json!({ "address": "x@test.local", "aliases": ["libre"], "members": ["bob@test.local"] }),
            json!({ "address": "x@test.local", "aliases": ["libre"], "shared": true, "members": ["inconnu@test.local"] }),
            json!({ "address": "x@test.local", "aliases": ["libre"], "shared": true, "shares": ["bob@test.local"] }),
            json!({ "address": "x@test.local", "aliases": ["libre", "hello"] }),
            json!({ "address": "x@test.local", "aliases": ["libre"], "members": ["equipe@test.local"], "shared": true }),
        ] {
            let (s, e) = t.call("POST", "/admin/accounts", true, bad.clone()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} → {e}");
        }
        let v = ok(t.call("POST", "/admin/check", true, json!({ "addresses": ["x@test.local", "libre@test.local"] })).await);
        assert!(v["results"].as_array().unwrap().iter().all(|r| r["status"] == "free"), "{v}");
    }

    #[tokio::test]
    async fn suppression_avec_sauvegarde() {
        use std::os::unix::fs::PermissionsExt;
        let t = setup();
        let id = t.call("POST", "/admin/accounts", true, json!({ "address": "alice@test.local" })).await.1["id"]
            .as_str()
            .unwrap()
            .to_string();
        let raw =
            |n: u32| format!("From: x@y.fr\r\nTo: alice@test.local\r\nSubject: Message {n}\r\n\r\nCorps {n}\r\n").into_bytes();
        let (inbox, trash) = t
            .ctx
            .store
            .read_sync(|c| {
                Ok((account::mailbox_by_role(c, &id, "inbox")?.unwrap(), account::mailbox_by_role(c, &id, "trash")?.unwrap()))
            })
            .unwrap();
        t.ctx.store.append_sync(&id, &raw(1), &[inbox], &["$seen".into()], Some(1_793_095_200), false).unwrap();
        t.ctx.store.append_sync(&id, &raw(2), &[trash], &[], None, false).unwrap();
        let (s, v) = t.call("DELETE", &format!("/admin/accounts/{id}"), true, Value::Null).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let dir = PathBuf::from(v["backup"].as_str().unwrap());
        assert!(dir.starts_with(t.ctx.cfg.data_dir.join("backups")) && dir.to_string_lossy().ends_with("-alice@test.local"));
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let mut emls: Vec<Vec<u8>> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "eml"))
            .map(|p| std::fs::read(p).unwrap())
            .collect();
        emls.sort();
        assert_eq!(emls, vec![raw(1), raw(2)]);
        let index: Value = serde_json::from_slice(&std::fs::read(dir.join("index.json")).unwrap()).unwrap();
        assert_eq!(index["account"]["emailAddress"], "alice@test.local");
        assert_eq!(index["mailboxes"].as_array().unwrap().len(), 6);
        let first = index["emails"].as_array().unwrap().iter().find(|e| e["subject"] == "Message 1").unwrap();
        assert_eq!((first["keywords"].clone(), first["receivedAt"].clone()), (json!(["$seen"]), json!("2026-10-27T10:00:00Z")));
        assert_eq!(first["mailboxIds"], json!([crate::ids::mailbox(inbox)]));
        // Boîte partie ; une seconde suppression : 404
        assert!(t.list().await.accounts.is_empty());
        assert_eq!(t.call("DELETE", &format!("/admin/accounts/{id}"), true, Value::Null).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn ligne_de_commande() {
        let t = setup();
        let (s, c) = (&t.ctx.store, &t.ctx.cfg);
        let run = |cmd: &'static str, args: &[&str]| run_cli(s, c, cmd, args.iter().map(|a| a.to_string()).collect());
        assert!(run("account", &["create", "alice@test.local", "--name", "Alice"]).await.unwrap().contains("alice@test.local"));
        run("account", &["create", "--group", "equipe@test.local"]).await.unwrap();
        run("account", &["alias", "add", "alice@test.local", "postmaster"]).await.unwrap();
        let out = run("account", &["list"]).await.unwrap();
        assert!(
            out.contains("alice@test.local") && out.contains("Alice") && out.contains("alias: postmaster@test.local"),
            "{out}"
        );
        assert!(out.lines().any(|l| l.contains("Group") && l.contains("equipe@test.local")), "{out}");
        let show = run("account", &["show", "alice@test.local"]).await.unwrap();
        assert!(show.contains("Inbox [inbox]: 0"), "{show}");
        let dns = run("dns", &[]).await.unwrap();
        assert!(dns.contains("_dmarc.test.local") && dns.contains("v=spf1 mx -all") && dns.contains("10 mail.test"), "{dns}");
        assert!(run("domain", &["add", "nouveau.fr"]).await.unwrap().contains("nouveau.fr"));
        assert_eq!(run("domain", &["list"]).await.unwrap(), "autre.local\nnouveau.fr\ntest.local\n");
        assert!(run("account", &["show", "personne@test.local"]).await.is_err());
        assert!(run("account", &["frobnicate"]).await.is_err());
        assert!(run("account", &["delete", "alice@test.local"]).await.unwrap().contains("backup"));
        // DKIM : clés en attente listées ; file vide, numéro invalide refusé
        run("dkim", &["new", "test.local"]).await.unwrap();
        let keys = run("dkim", &["list"]).await.unwrap();
        assert!(keys.contains("._domainkey.test.local") && keys.contains(": pending"), "{keys}");
        assert_eq!(run("queue", &[]).await.unwrap(), "queue empty\n");
        assert!(run("queue", &["retry", "x"]).await.is_err());
        // API de la file
        let (st, v) = t.call("GET", "/admin/queue", true, Value::Null).await;
        assert_eq!((st, v["queue"].as_array().map(Vec::len)), (StatusCode::OK, Some(0)));
        assert_eq!(t.call("GET", "/admin/queue", false, Value::Null).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(t.call("POST", "/admin/queue/1/frobnicate", true, Value::Null).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(t.call("POST", "/admin/queue/1/retry", true, Value::Null).await.0, StatusCode::OK);
    }

    #[test]
    fn mx_par_domaine() {
        let mut cfg = Config::test(FsPath::new("/tmp"));
        cfg.tls_hosts = vec!["mail.example.com".into(), "mail.example.org".into()];
        assert_eq!(mx_for(&cfg, "example.org"), Some("mail.example.org"));
        assert_eq!(mx_for(&cfg, "example.com"), Some("mail.example.com"));
        assert_eq!(mx_for(&cfg, "example.net"), Some("mail.example.com"));
        assert_eq!(full_alias("Contact", "x@test.local"), "contact@test.local");
        assert_eq!(full_alias("a@autre.fr", "x@test.local"), "a@autre.fr");
    }
}
