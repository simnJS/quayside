//! Boîtes mail Stalwart : liste (cache 30 s, valeur périmée servie pendant le rechargement en fond), création,
//! alias, accès (membre d'une boîte d'équipe ou partage JMAP), conversion boîte d'équipe → boîte d'une personne et
//! suppression après sauvegarde .eml.

use crate::Agent;
use crate::config::conf;
use crate::error::{OpError, Res, bail, err};
use crate::i18n::t;
use crate::ojson::{OMap, OValue, omap};
use crate::py::{Kw, head_chars, partition, py_str, py_strip, truthy};
use crate::stalwart::{MAIL, Stalwart};
use base64::Engine;
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

static LOCAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9._+-]*$").unwrap());
static ACCOUNT_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9]+$").unwrap());
const TTL: Duration = Duration::from_secs(30);
const LIST_FIELDS: [&str; 8] = ["id", "name", "domainId", "emailAddress", "description", "aliases", "memberGroupIds", "@type"];

#[derive(Default)]
struct Cache {
    at: Option<Instant>,
    data: Option<Arc<Value>>,
    refreshing: bool,
    /// Incrémenté à chaque modification : un rechargement commencé avant ne remplace pas la valeur vidée
    generation: u64,
}

pub struct Mail {
    pub sw: Stalwart,
    cache: Mutex<Cache>,
}

fn share_rights() -> Value {
    json!({ "mayReadItems": true, "mayAddItems": true, "mayRemoveItems": true, "maySetSeen": true, "maySetKeywords": true,
            "mayCreateChild": true, "mayRename": false, "mayDelete": false, "maySubmit": true })
}

impl Mail {
    pub fn new(sw: Stalwart) -> Self {
        Mail { sw, cache: Mutex::default() }
    }

    /// Vide le cache : la lecture suivante est fraîche.
    pub fn invalidate(&self) {
        let mut c = self.cache.lock().unwrap();
        c.data = None;
        c.generation += 1;
    }

    /// id → nom de domaine.
    async fn domains(&self) -> Res<indexmap::IndexMap<String, String>> {
        Ok(self
            .sw
            .query("Domain", &["id", "name"])
            .await?
            .into_iter()
            .map(|d| {
                (
                    d.get("id").map(|v| v.str_or("").to_string()).unwrap_or_default(),
                    d.get("name").map(|v| v.str_or("").to_string()).unwrap_or_default(),
                )
            })
            .collect())
    }

    /// Comptes avec qui la boîte d'une personne est partagée (lu sur sa boîte de réception).
    async fn shared_with(&self, account_id: &str) -> Res<Vec<String>> {
        let r =
            self.sw.jmap1(&MAIL, "Mailbox/get", json!({ "accountId": account_id, "properties": ["role", "shareWith"] })).await?;
        let boxes = r.get("list").as_array().cloned().unwrap_or_default();
        let inbox = boxes.iter().find(|b| b.get("role").as_str() == Some("inbox")).or(boxes.first());
        Ok(inbox.map(|b| b.get("shareWith").obj_or_empty().keys().cloned().collect()).unwrap_or_default())
    }

    pub async fn refresh(&self) -> Res<Arc<Value>> {
        let generation = self.cache.lock().unwrap().generation;
        let (doms, accounts) = tokio::join!(self.domains(), self.sw.query("Account", &LIST_FIELDS));
        let (doms, mut accounts) = (doms?, accounts?);
        let by_id: HashMap<String, usize> = accounts
            .iter()
            .enumerate()
            .filter_map(|(i, a)| a.get("id").and_then(OValue::as_str).map(|id| (id.to_string(), i)))
            .collect();
        for a in accounts.iter_mut() {
            let aliases: Vec<OValue> = a
                .get("aliases")
                .map(|v| v.obj_or_empty())
                .unwrap_or_default()
                .values()
                .map(|x| {
                    OValue::from(format!(
                        "{}@{}",
                        x.get("name").str_or(""),
                        doms.get(x.get("domainId").str_or("")).map(String::as_str).unwrap_or("?")
                    ))
                })
                .collect();
            a.insert("aliases".into(), OValue::Array(aliases));
            let t = a.shift_remove("@type").unwrap_or_else(|| "User".into());
            a.insert("type".into(), t);
            a.insert("members".into(), OValue::Array(Vec::new()));
        }
        // Boîtes d'équipe (comptes Group) : membres = comptes dont memberGroupIds contient le groupe
        for i in 0..accounts.len() {
            let groups: Vec<String> = match accounts[i].shift_remove("memberGroupIds") {
                Some(OValue::Object(m)) => m.keys().cloned().collect(),
                Some(OValue::Array(a)) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
                _ => Vec::new(),
            };
            let email = accounts[i].get("emailAddress").cloned().unwrap_or_default();
            for gid in groups {
                if let Some(&g) = by_id.get(&gid)
                    && let Some(OValue::Array(m)) = accounts[g].get_mut("members")
                {
                    m.push(email.clone());
                }
            }
        }
        // Boîte d'une personne : les autres y ont accès par partage (ACL JMAP)
        let users: Vec<(usize, String)> = accounts
            .iter()
            .enumerate()
            .filter(|(_, a)| a.get("type").and_then(OValue::as_str) == Some("User"))
            .map(|(i, a)| (i, a.get("id").map(|v| v.str_or("").to_string()).unwrap_or_default()))
            .collect();
        let mut shares: Vec<Res<Vec<String>>> = Vec::new();
        for chunk in users.chunks(4) {
            shares.extend(futures_util::future::join_all(chunk.iter().map(|(_, id)| self.shared_with(id))).await);
        }
        for ((i, _), ids) in users.iter().zip(shares) {
            let members: Vec<OValue> = ids?
                .iter()
                .filter_map(|id| by_id.get(id))
                .map(|&j| accounts[j].get("emailAddress").cloned().unwrap_or_default())
                .collect();
            accounts[*i].insert("members".into(), OValue::Array(members));
        }
        let mut names: Vec<String> = doms.into_values().collect();
        names.sort();
        let data = Arc::new(
            json!({ "accounts": accounts.into_iter().map(|a| OValue::Object(a).to_value()).collect::<Vec<_>>(), "domains": names }),
        );
        let mut c = self.cache.lock().unwrap();
        if c.generation == generation {
            c.data = Some(data.clone());
            c.at = Some(Instant::now());
        }
        Ok(data)
    }
}

/// Précharge le cache (sinon le premier affichage de /admin/mail attend Stalwart).
/// Sans Stalwart sur cette machine, il n'y a rien à précharger.
pub fn prewarm(a: Arc<Agent>) {
    a.mail.cache.lock().unwrap().refreshing = true;
    tokio::spawn(async move {
        if a.mail.sw.ready().await {
            refresh_bg(a).await;
        } else {
            tracing::info!("no Stalwart container or API key: mailbox operations are unavailable");
            a.mail.cache.lock().unwrap().refreshing = false;
        }
    });
}

async fn refresh_bg(a: Arc<Agent>) {
    if let Err(e) = a.mail.refresh().await {
        tracing::warn!("mail_list: background refresh failed: {e}");
    }
    a.mail.cache.lock().unwrap().refreshing = false;
}

pub async fn mail_list(a: &Arc<Agent>, args: Map<String, Value>) -> Res<Value> {
    Kw::new("op_mail_list", args, &[])?;
    let (data, fresh, start) = {
        let mut c = a.mail.cache.lock().unwrap();
        let fresh = c.at.is_some_and(|t| t.elapsed() < TTL);
        let start = c.data.is_some() && !fresh && !c.refreshing;
        if start {
            c.refreshing = true;
        }
        (c.data.clone(), fresh, start)
    };
    match data {
        Some(d) => {
            if !fresh && start {
                tokio::spawn(refresh_bg(a.clone()));
            }
            Ok((*d).clone())
        }
        None => Ok((*a.mail.refresh().await?).clone()),
    }
}

/// Nom de domaine → id.
async fn domain_ids(m: &Mail) -> Res<HashMap<String, String>> {
    Ok(m.domains().await?.into_iter().map(|(k, v)| (v, k)).collect())
}

/// Mot de passe comme `openssl rand -base64 18 | tr -d '/+=' | cut -c1-20` (scripts/stalwart.sh new-mailbox).
fn password() -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(crate::util::random_bytes(18));
    b64.chars().filter(|c| !"/+=".contains(*c)).take(20).collect()
}

pub async fn mail_create(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_mail_create", args, &["address", "name", "aliases", "shared"])?;
    let address = py_strip(&py_str(kw.req("address")?)).to_lowercase();
    let (local, _, domain) = partition(&address, "@");
    let name = py_str(&kw.or("name", json!("")));
    let mut aliases = Vec::new();
    for x in kw.opt("aliases").filter(|v| truthy(v)).and_then(Value::as_array).into_iter().flatten() {
        let s = py_strip(x.as_str().ok_or_else(|| err!(invalid_address, "alias invalide", "invalid alias"))?);
        if !s.is_empty() {
            aliases.push(s.to_lowercase());
        }
    }
    let doms = domain_ids(&a.mail).await?;
    if !LOCAL.is_match(local) || !doms.contains_key(domain) || !aliases.iter().all(|x| LOCAL.is_match(x)) {
        bail!(invalid_address, "adresse ou alias invalide (domaine inconnu ?)", "invalid address or alias (unknown domain?)");
    }
    let did = doms[domain].clone();
    let alias_map: OMap = aliases
        .iter()
        .enumerate()
        .map(|(i, x)| {
            (i.to_string(), OValue::Object(omap! { "name" => x.as_str(), "domainId" => did.as_str(), "enabled" => true }))
        })
        .collect();
    if kw.opt("shared").is_some_and(truthy) {
        // Boîte partagée : compte Group, ouverte par ses membres (onglet Mail du hub)
        let desc = head_chars(&name, 100);
        let mut group = omap! { "@type" => "Group", "name" => local, "domainId" => did.as_str(), "description" => if desc.is_empty() { address.as_str() } else { desc } };
        if !aliases.is_empty() {
            group.insert("aliases".into(), OValue::Object(alias_map));
        }
        let r = a.mail.sw.create("Account", &group).await;
        a.mail.invalidate();
        r?;
        return Ok(json!({ "address": address, "password": null }));
    }
    let pw = password();
    let mut user = omap! { "@type" => "User", "name" => local, "domainId" => did.as_str(),
    "credentials" => OValue::Object(omap! { "0" => OValue::Object(omap! { "@type" => "Password", "secret" => pw.as_str() }) }) };
    let desc = head_chars(&name, 100);
    if !desc.is_empty() {
        user.insert("description".into(), desc.into());
    }
    if !aliases.is_empty() {
        user.insert("aliases".into(), OValue::Object(alias_map));
    }
    let r = a.mail.sw.create("Account", &user).await;
    a.mail.invalidate();
    r?;
    Ok(json!({ "address": address, "password": pw }))
}

fn invalid_account() -> OpError {
    err!(invalid_mailbox, "compte invalide", "invalid account")
}

fn invalid_mailbox() -> OpError {
    err!(invalid_mailbox, "boîte invalide", "invalid mailbox")
}

fn check_id(v: &Value, invalid: fn() -> OpError) -> Res<String> {
    let id = py_str(v);
    if !ACCOUNT_ID.is_match(&id) {
        return Err(invalid());
    }
    Ok(id)
}

pub async fn mail_alias(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_mail_alias", args, &["account_id", "alias", "action"])?;
    let id = check_id(kw.req("account_id")?, invalid_account)?;
    let alias = py_str(kw.req("alias")?);
    let action = kw.or("action", json!("add"));
    let acc = a.mail.sw.get("Account", &id).await?;
    let doms = domain_ids(&a.mail).await?;
    let alias = py_strip(&alias).to_lowercase();
    let (local, _, domain) = partition(&alias, "@");
    let acc_domain = acc.get("domainId").cloned().unwrap_or_default();
    let domain_id = if domain.is_empty() {
        acc_domain.clone()
    } else {
        doms.get(domain).map(|d| OValue::from(d.as_str())).unwrap_or(acc_domain.clone())
    };
    if !LOCAL.is_match(local) || (!domain.is_empty() && !doms.contains_key(domain)) {
        bail!(invalid_address, "alias invalide (domaine inconnu ?)", "invalid alias (unknown domain?)");
    }
    let mut current: Vec<OValue> = acc.get("aliases").map(|v| v.obj_or_empty()).unwrap_or_default().into_values().collect();
    let same = |x: &OValue| x.get("name").as_str() == Some(local) && *x.get("domainId") == domain_id;
    if action.as_str() == Some("add") {
        if !current.iter().any(same) {
            current.push(OValue::Object(omap! { "name" => local, "domainId" => domain_id.clone(), "enabled" => true }));
        }
    } else {
        current.retain(|x| !same(x));
    }
    let body: OMap = current
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let enabled = match x.get("enabled") {
                OValue::Null => OValue::Bool(true),
                v => v.clone(),
            };
            (
                i.to_string(),
                OValue::Object(
                    omap! { "name" => x.get("name").clone(), "domainId" => x.get("domainId").clone(), "enabled" => enabled },
                ),
            )
        })
        .collect();
    let r = a.mail.sw.update("Account", &id, json!({ "aliases": OValue::Object(body) })).await;
    a.mail.invalidate();
    r?;
    Ok(json!({ "ok": true }))
}

pub async fn mail_share(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_mail_share", args, &["account_id", "member", "action"])?;
    let id = check_id(kw.req("account_id")?, invalid_mailbox)?;
    let member = py_str(kw.req("member")?).to_lowercase();
    let action = kw.or("action", json!("add"));
    let accounts = a.mail.sw.query("Account", &["id", "emailAddress", "@type"]).await?;
    let is_user = |x: &OMap| x.get("@type").and_then(OValue::as_str) == Some("User");
    let target = accounts.iter().find(|x| x.get("id").and_then(OValue::as_str) == Some(id.as_str()) && is_user(x));
    let user = accounts.iter().find(|x| x.get("emailAddress").and_then(OValue::as_str) == Some(member.as_str()) && is_user(x));
    let (Some(_), Some(user)) = (target, user) else { bail!(unknown_mailbox, "boîte introuvable", "mailbox not found") };
    let user_id = user.get("id").map(|v| v.str_or("").to_string()).unwrap_or_default();
    let boxes = mailboxes(&a.mail.sw, &id).await?;
    let value = if action.as_str() == Some("add") { share_rights() } else { Value::Null };
    let update: Map<String, Value> =
        boxes.iter().map(|b| (b.get("id").str_or("").to_string(), json!({ format!("shareWith/{user_id}"): value }))).collect();
    let r = a.mail.sw.jmap1(&MAIL, "Mailbox/set", json!({ "accountId": id, "update": update })).await?;
    if r.get("notUpdated").truthy() {
        let text = serde_json::to_string(r.get("notUpdated"))?;
        bail!(mail_error, "partage refusé : {}", "sharing refused: {}", head_chars(&text, 200));
    }
    a.mail.invalidate();
    Ok(json!({ "ok": true }))
}

pub async fn mail_group_member(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_mail_group_member", args, &["group_id", "member", "action"])?;
    let gid = check_id(kw.req("group_id")?, invalid_mailbox)?;
    let member_raw = py_str(kw.req("member")?);
    let member = member_raw.to_lowercase();
    let action = kw.or("action", json!("add"));
    let accounts = a.mail.sw.query("Account", &["id", "emailAddress", "memberGroupIds", "@type"]).await?;
    let typ = |x: &OMap| x.get("@type").and_then(OValue::as_str).unwrap_or("").to_string();
    let group = accounts.iter().find(|x| x.get("id").and_then(OValue::as_str) == Some(gid.as_str()) && typ(x) == "Group");
    let user =
        accounts.iter().find(|x| x.get("emailAddress").and_then(OValue::as_str) == Some(member.as_str()) && typ(x) == "User");
    if group.is_none() {
        bail!(unknown_mailbox, "boîte partagée introuvable", "shared mailbox not found");
    }
    let Some(user) = user else {
        bail!(
            no_personal_mailbox,
            "aucune boîte personnelle {member_raw} : lier d'abord une boîte à cet ID Discord",
            "no personal mailbox {member_raw}: link a mailbox to this Discord ID first"
        )
    };
    let mut ids = user.get("memberGroupIds").map(|v| v.obj_or_empty()).unwrap_or_default();
    if action.as_str() == Some("add") {
        ids.insert(gid.clone(), OValue::Bool(true));
    } else {
        ids.shift_remove(&gid);
    }
    let uid = user.get("id").map(|v| v.str_or("").to_string()).unwrap_or_default();
    let r = a.mail.sw.update("Account", &uid, json!({ "memberGroupIds": OValue::Object(ids) })).await;
    a.mail.invalidate();
    r?;
    Ok(json!({ "ok": true }))
}

/// Compte admin de Stalwart : l'adresse configurée, sinon toute adresse `admin@`.
fn is_admin(address: &str, configured: Option<&str>) -> bool {
    let address = address.to_lowercase();
    configured.map_or_else(|| address.starts_with("admin@"), |a| address == a)
}

pub async fn mail_delete(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_mail_delete", args, &["account_id"])?;
    let id = check_id(kw.req("account_id")?, invalid_mailbox)?;
    let acc = a.mail.sw.get("Account", &id).await?;
    if is_admin(acc.get("emailAddress").and_then(OValue::as_str).unwrap_or(""), conf().stalwart_admin.as_deref()) {
        bail!(protected_mailbox, "le compte admin de Stalwart ne se supprime pas", "Stalwart's admin account cannot be deleted");
    }
    let backup = match backup_account(&a.mail.sw, &acc, None).await {
        Ok((_, b)) => b,
        Err(e) => {
            bail!(backup_failed, "sauvegarde impossible, rien n'est supprimé : {e}", "backup failed, nothing was deleted: {e}")
        }
    };
    let r = a.mail.sw.destroy("Account", &id).await;
    a.mail.invalidate();
    r?;
    Ok(json!({ "ok": true, "backup": backup }))
}

pub async fn mail_to_user(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_mail_to_user", args, &["address"])?;
    let address = py_str(kw.req("address")?).to_lowercase();
    let r = convert(&a.mail.sw, &address, "User", true).await;
    a.mail.invalidate();
    match r {
        Err(e) => bail!(conversion_failed, "conversion impossible : {e}", "conversion failed: {e}"),
        Ok((false, _)) => {
            bail!(
                conversion_incomplete,
                "conversion incomplète : ancienne boîte gardée en .ancien, rien n'est perdu (voir journal hub-agent)",
                "conversion incomplete: the old mailbox is kept as .ancien, nothing is lost (see the hub-agent log)"
            )
        }
        Ok((true, id)) => Ok(json!({ "ok": true, "id": id })),
    }
}

// --- Outils JMAP ---------------------------------------------------------------

/// Compte complet d'après son adresse.
async fn account(sw: &Stalwart, address: &str) -> Res<OMap> {
    let accs = sw.query("Account", &["id", "emailAddress"]).await?;
    let Some(acc) = accs.iter().find(|x| x.get("emailAddress").and_then(OValue::as_str) == Some(address)) else {
        bail!(unknown_mailbox, "Compte introuvable : {address}", "Account not found: {address}");
    };
    sw.get("Account", acc.get("id").and_then(OValue::as_str).unwrap_or("")).await
}

async fn mailboxes(sw: &Stalwart, acc: &str) -> Res<Vec<OValue>> {
    let r = sw
        .jmap1(&MAIL, "Mailbox/get", json!({ "accountId": acc, "properties": ["name", "role", "parentId", "totalEmails"] }))
        .await?;
    Ok(r.get("list").as_array().cloned().unwrap_or_default())
}

/// id du dossier → chemin (`Parent/Enfant`).
fn mailbox_paths(boxes: &[OValue]) -> HashMap<String, String> {
    let by_id: HashMap<&str, &OValue> = boxes.iter().map(|b| (b.get("id").str_or(""), b)).collect();
    let path = |b: &OValue| {
        let mut parts = vec![b.get("name").str_or("").to_string()];
        let mut cur = b;
        for _ in 0..64 {
            match cur.get("parentId").as_str().and_then(|p| by_id.get(p)) {
                Some(p) => {
                    parts.push(p.get("name").str_or("").to_string());
                    cur = p;
                }
                None => break,
            }
        }
        parts.reverse();
        parts.join("/")
    };
    boxes.iter().map(|b| (b.get("id").str_or("").to_string(), path(b))).collect()
}

async fn all_emails(sw: &Stalwart, acc: &str) -> Res<Vec<OValue>> {
    let mut ids: Vec<Value> = Vec::new();
    let mut pos = 0;
    loop {
        let r = sw.jmap1(&MAIL, "Email/query", json!({ "accountId": acc, "position": pos, "limit": 500 })).await?;
        let page: Vec<Value> = r.get("ids").as_array().into_iter().flatten().map(OValue::to_value).collect();
        let n = page.len();
        ids.extend(page);
        if n < 500 {
            break;
        }
        pos += 500;
    }
    let mut emails = Vec::new();
    for chunk in ids.chunks(200) {
        let r = sw
            .jmap1(&MAIL, "Email/get", json!({ "accountId": acc, "ids": chunk, "properties": ["mailboxIds", "keywords", "receivedAt", "blobId", "size"] }))
            .await?;
        emails.extend(r.get("list").as_array().cloned().unwrap_or_default());
    }
    Ok(emails)
}

async fn counts(sw: &Stalwart, acc: &str) -> Res<(HashMap<String, i64>, usize)> {
    let boxes = mailboxes(sw, acc).await?;
    let paths = mailbox_paths(&boxes);
    let per = boxes.iter().map(|b| (paths[b.get("id").str_or("")].clone(), b.get("totalEmails").as_i64().unwrap_or(0))).collect();
    Ok((per, all_emails(sw, acc).await?.len()))
}

#[derive(Serialize)]
struct BackupIndex<'a> {
    account: &'a OMap,
    mailboxes: Vec<OValue>,
    emails: &'a [OValue],
}

/// Sauvegarde brute (.eml + index.json) d'un compte dans stacks/stalwart/data/backups/<date>-<adresse>/.
async fn backup_account(sw: &Stalwart, acc: &OMap, emails: Option<Vec<OValue>>) -> Res<(String, String)> {
    let id = acc.get("id").and_then(OValue::as_str).unwrap_or("").to_string();
    let emails = match emails {
        Some(e) => e,
        None => all_emails(sw, &id).await?,
    };
    let stamp = crate::util::local_now("%Y%m%d-%H%M%S");
    let email = acc.get("emailAddress").and_then(OValue::as_str).unwrap_or("");
    let backup = format!("{}/stalwart/data/backups/{stamp}-{email}", conf().stacks.display());
    std::fs::create_dir_all(&backup)?;
    for e in &emails {
        let data = sw.download(&id, e.get("blobId").str_or("")).await?;
        std::fs::write(format!("{backup}/{}.eml", e.get("id").str_or("")), data)?;
    }
    let index = BackupIndex { account: acc, mailboxes: mailboxes(sw, &id).await?, emails: &emails };
    let mut text = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(&mut text, serde_json::ser::PrettyFormatter::with_indent(b" "));
    index.serialize(&mut ser)?;
    std::fs::write(format!("{backup}/index.json"), text)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o700))?;
    }
    tracing::info!("  backup: {} .eml in {backup}", emails.len());
    Ok((stamp, backup))
}

/// Recrée dans `gid` l'arborescence de `src` (dossiers spéciaux associés par rôle) : dossier source → cible.
async fn ensure_folders(sw: &Stalwart, src: &str, gid: &str) -> Res<HashMap<String, String>> {
    let src_boxes = mailboxes(sw, src).await?;
    let by_role: HashMap<String, String> = mailboxes(sw, gid)
        .await?
        .iter()
        .filter_map(|b| Some((b.get("role").as_str()?.to_string(), b.get("id").str_or("").to_string())))
        .collect();
    let src_by_id: HashMap<String, OValue> = src_boxes.iter().map(|b| (b.get("id").str_or("").to_string(), b.clone())).collect();
    let mut mapping: HashMap<String, String> = HashMap::new();
    // Parents d'abord : on remonte la chaîne de chaque dossier
    for b in &src_boxes {
        let mut chain = vec![b.clone()];
        while let Some(p) = chain.last().unwrap().get("parentId").as_str().and_then(|p| src_by_id.get(p)) {
            if chain.len() > 64 {
                break;
            }
            chain.push(p.clone());
        }
        for x in chain.into_iter().rev() {
            let xid = x.get("id").str_or("").to_string();
            if mapping.contains_key(&xid) {
                continue;
            }
            if let Some(target) = x.get("role").as_str().and_then(|r| by_role.get(r)) {
                mapping.insert(xid, target.clone());
                continue;
            }
            let parent = x.get("parentId").as_str().and_then(|p| mapping.get(p)).cloned();
            let r = sw
                .jmap1(
                    &MAIL,
                    "Mailbox/set",
                    json!({ "accountId": gid, "create": { "m": { "name": x.get("name").str_or(""), "parentId": parent } } }),
                )
                .await?;
            match r.get("created").get("m").get("id").as_str() {
                Some(id) => mapping.insert(xid, id.to_string()),
                None => {
                    bail!(
                        mail_error,
                        "Création du dossier {} : {}",
                        "Creating folder {}: {}",
                        x.get("name").str_or(""),
                        serde_json::to_string(r.get("notCreated"))?
                    )
                }
            };
        }
    }
    Ok(mapping)
}

/// Copie un par un (des lots de 50 perdaient des messages sans erreur) ceux absents de la cible :
/// (échecs, doublons de Message-ID refusés par Stalwart, tolérés).
async fn copy_missing(
    sw: &Stalwart,
    src: &str,
    gid: &str,
    emails: &[OValue],
    mapping: &HashMap<String, String>,
) -> Res<(usize, usize)> {
    // Multiensemble : deux messages identiques (même date, même taille) doivent être copiés deux fois
    let mut present: HashMap<(String, String), usize> = HashMap::new();
    for e in all_emails(sw, gid).await? {
        *present.entry((e.get("receivedAt").to_value().to_string(), e.get("size").to_value().to_string())).or_default() += 1;
    }
    let (mut failed, mut duplicates) = (0, 0);
    for e in emails {
        let k = (e.get("receivedAt").to_value().to_string(), e.get("size").to_value().to_string());
        if let Some(n) = present.get_mut(&k).filter(|n| **n > 0) {
            *n -= 1;
            continue;
        }
        let boxes: Map<String, Value> =
            e.get("mailboxIds").obj_or_empty().keys().filter_map(|m| mapping.get(m)).map(|m| (m.clone(), json!(true))).collect();
        let keywords = if e.get("keywords").truthy() { e.get("keywords").to_value() } else { json!({}) };
        let r = sw
            .jmap1(&MAIL, "Email/copy", json!({ "fromAccountId": src, "accountId": gid, "create": { "c": {
                "id": e.get("id").to_value(), "mailboxIds": boxes, "keywords": keywords, "receivedAt": e.get("receivedAt").to_value() } } }))
            .await?;
        let err = r.get("notCreated").get("c");
        if err.get("type").as_str() == Some("alreadyExists") {
            // Même Message-ID déjà présent : Stalwart n'en garde qu'un, l'original reste dans la sauvegarde .eml
            tracing::info!(
                "  duplicate skipped (Message-ID already there): {} {} bytes",
                e.get("receivedAt").str_or(""),
                e.get("size").to_value()
            );
            duplicates += 1;
        } else if err.truthy() || r.get("created").get("c").is_null() {
            failed += 1;
            tracing::warn!("  failed: {}", head_chars(&serde_json::to_string(err)?, 300));
        }
    }
    Ok((failed, duplicates))
}

/// Dossier source → dossier cible (rôle, sinon chemin).
async fn folder_mapping(sw: &Stalwart, src: &str, gid: &str) -> Res<HashMap<String, String>> {
    let dst = mailboxes(sw, gid).await?;
    let dst_paths: HashMap<String, String> = mailbox_paths(&dst).into_iter().map(|(i, p)| (p, i)).collect();
    let by_role: HashMap<String, String> =
        dst.iter().filter_map(|b| Some((b.get("role").as_str()?.to_string(), b.get("id").str_or("").to_string()))).collect();
    let src_boxes = mailboxes(sw, src).await?;
    let src_paths = mailbox_paths(&src_boxes);
    let mut out = HashMap::new();
    for b in &src_boxes {
        let id = b.get("id").str_or("").to_string();
        let target = b.get("role").as_str().and_then(|r| by_role.get(r)).or_else(|| dst_paths.get(&src_paths[&id])).cloned();
        match target {
            Some(t) => out.insert(id, t),
            None => bail!(mail_error, "dossier {} absent de la cible", "folder {} is missing from the target", src_paths[&id]),
        };
    }
    Ok(out)
}

async fn verify(sw: &Stalwart, src: &str, gid: &str, failed: usize, dup: usize) -> Res<bool> {
    let (before, total) = counts(sw, src).await?;
    let (after, total_after) = counts(sw, gid).await?;
    let src_boxes = mailboxes(sw, src).await?;
    let paths_src = mailbox_paths(&src_boxes);
    let mapping = folder_mapping(sw, src, gid).await?;
    let dst_paths = mailbox_paths(&mailboxes(sw, gid).await?);
    let dup_i = dup as i64;
    let mut ok = failed == 0 && total_after + dup >= total;
    for b in &src_boxes {
        let id = b.get("id").str_or("");
        let p = &paths_src[id];
        let dst_path = &dst_paths[&mapping[id]];
        let (n_before, n_after) = (before.get(p).copied().unwrap_or(0), after.get(dst_path).copied().unwrap_or(0));
        ok &= n_after + dup_i >= n_before;
        tracing::info!(
            "  {:>5}  {p:<30} {n_before:>5} → {n_after:<5} ({dst_path})",
            if n_after >= n_before { "ok" } else { "DIFF" }
        );
    }
    tracing::info!("  total: {total} → {total_after} messages{}", if ok { "" } else { "  ⚠ CHECK" });
    Ok(ok)
}

/// Convertit `address` en compte `to_type` (Group = boîte d'équipe, User = boîte d'une personne), sans perte :
/// sauvegarde .eml, ancien compte renommé `.ancien`, nouveau compte, dossiers et messages copiés, vérification ;
/// l'ancien compte n'est supprimé (cleanup) que si tout est là. Renvoie (complet, id du nouveau compte).
pub async fn convert(sw: &Stalwart, address: &str, to_type: &str, cleanup: bool) -> Res<(bool, String)> {
    let old = account(sw, address).await?;
    if old.get("@type").and_then(OValue::as_str) == Some(to_type) {
        bail!(conversion_failed, "{address} est déjà un {to_type}", "{address} is already a {to_type}");
    }
    let Some((local, domain)) = address.split_once('@').filter(|(_, d)| !d.contains('@')) else {
        bail!(invalid_address, "adresse invalide : {address}", "invalid address: {address}")
    };
    let src = old.get("id").and_then(OValue::as_str).unwrap_or("").to_string();
    let (before, total) = counts(sw, &src).await?;
    let emails = all_emails(sw, &src).await?;
    tracing::info!("{address}: {total} messages, {} folders", before.len());

    // 1. sauvegarde brute
    let (stamp, _) = backup_account(sw, &old, Some(emails.clone())).await?;
    // 2. ancien compte renommé, alias libérés
    let aliases: Vec<OValue> = old.get("aliases").map(|v| v.obj_or_empty()).unwrap_or_default().into_values().collect();
    sw.update(
        "Account",
        &src,
        json!({ "name": format!("{local}.ancien"), "aliases": {},
                "description": t!("Ancienne boîte {address} (convertie le {stamp}) — à supprimer après vérification", "Old mailbox {address} (converted on {stamp}), to delete once checked") }),
    )
    .await?;
    // 3. nouveau compte avec l'adresse et les alias
    let desc = old.get("description").filter(|d| d.truthy()).cloned().unwrap_or_else(|| address.into());
    let mut new = omap! { "@type" => to_type, "name" => local, "domainId" => old.get("domainId").cloned().unwrap_or_default(), "description" => desc };
    if !aliases.is_empty() {
        let m: OMap = aliases
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let enabled = if x.get("enabled").is_null() { OValue::Bool(true) } else { x.get("enabled").clone() };
                (
                    i.to_string(),
                    OValue::Object(
                        omap! { "name" => x.get("name").clone(), "domainId" => x.get("domainId").clone(), "enabled" => enabled },
                    ),
                )
            })
            .collect();
        new.insert("aliases".into(), OValue::Object(m));
    }
    let gid = sw.create("Account", &new).await?;
    tracing::info!("  {to_type} {address} created (id {gid}), old account → {local}.ancien@{domain}");
    // 4. dossiers + copie
    let mapping = ensure_folders(sw, &src, &gid).await?;
    let (failed, dup) = copy_missing(sw, &src, &gid, &emails, &mapping).await?;
    // 5. vérification ; l'ancien compte n'est supprimé que si tout est là (la sauvegarde .eml reste)
    let ok = verify(sw, &src, &gid, failed, dup).await?;
    if ok && cleanup {
        sw.destroy("Account", &src).await?;
        tracing::info!("  old account {local}.ancien@{domain} deleted");
    }
    Ok((ok, gid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mot_de_passe_comme_stalwart_sh() {
        for _ in 0..50 {
            let p = password();
            assert!(p.len() <= 20 && p.len() >= 16, "{p}");
            assert!(p.chars().all(|c| c.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn chemins_des_dossiers() {
        let boxes: Vec<OValue> = serde_json::from_str(
            r#"[{"id":"a","name":"Inbox","role":"inbox"},{"id":"b","name":"Projets"},{"id":"c","name":"2026","parentId":"b"},{"id":"d","name":"Q4","parentId":"c"}]"#,
        )
        .unwrap();
        let p = mailbox_paths(&boxes);
        assert_eq!(p["a"], "Inbox");
        assert_eq!(p["d"], "Projets/2026/Q4");
    }

    #[test]
    fn validations_mail() {
        assert!(
            LOCAL.is_match("prenom.nom+tag")
                && LOCAL.is_match("a")
                && !LOCAL.is_match(".a")
                && !LOCAL.is_match("A")
                && !LOCAL.is_match("a b")
        );
        assert!(ACCOUNT_ID.is_match("b2") && !ACCOUNT_ID.is_match("B") && !ACCOUNT_ID.is_match("a-1"));
        assert!(check_id(&json!("x/y"), invalid_mailbox).is_err());
    }

    #[test]
    fn compte_admin_protege() {
        assert!(is_admin("admin@example.com", None) && is_admin("Admin@example.org", None) && !is_admin("ann@example.com", None));
        let set = Some("root@example.com");
        assert!(is_admin("root@example.com", set) && !is_admin("admin@example.com", set));
    }

    // --- Faux serveur Stalwart (JMAP en mémoire) : liste, conversion et sauvegarde sans rien perdre ---------------

    /// Comptes, dossiers et messages par compte ; `refuse` : id d'un message dont la copie échoue.
    #[derive(Default)]
    struct Server {
        accounts: Vec<Value>,
        boxes: HashMap<String, Vec<Value>>,
        emails: HashMap<String, Vec<Value>>,
        refuse: Option<&'static str>,
        next: usize,
    }

    impl Server {
        fn id(&mut self, prefix: &str) -> String {
            self.next += 1;
            format!("{prefix}{}", self.next)
        }

        fn call(&mut self, method: &str, a: &Value) -> Value {
            let acc = a["accountId"].as_str().unwrap_or("").to_string();
            match method {
                "x:Domain/query" | "x:Account/query" => json!({ "ids": [] }),
                "x:Domain/get" => {
                    json!({ "list": [{ "id": "d1", "name": "example.com" }, { "id": "d2", "name": "example.org" }] })
                }
                "x:Account/get" => {
                    let wanted = a["ids"].as_array();
                    let keep = |x: &&Value| wanted.is_none_or(|ids| ids.contains(&x["id"]));
                    json!({ "list": self.accounts.iter().filter(keep).collect::<Vec<_>>() })
                }
                "x:Account/set" => {
                    if let Some(new) = a["create"].get("n0") {
                        let id = self.id("a");
                        let mut new = new.clone();
                        new["id"] = json!(id);
                        new["emailAddress"] = json!(format!("{}@example.com", new["name"].as_str().unwrap()));
                        self.accounts.push(new);
                        let inbox = self.id("m");
                        self.boxes.insert(id.clone(), vec![json!({ "id": inbox, "name": "Inbox", "role": "inbox" })]);
                        return json!({ "created": { "n0": { "id": id } } });
                    }
                    for (id, patch) in a["update"].as_object().into_iter().flatten() {
                        let x = self.accounts.iter_mut().find(|x| x["id"] == **id).unwrap();
                        for (k, v) in patch.as_object().unwrap() {
                            x[k] = v.clone();
                        }
                        x["emailAddress"] = json!(format!("{}@example.com", x["name"].as_str().unwrap()));
                    }
                    let gone = a["destroy"].as_array().cloned().unwrap_or_default();
                    self.accounts.retain(|x| !gone.contains(&x["id"]));
                    json!({ "updated": {}, "destroyed": gone })
                }
                "Mailbox/get" => {
                    let emails = self.emails.get(&acc).cloned().unwrap_or_default();
                    let mut list = self.boxes.get(&acc).cloned().unwrap_or_default();
                    for b in &mut list {
                        let id = b["id"].as_str().unwrap().to_string();
                        b["totalEmails"] = json!(emails.iter().filter(|e| e["mailboxIds"].get(&id).is_some()).count());
                    }
                    json!({ "list": list })
                }
                "Mailbox/set" => {
                    let id = self.id("m");
                    let mut b = a["create"]["m"].clone();
                    b["id"] = json!(id);
                    self.boxes.get_mut(&acc).unwrap().push(b);
                    json!({ "created": { "m": { "id": id } } })
                }
                "Email/query" => {
                    json!({ "ids": self.emails.get(&acc).into_iter().flatten().map(|e| e["id"].clone()).collect::<Vec<_>>() })
                }
                "Email/get" => json!({ "list": self.emails.get(&acc).cloned().unwrap_or_default() }),
                "Email/copy" => {
                    let c = &a["create"]["c"];
                    let from = &self.emails[a["fromAccountId"].as_str().unwrap()];
                    let mut e = from.iter().find(|e| e["id"] == c["id"]).unwrap().clone();
                    if self.refuse.is_some_and(|r| c["id"] == r) {
                        return json!({ "notCreated": { "c": { "type": "serverFail" } } });
                    }
                    e["mailboxIds"] = c["mailboxIds"].clone();
                    e["keywords"] = c["keywords"].clone();
                    e["id"] = json!(self.id("e"));
                    self.emails.entry(acc).or_default().push(e);
                    json!({ "created": { "c": {} } })
                }
                other => panic!("méthode JMAP inattendue : {other}"),
            }
        }
    }

    /// Boîte d'équipe `team@` : deux dossiers imbriqués, trois messages, un alias ; `ann@` en est membre.
    fn server() -> Server {
        let mail = |id: &str, folder: &str, date: &str, keywords: Value| json!({ "id": id, "blobId": format!("blob-{id}"), "mailboxIds": { folder: true }, "receivedAt": date, "size": 10, "keywords": keywords });
        Server {
            accounts: vec![
                json!({ "id": "g1", "@type": "Group", "name": "team", "domainId": "d1", "emailAddress": "team@example.com",
                        "description": "Team", "aliases": { "0": { "name": "hello", "domainId": "d2", "enabled": true } } }),
                json!({ "id": "u1", "@type": "User", "name": "ann", "domainId": "d1", "emailAddress": "ann@example.com",
                        "aliases": {}, "memberGroupIds": { "g1": true } }),
            ],
            boxes: HashMap::from([
                (
                    "g1".into(),
                    vec![
                        json!({ "id": "b3", "name": "2026", "parentId": "b2" }),
                        json!({ "id": "b1", "name": "Inbox", "role": "inbox" }),
                        json!({ "id": "b2", "name": "Projets" }),
                    ],
                ),
                ("u1".into(), vec![json!({ "id": "b9", "name": "Inbox", "role": "inbox", "shareWith": { "g1": {} } })]),
            ]),
            emails: HashMap::from([(
                "g1".into(),
                vec![
                    mail("e-a", "b1", "2026-10-01T08:00:00Z", json!({ "$seen": true, "$flagged": true })),
                    mail("e-b", "b3", "2026-10-02T09:30:00Z", json!({})),
                    // Même date et même taille que le précédent : deux messages, pas un doublon
                    mail("e-c", "b3", "2026-10-02T09:30:00Z", json!({})),
                ],
            )]),
            ..Default::default()
        }
    }

    async fn serve(server: Server) -> (Arc<Mutex<Server>>, Stalwart) {
        use axum::{Json, Router, extract::Path, routing};
        let state = Arc::new(Mutex::new(server));
        let s = state.clone();
        let app = Router::new()
            .route("/jmap/session", routing::get(|| async { Json(json!({ "capabilities": {} })) }))
            .route("/jmap/download/{acc}/{blob}/m.eml", routing::get(|Path((_, blob)): Path<(String, String)>| async { blob }))
            .route(
                "/jmap/",
                routing::post(move |Json(req): Json<Value>| async move {
                    let mut s = s.lock().unwrap();
                    let calls = req["methodCalls"].as_array().unwrap().iter();
                    let out: Vec<Value> = calls.map(|c| json!([c[0], s.call(c[0].as_str().unwrap(), &c[1]), c[2]])).collect();
                    Json(json!({ "methodResponses": out }))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let dir = conf().stacks.join("stalwart");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".env"), "STALWART_API_KEY=test\n").unwrap();
        // Jamais appelé : l'adresse du faux serveur remplace celle du conteneur
        let docker = bollard::Docker::connect_with_http("http://127.0.0.1:1", 1, bollard::API_DEFAULT_VERSION).unwrap();
        (state, Stalwart::fake(docker, base))
    }

    #[tokio::test]
    async fn liste_des_boites() {
        let (_, sw) = serve(server()).await;
        let list = Mail::new(sw).refresh().await.unwrap();
        assert_eq!(list["domains"], json!(["example.com", "example.org"]));
        let (team, ann) = (&list["accounts"][0], &list["accounts"][1]);
        assert_eq!((&team["type"], &team["aliases"]), (&json!("Group"), &json!(["hello@example.org"])));
        assert_eq!(team["members"], json!(["ann@example.com"]));
        assert_eq!((&ann["type"], &ann["members"]), (&json!("User"), &json!(["team@example.com"])));
    }

    #[tokio::test]
    async fn conversion_sans_perte() {
        let (state, sw) = serve(server()).await;
        let (complete, id) = convert(&sw, "team@example.com", "User", true).await.unwrap();
        assert!(complete);
        {
            let s = state.lock().unwrap();
            // Ancien compte supprimé, nouveau avec l'adresse, l'alias et la description
            assert!(!s.accounts.iter().any(|a| a["id"] == "g1"));
            let new = s.accounts.iter().find(|a| a["id"] == id).unwrap();
            assert_eq!((&new["@type"], &new["name"], &new["description"]), (&json!("User"), &json!("team"), &json!("Team")));
            assert_eq!(new["aliases"]["0"]["name"], "hello");
            let emails = &s.emails[&id];
            assert_eq!(emails.len(), 3);
            assert_eq!(emails[0]["keywords"], json!({ "$seen": true, "$flagged": true }));
            let boxes: Vec<OValue> = serde_json::from_value(json!(s.boxes[&id])).unwrap();
            let paths = mailbox_paths(&boxes);
            let folder = |e: &Value| paths[e["mailboxIds"].as_object().unwrap().keys().next().unwrap()].clone();
            assert_eq!(emails.iter().map(folder).collect::<Vec<_>>(), ["Inbox", "Projets/2026", "Projets/2026"]);
        }
        let again = convert(&sw, "team@example.com", "User", true).await.unwrap_err();
        assert_eq!(again, OpError::new("conversion_failed", "team@example.com is already a User"));
    }

    #[tokio::test]
    async fn conversion_incomplete_garde_l_ancien_compte() {
        let (state, sw) = serve(Server { refuse: Some("e-b"), ..server() }).await;
        let (complete, _) = convert(&sw, "team@example.com", "User", true).await.unwrap();
        assert!(!complete);
        let s = state.lock().unwrap();
        let old = s.accounts.iter().find(|a| a["id"] == "g1").expect("ancien compte gardé");
        assert_eq!(old["name"], "team.ancien");
        assert_eq!(s.emails["g1"].len(), 3);
    }

    #[tokio::test]
    async fn sauvegarde_avant_suppression() {
        let (_, sw) = serve(server()).await;
        let acc = sw.get("Account", "g1").await.unwrap();
        let (_, dir) = backup_account(&sw, &acc, None).await.unwrap();
        assert!(
            dir.starts_with(conf().stacks.join("stalwart/data/backups").to_str().unwrap()) && dir.ends_with("-team@example.com")
        );
        assert_eq!(std::fs::read_to_string(format!("{dir}/e-b.eml")).unwrap(), "blob-e-b");
        let index: Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/index.json")).unwrap()).unwrap();
        assert_eq!((index["emails"].as_array().unwrap().len(), &index["account"]["id"]), (3, &json!("g1")));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    }
}
