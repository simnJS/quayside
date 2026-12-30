//! Email/get, Email/query, Email/set et Thread/get (RFC 8621 §3-4).
//!
//! Les métadonnées viennent de la table `emails` (quelques requêtes pour toute une liste) ; le corps (parties,
//! valeurs) n'est analysé depuis le blob que si des propriétés de corps sont demandées.

use super::budget::Budget;
use super::part::{Part, PartReader, locate};
use super::request::{
    Cx, MethodError, MethodResult, SetError, SetResponse, check_state, get_response, ids_arg, props_arg, resolve_ref, server,
};
use super::{MAX_OBJECTS, MAX_SIZE_UPLOAD};
use crate::i18n::t;
use crate::ids;
use crate::memory::Refusal;
use crate::store::email::norm_keyword;
use crate::store::{EMAIL, Store, THREAD, Tx};
use anyhow::Result;
use mail_parser::MessagePart;
use rusqlite::types::Value as Sql;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;
use tokio::time::Instant;

const DEFAULT_PROPS: [&str; 24] = [
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];
const DEFAULT_BODY_PROPS: [&str; 10] =
    ["partId", "blobId", "size", "name", "type", "charset", "disposition", "cid", "language", "location"];
const BODY_PROPS: [&str; 5] = ["bodyValues", "textBody", "htmlBody", "attachments", "bodyStructure"];
/// Réponse d'Email/query sans `limit` : bornée
const QUERY_LIMIT: usize = 1000;
/// Un message parcouru par Email/query : son identifiant et celui de son fil
const ENTRY: usize = 48;

pub struct Row {
    pub id: i64,
    pub thread_id: i64,
    pub blob: String,
    pub size: i64,
    pub received_at: i64,
    sent_at: Option<String>,
    message_id: Option<String>,
    in_reply_to: Option<String>,
    refs: Option<String>,
    subject: Option<String>,
    from: Option<String>,
    sender: Option<String>,
    to: Option<String>,
    cc: Option<String>,
    bcc: Option<String>,
    reply_to: Option<String>,
    preview: String,
    has_attachment: bool,
}

impl Row {
    /// Place des textes de la ligne
    fn weight(&self) -> usize {
        let texts = [
            &self.sent_at,
            &self.message_id,
            &self.in_reply_to,
            &self.refs,
            &self.subject,
            &self.from,
            &self.sender,
            &self.to,
            &self.cc,
            &self.bcc,
            &self.reply_to,
        ];
        size_of::<Self>() + self.blob.len() + self.preview.len() + texts.into_iter().flatten().map(String::len).sum::<usize>()
    }
}

const ROW_COLS: &str = "id, thread_id, blob, size, received_at, sent_at, message_id, in_reply_to, refs, subject, \
                        from_, sender, to_, cc, bcc, reply_to, preview, has_attachment";

fn placeholders(n: usize) -> String {
    vec!["?"; n].join(",")
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    Ok(Row {
        id: r.get(0)?,
        thread_id: r.get(1)?,
        blob: r.get(2)?,
        size: r.get(3)?,
        received_at: r.get(4)?,
        sent_at: r.get(5)?,
        message_id: r.get(6)?,
        in_reply_to: r.get(7)?,
        refs: r.get(8)?,
        subject: r.get(9)?,
        from: r.get(10)?,
        sender: r.get(11)?,
        to: r.get(12)?,
        cc: r.get(13)?,
        bcc: r.get(14)?,
        reply_to: r.get(15)?,
        preview: r.get(16)?,
        has_attachment: r.get(17)?,
    })
}

/// Messages d'un compte par identifiants (requêtes groupées). `+account_id` : recherche par clé primaire, jamais par
/// l'index du compte (sans statistiques, SQLite parcourrait tous les messages du compte)
pub fn load_rows(c: &Connection, account_id: &str, ids: &[i64], budget: &mut Budget) -> Result<HashMap<i64, Row>> {
    let mut out = HashMap::with_capacity(ids.len());
    for chunk in ids.chunks(MAX_OBJECTS) {
        let sql = format!("SELECT {ROW_COLS} FROM emails WHERE +account_id = ? AND id IN ({})", placeholders(chunk.len()));
        let mut st = c.prepare(&sql)?;
        let p = std::iter::once(Sql::Text(account_id.into())).chain(chunk.iter().map(|i| Sql::Integer(*i)));
        for r in st.query_map(params_from_iter(p), row)? {
            let r = r?;
            budget.take(r.weight())?;
            out.insert(r.id, r);
        }
    }
    Ok(out)
}

/// Poids d'une paire (message, dossier ou mot-clé) : un mot-clé fait 255 octets au plus
const PAIR: usize = 288;

fn load_pairs<T: rusqlite::types::FromSql>(
    c: &Connection,
    sql: &str,
    ids: &[i64],
    budget: &mut Budget,
) -> Result<HashMap<i64, Vec<T>>> {
    let mut out: HashMap<i64, Vec<T>> = HashMap::new();
    for chunk in ids.chunks(MAX_OBJECTS) {
        let mut st = c.prepare(&sql.replace("{}", &placeholders(chunk.len())))?;
        for r in st.query_map(params_from_iter(chunk.iter()), |r| Ok((r.get::<_, i64>(0)?, r.get::<_, T>(1)?)))? {
            let (id, v) = r?;
            budget.take(PAIR)?;
            out.entry(id).or_default().push(v);
        }
    }
    Ok(out)
}

/// Date UTC JMAP (`2026-10-27T10:00:00Z`)
pub fn utc(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|d| d.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

fn parse_date(s: &str) -> Option<i64> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok().map(|d| d.unix_timestamp())
}

fn stored_json(s: &Option<String>) -> Value {
    s.as_deref().and_then(|s| serde_json::from_str(s).ok()).unwrap_or(Value::Null)
}

// --- Corps (mail-parser) -----------------------------------------------------------------------------------------

fn part_type(p: &MessagePart) -> String {
    match p.content_type() {
        Some(ct) => match ct.subtype() {
            Some(sub) => format!("{}/{}", ct.ctype(), sub).to_ascii_lowercase(),
            None => ct.ctype().to_ascii_lowercase(),
        },
        None => "text/plain".into(),
    }
}

fn body_part(p: &MessagePart, hash: &str, props: &[String]) -> Value {
    let ctype = part_type(p);
    let mut o = Map::new();
    for k in props {
        let v = match k.as_str() {
            "partId" => json!(p.id().to_string()),
            "blobId" => json!(ids::part_blob(hash, p.id())),
            "size" => json!(p.decoded_len()),
            "name" => json!(p.attachment_name()),
            "type" => json!(ctype),
            "charset" => match p.content_type().and_then(|c| c.attribute("charset")) {
                Some(cs) => json!(cs.to_ascii_lowercase()),
                None if ctype.starts_with("text/") => json!("us-ascii"),
                None => Value::Null,
            },
            "disposition" => json!(p.content_disposition().map(|d| d.ctype().to_ascii_lowercase())),
            "cid" => json!(p.content_id()),
            "language" => json!(p.content_language().map(|l| l.iter().map(str::to_string).collect::<Vec<_>>())),
            "location" => json!(p.content_location()),
            _ => Value::Null,
        };
        o.insert(k.clone(), v);
    }
    Value::Object(o)
}

struct BodyOpts {
    props: Vec<String>,
    fetch_text: bool,
    fetch_html: bool,
    max_bytes: usize,
}

fn clip(s: &str, max: usize) -> (&str, bool) {
    if max == 0 || s.len() <= max {
        return (s, false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

/// Un texte plus long dont seul le début est demandé (`maxBodyValueBytes` jusqu'à `PREFIX`) n'est décodé que sur ce début
const LONG_TEXT: usize = 8 << 20;
const PREFIX: usize = 1 << 20;

/// textBody, htmlBody, attachments, bodyValues d'un message brut, dans la limite de `budget`
fn body(raw: &[u8], hash: &str, o: &BodyOpts, mut budget: Budget) -> Result<Map<String, Value>, Refusal> {
    let mut out = Map::new();
    let Some(m) = crate::message::parser().parse(raw) else {
        for k in ["textBody", "htmlBody", "attachments"] {
            out.insert(k.into(), json!([]));
        }
        out.insert("bodyValues".into(), json!({}));
        return Ok(out);
    };
    let mut part = |p: MessagePart| -> Result<Value, Refusal> {
        let v = body_part(&p, hash, &o.props);
        budget.charge(&v)?;
        Ok(v)
    };
    out.insert("textBody".into(), Value::Array(m.text_body().map(&mut part).collect::<Result<_, _>>()?));
    out.insert("htmlBody".into(), Value::Array(m.html_body().map(&mut part).collect::<Result<_, _>>()?));
    out.insert("attachments".into(), Value::Array(m.attachments().map(&mut part).collect::<Result<_, _>>()?));
    let mut values = Map::new();
    let mut add = |p: MessagePart| -> Result<(), Refusal> {
        if !p.is_text() || values.contains_key(&p.id().to_string()) {
            return Ok(());
        }
        let encoded = p.raw_body().len();
        let prefix = encoded > LONG_TEXT && (1..=PREFIX).contains(&o.max_bytes);
        let _room = budget.working(if prefix { LONG_TEXT } else { 2 * encoded })?;
        let (text, problem) = if prefix {
            (p.text_prefix_bytes(o.max_bytes + 4).unwrap_or_default(), !p.has_known_transfer_encoding())
        } else {
            let (text, problems) = p.text_checked().unwrap_or_default();
            (text, !problems.is_empty())
        };
        let (v, truncated) = clip(&text, o.max_bytes);
        let v = json!({ "value": v, "isEncodingProblem": problem, "isTruncated": truncated });
        budget.charge(&v)?;
        values.insert(p.id().to_string(), v);
        Ok(())
    };
    if o.fetch_text {
        m.text_body().try_for_each(&mut add)?;
    }
    if o.fetch_html {
        m.html_body().try_for_each(&mut add)?;
    }
    out.insert("bodyValues".into(), Value::Object(values));
    Ok(out)
}

fn email_json(r: &Row, mailboxes: &[i64], keywords: &[String], props: &[String], mut body: Option<Map<String, Value>>) -> Value {
    let mut o = Map::new();
    o.insert("id".into(), json!(ids::email(r.id)));
    for k in props {
        let v = match k.as_str() {
            "id" => continue,
            "blobId" => json!(ids::blob(&r.blob)),
            "threadId" => json!(ids::thread(r.thread_id)),
            "mailboxIds" => Value::Object(mailboxes.iter().map(|m| (ids::mailbox(*m), json!(true))).collect()),
            "keywords" => Value::Object(keywords.iter().map(|k| (k.clone(), json!(true))).collect()),
            "size" => json!(r.size),
            "receivedAt" => json!(utc(r.received_at)),
            "messageId" => stored_json(&r.message_id),
            "inReplyTo" => stored_json(&r.in_reply_to),
            "references" => stored_json(&r.refs),
            "sender" => stored_json(&r.sender),
            "from" => stored_json(&r.from),
            "to" => stored_json(&r.to),
            "cc" => stored_json(&r.cc),
            "bcc" => stored_json(&r.bcc),
            "replyTo" => stored_json(&r.reply_to),
            "subject" => json!(r.subject),
            "sentAt" => json!(r.sent_at),
            "hasAttachment" => json!(r.has_attachment),
            "preview" => json!(r.preview),
            k if BODY_PROPS.contains(&k) => body.as_mut().and_then(|b| b.remove(k)).unwrap_or(Value::Null),
            _ => Value::Null,
        };
        o.insert(k.clone(), v);
    }
    Value::Object(o)
}

pub async fn get(cx: &mut Cx<'_>, args: Value) -> MethodResult {
    let (acc, _) = cx.account(&args)?;
    let wanted = ids_arg(&args)?;
    let props: Vec<String> =
        props_arg(&args, "properties")?.unwrap_or_else(|| DEFAULT_PROPS.iter().map(|s| s.to_string()).collect());
    let body_props: Vec<String> =
        props_arg(&args, "bodyProperties")?.unwrap_or_else(|| DEFAULT_BODY_PROPS.iter().map(|s| s.to_string()).collect());
    let flag = |k: &str| args.get(k).and_then(Value::as_bool).unwrap_or(false);
    let all = flag("fetchAllBodyValues");
    let opts = BodyOpts {
        props: body_props,
        fetch_text: all || flag("fetchTextBodyValues"),
        fetch_html: all || flag("fetchHTMLBodyValues"),
        max_bytes: args.get("maxBodyValueBytes").and_then(Value::as_u64).unwrap_or(0) as usize,
    };
    let need_body = props.iter().any(|p| BODY_PROPS.contains(&p.as_str()));
    let store = cx.ctx.store.clone();
    let account_id = acc.id.clone();
    let (mut loading, mut budget) = (cx.budget.clone(), cx.budget.clone());
    let (list, not_found, state) = crate::i18n::blocking(move || -> Result<(Vec<Value>, Vec<String>, String)> {
        let (ids_in, rows, mbs, kws, state) = store.read_sync(|c| {
            let ids_in: Vec<String> = match wanted {
                Some(w) => w,
                None => {
                    let mut st = c.prepare("SELECT id FROM emails WHERE account_id = ?1 ORDER BY received_at DESC LIMIT ?2")?;
                    st.query_map(params![account_id, MAX_OBJECTS as i64 + 1], |r| r.get::<_, i64>(0))?
                        .map(|r| r.map(ids::email))
                        .collect::<rusqlite::Result<_>>()?
                }
            };
            if ids_in.len() > MAX_OBJECTS {
                anyhow::bail!(Refusal::TooLarge);
            }
            let nums: Vec<i64> = ids_in.iter().filter_map(|s| ids::dec('e', s)).collect();
            let rows = load_rows(c, &account_id, &nums, &mut loading)?;
            let present: Vec<i64> = rows.keys().copied().collect();
            let mbs = load_pairs::<i64>(
                c,
                "SELECT email_id, mailbox_id FROM email_mailboxes WHERE email_id IN ({})",
                &present,
                &mut loading,
            )?;
            let kws = load_pairs::<String>(
                c,
                "SELECT email_id, keyword FROM email_keywords WHERE email_id IN ({})",
                &present,
                &mut loading,
            )?;
            Ok((ids_in, rows, mbs, kws, crate::store::state(c, &account_id, EMAIL)?))
        })?;
        let mut list = Vec::with_capacity(rows.len());
        let mut not_found = Vec::new();
        for sid in ids_in {
            let Some(r) = ids::dec('e', &sid).and_then(|n| rows.get(&n)) else {
                not_found.push(sid);
                continue;
            };
            let b = if need_body {
                let _room = budget.working(r.size as usize)?;
                match store.blobs().get(&r.blob) {
                    Ok(raw) => Some(body(&raw, &r.blob, &opts, budget.clone())?),
                    Err(e) => {
                        tracing::error!("message {}: {e:#}", r.id);
                        None
                    }
                }
            } else {
                None
            };
            let mb = mbs.get(&r.id).map(Vec::as_slice).unwrap_or_default();
            let kw = kws.get(&r.id).map(Vec::as_slice).unwrap_or_default();
            let e = email_json(r, mb, kw, &props, b);
            budget.charge(&e)?;
            list.push(e);
        }
        Ok((list, not_found, state))
    })
    .await
    .map_err(|e| server(e.into()))?
    .map_err(server)?;
    Ok(vec![("Email/get", get_response(acc.id, state, list, not_found))])
}

// --- Email/query -------------------------------------------------------------------------------------------------

/// Requête FTS5 sûre : chaque mot entre guillemets (préfixe), mots liés par ET
pub fn fts_query(text: &str) -> Option<String> {
    let toks: Vec<String> = text
        .split_whitespace()
        .filter(|t| t.chars().any(char::is_alphanumeric))
        .take(16)
        .map(|t| format!("\"{}\"*", t.replace('"', "\"\"")))
        .collect();
    (!toks.is_empty()).then(|| toks.join(" "))
}

fn like(s: &str) -> String {
    format!("%{}%", s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
}

fn filter_sql(f: &Value, p: &mut Vec<Sql>, depth: usize) -> Result<String, MethodError> {
    if depth > 8 {
        return Err(MethodError::with("unsupportedFilter", t!("filtre trop imbriqué", "filter nested too deeply")));
    }
    let Some(o) = f.as_object() else {
        return if f.is_null() {
            Ok("1".into())
        } else {
            Err(MethodError::with("invalidArguments", t!("filtre : objet attendu", "filter: object expected")))
        };
    };
    if let Some(op) = o.get("operator") {
        let conds = o
            .get("conditions")
            .and_then(Value::as_array)
            .ok_or_else(|| MethodError::invalid(t!("conditions manquantes", "missing conditions")))?;
        let parts: Vec<String> = conds.iter().map(|c| filter_sql(c, p, depth + 1)).collect::<Result<_, _>>()?;
        return Ok(match op.as_str() {
            Some("AND") if parts.is_empty() => "1".into(),
            Some("AND") => format!("({})", parts.join(" AND ")),
            Some("OR") if parts.is_empty() => "0".into(),
            Some("OR") => format!("({})", parts.join(" OR ")),
            Some("NOT") if parts.is_empty() => "1".into(),
            Some("NOT") => format!("NOT ({})", parts.join(" OR ")),
            _ => return Err(MethodError::with("unsupportedFilter", t!("opérateur inconnu", "unknown operator"))),
        });
    }
    let mut clauses = Vec::new();
    let s = |v: &Value, k: &str| {
        v.as_str().map(str::to_string).ok_or_else(|| MethodError::invalid(t!("{k} : chaîne attendue", "{k}: string expected")))
    };
    for (k, v) in o {
        match k.as_str() {
            "inMailbox" => match ids::dec('m', &s(v, k)?) {
                Some(m) => {
                    clauses.push(
                        "EXISTS (SELECT 1 FROM email_mailboxes em WHERE em.email_id = e.id AND em.mailbox_id = ?)".to_string(),
                    );
                    p.push(Sql::Integer(m));
                }
                None => clauses.push("0".into()),
            },
            "inMailboxOtherThan" => {
                let list = v.as_array().ok_or_else(|| {
                    MethodError::invalid(t!("inMailboxOtherThan : tableau attendu", "inMailboxOtherThan: array expected"))
                })?;
                let ms: Vec<i64> = list.iter().filter_map(Value::as_str).filter_map(|x| ids::dec('m', x)).collect();
                if ms.is_empty() {
                    clauses.push("EXISTS (SELECT 1 FROM email_mailboxes em WHERE em.email_id = e.id)".into());
                } else {
                    clauses.push(format!(
                        "EXISTS (SELECT 1 FROM email_mailboxes em WHERE em.email_id = e.id AND em.mailbox_id NOT IN ({}))",
                        placeholders(ms.len())
                    ));
                    p.extend(ms.into_iter().map(Sql::Integer));
                }
            }
            "before" | "after" => {
                let t =
                    parse_date(&s(v, k)?).ok_or_else(|| MethodError::invalid(t!("{k} : date invalide", "{k}: invalid date")))?;
                clauses.push(if k == "before" { "e.received_at < ?" } else { "e.received_at >= ?" }.into());
                p.push(Sql::Integer(t));
            }
            "minSize" | "maxSize" => {
                let n = v.as_i64().ok_or_else(|| MethodError::invalid(t!("{k} : entier attendu", "{k}: integer expected")))?;
                clauses.push(if k == "minSize" { "e.size >= ?" } else { "e.size < ?" }.into());
                p.push(Sql::Integer(n));
            }
            "hasKeyword" | "notKeyword" => {
                let kw =
                    norm_keyword(&s(v, k)?).ok_or_else(|| MethodError::invalid(t!("mot-clé invalide", "invalid keyword")))?;
                let not = if k == "notKeyword" { "NOT " } else { "" };
                clauses.push(format!("{not}EXISTS (SELECT 1 FROM email_keywords k WHERE k.email_id = e.id AND k.keyword = ?)"));
                p.push(Sql::Text(kw));
            }
            "hasAttachment" => {
                clauses.push("e.has_attachment = ?".into());
                p.push(Sql::Integer(v.as_bool().unwrap_or(false) as i64));
            }
            "text" | "body" => match fts_query(&s(v, k)?) {
                Some(q) => {
                    let q = if k == "body" { format!("body : ({q})") } else { q };
                    clauses.push("e.id IN (SELECT rowid FROM email_fts WHERE email_fts MATCH ?)".into());
                    p.push(Sql::Text(q));
                }
                None => clauses.push("0".into()),
            },
            "from" | "to" | "cc" | "bcc" | "subject" => {
                let col = match k.as_str() {
                    "from" => "e.from_",
                    "to" => "e.to_",
                    "cc" => "e.cc",
                    "bcc" => "e.bcc",
                    _ => "e.subject",
                };
                clauses.push(format!("{col} LIKE ? ESCAPE '\\'"));
                p.push(Sql::Text(like(&s(v, k)?)));
            }
            _ => {
                return Err(MethodError::with(
                    "unsupportedFilter",
                    t!("filtre non pris en charge : {k}", "unsupported filter: {k}"),
                ));
            }
        }
    }
    Ok(if clauses.is_empty() { "1".into() } else { format!("({})", clauses.join(" AND ")) })
}

/// Tri : (colonne, croissant), toujours départagé par l'id
fn sort_cols(sort: Option<&Value>) -> Result<Vec<(&'static str, bool)>, MethodError> {
    let mut out = Vec::new();
    if let Some(list) = sort.and_then(Value::as_array) {
        for c in list {
            let asc = c.get("isAscending").and_then(Value::as_bool).unwrap_or(true);
            let col = match c.get("property").and_then(Value::as_str) {
                Some("receivedAt") => "received_at",
                Some("sentAt") => "sent_at",
                Some("size") => "size",
                Some("subject") => "base_subject",
                _ => return Err(MethodError::new("unsupportedSort")),
            };
            out.push((col, asc));
        }
    }
    if out.is_empty() {
        out.push(("received_at", false));
    }
    let last_asc = out.last().map(|(_, a)| *a).unwrap_or(false);
    out.push(("id", last_asc));
    Ok(out)
}

fn order(cols: &[(&str, bool)], prefix: &str) -> String {
    cols.iter().map(|(c, asc)| format!("{prefix}{c} {}", if *asc { "ASC" } else { "DESC" })).collect::<Vec<_>>().join(", ")
}

pub async fn query(cx: &mut Cx<'_>, args: Value) -> MethodResult {
    let (acc, _) = cx.account(&args)?;
    let mut params: Vec<Sql> = vec![Sql::Text(acc.id.clone())];
    let filter = filter_sql(args.get("filter").unwrap_or(&Value::Null), &mut params, 0)?;
    let cols = sort_cols(args.get("sort"))?;
    let collapse = args.get("collapseThreads").and_then(Value::as_bool).unwrap_or(false);
    let position = args.get("position").and_then(Value::as_i64).unwrap_or(0);
    let anchor = args.get("anchor").and_then(Value::as_str).map(str::to_string);
    let anchor_offset = args.get("anchorOffset").and_then(Value::as_i64).unwrap_or(0);
    let asked = args.get("limit").and_then(Value::as_u64).map(|l| l as usize);
    let limit = asked.unwrap_or(QUERY_LIMIT).min(QUERY_LIMIT);
    let total_wanted = args.get("calculateTotal").and_then(Value::as_bool).unwrap_or(false);
    let base = format!("FROM emails e WHERE e.account_id = ? AND {filter}");
    // Parcours dans l'ordre du tri (index `emails_account_order` pour le tri par défaut) : on s'arrête dès que la page
    // est pleine ; le repli par fil garde le premier message vu de chaque fil, pas de tri global
    let select = format!("SELECT e.id, e.thread_id {base} ORDER BY {}", order(&cols, "e."));
    let count = if collapse { format!("SELECT count(DISTINCT e.thread_id) {base}") } else { format!("SELECT count(*) {base}") };
    let account_id = acc.id.clone();
    let need_total = total_wanted || position < 0;
    let has_anchor = anchor.is_some();
    let store = cx.ctx.store.clone();
    let mut loading = cx.budget.clone();
    let r =
        cx.ctx
            .store
            .read(move |c| {
                // Total : recalculé seulement quand le compte change (la liste se recharge souvent, l'état bouge peu)
                let total: Option<i64> = if need_total {
                    // Empreinte : le mémo garde ses clés, qui ne doivent pas dépendre de la taille du filtre
                    let key = crate::store::blob::sha256_hex(format!("{count}|{params:?}").as_bytes());
                    Some(store.memo(c, &account_id, &key, |c| {
                        Ok(c.query_row(&count, params_from_iter(params.iter()), |r| r.get(0))?)
                    })?)
                } else {
                    None
                };
                let state = crate::store::state(c, &account_id, EMAIL)?;
                let start = if position < 0 { (total.unwrap_or(0) + position).max(0) } else { position } as usize;
                let want = if has_anchor { usize::MAX } else { start.saturating_add(limit) };
                let mut st = c.prepare_cached(&select)?;
                let mut rows = st.query(params_from_iter(params.iter()))?;
                let mut seen = std::collections::HashSet::new();
                let mut ids: Vec<i64> = Vec::new();
                while ids.len() < want {
                    let Some(row) = rows.next()? else { break };
                    let (id, thread): (i64, i64) = (row.get(0)?, row.get(1)?);
                    if !collapse || seen.insert(thread) {
                        loading.take(ENTRY)?;
                        ids.push(id);
                    }
                }
                if !has_anchor {
                    ids.drain(..start.min(ids.len()));
                }
                Ok((total, state, ids))
            })
            .await;
    let (total, state, mut ids) = r.map_err(|e| {
        if e.to_string().contains("fts5") {
            MethodError::with("unsupportedFilter", t!("recherche illisible", "the search cannot be read"))
        } else {
            server(e)
        }
    })?;
    let mut pos = if position < 0 { (total.unwrap_or(0) + position).max(0) } else { position };
    if let Some(a) = anchor {
        let Some(idx) = ids::dec('e', &a).and_then(|n| ids.iter().position(|x| *x == n)) else {
            return Err(MethodError::new("anchorNotFound"));
        };
        pos = (idx as i64 + anchor_offset).max(0);
        ids = ids.into_iter().skip(pos as usize).take(limit).collect();
    }
    let mut out = json!({
        "accountId": acc.id,
        "queryState": state,
        "canCalculateChanges": false,
        "position": pos,
        "ids": ids.into_iter().map(ids::email).collect::<Vec<_>>(),
    });
    if total_wanted {
        out["total"] = json!(total.unwrap_or(0));
    }
    if asked.is_none_or(|a| a > QUERY_LIMIT) {
        out["limit"] = json!(limit);
    }
    Ok(vec![("Email/query", out)])
}

// --- Thread/get --------------------------------------------------------------------------------------------------

pub async fn thread_get(cx: &mut Cx<'_>, args: Value) -> MethodResult {
    let (acc, _) = cx.account(&args)?;
    let Some(wanted) = ids_arg(&args)? else { return Err(MethodError::new("requestTooLarge")) };
    let nums: Vec<i64> = wanted.iter().filter_map(|s| ids::dec('t', s)).collect();
    let account_id = acc.id.clone();
    let (mut loading, mut budget) = (cx.budget.clone(), cx.budget.clone());
    let (pairs, state) = cx
        .ctx
        .store
        .read(move |c| {
            let mut pairs: Vec<(i64, i64)> = Vec::new();
            for chunk in nums.chunks(MAX_OBJECTS) {
                let sql = format!(
                    "SELECT thread_id, id FROM emails WHERE +account_id = ? AND thread_id IN ({}) ORDER BY received_at, id",
                    placeholders(chunk.len())
                );
                let mut st = c.prepare(&sql)?;
                let p = std::iter::once(Sql::Text(account_id.clone())).chain(chunk.iter().map(|i| Sql::Integer(*i)));
                for r in st.query_map(params_from_iter(p), |r| Ok((r.get(0)?, r.get(1)?)))? {
                    loading.take(size_of::<(i64, i64, String)>())?;
                    pairs.push(r?);
                }
            }
            Ok((pairs, crate::store::state(c, &account_id, THREAD)?))
        })
        .await
        .map_err(server)?;
    let mut by: HashMap<i64, Vec<String>> = HashMap::new();
    for (t, e) in pairs {
        by.entry(t).or_default().push(ids::email(e));
    }
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for sid in wanted {
        match ids::dec('t', &sid).and_then(|t| by.get(&t)) {
            Some(e) => {
                budget.nodes(2 * e.len())?;
                let v = json!({ "id": sid, "emailIds": e });
                budget.charge(&v)?;
                list.push(v);
            }
            None => not_found.push(sid),
        }
    }
    Ok(vec![("Thread/get", get_response(acc.id, state, list, not_found))])
}

// --- Email/set ---------------------------------------------------------------------------------------------------

fn owned_mailbox(c: &Connection, account_id: &str, id: i64) -> Result<bool> {
    Ok(c.query_row("SELECT 1 FROM mailboxes WHERE id = ?1 AND account_id = ?2", params![id, account_id], |r| r.get::<_, i64>(0))
        .optional()?
        .is_some())
}

/// Ensemble de dossiers `{"m1": true}` (références de création comprises)
fn mailbox_set(
    c: &Connection,
    account_id: &str,
    v: &Value,
    created: &HashMap<String, String>,
) -> Result<Result<BTreeSet<i64>, SetError>> {
    let bad = || SetError::props(t!("Dossiers invalides", "Invalid folders"), &["mailboxIds"]);
    let Some(o) = v.as_object() else { return Ok(Err(bad())) };
    let mut out = BTreeSet::new();
    for (k, on) in o {
        if on.as_bool() != Some(true) {
            continue;
        }
        match ids::dec('m', &resolve_ref(created, k)) {
            Some(id) if owned_mailbox(c, account_id, id)? => {
                out.insert(id);
            }
            _ => return Ok(Err(bad())),
        }
    }
    Ok(if out.is_empty() { Err(bad()) } else { Ok(out) })
}

fn keyword_set(v: &Value) -> Result<BTreeSet<String>, SetError> {
    let bad = || SetError::props(t!("Mots-clés invalides", "Invalid keywords"), &["keywords"]);
    let o = v.as_object().ok_or_else(bad)?;
    let mut out = BTreeSet::new();
    for (k, on) in o {
        if on.as_bool() == Some(true) {
            out.insert(norm_keyword(k).ok_or_else(bad)?);
        }
    }
    Ok(out)
}

/// Attente de la place pour un apprentissage
const LEARN_WAIT: Duration = Duration::from_secs(120);

/// Apprentissage antispam à faire après la validation : (blob, indésirable ?)
pub type Learn = Option<(String, bool)>;

/// Applique un patch JMAP (keywords, keywords/x, mailboxIds, mailboxIds/x) à un message ; tout est vérifié avant
/// d'écrire. `Ok(Err)` = refus de cet objet.
pub fn apply_patch(
    tx: &mut Tx,
    account_id: &str,
    email_id: i64,
    patch: &Map<String, Value>,
    created: &HashMap<String, String>,
) -> Result<Result<Learn, SetError>> {
    let blob: Option<String> = tx
        .query_row("SELECT blob FROM emails WHERE id = ?1 AND account_id = ?2", params![email_id, account_id], |r| r.get(0))
        .optional()?;
    let Some(blob) = blob else { return Ok(Err(SetError::new("notFound", t!("Message introuvable", "Message not found")))) };
    let old_kw = crate::store::email::keywords(tx, email_id)?;
    let old_mb = crate::store::email::mailboxes(tx, email_id)?;
    let (mut kw, mut mb) = (old_kw.clone(), old_mb.clone());
    for (k, v) in patch {
        if k == "keywords" {
            match keyword_set(v) {
                Ok(s) => kw = s,
                Err(e) => return Ok(Err(e)),
            }
        } else if let Some(name) = k.strip_prefix("keywords/") {
            let Some(name) = norm_keyword(&name.replace("~1", "/").replace("~0", "~")) else {
                return Ok(Err(SetError::new("invalidPatch", t!("Mot-clé invalide : {name}", "Invalid keyword: {name}"))));
            };
            if v.as_bool() == Some(true) {
                kw.insert(name);
            } else {
                kw.remove(&name);
            }
        } else if k == "mailboxIds" {
            match mailbox_set(tx, account_id, v, created)? {
                Ok(s) => mb = s,
                Err(e) => return Ok(Err(e)),
            }
        } else if let Some(m) = k.strip_prefix("mailboxIds/") {
            let Some(id) =
                ids::dec('m', &resolve_ref(created, m)).filter(|id| owned_mailbox(tx, account_id, *id).unwrap_or(false))
            else {
                return Ok(Err(SetError::props(t!("Dossier introuvable", "Folder not found"), &["mailboxIds"])));
            };
            if v.as_bool() == Some(true) {
                mb.insert(id);
            } else {
                mb.remove(&id);
            }
        } else {
            return Ok(Err(SetError::props(
                t!("Propriété non modifiable : {k}", "This property cannot be changed: {k}"),
                &[k.as_str()],
            )));
        }
    }
    if mb.is_empty() {
        return Ok(Err(SetError::props(
            t!("Un message doit rester dans au moins un dossier", "A message must stay in at least one folder"),
            &["mailboxIds"],
        )));
    }
    if kw != old_kw {
        crate::store::email::set_keywords(tx, account_id, email_id, &kw)?;
    }
    if mb != old_mb {
        crate::store::email::set_mailboxes(tx, account_id, email_id, &mb)?;
    }
    let learn = if kw.contains("$junk") && !old_kw.contains("$junk") {
        Some((blob, true))
    } else if kw.contains("$notjunk") && !old_kw.contains("$notjunk") {
        Some((blob, false))
    } else {
        None
    };
    Ok(Ok(learn))
}

/// Mises à jour de messages en une transaction : (mis à jour, refusés, apprentissages)
pub async fn update_emails(
    store: &Store,
    account_id: &str,
    updates: Vec<(String, Value)>,
    created: &HashMap<String, String>,
) -> Result<(Map<String, Value>, Map<String, Value>, Vec<(String, bool)>)> {
    if updates.is_empty() {
        return Ok((Map::new(), Map::new(), vec![]));
    }
    let (a, created) = (account_id.to_string(), created.clone());
    store
        .write(move |tx| {
            let (mut ok, mut ko, mut learn) = (Map::new(), Map::new(), Vec::new());
            for (sid, patch) in &updates {
                let r = match (ids::dec('e', &resolve_ref(&created, sid)), patch.as_object()) {
                    (Some(id), Some(p)) => apply_patch(tx, &a, id, p, &created)?,
                    (None, _) => Err(SetError::new("notFound", t!("Message introuvable", "Message not found"))),
                    (_, None) => Err(SetError::new("invalidPatch", t!("objet attendu", "object expected"))),
                };
                match r {
                    Ok(l) => {
                        ok.insert(sid.clone(), Value::Null);
                        learn.extend(l);
                    }
                    Err(e) => {
                        ko.insert(sid.clone(), e.to_json());
                    }
                }
            }
            Ok((ok, ko, learn))
        })
        .await
}

/// Apprentissage antispam des messages marqués (hors du runtime async), un à la fois, chacun dans la mémoire commune
pub fn learn_later(cx: &Cx<'_>, learn: Vec<(String, bool)>) {
    if learn.is_empty() {
        return;
    }
    let (ctx, user) = (cx.ctx.clone(), cx.login.account.id.clone());
    tokio::spawn(async move {
        for (hash, spam) in learn {
            let r = async {
                let claim = ctx.memory.claim(&user);
                claim.wait_for(ctx.store.blobs().size(&hash)?, Instant::now() + LEARN_WAIT).await?;
                let store = ctx.store.clone();
                tokio::task::spawn_blocking(move || {
                    let _claim = claim;
                    crate::spam::learn(&store, &store.blobs().get(&hash)?, spam)
                })
                .await?
            };
            if let Err(e) = r.await {
                tracing::warn!("antispam: learning failed: {e:#}");
            }
        }
    });
}

/// Supprime des messages : (supprimés, refusés)
pub async fn destroy_emails(
    store: &Store,
    account_id: &str,
    list: Vec<String>,
    created: &HashMap<String, String>,
) -> Result<(Vec<String>, Map<String, Value>)> {
    if list.is_empty() {
        return Ok((vec![], Map::new()));
    }
    let (a, created) = (account_id.to_string(), created.clone());
    store
        .write(move |tx| {
            let nums: Vec<(String, Option<i64>)> =
                list.iter().map(|s| (s.clone(), ids::dec('e', &resolve_ref(&created, s)))).collect();
            let wanted: Vec<i64> = nums.iter().filter_map(|(_, n)| *n).collect();
            let done = crate::store::email::destroy(tx, &a, &wanted)?;
            let (mut ok, mut ko) = (Vec::new(), Map::new());
            for (sid, n) in nums {
                if n.is_some_and(|n| done.contains(&n)) {
                    ok.push(sid);
                } else {
                    ko.insert(sid, SetError::new("notFound", t!("Message introuvable", "Message not found")).to_json());
                }
            }
            Ok((ok, ko))
        })
        .await
}

fn addr_list(v: Option<&Value>, prop: &str) -> Result<Vec<crate::message::Addr>, SetError> {
    match v {
        None | Some(Value::Null) => Ok(vec![]),
        Some(v) => {
            let list: Vec<crate::message::Addr> = serde_json::from_value(v.clone())
                .map_err(|_| SetError::props(t!("{prop} : adresses invalides", "{prop}: invalid addresses"), &[prop]))?;
            for a in &list {
                let bad = a.email.contains(['\r', '\n', '<', '>', ' ', ',']) || !a.email.contains('@');
                if bad || a.name.as_deref().is_some_and(|n| n.contains(['\r', '\n'])) {
                    return Err(SetError::props(
                        t!("{prop} : adresse invalide {}", "{prop}: invalid address {}", a.email),
                        &[prop],
                    ));
                }
            }
            Ok(list)
        }
    }
}

fn builder_addr(list: &[crate::message::Addr]) -> mail_builder::headers::address::Address<'static> {
    use mail_builder::headers::address::Address;
    let one = |a: &crate::message::Addr| Address::new_address(a.name.clone(), a.email.clone());
    match list {
        [a] => one(a),
        _ => Address::new_list(list.iter().map(one).collect()),
    }
}

fn id_list(v: Option<&Value>, prop: &str) -> Result<Vec<String>, SetError> {
    match v {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(|s| s.trim().trim_start_matches('<').trim_end_matches('>').to_string())
                    .filter(|s| !s.is_empty() && !s.contains(['\r', '\n', ' ', '<', '>']))
                    .ok_or_else(|| SetError::props(t!("{prop} invalide", "invalid {prop}"), &[prop]))
            })
            .collect(),
        _ => Err(SetError::props(t!("{prop} invalide", "invalid {prop}"), &[prop])),
    }
}

/// Texte d'une partie de corps (`textBody` / `htmlBody` → `bodyValues`)
fn body_text(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, SetError> {
    let Some(list) = obj.get(key).and_then(Value::as_array) else { return Ok(None) };
    let Some(part) = list.first() else { return Ok(None) };
    if list.len() > 1 {
        return Err(SetError::props(t!("{key} : une seule partie", "{key}: only one part"), &[key]));
    }
    let pid = part
        .get("partId")
        .and_then(Value::as_str)
        .ok_or_else(|| SetError::props(t!("{key} : partId manquant", "{key}: missing partId"), &[key]))?;
    let v = obj
        .get("bodyValues")
        .and_then(|b| b.get(pid))
        .and_then(|b| b.get("value"))
        .and_then(Value::as_str)
        .ok_or_else(|| SetError::props(t!("bodyValues/{pid} manquant", "missing bodyValues/{pid}"), &["bodyValues"]))?;
    Ok(Some(v.to_string()))
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    let _ = aws_lc_rs::rand::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const CREATE_PROPS: [&str; 20] = [
    "mailboxIds",
    "keywords",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
    "header:User-Agent:asText",
    "id",
];

/// Pièce jointe d'un message à créer
struct Attachment {
    ctype: String,
    name: String,
    cid: Option<String>,
    hash: String,
    /// Partie d'un message du compte ; sinon le contenu entier
    part: Option<u32>,
}

/// Place de chaque pièce jointe dans les contenus gardés ; `None` = introuvable
fn places(store: &Store, list: &[Attachment], budget: &Budget) -> Result<Option<Vec<Part>>> {
    let mut parts: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
    for a in list {
        if let Some(p) = a.part {
            parts.entry(&a.hash).or_default().insert(p);
        }
    }
    let mut found: HashMap<(&str, u32), Part> = HashMap::new();
    for (hash, ids) in parts {
        let ids: Vec<u32> = ids.into_iter().collect();
        let _room = budget.working(store.blobs().size(hash)?)?;
        let places = locate(&store.blobs().get(hash)?, &ids);
        found.extend(ids.into_iter().zip(places).filter_map(|(id, p)| Some(((hash, id), p?))));
    }
    list.iter()
        .map(|a| match a.part {
            Some(p) => Ok(found.get(&(a.hash.as_str(), p)).copied()),
            None => Ok(Some(Part::whole(store.blobs().size(&a.hash)?))),
        })
        .collect()
}

/// Crée un message (brouillon du webmail) ; bloquant. En mémoire : ses textes et ses pièces jointes, puis, une fois
/// écrit, le message lui-même.
fn create_one(
    store: &Store,
    budget: &Budget,
    hostname: &str,
    account_id: &str,
    obj: &Map<String, Value>,
    created: &HashMap<String, String>,
) -> Result<Result<Value, SetError>> {
    use mail_builder::MessageBuilder;
    use mail_builder::headers::message_id::MessageId;
    for k in obj.keys() {
        if !CREATE_PROPS.contains(&k.as_str()) {
            return Ok(Err(SetError::props(
                t!("Propriété non prise en charge : {k}", "Unsupported property: {k}"),
                &[k.as_str()],
            )));
        }
    }
    let mailboxes = {
        let (a, v, cr) = (account_id.to_string(), obj.get("mailboxIds").cloned().unwrap_or(Value::Null), created.clone());
        match store.read_sync(move |c| mailbox_set(c, &a, &v, &cr))? {
            Ok(m) => m,
            Err(e) => return Ok(Err(e)),
        }
    };
    let keywords = match obj.get("keywords") {
        None | Some(Value::Null) => BTreeSet::new(),
        Some(v) => match keyword_set(v) {
            Ok(k) => k,
            Err(e) => return Ok(Err(e)),
        },
    };
    let received_at = match obj.get("receivedAt").and_then(Value::as_str) {
        Some(s) => match parse_date(s) {
            Some(t) => Some(t),
            None => return Ok(Err(SetError::props(t!("receivedAt invalide", "invalid receivedAt"), &["receivedAt"]))),
        },
        None => None,
    };
    let sent_at = match obj.get("sentAt").and_then(Value::as_str) {
        Some(s) => match parse_date(s) {
            Some(t) => t,
            None => return Ok(Err(SetError::props(t!("sentAt invalide", "invalid sentAt"), &["sentAt"]))),
        },
        None => crate::store::now(),
    };
    let lists = (|| -> Result<_, SetError> {
        Ok((
            addr_list(obj.get("from"), "from")?,
            addr_list(obj.get("sender"), "sender")?,
            addr_list(obj.get("to"), "to")?,
            addr_list(obj.get("cc"), "cc")?,
            addr_list(obj.get("bcc"), "bcc")?,
            addr_list(obj.get("replyTo"), "replyTo")?,
            id_list(obj.get("messageId"), "messageId")?,
            id_list(obj.get("inReplyTo"), "inReplyTo")?,
            id_list(obj.get("references"), "references")?,
            body_text(obj, "textBody")?,
            body_text(obj, "htmlBody")?,
        ))
    })();
    let (from, sender, to, cc, bcc, reply_to, message_id, in_reply_to, references, text, html) = match lists {
        Ok(l) => l,
        Err(e) => return Ok(Err(e)),
    };
    // `Sender:` : seulement une adresse de cette boîte (`replyTo` reste libre)
    if !sender.is_empty() {
        let (a, list) = (account_id.to_string(), sender.iter().map(|s| s.email.clone()).collect::<Vec<_>>());
        let ok = store.read_sync(move |c| {
            Ok(list.iter().all(|e| crate::store::account::resolve(c, e).ok().flatten().as_deref() == Some(a.as_str())))
        })?;
        if !ok {
            return Ok(Err(SetError::props(
                t!("Sender doit être une adresse de cette boîte", "Sender must be an address of this mailbox"),
                &["sender"],
            )));
        }
    }
    // Pièces jointes : envoyées par ce compte, ou parties d'un message du compte (transfert)
    let not_found = || SetError::new("blobNotFound", t!("Pièce jointe introuvable", "Attachment not found"));
    let mut attachments: Vec<Attachment> = Vec::new();
    for a in obj.get("attachments").and_then(Value::as_array).into_iter().flatten() {
        let Some(blob) = a.get("blobId").and_then(Value::as_str) else {
            return Ok(Err(SetError::props(t!("blobId manquant", "missing blobId"), &["attachments"])));
        };
        let Some((hash, part)) = ids::parse_blob(blob) else { return Ok(Err(not_found())) };
        let (acc, h) = (account_id.to_string(), hash.clone());
        let visible = if part.is_some() { Store::is_message } else { Store::blob_visible };
        if !store.read_sync(move |c| visible(c, &acc, &h))? {
            return Ok(Err(not_found()));
        }
        let ctype = a
            .get("type")
            .and_then(Value::as_str)
            .filter(|t| t.contains('/') && t.len() < 128 && !t.contains(['\r', '\n', ';']))
            .unwrap_or("application/octet-stream")
            .to_string();
        let unnamed = t!("fichier", "file");
        let name: String =
            a.get("name").and_then(Value::as_str).unwrap_or(&unnamed).chars().filter(|c| !c.is_control()).take(200).collect();
        let cid = (a.get("disposition").and_then(Value::as_str) == Some("inline"))
            .then(|| a.get("cid").and_then(Value::as_str).map(|c| c.trim_matches(['<', '>']).to_string()))
            .flatten()
            .filter(|c| !c.is_empty() && !c.contains(['\r', '\n']));
        attachments.push(Attachment { ctype, name, cid, hash, part });
    }
    let Some(places) = places(store, &attachments, budget)? else { return Ok(Err(not_found())) };
    let total = places.iter().map(|p| p.size).sum::<usize>();
    if total > MAX_SIZE_UPLOAD {
        return Ok(Err(SetError::new(
            "tooLarge",
            t!("Pièces jointes trop grosses (50 Mo au plus)", "Attachments too large (50 MB at most)"),
        )));
    }
    let texts = [&text, &html].into_iter().flatten().map(String::len).sum::<usize>();
    let mut room = budget.working(total + texts)?;
    let subject: String = obj.get("subject").and_then(Value::as_str).unwrap_or("").chars().filter(|c| !c.is_control()).collect();
    let mut b = MessageBuilder::new();
    if !from.is_empty() {
        b = b.from(builder_addr(&from));
    }
    if !sender.is_empty() {
        b = b.sender(builder_addr(&sender));
    }
    if !to.is_empty() {
        b = b.to(builder_addr(&to));
    }
    if !cc.is_empty() {
        b = b.cc(builder_addr(&cc));
    }
    if !bcc.is_empty() {
        b = b.bcc(builder_addr(&bcc));
    }
    if !reply_to.is_empty() {
        b = b.reply_to(builder_addr(&reply_to));
    }
    b = b.subject(subject);
    let mid = message_id.into_iter().next().unwrap_or_else(|| format!("{}@{hostname}", random_hex(16)));
    b = b.message_id(MessageId::new(mid));
    if !in_reply_to.is_empty() {
        b = b.in_reply_to(MessageId::new_list(in_reply_to.into_iter()));
    }
    if !references.is_empty() {
        b = b.references(MessageId::new_list(references.into_iter()));
    }
    b = b.date(mail_builder::headers::date::Date::new(sent_at));
    match (text, html) {
        (None, None) => b = b.text_body(String::new()),
        (t, h) => {
            if let Some(t) = t {
                b = b.text_body(t);
            }
            if let Some(h) = h {
                b = b.html_body(h);
            }
        }
    }
    for (a, place) in attachments.into_iter().zip(places) {
        let mut data = Vec::with_capacity(place.size);
        PartReader::new(store.blobs().open_file(&a.hash)?, &place)?.read_into(&mut data)?;
        b = match a.cid {
            Some(cid) => b.inline(a.ctype, cid, data),
            None => b.attachment(a.ctype, a.name, data),
        };
    }
    let mut written = store.blobs().incoming()?;
    b.write_to(&mut written)?;
    let size = written.size();
    let acc = store.read_sync(|c| crate::store::account::by_id(c, account_id))?;
    if let Some(acc) = acc
        && acc.quota > 0
        && acc.used + size as i64 > acc.quota
    {
        return Ok(Err(SetError::new("overQuota", t!("Boîte pleine", "Mailbox full"))));
    }
    room.resize(size)?;
    let hash = store.blobs().keep(written)?;
    let raw = store.blobs().get(&hash)?;
    let mbs: Vec<i64> = mailboxes.into_iter().collect();
    let kws: Vec<String> = keywords.into_iter().collect();
    let added = store.append_kept(account_id, &hash, &raw, &mbs, &kws, received_at, false)?;
    Ok(Ok(json!({
        "id": ids::email(added.id),
        "blobId": ids::blob(&hash),
        "threadId": ids::thread(added.thread_id),
        "size": size,
    })))
}

pub async fn set(cx: &mut Cx<'_>, mut args: Value) -> MethodResult {
    let (acc, _) = cx.account(&args)?;
    let account_id = acc.id.clone();
    let state = |store: Store, a: String| async move { store.read(move |c| crate::store::state(c, &a, EMAIL)).await };
    let old = state(cx.ctx.store.clone(), account_id.clone()).await.map_err(server)?;
    check_state(&args, &old)?;
    let mut obj = |k: &str| -> Result<Map<String, Value>, MethodError> {
        match args.get_mut(k).map(Value::take) {
            None | Some(Value::Null) => Ok(Map::new()),
            Some(Value::Object(m)) => Ok(m),
            _ => Err(MethodError::invalid(t!("{k} : objet attendu", "{k}: object expected"))),
        }
    };
    let (create, update) = (obj("create")?, obj("update")?);
    let destroy: Vec<String> = match args.get("destroy") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => return Err(MethodError::invalid(t!("destroy : tableau attendu", "destroy: array expected"))),
    };
    if create.len() + update.len() + destroy.len() > MAX_OBJECTS {
        return Err(MethodError::new("requestTooLarge"));
    }
    let mut res = SetResponse::default();
    for (cid, v) in create {
        let Value::Object(o) = v else {
            res.not_created.insert(cid, SetError::new("invalidProperties", t!("objet attendu", "object expected")).to_json());
            continue;
        };
        let (store, host, a, created, budget) =
            (cx.ctx.store.clone(), cx.ctx.cfg.hostname.clone(), account_id.clone(), cx.created.clone(), cx.budget.clone());
        let r = crate::i18n::blocking(move || create_one(&store, &budget, &host, &a, &o, &created))
            .await
            .map_err(|e| server(e.into()))?;
        let r = r.or_else(|e| cx.refused(e).map(Err))?;
        match r {
            Ok(v) => {
                cx.applied = true;
                if let Some(id) = v["id"].as_str() {
                    cx.created.insert(cid.clone(), id.to_string());
                }
                res.created.insert(cid, v);
            }
            Err(e) => {
                res.not_created.insert(cid, e.to_json());
            }
        }
    }
    let (ok, ko, learn) =
        update_emails(&cx.ctx.store, &account_id, update.into_iter().collect(), &cx.created).await.map_err(server)?;
    res.updated = ok;
    res.not_updated = ko;
    learn_later(cx, learn);
    let (ok, ko) = destroy_emails(&cx.ctx.store, &account_id, destroy, &cx.created).await.map_err(server)?;
    res.destroyed = ok;
    res.not_destroyed = ko;
    let new = state(cx.ctx.store.clone(), account_id.clone()).await.map_err(server)?;
    Ok(vec![("Email/set", res.into_json(&account_id, &old, &new))])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recherche_echappee() {
        assert_eq!(fts_query("devis  Léa"), Some("\"devis\"* \"Léa\"*".into()));
        assert_eq!(fts_query("a\"b OR"), Some("\"a\"\"b\"* \"OR\"*".into()));
        assert_eq!(fts_query(" !!! "), None);
        assert_eq!(like("50%_x"), "%50\\%\\_x%");
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(parse_date("2026-10-27T10:00:00Z"), Some(1_793_095_200));
    }
}
