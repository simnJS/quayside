//! Identity/get|set, EmailSubmission/get|set et Quota/get (RFC 8621 §6-7, RFC 9425).
//!
//! Envoyer exige l'accès « propriétaire » ou « membre d'une boîte d'équipe » (une boîte partagée se lit et se gère
//! mais n'envoie pas), une identité du compte, et un `From:` égal à l'adresse de cette identité.

use super::MAX_OBJECTS;
use super::budget::Budget;
use super::email::{destroy_emails, learn_later, update_emails, utc};
use super::request::{
    Cx, MethodError, MethodResult, SetError, SetResponse, check_state, get_response, ids_arg, resolve_ref, server,
};
use crate::i18n::t;
use crate::ids;
use crate::memory::Working;
use crate::message::Addr;
use crate::store::account::Access;
use crate::store::{EMAIL, IDENTITY, QUOTA, SUBMISSION, account};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

struct Identity {
    id: i64,
    name: String,
    email: String,
    reply_to: Option<String>,
    bcc: Option<String>,
    text_signature: String,
    html_signature: String,
}

fn identities(c: &Connection, account_id: &str, budget: &mut Budget) -> Result<Vec<Identity>> {
    let mut st = c.prepare_cached(
        "SELECT id, name, email, reply_to, bcc, text_signature, html_signature FROM identities WHERE account_id = ?1 ORDER BY id",
    )?;
    let mut out = Vec::new();
    for i in st.query_map([account_id], |r| {
        Ok(Identity {
            id: r.get(0)?,
            name: r.get(1)?,
            email: r.get(2)?,
            reply_to: r.get(3)?,
            bcc: r.get(4)?,
            text_signature: r.get(5)?,
            html_signature: r.get(6)?,
        })
    })? {
        let i = i?;
        let texts = [&i.name, &i.email, &i.text_signature, &i.html_signature].into_iter().chain(&i.reply_to).chain(&i.bcc);
        budget.take(size_of::<Identity>() + texts.map(String::len).sum::<usize>())?;
        out.push(i);
    }
    Ok(out)
}

fn stored(s: &Option<String>) -> Value {
    s.as_deref().and_then(|s| serde_json::from_str(s).ok()).unwrap_or(Value::Null)
}

/// Les identités servent à envoyer : réservées aux comptes où l'utilisateur peut envoyer
fn submit_account(cx: &Cx<'_>, args: &Value) -> Result<(account::Account, Access), MethodError> {
    let (acc, access) = cx.account(args)?;
    if !access.may_submit() {
        return Err(MethodError::with(
            "accountNotSupportedByMethod",
            t!("Tu ne peux pas envoyer depuis cette boîte", "You cannot send from this mailbox"),
        ));
    }
    Ok((acc, access))
}

pub async fn identity_get(cx: &mut Cx<'_>, args: Value) -> MethodResult {
    let (acc, _) = submit_account(cx, &args)?;
    let wanted = ids_arg(&args)?;
    let a = acc.id.clone();
    let (mut loading, mut budget) = (cx.budget.clone(), cx.budget.clone());
    let (list, state) = cx
        .ctx
        .store
        .read(move |c| Ok((identities(c, &a, &mut loading)?, crate::store::state(c, &a, IDENTITY)?)))
        .await
        .map_err(server)?;
    let mut out = Vec::new();
    let mut not_found = Vec::new();
    let mut json_of = |i: &Identity| -> Result<Value, MethodError> {
        let v = json!({
            "id": ids::identity(i.id),
            "name": i.name,
            "email": i.email,
            "replyTo": stored(&i.reply_to),
            "bcc": stored(&i.bcc),
            "textSignature": i.text_signature,
            "htmlSignature": i.html_signature,
            "mayDelete": !i.email.eq_ignore_ascii_case(&acc.address),
        });
        budget.charge(&v)?;
        Ok(v)
    };
    match wanted {
        None => {
            for i in &list {
                out.push(json_of(i)?);
            }
        }
        Some(w) => {
            for sid in w {
                match list.iter().find(|i| ids::identity(i.id) == sid) {
                    Some(i) => out.push(json_of(i)?),
                    None => not_found.push(sid),
                }
            }
        }
    }
    Ok(vec![("Identity/get", get_response(acc.id, state, out, not_found))])
}

fn addresses(v: &Value, prop: &str) -> Result<Option<String>, SetError> {
    if v.is_null() {
        return Ok(None);
    }
    let list: Vec<Addr> =
        serde_json::from_value(v.clone()).map_err(|_| SetError::props(t!("{prop} invalide", "invalid {prop}"), &[prop]))?;
    if list.iter().any(|a| !a.email.contains('@') || a.email.contains(['\r', '\n'])) {
        return Err(SetError::props(t!("{prop} invalide", "invalid {prop}"), &[prop]));
    }
    Ok((!list.is_empty()).then(|| serde_json::to_string(&list).expect("json")))
}

pub async fn identity_set(cx: &mut Cx<'_>, args: Value) -> MethodResult {
    let (acc, _) = submit_account(cx, &args)?;
    let a = acc.id.clone();
    let old = cx.ctx.store.read(move |c| crate::store::state(c, &a, IDENTITY)).await.map_err(server)?;
    check_state(&args, &old)?;
    let obj = |k: &str| -> Map<String, Value> { args.get(k).and_then(Value::as_object).cloned().unwrap_or_default() };
    let (create, update) = (obj("create"), obj("update"));
    let destroy: Vec<String> = args
        .get("destroy")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    if create.len() + update.len() + destroy.len() > MAX_OBJECTS {
        return Err(MethodError::new("requestTooLarge"));
    }
    let (a, primary) = (acc.id.clone(), acc.address.clone());
    let (res, new_ids, new) = cx
        .ctx
        .store
        .write(move |tx| {
            let mut res = SetResponse::default();
            let mut new_ids = Vec::new();
            for (cid, v) in &create {
                let r = (|| -> Result<Result<i64, SetError>> {
                    let Some(o) = v.as_object() else {
                        return Ok(Err(SetError::new("invalidProperties", t!("objet attendu", "object expected"))));
                    };
                    let email = o.get("email").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
                    if account::resolve(tx, &email)?.as_deref() != Some(a.as_str()) || email.contains('+') {
                        return Ok(Err(SetError::new(
                            "forbiddenFrom",
                            t!("Cette adresse n'appartient pas à la boîte", "This address does not belong to the mailbox"),
                        )));
                    }
                    let (reply_to, bcc) = match (
                        addresses(o.get("replyTo").unwrap_or(&Value::Null), "replyTo"),
                        addresses(o.get("bcc").unwrap_or(&Value::Null), "bcc"),
                    ) {
                        (Ok(r), Ok(b)) => (r, b),
                        (Err(e), _) | (_, Err(e)) => return Ok(Err(e)),
                    };
                    let s = |k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                    tx.execute(
                        "INSERT INTO identities (account_id, name, email, reply_to, bcc, text_signature, html_signature)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![a, s("name"), email, reply_to, bcc, s("textSignature"), s("htmlSignature")],
                    )?;
                    Ok(Ok(tx.last_insert_rowid()))
                })()?;
                match r {
                    Ok(id) => {
                        new_ids.push((cid.clone(), ids::identity(id)));
                        res.created.insert(cid.clone(), json!({ "id": ids::identity(id), "mayDelete": true }));
                        tx.touch(&a, &[IDENTITY])?;
                    }
                    Err(e) => {
                        res.not_created.insert(cid.clone(), e.to_json());
                    }
                }
            }
            for (sid, v) in &update {
                let r = (|| -> Result<Result<(), SetError>> {
                    let Some(id) = ids::dec('i', sid) else {
                        return Ok(Err(SetError::new("notFound", t!("Identité introuvable", "Identity not found"))));
                    };
                    let exists: Option<i64> = tx
                        .query_row("SELECT 1 FROM identities WHERE id = ?1 AND account_id = ?2", params![id, a], |r| r.get(0))
                        .optional()?;
                    if exists.is_none() {
                        return Ok(Err(SetError::new("notFound", t!("Identité introuvable", "Identity not found"))));
                    }
                    let Some(o) = v.as_object() else {
                        return Ok(Err(SetError::new("invalidPatch", t!("objet attendu", "object expected"))));
                    };
                    for (k, val) in o {
                        let text = || val.as_str().map(str::to_string).unwrap_or_default();
                        match k.as_str() {
                            "name" => tx.execute("UPDATE identities SET name = ?1 WHERE id = ?2", params![text(), id])?,
                            "textSignature" => {
                                tx.execute("UPDATE identities SET text_signature = ?1 WHERE id = ?2", params![text(), id])?
                            }
                            "htmlSignature" => {
                                tx.execute("UPDATE identities SET html_signature = ?1 WHERE id = ?2", params![text(), id])?
                            }
                            "replyTo" | "bcc" => {
                                let v = match addresses(val, k) {
                                    Ok(v) => v,
                                    Err(e) => return Ok(Err(e)),
                                };
                                let col = if k == "replyTo" { "reply_to" } else { "bcc" };
                                tx.execute(&format!("UPDATE identities SET {col} = ?1 WHERE id = ?2"), params![v, id])?
                            }
                            _ => {
                                return Ok(Err(SetError::props(
                                    t!("Propriété non modifiable : {k}", "This property cannot be changed: {k}"),
                                    &[k.as_str()],
                                )));
                            }
                        };
                    }
                    Ok(Ok(()))
                })()?;
                match r {
                    Ok(()) => {
                        res.updated.insert(sid.clone(), Value::Null);
                        tx.touch(&a, &[IDENTITY])?;
                    }
                    Err(e) => {
                        res.not_updated.insert(sid.clone(), e.to_json());
                    }
                }
            }
            for sid in &destroy {
                let row: Option<(i64, String)> = match ids::dec('i', sid) {
                    Some(id) => tx
                        .query_row("SELECT id, email FROM identities WHERE id = ?1 AND account_id = ?2", params![id, a], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })
                        .optional()?,
                    None => None,
                };
                match row {
                    None => {
                        res.not_destroyed.insert(
                            sid.clone(),
                            SetError::new("notFound", t!("Identité introuvable", "Identity not found")).to_json(),
                        );
                    }
                    Some((_, email)) if email.eq_ignore_ascii_case(&primary) => {
                        res.not_destroyed.insert(
                            sid.clone(),
                            SetError::new("forbidden", t!("L'identité principale reste", "The main identity cannot be deleted"))
                                .to_json(),
                        );
                    }
                    Some((id, _)) => {
                        tx.execute("DELETE FROM identities WHERE id = ?1", [id])?;
                        tx.touch(&a, &[IDENTITY])?;
                        res.destroyed.push(sid.clone());
                    }
                }
            }
            let new = crate::store::state(tx, &a, IDENTITY)?;
            Ok((res, new_ids, new))
        })
        .await
        .map_err(server)?;
    for (cid, id) in new_ids {
        cx.created.insert(cid, id);
    }
    Ok(vec![("Identity/set", res.into_json(&acc.id, &old, &new))])
}

/// Tests : envois capturés au lieu de passer par la file, pour les contextes dont le dossier de données est inscrit
#[cfg(test)]
pub(super) mod fake_queue {
    use std::path::PathBuf;
    use std::sync::Mutex;

    /// (dossier, expéditeur, destinataires, message)
    pub type Sent = (PathBuf, String, Vec<String>, Vec<u8>);

    pub static ON: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    pub static SENT: Mutex<Vec<Sent>> = Mutex::new(Vec::new());
}

/// Signature et destinataires d'un envoi, en plus du message
const ENVELOPE: usize = 64 << 10;

/// Relit le message gardé et le met en file. Une tâche à part, qui tient sa place `room` et va au bout même si l'appelant
/// n'attend plus la réponse.
async fn send(ctx: &crate::SharedCtx, account_id: &str, p: &Prepared, room: Working) -> Result<i64> {
    let (ctx, account_id, blob) = (ctx.clone(), account_id.to_string(), p.blob.clone());
    let (mail_from, rcpts) = (p.mail_from.clone(), p.rcpts.clone());
    let work = async move {
        let _room = room;
        let store = ctx.store.clone();
        let mut raw = tokio::task::spawn_blocking(move || store.blobs().get(&blob)).await??;
        crate::queue::strip_header(&mut raw, "bcc");
        enqueue(&ctx, &account_id, &mail_from, &rcpts, raw).await
    };
    tokio::spawn(crate::i18n::scope(crate::i18n::lang(), work)).await?
}

async fn enqueue(ctx: &crate::Ctx, account_id: &str, mail_from: &str, rcpts: &[String], raw: Vec<u8>) -> Result<i64> {
    #[cfg(test)]
    if fake_queue::ON.lock().unwrap().contains(&ctx.cfg.data_dir) {
        fake_queue::SENT.lock().unwrap().push((ctx.cfg.data_dir.clone(), mail_from.to_string(), rcpts.to_vec(), raw));
        return Ok(1);
    }
    crate::queue::submit(ctx, Some(account_id), mail_from, rcpts, raw).await
}

/// Données d'un envoi préparé dans une transaction de lecture
struct Prepared {
    email_id: i64,
    thread_id: i64,
    identity_id: i64,
    mail_from: String,
    rcpts: Vec<String>,
    blob: String,
}

fn prepare(
    c: &Connection,
    account_id: &str,
    obj: &Map<String, Value>,
    created: &std::collections::HashMap<String, String>,
    max_rcpts: usize,
) -> Result<Result<Prepared, SetError>> {
    let identity = obj.get("identityId").and_then(Value::as_str).map(|s| resolve_ref(created, s));
    let Some(identity_id) = identity.as_deref().and_then(|s| ids::dec('i', s)) else {
        return Ok(Err(SetError::props(t!("Identité invalide", "Invalid identity"), &["identityId"])));
    };
    let ident: Option<String> = c
        .query_row("SELECT email FROM identities WHERE id = ?1 AND account_id = ?2", params![identity_id, account_id], |r| {
            r.get(0)
        })
        .optional()?;
    let Some(ident_email) = ident.map(|e| e.to_ascii_lowercase()) else {
        return Ok(Err(SetError::props(t!("Identité introuvable", "Identity not found"), &["identityId"])));
    };
    if account::resolve(c, &ident_email)?.as_deref() != Some(account_id) {
        return Ok(Err(SetError::new(
            "forbiddenFrom",
            t!("Cette adresse n'appartient plus à la boîte", "This address no longer belongs to the mailbox"),
        )));
    }
    let email = obj.get("emailId").and_then(Value::as_str).map(|s| resolve_ref(created, s));
    let Some(email_id) = email.as_deref().and_then(|s| ids::dec('e', s)) else {
        return Ok(Err(SetError::props(t!("Message invalide", "Invalid message"), &["emailId"])));
    };
    // (fil, blob, From, To, Cc, Bcc, Sender en JSON)
    type Envelope = (i64, String, [Option<String>; 5]);
    let row: Option<Envelope> = c
        .query_row(
            "SELECT thread_id, blob, from_, to_, cc, bcc, sender FROM emails WHERE id = ?1 AND account_id = ?2",
            params![email_id, account_id],
            |r| Ok((r.get(0)?, r.get(1)?, [r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?])),
        )
        .optional()?;
    let Some((thread_id, blob, [from, to, cc, bcc, sender])) = row else {
        return Ok(Err(SetError::new("invalidEmail", t!("Message introuvable", "Message not found"))));
    };
    let parse = |s: &Option<String>| -> Vec<Addr> { s.as_deref().and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default() };
    let from = parse(&from);
    if from.len() != 1 || !from[0].email.eq_ignore_ascii_case(&ident_email) {
        return Ok(Err(SetError::new(
            "forbiddenFrom",
            t!(
                "L'expéditeur du message doit être l'adresse de l'identité",
                "The sender of the message must be the address of the identity"
            ),
        )));
    }
    // Un `Sender:` signé par nous ne peut désigner qu'une adresse de cette boîte (sinon « de la part de » une autre)
    for s in parse(&sender) {
        if account::resolve(c, &s.email)?.as_deref() != Some(account_id) {
            return Ok(Err(SetError::new(
                "forbiddenFrom",
                t!("Sender {} n'est pas une adresse de cette boîte", "Sender {} is not an address of this mailbox", s.email),
            )));
        }
    }
    let (mail_from, rcpts) = match obj.get("envelope") {
        Some(env) if !env.is_null() => {
            let mf = env.get("mailFrom").and_then(|m| m.get("email")).and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
            if mf != ident_email {
                return Ok(Err(SetError::new(
                    "forbiddenMailFrom",
                    t!("Expéditeur d'enveloppe refusé", "Envelope sender refused"),
                )));
            }
            let list: Vec<String> = env
                .get("rcptTo")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|r| r.get("email").and_then(Value::as_str))
                .map(|s| s.trim().to_ascii_lowercase())
                .collect();
            (mf, list)
        }
        _ => {
            let list: Vec<String> = parse(&to)
                .into_iter()
                .chain(parse(&cc))
                .chain(parse(&bcc))
                .map(|a| a.email.trim().to_ascii_lowercase())
                .collect();
            (ident_email, list)
        }
    };
    let rcpts: Vec<String> = rcpts.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
    if rcpts.is_empty() {
        return Ok(Err(SetError::new("noRecipients", t!("Aucun destinataire", "No recipient"))));
    }
    if rcpts.len() > max_rcpts {
        return Ok(Err(SetError::new(
            "tooManyRecipients",
            t!("{max_rcpts} destinataires au plus", "At most {max_rcpts} recipients"),
        )));
    }
    let bad: Vec<&String> = rcpts
        .iter()
        .filter(|r| match r.rsplit_once('@') {
            Some((l, d)) => l.is_empty() || !d.contains('.') || r.contains(['\r', '\n', ' ', '<', '>', ',', ';']),
            None => true,
        })
        .collect();
    if !bad.is_empty() {
        return Ok(Err(SetError::new("invalidRecipients", t!("Destinataire invalide : {}", "Invalid recipient: {}", bad[0]))));
    }
    Ok(Ok(Prepared { email_id, thread_id, identity_id, mail_from, rcpts, blob }))
}

pub async fn set(cx: &mut Cx<'_>, mut args: Value) -> MethodResult {
    let (acc, access) = cx.account(&args)?;
    let a = acc.id.clone();
    let old = cx.ctx.store.read(move |c| crate::store::state(c, &a, SUBMISSION)).await.map_err(server)?;
    check_state(&args, &old)?;
    let create = match args.get_mut("create").map(Value::take) {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    let asked = create.len()
        + args.get("update").and_then(Value::as_object).map_or(0, Map::len)
        + args.get("destroy").and_then(Value::as_array).map_or(0, Vec::len);
    if asked > MAX_OBJECTS {
        return Err(MethodError::new("requestTooLarge"));
    }
    if args.get("update").and_then(Value::as_object).is_some_and(|m| !m.is_empty())
        || args.get("destroy").and_then(Value::as_array).is_some_and(|d| !d.is_empty())
    {
        // Envoi immédiat (undoStatus « final ») : rien à annuler ni à modifier
        let mut res = SetResponse::default();
        for k in args.get("update").and_then(Value::as_object).into_iter().flat_map(|m| m.keys()) {
            res.not_updated
                .insert(k.clone(), SetError::new("cannotUnsend", t!("Message déjà envoyé", "Message already sent")).to_json());
        }
        for k in args.get("destroy").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
            res.not_destroyed.insert(
                k.to_string(),
                SetError::new("forbidden", t!("Historique des envois conservé", "The sending history is kept")).to_json(),
            );
        }
        if create.is_empty() {
            return Ok(vec![("EmailSubmission/set", res.into_json(&acc.id, &old, &old))]);
        }
    }
    let mut res = SetResponse::default();
    // Envoi réussi : identifiant de l'envoi → message
    let mut sent: Vec<(String, String)> = Vec::new();
    for (cid, v) in create {
        let Value::Object(o) = v else {
            res.not_created.insert(cid, SetError::new("invalidProperties", t!("objet attendu", "object expected")).to_json());
            continue;
        };
        if !access.may_submit() {
            let e = SetError::new(
                "forbiddenFrom",
                t!(
                    "Tu ne peux pas envoyer depuis cette boîte (partagée en lecture et gestion)",
                    "You cannot send from this mailbox (shared to read and manage only)"
                ),
            );
            res.not_created.insert(cid, e.to_json());
            continue;
        }
        let (a, created, max) = (acc.id.clone(), cx.created.clone(), cx.ctx.cfg.max_recipients);
        let p = cx.ctx.store.read(move |c| prepare(c, &a, &o, &created, max)).await.map_err(server)?;
        let p = match p {
            Ok(p) => p,
            Err(e) => {
                res.not_created.insert(cid, e.to_json());
                continue;
            }
        };
        // Un seul exemplaire du message en mémoire, jusqu'à la file
        let blobs = cx.ctx.store.blobs();
        let room = blobs.size(&p.blob).and_then(|n| Ok(cx.budget.working(n + ENVELOPE)?));
        let room = match room {
            Ok(r) => r,
            Err(e) => {
                res.not_created.insert(cid, cx.refused(e)?.to_json());
                continue;
            }
        };
        if let Err(e) = send(cx.ctx, &acc.id, &p, room).await {
            tracing::warn!("submission refused for {}: {e:#}", acc.address);
            res.not_created.insert(
                cid,
                SetError::new("forbiddenToSend", t!("Envoi impossible : {e}", "The message cannot be sent: {e}")).to_json(),
            );
            continue;
        }
        cx.applied = true;
        let envelope = json!({
            "mailFrom": { "email": p.mail_from, "parameters": null },
            "rcptTo": p.rcpts.iter().map(|r| json!({ "email": r, "parameters": null })).collect::<Vec<_>>(),
        });
        let (a, now) = (acc.id.clone(), crate::store::now());
        let env = envelope.to_string();
        let id = cx
            .ctx
            .store
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO submissions (account_id, email_id, thread_id, identity_id, envelope, send_at, undo_status)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'final')",
                    params![a, p.email_id, p.thread_id, p.identity_id, env, now],
                )?;
                let id = tx.last_insert_rowid();
                tx.touch(&a, &[SUBMISSION])?;
                Ok(id)
            })
            .await
            .map_err(server)?;
        let sid = ids::submission(id);
        cx.created.insert(cid.clone(), sid.clone());
        sent.push((sid.clone(), ids::email(p.email_id)));
        res.created.insert(cid, json!({ "id": sid, "sendAt": utc(now), "undoStatus": "final" }));
    }
    let a = acc.id.clone();
    let new = cx.ctx.store.read(move |c| crate::store::state(c, &a, SUBMISSION)).await.map_err(server)?;
    let mut out = vec![("EmailSubmission/set", res.into_json(&acc.id, &old, &new))];
    // Effets sur les messages envoyés (ex. Brouillons → Envoyés, retrait de $draft) : réponse Email/set implicite
    let email_of = |key: &str| -> Option<String> {
        let sid = resolve_ref(&cx.created, key);
        sent.iter().find(|(s, _)| *s == sid).map(|(_, e)| e.clone())
    };
    let updates: Vec<(String, Value)> = args
        .get("onSuccessUpdateEmail")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(k, patch)| email_of(k).map(|e| (e, patch.clone())))
        .collect();
    let destroys: Vec<String> = args
        .get("onSuccessDestroyEmail")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(email_of)
        .collect();
    if !updates.is_empty() || !destroys.is_empty() {
        let a = acc.id.clone();
        let st =
            |store: crate::store::Store, a: String| async move { store.read(move |c| crate::store::state(c, &a, EMAIL)).await };
        let old_e = st(cx.ctx.store.clone(), a.clone()).await.map_err(server)?;
        let mut r = SetResponse::default();
        let (ok, ko, learn) = update_emails(&cx.ctx.store, &a, updates, &cx.created).await.map_err(server)?;
        (r.updated, r.not_updated) = (ok, ko);
        learn_later(cx, learn);
        let (ok, ko) = destroy_emails(&cx.ctx.store, &a, destroys, &cx.created).await.map_err(server)?;
        (r.destroyed, r.not_destroyed) = (ok, ko);
        let new_e = st(cx.ctx.store.clone(), a.clone()).await.map_err(server)?;
        out.push(("Email/set", r.into_json(&a, &old_e, &new_e)));
    }
    Ok(out)
}

pub async fn get(cx: &mut Cx<'_>, args: Value) -> MethodResult {
    let (acc, _) = cx.account(&args)?;
    let wanted = ids_arg(&args)?;
    let a = acc.id.clone();
    let mut budget = cx.budget.clone();
    let (rows, state) = cx
        .ctx
        .store
        .read(move |c| {
            let mut st = c.prepare(
                "SELECT id, email_id, thread_id, identity_id, envelope, send_at, undo_status FROM submissions
                 WHERE account_id = ?1 ORDER BY id DESC LIMIT 500",
            )?;
            let mut rows: Vec<Value> = Vec::new();
            for v in st.query_map([&a], |r| {
                let env: String = r.get(4)?;
                Ok(json!({
                    "id": ids::submission(r.get(0)?),
                    "emailId": ids::email(r.get(1)?),
                    "threadId": ids::thread(r.get(2)?),
                    "identityId": ids::identity(r.get(3)?),
                    "envelope": serde_json::from_str::<Value>(&env).unwrap_or(Value::Null),
                    "sendAt": utc(r.get(5)?),
                    "undoStatus": r.get::<_, String>(6)?,
                    "deliveryStatus": null,
                    "dsnBlobIds": [],
                    "mdnBlobIds": [],
                }))
            })? {
                let v = v?;
                budget.charge(&v)?;
                rows.push(v);
            }
            Ok((rows, crate::store::state(c, &a, SUBMISSION)?))
        })
        .await
        .map_err(server)?;
    let (list, not_found): (Vec<Value>, Vec<String>) = match wanted {
        None => (rows, vec![]),
        Some(w) => {
            let (found, nf): (Vec<String>, Vec<String>) = w.into_iter().partition(|x| rows.iter().any(|r| r["id"] == *x));
            (rows.into_iter().filter(|r| found.iter().any(|x| r["id"] == *x)).collect(), nf)
        }
    };
    Ok(vec![("EmailSubmission/get", get_response(acc.id, state, list, not_found))])
}

/// Quota/get : volume des messages du compte (aucun quota si la boîte est illimitée)
pub async fn quota_get(cx: &mut Cx<'_>, args: Value) -> MethodResult {
    let (acc, _) = cx.account(&args)?;
    let wanted = ids_arg(&args)?;
    let a = acc.id.clone();
    let (fresh, state) =
        cx.ctx.store.read(move |c| Ok((account::by_id(c, &a)?, crate::store::state(c, &a, QUOTA)?))).await.map_err(server)?;
    let acc = fresh.unwrap_or(acc);
    let quota = (acc.quota > 0).then(|| {
        json!({
            "id": "octets",
            "resourceType": "octets",
            "scope": "account",
            "name": acc.address,
            "used": acc.used,
            "hardLimit": acc.quota,
            "warnLimit": null,
            "softLimit": null,
            "description": null,
            "types": ["Mail"],
        })
    });
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    match wanted {
        None => list.extend(quota),
        Some(w) => {
            for id in w {
                match &quota {
                    Some(q) if id == "octets" => list.push(q.clone()),
                    _ => not_found.push(id),
                }
            }
        }
    }
    Ok(vec![("Quota/get", get_response(acc.id, state, list, not_found))])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Sender:` ne peut désigner qu'une adresse de la boîte (principale ou alias), à l'envoi comme au brouillon
    #[tokio::test]
    async fn sender_limite_aux_adresses_de_la_boite() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;
        crate::init_crypto();
        let d = crate::store::testing::TempDir::new("jmap-sender");
        drop(account::tests_support::sample(&d.0));
        let ctx = crate::serve::context(crate::config::Config::test(&d.0)).unwrap();
        ctx.store.write_sync(|tx| account::add_alias(tx, "a", "contact@test.local")).unwrap();
        let drafts = ctx.store.read_sync(|c| Ok(account::mailbox_by_role(c, "a", "drafts")?.unwrap())).unwrap();
        let ident: i64 = ctx
            .store
            .read_sync(|c| Ok(c.query_row("SELECT id FROM identities WHERE account_id = 'a'", [], |r| r.get(0))?))
            .unwrap();
        let mk = |sender: &str| {
            format!("From: alice@test.local\r\nSender: {sender}\r\nTo: x@ailleurs.fr\r\nSubject: s\r\n\r\nx\r\n").into_bytes()
        };
        let forged = ctx.store.append_sync("a", &mk("bob@test.local"), &[drafts], &[], None, false).unwrap();
        let alias = ctx.store.append_sync("a", &mk("contact@test.local"), &[drafts], &[], None, false).unwrap();
        let run = |email: i64| {
            let obj = json!({ "identityId": ids::identity(ident), "emailId": ids::email(email) });
            ctx.store.read_sync(move |c| prepare(c, "a", obj.as_object().unwrap(), &Default::default(), 10)).unwrap()
        };
        match run(forged.id) {
            Err(e) => assert_eq!(e.to_json()["type"], "forbiddenFrom"),
            Ok(_) => panic!("Sender d'une autre boîte accepté"),
        }
        assert!(run(alias.id).is_ok(), "alias de la boîte accepté");
        // Brouillon avec un Sender étranger : refusé ; replyTo étranger : accepté
        let app = super::super::router(ctx.clone());
        let draft = |extra: Value| {
            let mut e = json!({ "mailboxIds": { ids::mailbox(drafts): true }, "from": [{ "email": "alice@test.local" }],
                                "subject": "s", "bodyValues": { "b": { "value": "x" } }, "textBody": [{ "partId": "b", "type": "text/plain" }] });
            for (k, v) in extra.as_object().unwrap() {
                e[k] = v.clone();
            }
            let body = json!({ "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                               "methodCalls": [["Email/set", { "accountId": "a", "create": { "d": e } }, "s"]] });
            Request::post("/jmap/")
                .header("Authorization", format!("Bearer {}", ctx.cfg.api_secret))
                .header("X-Hub-User", "alice@test.local")
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let call = |req: Request<Body>| {
            let app = app.clone();
            async move {
                let res = app.oneshot(req).await.unwrap();
                let b = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
                serde_json::from_slice::<Value>(&b).unwrap()["methodResponses"][0][1].clone()
            }
        };
        let r = call(draft(json!({ "sender": [{ "email": "bob@test.local" }] }))).await;
        assert_eq!(r["notCreated"]["d"]["properties"], json!(["sender"]), "{r}");
        let r = call(draft(json!({ "sender": [{ "email": "contact@test.local" }], "replyTo": [{ "email": "x@ailleurs.fr" }] })))
            .await;
        assert!(r["created"]["d"].is_object(), "{r}");
    }
}
