//! Mailbox/get et Mailbox/set (RFC 8621 §2).

use super::budget::Budget;
use super::request::{
    Cx, MethodError, MethodResult, SetError, SetResponse, check_state, get_response, ids_arg, props_arg, resolve_ref, server,
};
use crate::i18n::t;
use crate::ids;
use crate::store::account::Access;
use crate::store::{MAILBOX, Tx};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::Arc;

/// Rôles acceptés (RFC 8457), un seul dossier par rôle et par compte
const ROLES: [&str; 9] = ["inbox", "drafts", "sent", "trash", "junk", "archive", "important", "all", "flagged"];

pub struct Row {
    pub id: i64,
    pub name: String,
    pub parent_id: Option<i64>,
    pub role: Option<String>,
    pub sort_order: i64,
    pub total: i64,
    pub unread: i64,
    pub total_threads: i64,
    pub unread_threads: i64,
}

/// Compteurs par dossier : (messages, non lus, fils, fils non lus), en une passe sur les messages du compte
type Counts = HashMap<i64, (i64, i64, i64, i64)>;

fn counts(c: &Connection, account_id: &str) -> Result<Counts> {
    let mut st = c.prepare_cached(
        "SELECT mailbox_id, count(*), sum(unseen), count(DISTINCT thread_id), count(DISTINCT CASE WHEN unseen THEN thread_id END)
         FROM (SELECT em.mailbox_id, e.thread_id,
                      NOT EXISTS (SELECT 1 FROM email_keywords k WHERE k.email_id = e.id AND k.keyword = '$seen') AS unseen
               FROM emails e JOIN email_mailboxes em ON em.email_id = e.id WHERE e.account_id = ?1)
         GROUP BY mailbox_id",
    )?;
    let out = st
        .query_map([account_id], |r| {
            Ok((r.get(0)?, (r.get(1)?, r.get::<_, Option<i64>>(2)?.unwrap_or(0), r.get(3)?, r.get(4)?)))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(out)
}

/// Dossiers d'un compte avec leurs compteurs (mémorisés tant que le compte ne change pas)
pub fn rows(c: &Connection, store: &crate::store::Store, account_id: &str, budget: &mut Budget) -> Result<Vec<Row>> {
    let counts = store.memo(c, account_id, "mailbox-counts", |c| Ok(Arc::new(counts(c, account_id)?)))?;
    let mut st = c.prepare_cached(
        "SELECT id, name, parent_id, role, sort_order FROM mailboxes WHERE account_id = ?1 ORDER BY sort_order, name",
    )?;
    let mut out = Vec::new();
    for r in st.query_map([account_id], |r| {
        let id: i64 = r.get(0)?;
        let (total, unread, total_threads, unread_threads) = counts.get(&id).copied().unwrap_or_default();
        Ok(Row {
            id,
            name: r.get(1)?,
            parent_id: r.get(2)?,
            role: r.get(3)?,
            sort_order: r.get(4)?,
            total,
            unread,
            total_threads,
            unread_threads,
        })
    })? {
        let r = r?;
        budget.take(size_of::<Row>())?;
        budget.text(&r.name)?;
        out.push(r);
    }
    Ok(out)
}

/// Droits de l'utilisateur sur les dossiers d'un compte (`myRights`)
pub fn rights(access: Access) -> Value {
    let manage = access.may_manage_mailboxes();
    json!({
        "mayReadItems": true,
        "mayAddItems": true,
        "mayRemoveItems": true,
        "maySetSeen": true,
        "maySetKeywords": true,
        "mayCreateChild": true,
        "mayRename": manage,
        "mayDelete": manage,
        "maySubmit": access.may_submit(),
    })
}

fn to_json(r: &Row, access: Access, props: Option<&[String]>) -> Value {
    let all = json!({
        "id": ids::mailbox(r.id),
        "name": r.name,
        "parentId": r.parent_id.map(ids::mailbox),
        "role": r.role,
        "sortOrder": r.sort_order,
        "totalEmails": r.total,
        "unreadEmails": r.unread,
        "totalThreads": r.total_threads,
        "unreadThreads": r.unread_threads,
        "myRights": rights(access),
        "isSubscribed": true,
    });
    match props {
        None => all,
        Some(p) => {
            let mut o = Map::new();
            o.insert("id".into(), all["id"].clone());
            for k in p {
                if let Some(v) = all.get(k.as_str()) {
                    o.insert(k.clone(), v.clone());
                }
            }
            Value::Object(o)
        }
    }
}

pub async fn get(cx: &mut Cx<'_>, args: Value) -> MethodResult {
    let (acc, access) = cx.account(&args)?;
    let wanted = ids_arg(&args)?;
    let props = props_arg(&args, "properties")?;
    let account_id = acc.id.clone();
    let store = cx.ctx.store.clone();
    let (mut loading, mut budget) = (cx.budget.clone(), cx.budget.clone());
    let (list, state) = cx
        .ctx
        .store
        .read(move |c| Ok((rows(c, &store, &account_id, &mut loading)?, crate::store::state(c, &account_id, MAILBOX)?)))
        .await
        .map_err(server)?;
    let props = props.as_deref();
    let mut one = |r: &Row| -> Result<Value, MethodError> {
        let v = to_json(r, access, props);
        budget.charge(&v)?;
        Ok(v)
    };
    let (out, not_found): (Vec<Value>, Vec<String>) = match wanted {
        None => (list.iter().map(one).collect::<Result<_, _>>()?, vec![]),
        Some(w) => {
            let by_id: HashMap<String, &Row> = list.iter().map(|r| (ids::mailbox(r.id), r)).collect();
            let mut out = Vec::new();
            let mut nf = Vec::new();
            for id in w {
                match by_id.get(&id) {
                    Some(r) => out.push(one(r)?),
                    None => nf.push(id),
                }
            }
            (out, nf)
        }
    };
    Ok(vec![("Mailbox/get", get_response(acc.id, state, out, not_found))])
}

fn valid_name(v: &Value) -> Result<String, SetError> {
    let name = v.as_str().map(str::trim).unwrap_or("");
    if name.is_empty() || name.chars().count() > 255 || name.chars().any(char::is_control) {
        return Err(SetError::props(t!("Nom de dossier invalide", "Invalid folder name"), &["name"]));
    }
    Ok(name.to_string())
}

/// Dossier `id` du compte ?
fn owned(tx: &Tx, account_id: &str, id: i64) -> Result<bool> {
    Ok(tx
        .query_row("SELECT 1 FROM mailboxes WHERE id = ?1 AND account_id = ?2", params![id, account_id], |r| r.get::<_, i64>(0))
        .optional()?
        .is_some())
}

fn parent_of(v: &Value, created: &HashMap<String, String>) -> Result<Option<String>, SetError> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(resolve_ref(created, s))),
        _ => Err(SetError::props(t!("parentId invalide", "invalid parentId"), &["parentId"])),
    }
}

fn name_taken(tx: &Tx, account_id: &str, parent: Option<i64>, name: &str, except: Option<i64>) -> Result<bool> {
    let n: i64 = tx.query_row(
        "SELECT count(*) FROM mailboxes WHERE account_id = ?1 AND ifnull(parent_id, 0) = ifnull(?2, 0) AND name = ?3
           AND id != ifnull(?4, -1)",
        params![account_id, parent, name, except],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

fn role_of(tx: &Tx, account_id: &str, v: &Value, except: Option<i64>) -> Result<Result<Option<String>, SetError>> {
    let role = match v {
        Value::Null => return Ok(Ok(None)),
        Value::String(s) => s.to_ascii_lowercase(),
        _ => return Ok(Err(SetError::props(t!("Rôle invalide", "Invalid role"), &["role"]))),
    };
    if !ROLES.contains(&role.as_str()) {
        return Ok(Err(SetError::props(t!("Rôle inconnu : {role}", "Unknown role: {role}"), &["role"])));
    }
    let other: Option<i64> = tx
        .query_row("SELECT id FROM mailboxes WHERE account_id = ?1 AND role = ?2", params![account_id, role], |r| r.get(0))
        .optional()?;
    if other.is_some_and(|o| Some(o) != except) {
        return Ok(Err(SetError::props(
            t!("Un dossier a déjà le rôle {role}", "Another folder already has the role {role}"),
            &["role"],
        )));
    }
    Ok(Ok(Some(role)))
}

/// Création d'un dossier ; `Ok(Err)` = refus de cet objet
fn create_one(
    tx: &mut Tx,
    account_id: &str,
    obj: &Map<String, Value>,
    created: &HashMap<String, String>,
) -> Result<Result<i64, SetError>> {
    for k in obj.keys() {
        if !["name", "parentId", "role", "sortOrder", "isSubscribed"].contains(&k.as_str()) {
            return Ok(Err(SetError::props(
                t!("Propriété non modifiable : {k}", "This property cannot be changed: {k}"),
                &[k.as_str()],
            )));
        }
    }
    let name = match valid_name(obj.get("name").unwrap_or(&Value::Null)) {
        Ok(n) => n,
        Err(e) => return Ok(Err(e)),
    };
    let parent = match parent_of(obj.get("parentId").unwrap_or(&Value::Null), created) {
        Ok(p) => p,
        Err(e) => return Ok(Err(e)),
    };
    let parent = match parent {
        None => None,
        Some(p) => match ids::dec('m', &p) {
            Some(id) if owned(tx, account_id, id)? => Some(id),
            _ => return Ok(Err(SetError::props(t!("Dossier parent introuvable", "Parent folder not found"), &["parentId"]))),
        },
    };
    let role = match role_of(tx, account_id, obj.get("role").unwrap_or(&Value::Null), None)? {
        Ok(r) => r,
        Err(e) => return Ok(Err(e)),
    };
    let sort = obj.get("sortOrder").and_then(Value::as_i64).unwrap_or(10).clamp(0, u32::MAX as i64);
    if name_taken(tx, account_id, parent, &name, None)? {
        return Ok(Err(SetError::props(
            t!("Un dossier de ce nom existe déjà ici", "A folder with this name already exists here"),
            &["name"],
        )));
    }
    tx.execute(
        "INSERT INTO mailboxes (account_id, parent_id, name, role, sort_order) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![account_id, parent, name, role, sort],
    )?;
    let id = tx.last_insert_rowid();
    tx.touch(account_id, &[MAILBOX])?;
    Ok(Ok(id))
}

fn update_one(
    tx: &mut Tx,
    account_id: &str,
    id: i64,
    patch: &Map<String, Value>,
    created: &HashMap<String, String>,
) -> Result<Result<(), SetError>> {
    if !owned(tx, account_id, id)? {
        return Ok(Err(SetError::new("notFound", t!("Dossier introuvable", "Folder not found"))));
    }
    let (mut name, mut parent, mut role, mut sort): (String, Option<i64>, Option<String>, i64) =
        tx.query_row("SELECT name, parent_id, role, sort_order FROM mailboxes WHERE id = ?1", [id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
    for (k, v) in patch {
        match k.as_str() {
            "name" => match valid_name(v) {
                Ok(n) => name = n,
                Err(e) => return Ok(Err(e)),
            },
            "parentId" => {
                let p = match parent_of(v, created) {
                    Ok(p) => p,
                    Err(e) => return Ok(Err(e)),
                };
                parent = match p {
                    None => None,
                    Some(p) => match ids::dec('m', &p) {
                        Some(pid) if owned(tx, account_id, pid)? => Some(pid),
                        _ => {
                            return Ok(Err(SetError::props(
                                t!("Dossier parent introuvable", "Parent folder not found"),
                                &["parentId"],
                            )));
                        }
                    },
                };
                // Pas de cycle : le nouveau parent ne descend pas de ce dossier
                let mut cur = parent;
                for _ in 0..64 {
                    match cur {
                        Some(c) if c == id => {
                            return Ok(Err(SetError::props(
                                t!("Un dossier ne peut pas être son propre parent", "A folder cannot be its own parent"),
                                &["parentId"],
                            )));
                        }
                        Some(c) => cur = tx.query_row("SELECT parent_id FROM mailboxes WHERE id = ?1", [c], |r| r.get(0))?,
                        None => break,
                    }
                }
            }
            "role" => match role_of(tx, account_id, v, Some(id))? {
                Ok(r) => role = r,
                Err(e) => return Ok(Err(e)),
            },
            "sortOrder" => sort = v.as_i64().unwrap_or(sort).clamp(0, u32::MAX as i64),
            "isSubscribed" => {}
            _ => {
                return Ok(Err(SetError::props(
                    t!("Propriété non modifiable : {k}", "This property cannot be changed: {k}"),
                    &[k.as_str()],
                )));
            }
        }
    }
    if name_taken(tx, account_id, parent, &name, Some(id))? {
        return Ok(Err(SetError::props(
            t!("Un dossier de ce nom existe déjà ici", "A folder with this name already exists here"),
            &["name"],
        )));
    }
    tx.execute(
        "UPDATE mailboxes SET name = ?1, parent_id = ?2, role = ?3, sort_order = ?4 WHERE id = ?5",
        params![name, parent, role, sort, id],
    )?;
    tx.touch(account_id, &[MAILBOX])?;
    Ok(Ok(()))
}

fn destroy_one(tx: &mut Tx, account_id: &str, id: i64, remove_emails: bool) -> Result<Result<(), SetError>> {
    let row: Option<Option<String>> = tx
        .query_row("SELECT role FROM mailboxes WHERE id = ?1 AND account_id = ?2", params![id, account_id], |r| r.get(0))
        .optional()?;
    let Some(role) = row else { return Ok(Err(SetError::new("notFound", t!("Dossier introuvable", "Folder not found")))) };
    if role.is_some() {
        return Ok(Err(SetError::new(
            "forbidden",
            t!("Un dossier spécial ne se supprime pas", "A special folder cannot be deleted"),
        )));
    }
    let children: i64 = tx.query_row("SELECT count(*) FROM mailboxes WHERE parent_id = ?1", [id], |r| r.get(0))?;
    if children > 0 {
        return Ok(Err(SetError::new(
            "mailboxHasChild",
            t!("Le dossier contient des sous-dossiers", "The folder has subfolders"),
        )));
    }
    let emails: i64 = tx.query_row("SELECT count(*) FROM email_mailboxes WHERE mailbox_id = ?1", [id], |r| r.get(0))?;
    if emails > 0 {
        if !remove_emails {
            return Ok(Err(SetError::new(
                "mailboxHasEmail",
                t!("Le dossier contient encore des messages", "The folder still has messages"),
            )));
        }
        // Les messages qui ne sont que dans ce dossier disparaissent, les autres en sortent seulement
        let only: Vec<i64> = {
            let mut st = tx.prepare(
                "SELECT em.email_id FROM email_mailboxes em WHERE em.mailbox_id = ?1
                   AND NOT EXISTS (SELECT 1 FROM email_mailboxes o WHERE o.email_id = em.email_id AND o.mailbox_id != ?1)",
            )?;
            st.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
        };
        crate::store::email::destroy(tx, account_id, &only)?;
    }
    tx.execute("DELETE FROM mailboxes WHERE id = ?1", [id])?;
    tx.touch(account_id, &[MAILBOX, crate::store::EMAIL])?;
    Ok(Ok(()))
}

pub async fn set(cx: &mut Cx<'_>, args: Value) -> MethodResult {
    let (acc, access) = cx.account(&args)?;
    let account_id = acc.id.clone();
    let old = cx.ctx.store.read({
        let a = account_id.clone();
        move |c| crate::store::state(c, &a, MAILBOX)
    });
    let old = old.await.map_err(server)?;
    check_state(&args, &old)?;
    let obj = |k: &str| -> Result<Map<String, Value>, MethodError> {
        match args.get(k) {
            None | Some(Value::Null) => Ok(Map::new()),
            Some(Value::Object(m)) => Ok(m.clone()),
            _ => Err(MethodError::invalid(t!("{k} : objet attendu", "{k}: object expected"))),
        }
    };
    let (create, update) = (obj("create")?, obj("update")?);
    let destroy: Vec<String> = match args.get("destroy") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => return Err(MethodError::invalid(t!("destroy : tableau attendu", "destroy: array expected"))),
    };
    if create.len() + update.len() + destroy.len() > super::MAX_OBJECTS {
        return Err(MethodError::new("requestTooLarge"));
    }
    let remove_emails = args.get("onDestroyRemoveEmails").and_then(Value::as_bool).unwrap_or(false);
    let manage = access.may_manage_mailboxes();
    let created_before = cx.created.clone();
    let a = account_id.clone();
    let (res, new_ids, new_state) = cx
        .ctx
        .store
        .write(move |tx| {
            let mut res = SetResponse::default();
            let mut created = created_before;
            let mut new_ids = Vec::new();
            // Un parent créé dans le même appel (`parentId: "#p"`) passe avant ses enfants
            let mut pending: Vec<(&String, &Value)> = create.iter().collect();
            let mut ordered: Vec<(&String, &Value)> = Vec::with_capacity(pending.len());
            while !pending.is_empty() {
                let waits = |v: &Value, pending: &[(&String, &Value)]| {
                    v.get("parentId")
                        .and_then(Value::as_str)
                        .and_then(|p| p.strip_prefix('#'))
                        .is_some_and(|r| pending.iter().any(|(c, _)| *c == r))
                };
                let (ready, rest): (Vec<_>, Vec<_>) = pending.iter().partition(|(_, v)| !waits(v, &pending));
                if ready.is_empty() {
                    // Références circulaires : traitées telles quelles (refusées)
                    ordered.extend(rest);
                    break;
                }
                ordered.extend(ready);
                pending = rest;
            }
            for (cid, v) in ordered {
                let Some(o) = v.as_object() else {
                    res.not_created.insert(
                        cid.clone(),
                        SetError::new("invalidProperties", t!("objet attendu", "object expected")).to_json(),
                    );
                    continue;
                };
                match create_one(tx, &a, o, &created)? {
                    Ok(id) => {
                        let sid = ids::mailbox(id);
                        created.insert(cid.clone(), sid.clone());
                        new_ids.push((cid.clone(), sid.clone()));
                        res.created.insert(
                            cid.clone(),
                            json!({ "id": sid, "totalEmails": 0, "unreadEmails": 0, "totalThreads": 0, "unreadThreads": 0,
                                    "myRights": rights(access), "isSubscribed": true }),
                        );
                    }
                    Err(e) => {
                        res.not_created.insert(cid.clone(), e.to_json());
                    }
                }
            }
            for (sid, v) in &update {
                let id = resolve_ref(&created, sid);
                let r = match (ids::dec('m', &id), v.as_object()) {
                    _ if !manage => Err(SetError::new(
                        "forbidden",
                        t!(
                            "Pas le droit de modifier les dossiers de cette boîte",
                            "You cannot change the folders of this mailbox"
                        ),
                    )),
                    (Some(n), Some(p)) => update_one(tx, &a, n, p, &created)?,
                    (None, _) => Err(SetError::new("notFound", t!("Dossier introuvable", "Folder not found"))),
                    (_, None) => Err(SetError::new("invalidPatch", t!("objet attendu", "object expected"))),
                };
                match r {
                    Ok(()) => {
                        res.updated.insert(sid.clone(), Value::Null);
                    }
                    Err(e) => {
                        res.not_updated.insert(sid.clone(), e.to_json());
                    }
                }
            }
            for sid in &destroy {
                let id = resolve_ref(&created, sid);
                let r = match ids::dec('m', &id) {
                    _ if !manage => Err(SetError::new(
                        "forbidden",
                        t!(
                            "Pas le droit de supprimer les dossiers de cette boîte",
                            "You cannot delete the folders of this mailbox"
                        ),
                    )),
                    Some(n) => destroy_one(tx, &a, n, remove_emails)?,
                    None => Err(SetError::new("notFound", t!("Dossier introuvable", "Folder not found"))),
                };
                match r {
                    Ok(()) => res.destroyed.push(sid.clone()),
                    Err(e) => {
                        res.not_destroyed.insert(sid.clone(), e.to_json());
                    }
                }
            }
            let state = match tx
                .query_row("SELECT modseq FROM states WHERE account_id = ?1 AND type = ?2", params![a, MAILBOX], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()?
            {
                Some(m) => m.to_string(),
                None => "0".into(),
            };
            Ok((res, new_ids, state))
        })
        .await
        .map_err(server)?;
    for (cid, sid) in new_ids {
        cx.created.insert(cid, sid);
    }
    Ok(vec![("Mailbox/set", res.into_json(&account_id, &old, &new_state))])
}
