//! Messages : ajout (réception, brouillon, migration), fils, mots-clés, dossiers, suppression.
//!
//! Fils : un message rejoint le fil d'un message du même compte qu'il cite (Message-ID, In-Reply-To,
//! References) et dont le sujet de base (sans « Re: ») est le même ; s'il en relie plusieurs, ils fusionnent.

use super::{EMAIL, EMAIL_DELIVERY, MAILBOX, QUOTA, Store, THREAD, Tx, now};
use crate::i18n::refuse;
use crate::message::{Meta, norm_msgid};
use anyhow::Result;
use rusqlite::{OptionalExtension, params};
use std::collections::BTreeSet;

/// Message à ajouter à un compte ; le brut est déjà dans les blobs (`hash`)
pub struct NewEmail<'a> {
    pub account_id: &'a str,
    pub hash: &'a str,
    pub size: i64,
    pub meta: &'a Meta,
    pub mailbox_ids: &'a [i64],
    pub keywords: &'a [String],
    pub received_at: i64,
    /// Fil imposé (migration : regroupement de Stalwart) ; sinon calculé
    pub thread_id: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Added {
    pub id: i64,
    pub thread_id: i64,
}

/// Mot-clé JMAP valide (RFC 8621 §4.1.1), en minuscules
pub fn norm_keyword(k: &str) -> Option<String> {
    let k = k.trim();
    (!k.is_empty() && k.len() <= 255 && k.bytes().all(|b| (0x21..0x7f).contains(&b) && !b"()]{%*\"\\".contains(&b)))
        .then(|| k.to_ascii_lowercase())
}

fn json<T: serde::Serialize>(v: &[T]) -> Option<String> {
    (!v.is_empty()).then(|| serde_json::to_string(v).expect("json"))
}

fn ensure_mailboxes(tx: &Tx, account_id: &str, ids: &[i64]) -> Result<()> {
    for id in ids {
        let ok: Option<i64> = tx
            .query_row("SELECT 1 FROM mailboxes WHERE id = ?1 AND account_id = ?2", params![id, account_id], |r| r.get(0))
            .optional()?;
        if ok.is_none() {
            refuse!(unknown_folder, "dossier {} introuvable", "folder {} not found", crate::ids::mailbox(*id));
        }
    }
    Ok(())
}

/// Fil d'un nouveau message (crée, rejoint ou fusionne)
fn thread_for(tx: &mut Tx, account_id: &str, meta: &Meta) -> Result<i64> {
    let keys: BTreeSet<String> = meta
        .message_id
        .iter()
        .chain(&meta.in_reply_to)
        .chain(&meta.references)
        .map(|s| norm_msgid(s))
        .filter(|s| !s.is_empty())
        .collect();
    let mut found: BTreeSet<i64> = BTreeSet::new();
    for k in &keys {
        if let Some(t) = tx
            .prepare_cached("SELECT thread_id FROM thread_refs WHERE account_id = ?1 AND msgid = ?2")?
            .query_row(params![account_id, k], |r| r.get::<_, i64>(0))
            .optional()?
        {
            found.insert(t);
        }
    }
    // Même sujet de base que l'un des messages du fil (sinon, réponse hors sujet : nouveau fil)
    let mut same: Vec<i64> = Vec::new();
    for t in found {
        let ok: i64 = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM emails WHERE thread_id = ?1 AND (base_subject = ?2 OR ?2 = '' OR base_subject = ''))",
            params![t, meta.base_subject],
            |r| r.get(0),
        )?;
        let empty: i64 = tx.query_row("SELECT NOT EXISTS (SELECT 1 FROM emails WHERE thread_id = ?1)", [t], |r| r.get(0))?;
        if ok != 0 || empty != 0 {
            same.push(t);
        }
    }
    let thread = match same.as_slice() {
        [] => {
            tx.execute("INSERT INTO threads (account_id) VALUES (?1)", [account_id])?;
            tx.last_insert_rowid()
        }
        [t] => *t,
        [keep, rest @ ..] => {
            for t in rest {
                tx.execute("UPDATE emails SET thread_id = ?1 WHERE thread_id = ?2", params![keep, t])?;
                tx.execute("UPDATE thread_refs SET thread_id = ?1 WHERE thread_id = ?2", params![keep, t])?;
                tx.execute("DELETE FROM threads WHERE id = ?1", [t])?;
            }
            *keep
        }
    };
    let mut ins =
        tx.prepare_cached("INSERT INTO thread_refs (account_id, msgid, thread_id) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING")?;
    for k in &keys {
        ins.execute(params![account_id, k, thread])?;
    }
    Ok(thread)
}

/// Nouveau fil vide (migration : un fil de Stalwart → un fil ici)
pub fn new_thread(tx: &mut Tx, account_id: &str) -> Result<i64> {
    tx.execute("INSERT INTO threads (account_id) VALUES (?1)", [account_id])?;
    Ok(tx.last_insert_rowid())
}

/// Ajoute un message à un compte (dans la transaction)
pub fn add(tx: &mut Tx, e: &NewEmail) -> Result<Added> {
    if e.mailbox_ids.is_empty() {
        refuse!(no_folder, "un message doit être dans au moins un dossier", "a message must be in at least one folder");
    }
    ensure_mailboxes(tx, e.account_id, e.mailbox_ids)?;
    let m = e.meta;
    let thread_id = match e.thread_id {
        Some(t) => {
            let ok: Option<i64> = tx
                .query_row("SELECT 1 FROM threads WHERE id = ?1 AND account_id = ?2", params![t, e.account_id], |r| r.get(0))
                .optional()?;
            if ok.is_none() {
                refuse!(unknown_thread, "fil introuvable", "thread not found");
            }
            for k in m.message_id.iter().chain(&m.in_reply_to).chain(&m.references) {
                tx.execute(
                    "INSERT INTO thread_refs (account_id, msgid, thread_id) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
                    params![e.account_id, norm_msgid(k), t],
                )?;
            }
            t
        }
        None => thread_for(tx, e.account_id, m)?,
    };
    tx.execute(
        "INSERT INTO blobs (hash, size, refs, created) VALUES (?1, ?2, 1, ?3)
         ON CONFLICT (hash) DO UPDATE SET refs = refs + 1",
        params![e.hash, e.size, now()],
    )?;
    tx.execute(
        "INSERT INTO emails (account_id, thread_id, blob, size, received_at, sent_at, message_id, in_reply_to, refs, subject,
                             base_subject, from_, sender, to_, cc, bcc, reply_to, preview, has_attachment)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
        params![
            e.account_id,
            thread_id,
            e.hash,
            e.size,
            e.received_at,
            m.sent_at,
            json(&m.message_id),
            json(&m.in_reply_to),
            json(&m.references),
            m.subject,
            m.base_subject,
            json(&m.from),
            json(&m.sender),
            json(&m.to),
            json(&m.cc),
            json(&m.bcc),
            json(&m.reply_to),
            m.preview,
            m.has_attachment,
        ],
    )?;
    let id = tx.last_insert_rowid();
    for mb in e.mailbox_ids {
        tx.execute("INSERT OR IGNORE INTO email_mailboxes (email_id, mailbox_id) VALUES (?1, ?2)", params![id, mb])?;
    }
    for k in e.keywords {
        if let Some(k) = norm_keyword(k) {
            tx.execute("INSERT OR IGNORE INTO email_keywords (email_id, keyword) VALUES (?1, ?2)", params![id, k])?;
        }
    }
    tx.execute(
        "INSERT INTO email_fts (rowid, subject, addresses, body) VALUES (?1, ?2, ?3, ?4)",
        params![id, m.subject.as_deref().unwrap_or(""), m.index_addresses, m.index_body],
    )?;
    tx.execute("UPDATE accounts SET used = used + ?1 WHERE id = ?2", params![e.size, e.account_id])?;
    tx.touch(e.account_id, &[EMAIL, THREAD, MAILBOX, QUOTA])?;
    Ok(Added { id, thread_id })
}

/// Supprime des messages d'un compte ; renvoie ceux qui existaient
pub fn destroy(tx: &mut Tx, account_id: &str, ids: &[i64]) -> Result<Vec<i64>> {
    let mut done = Vec::new();
    for id in ids {
        let row: Option<(String, i64, i64)> = tx
            .query_row(
                "SELECT blob, size, thread_id FROM emails WHERE id = ?1 AND account_id = ?2",
                params![id, account_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((blob, size, thread)) = row else { continue };
        tx.execute("DELETE FROM email_fts WHERE rowid = ?1", [id])?;
        tx.execute("DELETE FROM emails WHERE id = ?1", [id])?;
        tx.execute("UPDATE blobs SET refs = refs - 1 WHERE hash = ?1", [&blob])?;
        tx.execute("UPDATE accounts SET used = max(0, used - ?1) WHERE id = ?2", params![size, account_id])?;
        let left: i64 = tx.query_row("SELECT count(*) FROM emails WHERE thread_id = ?1", [thread], |r| r.get(0))?;
        if left == 0 {
            tx.execute("DELETE FROM threads WHERE id = ?1", [thread])?;
        }
        done.push(*id);
    }
    if !done.is_empty() {
        tx.touch(account_id, &[EMAIL, THREAD, MAILBOX, QUOTA])?;
    }
    Ok(done)
}

pub fn keywords(c: &rusqlite::Connection, email_id: i64) -> Result<BTreeSet<String>> {
    let mut st = c.prepare_cached("SELECT keyword FROM email_keywords WHERE email_id = ?1")?;
    Ok(st.query_map([email_id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
}

pub fn mailboxes(c: &rusqlite::Connection, email_id: i64) -> Result<BTreeSet<i64>> {
    let mut st = c.prepare_cached("SELECT mailbox_id FROM email_mailboxes WHERE email_id = ?1")?;
    Ok(st.query_map([email_id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
}

/// Remplace les mots-clés d'un message
pub fn set_keywords(tx: &mut Tx, account_id: &str, email_id: i64, kw: &BTreeSet<String>) -> Result<()> {
    let old = keywords(tx, email_id)?;
    let new: BTreeSet<String> = kw.iter().filter_map(|k| norm_keyword(k)).collect();
    if old == new {
        return Ok(());
    }
    tx.execute("DELETE FROM email_keywords WHERE email_id = ?1", [email_id])?;
    for k in &new {
        tx.execute("INSERT INTO email_keywords (email_id, keyword) VALUES (?1, ?2)", params![email_id, k])?;
    }
    // Compteurs de non-lus des dossiers et des fils
    tx.touch(account_id, &[EMAIL, MAILBOX, THREAD])?;
    Ok(())
}

/// Remplace les dossiers d'un message (au moins un)
pub fn set_mailboxes(tx: &mut Tx, account_id: &str, email_id: i64, ids: &BTreeSet<i64>) -> Result<()> {
    if ids.is_empty() {
        refuse!(no_folder, "un message doit être dans au moins un dossier", "a message must be in at least one folder");
    }
    let v: Vec<i64> = ids.iter().copied().collect();
    ensure_mailboxes(tx, account_id, &v)?;
    if mailboxes(tx, email_id)? == *ids {
        return Ok(());
    }
    tx.execute("DELETE FROM email_mailboxes WHERE email_id = ?1", [email_id])?;
    for m in ids {
        tx.execute("INSERT INTO email_mailboxes (email_id, mailbox_id) VALUES (?1, ?2)", params![email_id, m])?;
    }
    tx.touch(account_id, &[EMAIL, MAILBOX])?;
    Ok(())
}

impl Store {
    /// Enregistre un message brut dans des dossiers d'un compte : blob, analyse, insertion. Pour la réception,
    /// ajoute la notification `EmailDelivery`.
    pub fn append_sync(
        &self,
        account_id: &str,
        raw: &[u8],
        mailbox_ids: &[i64],
        keywords: &[String],
        received_at: Option<i64>,
        delivery: bool,
    ) -> Result<Added> {
        let hash = self.blobs().put(raw)?;
        self.append_kept(account_id, &hash, raw, mailbox_ids, keywords, received_at, delivery)
    }

    /// `append_sync` d'un message dont le contenu `raw` est déjà gardé sous `hash`
    #[allow(clippy::too_many_arguments)]
    pub fn append_kept(
        &self,
        account_id: &str,
        hash: &str,
        raw: &[u8],
        mailbox_ids: &[i64],
        keywords: &[String],
        received_at: Option<i64>,
        delivery: bool,
    ) -> Result<Added> {
        let meta = crate::message::parse(raw);
        let size = raw.len() as i64;
        self.write_sync(|tx| {
            let added = add(
                tx,
                &NewEmail {
                    account_id,
                    hash,
                    size,
                    meta: &meta,
                    mailbox_ids,
                    keywords,
                    received_at: received_at.unwrap_or_else(now),
                    thread_id: None,
                },
            )?;
            if delivery {
                tx.touch(account_id, &[EMAIL_DELIVERY])?;
            }
            Ok(added)
        })
    }

    pub async fn append(
        &self,
        account_id: String,
        raw: Vec<u8>,
        mailbox_ids: Vec<i64>,
        keywords: Vec<String>,
        received_at: Option<i64>,
        delivery: bool,
    ) -> Result<Added> {
        let s = self.clone();
        crate::i18n::blocking(move || s.append_sync(&account_id, &raw, &mailbox_ids, &keywords, received_at, delivery)).await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::account;
    use crate::store::testing::TempDir;

    fn msg(id: &str, subject: &str, refs: &str) -> Vec<u8> {
        format!(
            "From: a@x.fr\r\nTo: alice@test.local\r\nSubject: {subject}\r\nMessage-ID: <{id}>\r\n{refs}Date: Tue, 27 Oct 2026 10:00:00 +0000\r\n\r\nCorps {id}\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn fils_motscles_suppression() {
        let d = TempDir::new("email");
        let s = account::tests_support::sample(&d.0);
        let inbox = s.read_sync(|c| Ok(account::mailbox_by_role(c, "a", "inbox")?.unwrap())).unwrap();
        let a = s.append_sync("a", &msg("1@x", "Projet", ""), &[inbox], &[], None, true).unwrap();
        // Réponse arrivée : même fil ; sujet différent malgré la référence : autre fil
        let b = s
            .append_sync("a", &msg("2@x", "Re: Projet", "In-Reply-To: <1@x>\r\n"), &[inbox], &["$seen".into()], None, true)
            .unwrap();
        let c = s.append_sync("a", &msg("3@x", "Autre chose", "References: <1@x>\r\n"), &[inbox], &[], None, true).unwrap();
        assert_eq!(a.thread_id, b.thread_id);
        assert_ne!(a.thread_id, c.thread_id);
        // Réponse reçue avant l'original : l'original rejoint ; deux fils reliés par un message fusionnent
        let x = s.append_sync("a", &msg("5@x", "Re: Plan", "In-Reply-To: <4@x>\r\n"), &[inbox], &[], None, true).unwrap();
        let y = s.append_sync("a", &msg("4@x", "Plan", ""), &[inbox], &[], None, true).unwrap();
        assert_eq!(x.thread_id, y.thread_id);
        // Le même message dans deux comptes : blob partagé, compté deux fois
        let raw = msg("9@x", "Partagé", "");
        let binbox = s.read_sync(|c| Ok(account::mailbox_by_role(c, "b", "inbox")?.unwrap())).unwrap();
        s.append_sync("a", &raw, &[inbox], &[], None, true).unwrap();
        s.append_sync("b", &raw, &[binbox], &[], None, true).unwrap();
        let hash = crate::store::blob::sha256_hex(&raw);
        assert_eq!(
            s.read_sync(|c| Ok(c.query_row("SELECT refs FROM blobs WHERE hash = ?1", [&hash], |r| r.get::<_, i64>(0))?)).unwrap(),
            2
        );
        s.write_sync(|tx| {
            set_keywords(tx, "a", a.id, &["$Seen".to_string(), "$flagged".to_string()].into())?;
            assert!(set_mailboxes(tx, "a", a.id, &BTreeSet::new()).is_err());
            assert!(set_mailboxes(tx, "a", a.id, &[binbox].into()).is_err(), "dossier d'un autre compte");
            Ok(())
        })
        .unwrap();
        assert_eq!(s.read_sync(|c| keywords(c, a.id)).unwrap(), ["$flagged".to_string(), "$seen".to_string()].into());
        let used =
            || s.read_sync(|c| Ok(c.query_row("SELECT used FROM accounts WHERE id = 'a'", [], |r| r.get::<_, i64>(0))?)).unwrap();
        let before = used();
        assert_eq!(s.write_sync(|tx| destroy(tx, "a", &[a.id, b.id, 999])).unwrap(), vec![a.id, b.id]);
        assert!(used() < before);
        assert_eq!(
            s.read_sync(
                |c| Ok(c.query_row("SELECT count(*) FROM threads WHERE id = ?1", [a.thread_id], |r| r.get::<_, i64>(0))?)
            )
            .unwrap(),
            0,
            "fil vide supprimé"
        );
        // Recherche plein texte (accents ignorés)
        let n: i64 = s
            .read_sync(|c| Ok(c.query_row("SELECT count(*) FROM email_fts WHERE email_fts MATCH 'partage'", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(norm_keyword("$Junk").as_deref(), Some("$junk"));
        assert_eq!(norm_keyword("a b"), None);
    }
}
