//! Livraison locale d'un message brut dans un compte (réception SMTP, envoi entre boîtes du serveur, DSN).

use crate::i18n::{refusal, t};
use crate::store::{Store, account};
use anyhow::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Folder {
    Inbox,
    Junk,
}

#[derive(Debug)]
pub enum DeliverError {
    /// Adresse sans boîte (ni alias)
    NoSuchUser,
    /// Quota dépassé (SMTP 552 5.2.2)
    OverQuota,
    /// Panne locale (SMTP 451 4.3.0 : l'expéditeur réessaiera)
    Internal(anyhow::Error),
}

impl std::error::Error for DeliverError {}

impl std::fmt::Display for DeliverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeliverError::NoSuchUser => f.write_str(&t!("boîte inconnue", "unknown mailbox")),
            DeliverError::OverQuota => f.write_str(&t!("boîte pleine", "mailbox full")),
            DeliverError::Internal(e) => f.write_str(&t!("erreur interne : {e:#}", "internal error: {e:#}")),
        }
    }
}

impl From<anyhow::Error> for DeliverError {
    fn from(e: anyhow::Error) -> Self {
        DeliverError::Internal(e)
    }
}

/// Livre `raw` au compte `account_id` (dossier de réception ou indésirables, créé s'il manque) ; `keywords` en plus
/// (`$junk` est ajouté pour les indésirables). Renvoie l'id du message.
pub async fn to_account(
    store: &Store,
    account_id: &str,
    raw: impl AsRef<[u8]> + Send + 'static,
    folder: Folder,
    keywords: Vec<String>,
) -> Result<i64, DeliverError> {
    let s = store.clone();
    let account_id = account_id.to_string();
    let r = crate::i18n::blocking(move || -> Result<Result<i64, DeliverError>> {
        let raw = raw.as_ref();
        let Some(acc) = s.read_sync(|c| account::by_id(c, &account_id))? else { return Ok(Err(DeliverError::NoSuchUser)) };
        if acc.quota > 0 && acc.used + raw.len() as i64 > acc.quota {
            return Ok(Err(DeliverError::OverQuota));
        }
        let role = if folder == Folder::Junk { "junk" } else { "inbox" };
        let mut mailbox = s.read_sync(|c| account::mailbox_by_role(c, &account_id, role))?;
        if mailbox.is_none() {
            s.write_sync(|tx| account::ensure_default_mailboxes(tx, &account_id))?;
            mailbox = s.read_sync(|c| account::mailbox_by_role(c, &account_id, role))?;
        }
        let Some(mailbox) = mailbox else {
            let e = refusal!(internal, "dossier {role} absent", "no {role} folder");
            return Ok(Err(DeliverError::Internal(e.into())));
        };
        let mut kw = keywords;
        if folder == Folder::Junk {
            kw.push("$junk".into());
        }
        let added = s.append_sync(&account_id, raw, &[mailbox], &kw, None, true)?;
        Ok(Ok(added.id))
    })
    .await
    .map_err(|e| DeliverError::Internal(e.into()))?;
    r.map_err(DeliverError::Internal)?
}

/// Livre à une adresse (boîte ou alias) ; `NoSuchUser` si personne ne la reçoit
pub async fn to_address(
    store: &Store,
    address: &str,
    raw: impl AsRef<[u8]> + Send + 'static,
    folder: Folder,
    keywords: Vec<String>,
) -> Result<i64, DeliverError> {
    let a = address.to_string();
    let Some(id) = store.read(move |c| account::resolve(c, &a)).await? else { return Err(DeliverError::NoSuchUser) };
    to_account(store, &id, raw, folder, keywords).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testing::TempDir;

    #[tokio::test]
    async fn livraison_quota() {
        let d = TempDir::new("deliver");
        let s = account::tests_support::sample(&d.0);
        let raw = b"From: x@y.fr\r\nSubject: t\r\n\r\nx\r\n".to_vec();
        let id = to_address(&s, "Alice@test.local", raw.clone(), Folder::Junk, vec![]).await.unwrap();
        let kw = s.read_sync(|c| crate::store::email::keywords(c, id)).unwrap();
        assert!(kw.contains("$junk"));
        assert!(matches!(
            to_address(&s, "x@test.local", raw.clone(), Folder::Inbox, vec![]).await,
            Err(DeliverError::NoSuchUser)
        ));
        s.write_sync(|tx| Ok(tx.execute("UPDATE accounts SET quota = 10 WHERE id = 'b'", [])?)).unwrap();
        assert!(matches!(to_account(&s, "b", raw, Folder::Inbox, vec![]).await, Err(DeliverError::OverQuota)));
    }
}
