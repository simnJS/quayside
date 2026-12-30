//! Domaines, boîtes, alias, boîtes d'équipe (membres) et partages ; droits d'un utilisateur du webmail.
//!
//! Modèle repris de Stalwart pour que la logique du hub (`give_access`) reste la même :
//! - une personne se connecte dans UNE boîte `user` (attribut `mailbox` de son compte Discord) ;
//! - boîte d'équipe (`group`) : ses membres la voient et envoient depuis son adresse ;
//! - boîte `user` partagée : la personne invitée voit et gère, mais n'envoie pas depuis l'adresse.

use super::{IDENTITY, MAILBOX, Tx, now};
use crate::i18n::{Lang, default_lang, refusal, refuse};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    User,
    Group,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::User => "user",
            Kind::Group => "group",
        }
    }

    fn parse(s: &str) -> Kind {
        if s == "group" { Kind::Group } else { Kind::User }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Account {
    pub id: String,
    pub address: String,
    pub kind: Kind,
    pub name: String,
    pub quota: i64,
    pub used: i64,
}

/// Accès d'un utilisateur du webmail à un compte
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Sa propre boîte
    Owner,
    /// Membre d'une boîte d'équipe
    Member,
    /// Boîte d'une autre personne partagée avec lui
    Shared,
}

impl Access {
    /// Envoyer depuis l'adresse du compte (EmailSubmission, Identity)
    pub fn may_submit(self) -> bool {
        !matches!(self, Access::Shared)
    }

    /// Renommer ou supprimer des dossiers existants
    pub fn may_manage_mailboxes(self) -> bool {
        !matches!(self, Access::Shared)
    }
}

/// Utilisateur du webmail : sa boîte et tous les comptes qu'il voit (le sien en premier)
#[derive(Clone, Debug)]
pub struct Login {
    pub account: Account,
    pub accounts: Vec<(Account, Access)>,
}

impl Login {
    pub fn access(&self, account_id: &str) -> Option<(&Account, Access)> {
        self.accounts.iter().find(|(a, _)| a.id == account_id).map(|(a, x)| (a, *x))
    }
}

/// Dossiers créés avec chaque boîte : rôle, nom en français, nom en anglais (le webmail affiche son propre libellé par
/// rôle). La langue est `HUB_DEFAULT_LANG`, pas celle de la requête ; un dossier existant garde son nom.
pub const DEFAULT_MAILBOXES: [(&str, &str, &str); 6] = [
    ("inbox", "Boîte de réception", "Inbox"),
    ("drafts", "Brouillons", "Drafts"),
    ("sent", "Envoyés", "Sent"),
    ("archive", "Archives", "Archive"),
    ("junk", "Indésirables", "Junk"),
    ("trash", "Corbeille", "Trash"),
];

fn row(r: &rusqlite::Row) -> rusqlite::Result<Account> {
    Ok(Account {
        id: r.get(0)?,
        address: r.get(1)?,
        kind: Kind::parse(&r.get::<_, String>(2)?),
        name: r.get(3)?,
        quota: r.get(4)?,
        used: r.get(5)?,
    })
}

const COLS: &str = "id, address, kind, name, quota, used";

/// Adresse e-mail plausible, en minuscules (partie locale `[a-z0-9._+-]` sans point au bord ni deux à la suite, domaine à
/// au moins un point)
pub fn valid_address(a: &str) -> bool {
    let Some((local, domain)) = a.split_once('@') else { return false };
    !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._+-".contains(&b))
        && valid_domain(domain)
}

pub fn valid_domain(d: &str) -> bool {
    d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub fn domain_of(address: &str) -> &str {
    address.rsplit_once('@').map(|(_, d)| d).unwrap_or("")
}

// --- Lecture ---------------------------------------------------------------------------------------------------

pub fn domains(c: &Connection) -> Result<Vec<String>> {
    let mut st = c.prepare("SELECT name FROM domains ORDER BY name")?;
    Ok(st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
}

pub fn is_local_domain(c: &Connection, domain: &str) -> Result<bool> {
    Ok(c.query_row("SELECT EXISTS (SELECT 1 FROM domains WHERE name = ?1)", [domain.to_ascii_lowercase()], |r| {
        r.get::<_, i64>(0)
    })? != 0)
}

pub fn by_id(c: &Connection, id: &str) -> Result<Option<Account>> {
    Ok(c.query_row(&format!("SELECT {COLS} FROM accounts WHERE id = ?1"), [id], row).optional()?)
}

pub fn by_address(c: &Connection, address: &str) -> Result<Option<Account>> {
    Ok(c.query_row(&format!("SELECT {COLS} FROM accounts WHERE address = ?1"), [address.to_ascii_lowercase()], row).optional()?)
}

pub fn all(c: &Connection) -> Result<Vec<Account>> {
    let mut st = c.prepare(&format!("SELECT {COLS} FROM accounts ORDER BY address"))?;
    Ok(st.query_map([], row)?.collect::<rusqlite::Result<_>>()?)
}

pub fn aliases_of(c: &Connection, account_id: &str) -> Result<Vec<String>> {
    let mut st = c.prepare("SELECT address FROM aliases WHERE account_id = ?1 ORDER BY address")?;
    Ok(st.query_map([account_id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
}

/// Comptes membres d'une boîte d'équipe
pub fn members_of(c: &Connection, group_id: &str) -> Result<Vec<Account>> {
    let mut st = c.prepare(&format!(
        "SELECT {} FROM accounts a JOIN members m ON m.member_id = a.id WHERE m.group_id = ?1 ORDER BY a.address",
        COLS.split(", ").map(|c| format!("a.{c}")).collect::<Vec<_>>().join(", ")
    ))?;
    Ok(st.query_map([group_id], row)?.collect::<rusqlite::Result<_>>()?)
}

/// Comptes avec qui une boîte `user` est partagée
pub fn grantees_of(c: &Connection, account_id: &str) -> Result<Vec<Account>> {
    let mut st = c.prepare(&format!(
        "SELECT {} FROM accounts a JOIN shares s ON s.grantee_id = a.id WHERE s.account_id = ?1 ORDER BY a.address",
        COLS.split(", ").map(|c| format!("a.{c}")).collect::<Vec<_>>().join(", ")
    ))?;
    Ok(st.query_map([account_id], row)?.collect::<rusqlite::Result<_>>()?)
}

/// Compte qui reçoit pour une adresse : adresse principale, alias, puis sans le détail `+…` de la partie locale
pub fn resolve(c: &Connection, address: &str) -> Result<Option<String>> {
    let a = address.trim().to_ascii_lowercase();
    let find = |a: &str| -> Result<Option<String>> {
        let id: Option<String> = c.query_row("SELECT id FROM accounts WHERE address = ?1", [a], |r| r.get(0)).optional()?;
        if id.is_some() {
            return Ok(id);
        }
        Ok(c.query_row("SELECT account_id FROM aliases WHERE address = ?1", [a], |r| r.get(0)).optional()?)
    };
    if let Some(id) = find(&a)? {
        return Ok(Some(id));
    }
    if let Some((local, domain)) = a.split_once('@')
        && let Some((base, _)) = local.split_once('+')
        && !base.is_empty()
    {
        return find(&format!("{base}@{domain}"));
    }
    Ok(None)
}

/// Utilisateur du webmail d'après l'adresse de sa boîte (attribut `mailbox`) ; seule une boîte `user` ouvre une
/// session, comme avec Stalwart
pub fn login(c: &Connection, address: &str) -> Result<Option<Login>> {
    let Some(account) = by_address(c, address)? else { return Ok(None) };
    if account.kind != Kind::User {
        return Ok(None);
    }
    let mut accounts = vec![(account.clone(), Access::Owner)];
    let q = |sql: &str| -> Result<Vec<Account>> {
        let mut st = c.prepare(sql)?;
        Ok(st.query_map([&account.id], row)?.collect::<rusqlite::Result<_>>()?)
    };
    let cols = COLS.split(", ").map(|c| format!("a.{c}")).collect::<Vec<_>>().join(", ");
    for g in q(&format!(
        "SELECT {cols} FROM accounts a JOIN members m ON m.group_id = a.id WHERE m.member_id = ?1 ORDER BY a.address"
    ))? {
        accounts.push((g, Access::Member));
    }
    for s in q(&format!(
        "SELECT {cols} FROM accounts a JOIN shares s ON s.account_id = a.id WHERE s.grantee_id = ?1 ORDER BY a.address"
    ))? {
        if !accounts.iter().any(|(a, _)| a.id == s.id) {
            accounts.push((s, Access::Shared));
        }
    }
    Ok(Some(Login { account, accounts }))
}

pub fn mailbox_by_role(c: &Connection, account_id: &str, role: &str) -> Result<Option<i64>> {
    Ok(c.query_row("SELECT id FROM mailboxes WHERE account_id = ?1 AND role = ?2", [account_id, role], |r| r.get(0))
        .optional()?)
}

// --- Écriture --------------------------------------------------------------------------------------------------

pub fn add_domain(tx: &mut Tx, name: &str) -> Result<()> {
    let name = name.trim().to_ascii_lowercase();
    if !valid_domain(&name) {
        refuse!(invalid_domain, "domaine invalide : {name}", "invalid domain: {name}");
    }
    tx.execute("INSERT INTO domains (name, created) VALUES (?1, ?2) ON CONFLICT (name) DO NOTHING", params![name, now()])?;
    Ok(())
}

pub struct NewAccount<'a> {
    /// Identifiant imposé (migration : celui de Stalwart) ; sinon généré
    pub id: Option<&'a str>,
    pub address: &'a str,
    pub kind: Kind,
    pub name: &'a str,
    pub quota: i64,
}

fn new_id(tx: &Tx) -> Result<String> {
    // Comme Stalwart : lettres minuscules et chiffres ; préfixe « h » pour ne jamais croiser un identifiant importé
    for _ in 0..16 {
        let mut b = [0u8; 4];
        aws_lc_rs::rand::fill(&mut b).map_err(|_| refusal!(internal, "aléa indisponible", "no random source"))?;
        let id = crate::ids::enc('h', i64::from(u32::from_le_bytes(b)));
        if by_id(tx, &id)?.is_none() {
            return Ok(id);
        }
    }
    refuse!(internal, "identifiant de compte introuvable", "no free account id")
}

/// Crée une boîte avec ses dossiers par défaut et son identité d'envoi
pub fn create(tx: &mut Tx, n: NewAccount) -> Result<Account> {
    let address = n.address.trim().to_ascii_lowercase();
    if !valid_address(&address) {
        refuse!(invalid_address, "adresse invalide : {address}", "invalid address: {address}");
    }
    if !is_local_domain(tx, domain_of(&address))? {
        refuse!(unknown_domain, "domaine inconnu : {}", "unknown domain: {}", domain_of(&address));
    }
    if resolve(tx, &address)?.is_some() {
        refuse!(address_taken, "{address} est déjà utilisée (boîte ou alias)", "{address} is already in use (mailbox or alias)");
    }
    let id = match n.id {
        Some(id) if crate::ids::valid_account(id) => {
            if by_id(tx, id)?.is_some() {
                refuse!(account_id_taken, "identifiant de compte déjà pris : {id}", "account id already taken: {id}");
            }
            id.to_string()
        }
        Some(id) => refuse!(invalid_account_id, "identifiant de compte invalide : {id}", "invalid account id: {id}"),
        None => new_id(tx)?,
    };
    tx.execute(
        "INSERT INTO accounts (id, address, kind, name, quota, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![id, address, n.kind.as_str(), n.name.trim(), n.quota.max(0), now()],
    )?;
    ensure_default_mailboxes(tx, &id)?;
    tx.execute("INSERT INTO identities (account_id, name, email) VALUES (?1, ?2, ?3)", params![id, n.name.trim(), address])?;
    tx.touch(&id, &[MAILBOX, IDENTITY])?;
    by_id(tx, &id)?.ok_or_else(|| refusal!(internal, "compte créé introuvable", "the new account cannot be found").into())
}

/// Dossier créé ici sous son nom anglais, d'après son nom français (import d'une boîte française sur un serveur réglé
/// en anglais : « Archives » est le même dossier que « Archive »)
pub fn default_mailbox_by_french_name(c: &Connection, account_id: &str, name: &str) -> Result<Option<i64>> {
    let Some((role, _, en)) = DEFAULT_MAILBOXES.iter().find(|(_, fr, _)| *fr == name) else { return Ok(None) };
    Ok(c.query_row(
        "SELECT id FROM mailboxes WHERE account_id = ?1 AND parent_id IS NULL AND role = ?2 AND name = ?3",
        params![account_id, role, en],
        |r| r.get(0),
    )
    .optional()?)
}

/// Crée les dossiers à rôle qui manquent (`DEFAULT_MAILBOXES`)
pub fn ensure_default_mailboxes(tx: &mut Tx, account_id: &str) -> Result<()> {
    default_mailboxes_in(tx, account_id, default_lang())
}

fn default_mailboxes_in(tx: &mut Tx, account_id: &str, lang: Lang) -> Result<()> {
    for (i, (role, fr, en)) in DEFAULT_MAILBOXES.iter().enumerate() {
        let name = if lang == Lang::Fr { fr } else { en };
        if mailbox_by_role(tx, account_id, role)?.is_some() {
            continue;
        }
        // Un dossier du même nom sans rôle (import) : il prend le rôle, même s'il porte encore le nom français
        let same: Option<i64> = tx
            .query_row(
                "SELECT id FROM mailboxes WHERE account_id = ?1 AND parent_id IS NULL AND name IN (?2, ?3) AND role IS NULL
                 ORDER BY name = ?2 DESC LIMIT 1",
                params![account_id, name, fr],
                |r| r.get(0),
            )
            .optional()?;
        match same {
            Some(id) => tx.execute("UPDATE mailboxes SET role = ?1 WHERE id = ?2", params![role, id])?,
            None => tx.execute(
                "INSERT INTO mailboxes (account_id, name, role, sort_order) VALUES (?1, ?2, ?3, ?4)",
                params![account_id, name, role, i as i64],
            )?,
        };
        tx.touch(account_id, &[MAILBOX])?;
    }
    Ok(())
}

pub fn set_kind(tx: &mut Tx, account_id: &str, kind: Kind) -> Result<()> {
    let n = tx.execute("UPDATE accounts SET kind = ?1 WHERE id = ?2", params![kind.as_str(), account_id])?;
    if n == 0 {
        refuse!(unknown_mailbox, "boîte introuvable", "mailbox not found");
    }
    if kind == Kind::User {
        // Une boîte de personne n'a pas de membres : ils deviennent des invités (voient, n'envoient pas)
        tx.execute(
            "INSERT OR IGNORE INTO shares (account_id, grantee_id) SELECT group_id, member_id FROM members WHERE group_id = ?1",
            [account_id],
        )?;
        tx.execute("DELETE FROM members WHERE group_id = ?1", [account_id])?;
    } else {
        tx.execute(
            "INSERT OR IGNORE INTO members (group_id, member_id) SELECT account_id, grantee_id FROM shares WHERE account_id = ?1",
            [account_id],
        )?;
        tx.execute("DELETE FROM shares WHERE account_id = ?1", [account_id])?;
    }
    tx.touch(account_id, &[MAILBOX])?;
    Ok(())
}

pub fn set_name(tx: &mut Tx, account_id: &str, name: &str) -> Result<()> {
    tx.execute("UPDATE accounts SET name = ?1 WHERE id = ?2", params![name.trim(), account_id])?;
    Ok(())
}

pub fn add_alias(tx: &mut Tx, account_id: &str, alias: &str) -> Result<()> {
    let alias = alias.trim().to_ascii_lowercase();
    if !valid_address(&alias) || !is_local_domain(tx, domain_of(&alias))? {
        refuse!(invalid_alias, "alias invalide (domaine inconnu ?) : {alias}", "invalid alias (unknown domain?): {alias}");
    }
    match resolve(tx, &alias)? {
        Some(owner) if owner == account_id => return Ok(()),
        Some(_) => {
            refuse!(address_taken, "{alias} est déjà utilisée (boîte ou alias)", "{alias} is already in use (mailbox or alias)")
        }
        None => {}
    }
    if by_id(tx, account_id)?.is_none() {
        refuse!(unknown_mailbox, "boîte introuvable", "mailbox not found");
    }
    tx.execute("INSERT INTO aliases (address, account_id) VALUES (?1, ?2)", params![alias, account_id])?;
    Ok(())
}

pub fn remove_alias(tx: &mut Tx, account_id: &str, alias: &str) -> Result<()> {
    tx.execute(
        "DELETE FROM aliases WHERE address = ?1 AND account_id = ?2",
        params![alias.trim().to_ascii_lowercase(), account_id],
    )?;
    Ok(())
}

/// Membre d'une boîte d'équipe (la boîte du membre doit être une boîte `user`)
pub fn set_member(tx: &mut Tx, group_id: &str, member_id: &str, on: bool) -> Result<()> {
    let (Some(g), Some(m)) = (by_id(tx, group_id)?, by_id(tx, member_id)?) else {
        refuse!(unknown_mailbox, "boîte introuvable", "mailbox not found")
    };
    if g.kind != Kind::Group {
        refuse!(not_a_team_mailbox, "{} n'est pas une boîte d'équipe", "{} is not a team mailbox", g.address);
    }
    if m.kind != Kind::User {
        refuse!(not_a_personal_mailbox, "{} n'est pas la boîte d'une personne", "{} is not a personal mailbox", m.address);
    }
    if on {
        tx.execute("INSERT OR IGNORE INTO members (group_id, member_id) VALUES (?1, ?2)", params![group_id, member_id])?;
    } else {
        tx.execute("DELETE FROM members WHERE group_id = ?1 AND member_id = ?2", params![group_id, member_id])?;
    }
    tx.touch(member_id, &[MAILBOX])?;
    Ok(())
}

/// Partage de la boîte d'une personne avec une autre
pub fn set_share(tx: &mut Tx, account_id: &str, grantee_id: &str, on: bool) -> Result<()> {
    let (Some(a), Some(g)) = (by_id(tx, account_id)?, by_id(tx, grantee_id)?) else {
        refuse!(unknown_mailbox, "boîte introuvable", "mailbox not found")
    };
    if a.kind != Kind::User || g.kind != Kind::User || a.id == g.id {
        refuse!(invalid_share, "partage impossible entre {} et {}", "{} cannot be shared with {}", a.address, g.address);
    }
    if on {
        tx.execute("INSERT OR IGNORE INTO shares (account_id, grantee_id) VALUES (?1, ?2)", params![account_id, grantee_id])?;
    } else {
        tx.execute("DELETE FROM shares WHERE account_id = ?1 AND grantee_id = ?2", params![account_id, grantee_id])?;
    }
    tx.touch(grantee_id, &[MAILBOX])?;
    Ok(())
}

/// Supprime une boîte et tout son contenu (les fichiers des messages partent au prochain ramassage)
pub fn delete(tx: &mut Tx, account_id: &str) -> Result<()> {
    tx.execute(
        "UPDATE blobs SET refs = refs - (SELECT count(*) FROM emails e WHERE e.account_id = ?1 AND e.blob = blobs.hash)
         WHERE hash IN (SELECT blob FROM emails WHERE account_id = ?1)",
        [account_id],
    )?;
    tx.execute("DELETE FROM email_fts WHERE rowid IN (SELECT id FROM emails WHERE account_id = ?1)", [account_id])?;
    tx.execute("DELETE FROM emails WHERE account_id = ?1", [account_id])?;
    let n = tx.execute("DELETE FROM accounts WHERE id = ?1", [account_id])?;
    if n == 0 {
        refuse!(unknown_mailbox, "boîte introuvable", "mailbox not found");
    }
    Ok(())
}

/// Jeu d'essai des tests : domaine `test.local`, boîtes alice (a) et bob (b), boîte d'équipe equipe (g)
#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;
    use crate::store::Store;

    pub fn sample(dir: &std::path::Path) -> Store {
        let s = Store::open(dir).unwrap();
        s.write_sync(|tx| {
            add_domain(tx, "test.local")?;
            create(tx, NewAccount { id: Some("a"), address: "alice@test.local", kind: Kind::User, name: "Alice", quota: 0 })?;
            create(tx, NewAccount { id: Some("b"), address: "bob@test.local", kind: Kind::User, name: "Bob", quota: 0 })?;
            create(tx, NewAccount { id: Some("g"), address: "equipe@test.local", kind: Kind::Group, name: "Équipe", quota: 0 })?;
            Ok(())
        })
        .unwrap();
        s
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::sample;
    use super::*;
    use crate::store::testing::TempDir;

    #[test]
    fn comptes_alias_acces() {
        let d = TempDir::new("comptes");
        let s = sample(&d.0);
        s.write_sync(|tx| {
            add_alias(tx, "a", "postmaster@test.local")?;
            assert!(add_alias(tx, "b", "postmaster@test.local").is_err(), "alias déjà pris");
            assert!(add_alias(tx, "b", "x@ailleurs.fr").is_err(), "domaine inconnu");
            assert!(
                create(tx, NewAccount { id: None, address: "postmaster@test.local", kind: Kind::User, name: "", quota: 0 })
                    .is_err()
            );
            set_member(tx, "g", "b", true)?;
            set_share(tx, "a", "b", true)?;
            assert!(set_member(tx, "a", "b", true).is_err(), "une boîte user n'a pas de membres");
            Ok(())
        })
        .unwrap();
        s.read_sync(|c| {
            assert_eq!(resolve(c, "Alice@Test.Local")?.as_deref(), Some("a"));
            assert_eq!(resolve(c, "postmaster@test.local")?.as_deref(), Some("a"));
            assert_eq!(resolve(c, "alice+news@test.local")?.as_deref(), Some("a"));
            assert_eq!(resolve(c, "inconnu@test.local")?, None);
            let l = login(c, "bob@test.local")?.unwrap();
            let ids: Vec<_> = l.accounts.iter().map(|(a, x)| (a.id.as_str(), *x)).collect();
            assert_eq!(ids, vec![("b", Access::Owner), ("g", Access::Member), ("a", Access::Shared)]);
            assert!(login(c, "equipe@test.local")?.is_none(), "on ne se connecte pas dans une boîte d'équipe");
            assert!(mailbox_by_role(c, "g", "inbox")?.is_some());
            assert_eq!(super::super::state(c, "a", MAILBOX)?, "1");
            Ok(())
        })
        .unwrap();
        // Boîte d'équipe → boîte d'une personne : les membres deviennent des invités
        s.write_sync(|tx| set_kind(tx, "g", Kind::User)).unwrap();
        s.read_sync(|c| {
            assert_eq!(grantees_of(c, "g")?.len(), 1);
            assert!(members_of(c, "g")?.is_empty());
            Ok(())
        })
        .unwrap();
        s.write_sync(|tx| delete(tx, "g")).unwrap();
        assert!(s.read_sync(|c| by_id(c, "g")).unwrap().is_none());
    }

    #[test]
    fn dossiers_par_defaut_selon_la_langue() {
        let d = TempDir::new("dossiers");
        let s = sample(&d.0);
        let names = |id: &'static str| {
            s.read_sync(|c| {
                let mut st = c.prepare("SELECT name FROM mailboxes WHERE account_id = ?1 ORDER BY sort_order")?;
                Ok(st.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?)
            })
            .unwrap()
        };
        let english = ["Inbox", "Drafts", "Sent", "Archive", "Junk", "Trash"];
        let french = ["Boîte de réception", "Brouillons", "Envoyés", "Archives", "Indésirables", "Corbeille"];
        assert_eq!(names("a"), english, "réglage absent : anglais");
        // La langue de la requête n'y change rien
        crate::i18n::with_lang(Lang::Fr, || {
            s.write_sync(|tx| {
                set_kind(tx, "b", Kind::User).and_then(|()| {
                    tx.execute("DELETE FROM mailboxes WHERE account_id = 'b'", [])?;
                    ensure_default_mailboxes(tx, "b")
                })
            })
        })
        .unwrap();
        assert_eq!(names("b"), english);
        // Réglage français
        s.write_sync(|tx| {
            tx.execute("DELETE FROM mailboxes WHERE account_id = 'b'", [])?;
            default_mailboxes_in(tx, "b", Lang::Fr)
        })
        .unwrap();
        assert_eq!(names("b"), french);
        // Boîte existante : rien n'est renommé, un dossier français sans rôle reprend le sien
        s.write_sync(|tx| {
            tx.execute("UPDATE mailboxes SET role = NULL WHERE account_id = 'b' AND role = 'trash'", [])?;
            default_mailboxes_in(tx, "b", Lang::En)
        })
        .unwrap();
        assert_eq!(names("b"), french);
        assert!(s.read_sync(|c| mailbox_by_role(c, "b", "trash")).unwrap().is_some());
    }
}
