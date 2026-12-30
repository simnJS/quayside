//! Local accounts, passwords and Discord links (tables outside the sqlx migrations, see `db::EXTRA_SCHEMA`).
//!
//! `users.discord_id` is the stable id of every account: its Discord ID when it was created from Discord (unchanged),
//! `local-<32 hex>` for a local account. It is the OIDC `sub` and never changes, even when Discord is linked: the linked
//! Discord ID lives in `discord_links`.
//!
//! Every write checks and acts in one IMMEDIATE transaction: the command line works on the same file as the server.

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::Value;

use crate::crypto::random_bytes;
use crate::db::{Db, now};
use crate::model::{ADMINS, DiscordProfile, User, apply_discord_profile, user_by_id, valid_discord_id};

pub const LOCAL_PREFIX: &str = "local-";
/// Validity of a temporary password (given by an admin or generated on the command line)
pub const TEMPORARY_TTL: i64 = 7 * 86400;

/// Never digits only: cannot be mistaken for a Discord ID (`valid_discord_id`).
pub fn new_local_id() -> String {
    let hex: String = random_bytes::<16>().iter().map(|b| format!("{b:02x}")).collect();
    format!("{LOCAL_PREFIX}{hex}")
}

pub fn is_local_id(id: &str) -> bool {
    id.starts_with(LOCAL_PREFIX)
}

fn immediate(c: &mut Connection) -> rusqlite::Result<Transaction<'_>> {
    c.transaction_with_behavior(TransactionBehavior::Immediate)
}

// --- Admins ----------------------------------------------------------------------------------

fn active_admin(c: &Connection) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM users u JOIN user_groups ug ON ug.user_id = u.id JOIN groups g ON g.id = ug.group_id
         WHERE g.name = ? AND u.is_active = 1)",
        [ADMINS],
        |r| r.get(0),
    )
}

pub fn has_active_admin(db: &Db) -> Result<bool> {
    Ok(active_admin(&db.conn())?)
}

fn epoch(c: &Connection) -> rusqlite::Result<i64> {
    Ok(c.query_row("SELECT value FROM idp_meta WHERE key = 'admin_epoch'", [], |r| r.get(0)).optional()?.unwrap_or(0))
}

/// Number of times an admin was made; 0 = this database never had one. A setup token is only valid for the epoch it was
/// issued in, so an admin, even removed since, kills it for good.
pub fn admin_epoch(db: &Db) -> Result<i64> {
    Ok(epoch(&db.conn())?)
}

pub fn bump_admin_epoch(c: &Connection) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO idp_meta (key, value) VALUES ('admin_epoch', 1) ON CONFLICT(key) DO UPDATE SET value = value + 1",
        [],
    )?;
    Ok(())
}

/// Ways to sign in that are on in this instance
#[derive(Clone, Copy)]
pub struct Methods {
    pub password: bool,
    pub discord: bool,
}

/// Runs `change` (group removed, account deactivated or deleted) unless `user_id` is the last admin: `false`, nothing
/// done, when it is an active admin and no other active admin can sign in. Checked and done in one transaction, so two
/// admins removing each other at the same time cannot both succeed.
pub fn unless_last_admin(
    db: &Db,
    user_id: i64,
    on: Methods,
    change: impl FnOnce(&Connection) -> rusqlite::Result<()>,
) -> Result<bool> {
    let mut c = db.conn();
    let tx = immediate(&mut c)?;
    // `usable`: a way to sign in that is on. A Discord account's own id is its Discord ID; a temporary password expires.
    let (admin, others): (bool, bool) = tx.query_row(
        "WITH a AS (
             SELECT u.id,
                 (?3 AND EXISTS (SELECT 1 FROM passwords p WHERE p.user_id = u.id AND (p.expires_at IS NULL OR p.expires_at > ?5)))
                 OR (?4 AND (u.discord_id NOT LIKE 'local-%' OR EXISTS (SELECT 1 FROM discord_links l WHERE l.user_id = u.id)))
                 AS usable
             FROM users u JOIN user_groups ug ON ug.user_id = u.id JOIN groups g ON g.id = ug.group_id
             WHERE g.name = ?1 AND u.is_active = 1)
         SELECT EXISTS (SELECT 1 FROM a WHERE id = ?2), EXISTS (SELECT 1 FROM a WHERE id != ?2 AND usable)",
        params![ADMINS, user_id, on.password, on.discord, now()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if admin && !others {
        return Ok(false);
    }
    change(&tx)?;
    tx.commit()?;
    Ok(true)
}

// --- Creation --------------------------------------------------------------------------------

pub struct Password<'a> {
    pub hash: &'a str,
    /// To be changed at the first sign-in, valid `TEMPORARY_TTL`
    pub temporary: bool,
}

fn username_taken(c: &Connection, username: &str) -> rusqlite::Result<bool> {
    c.query_row("SELECT EXISTS (SELECT 1 FROM users WHERE username = ? COLLATE NOCASE)", [username], |r| r.get(0))
}

fn insert_local(c: &Connection, username: &str, name: Option<&str>, p: &Password<'_>) -> rusqlite::Result<i64> {
    let t = now();
    let name: String =
        name.map(str::trim).filter(|n| !n.is_empty()).unwrap_or(username).chars().filter(|c| !c.is_control()).take(100).collect();
    let id = c.query_row(
        "INSERT INTO users (discord_id, username, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?) RETURNING id",
        params![new_local_id(), username, name, t, t],
        |r| r.get(0),
    )?;
    write_password(c, id, p)?;
    Ok(id)
}

fn write_password(c: &Connection, user_id: i64, p: &Password<'_>) -> rusqlite::Result<()> {
    let t = now();
    c.execute(
        "INSERT INTO passwords (user_id, hash, must_change, expires_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(user_id) DO UPDATE SET hash = ?2, must_change = ?3, expires_at = ?4, updated_at = ?5",
        params![user_id, p.hash, p.temporary, p.temporary.then_some(t + TEMPORARY_TTL), t],
    )?;
    Ok(())
}

/// New local account; `None` if the username is taken. `username` already normalized (`password::normalize_username`).
pub async fn create_local(db: &Db, username: &str, name: Option<&str>, p: Password<'_>) -> Result<Option<User>> {
    let id = {
        let mut c = db.conn();
        let tx = immediate(&mut c)?;
        if username_taken(&tx, username)? {
            return Ok(None);
        }
        let id = insert_local(&tx, username, name, &p)?;
        tx.commit()?;
        id
    };
    user_by_id(db, id).await
}

pub enum FirstAdmin<'a> {
    Local {
        username: &'a str,
        name: Option<&'a str>,
        hash: &'a str,
    },
    /// Password sign-in turned off: the first admin will sign in with Discord
    Discord {
        id: &'a str,
    },
}

pub enum SetupOutcome {
    Created(Box<User>),
    /// An admin exists (or existed) since the token was issued
    Closed,
    UsernameTaken,
}

/// First admin of an instance: refused, in the same transaction, if an admin appeared since the setup token was issued.
pub async fn create_first_admin(db: &Db, issued_epoch: i64, who: FirstAdmin<'_>) -> Result<SetupOutcome> {
    let id = {
        let mut c = db.conn();
        let tx = immediate(&mut c)?;
        if active_admin(&tx)? || epoch(&tx)? != issued_epoch {
            return Ok(SetupOutcome::Closed);
        }
        let id = match who {
            FirstAdmin::Local { username, name, hash } => {
                if username_taken(&tx, username)? {
                    return Ok(SetupOutcome::UsernameTaken);
                }
                insert_local(&tx, username, name, &Password { hash, temporary: false })?
            }
            FirstAdmin::Discord { id } => {
                let id = crate::model::ensure_discord_account(&tx, id, None)?.0;
                tx.execute("UPDATE users SET is_active = 1 WHERE id = ?", [id])?;
                id
            }
        };
        crate::model::group_add_in(&tx, id, ADMINS)?;
        tx.commit()?;
        id
    };
    Ok(match user_by_id(db, id).await? {
        Some(u) => SetupOutcome::Created(Box::new(u)),
        None => SetupOutcome::Closed,
    })
}

// --- Passwords -------------------------------------------------------------------------------

#[derive(Clone)]
pub struct StoredPassword {
    pub hash: String,
    pub must_change: bool,
    pub expires_at: Option<i64>,
}

pub fn stored_password(db: &Db, user_id: i64) -> Result<Option<StoredPassword>> {
    Ok(db
        .conn()
        .query_row("SELECT hash, must_change, expires_at FROM passwords WHERE user_id = ?", [user_id], |r| {
            Ok(StoredPassword { hash: r.get(0)?, must_change: r.get(1)?, expires_at: r.get(2)? })
        })
        .optional()?)
}

/// Account of a typed username (case-insensitive; an exact match first, for old accounts differing only by case).
pub async fn by_username(db: &Db, username: &str) -> Result<Option<User>> {
    let id: Option<i64> = db
        .conn()
        .query_row(
            "SELECT id FROM users WHERE username = ?1 COLLATE NOCASE ORDER BY username = ?1 DESC, id LIMIT 1",
            [username],
            |r| r.get(0),
        )
        .optional()?;
    match id {
        Some(id) => user_by_id(db, id).await,
        None => Ok(None),
    }
}

/// Sets a password and, in the same transaction, ends every session and refresh token of the account.
/// `expected`: the hash the caller has just verified; `false` (nothing done) if it was changed meanwhile.
pub fn set_password(db: &Db, user_id: i64, p: Password<'_>, expected: Option<&str>) -> Result<bool> {
    let mut c = db.conn();
    let tx = immediate(&mut c)?;
    if let Some(expected) = expected {
        let current: Option<String> =
            tx.query_row("SELECT hash FROM passwords WHERE user_id = ?", [user_id], |r| r.get(0)).optional()?;
        if current.as_deref() != Some(expected) {
            return Ok(false);
        }
    }
    write_password(&tx, user_id, &p)?;
    end_everything(&tx, user_id)?;
    tx.commit()?;
    Ok(true)
}

/// Sessions (forward-auth sessions, tickets and pending links follow by foreign key) and refresh tokens. The time is kept
/// for the apps that have sessions of their own (`sessions_ended_at` in the API).
pub fn end_everything(c: &Connection, user_id: i64) -> rusqlite::Result<()> {
    c.execute("DELETE FROM sessions WHERE user_id = ?", [user_id])?;
    c.execute(
        "INSERT INTO session_ends (user_id, ended_at) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET ended_at = excluded.ended_at",
        [user_id, now()],
    )?;
    c.execute("UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", [now(), user_id])?;
    Ok(())
}

// --- Discord links ---------------------------------------------------------------------------

/// Account a Discord sign-in opens: the one created from this Discord ID, else the local account it is linked to.
pub async fn by_discord(db: &Db, discord_id: &str) -> Result<Option<User>> {
    if !valid_discord_id(discord_id) {
        return Ok(None);
    }
    crate::model::find_account(db, discord_id).await
}

#[derive(Debug, PartialEq, Eq)]
pub enum LinkOutcome {
    Linked,
    /// This Discord account already opens an account here: never moved, whoever asks
    Taken,
    /// The account already has a Discord account (its own, or a linked one)
    AlreadyLinked,
    /// The session that asked was closed meanwhile (password reset, sign-out)
    SessionEnded,
}

/// Links a Discord account to a local account. Never takes over an account: refused if this Discord ID is already the id
/// of an account (even deactivated) or linked to another one.
pub fn link_discord(db: &Db, user: &User, session_hash: &[u8], p: &DiscordProfile) -> Result<LinkOutcome> {
    if !is_local_id(&user.discord_id) {
        return Ok(LinkOutcome::AlreadyLinked);
    }
    let mut c = db.conn();
    let tx = immediate(&mut c)?;
    let alive: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM sessions WHERE id_hash = ? AND user_id = ? AND expires_at > ?)",
        params![session_hash, user.id, now()],
        |r| r.get(0),
    )?;
    if !alive {
        return Ok(LinkOutcome::SessionEnded);
    }
    let taken: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM users WHERE discord_id = ?1)
             OR EXISTS (SELECT 1 FROM discord_links WHERE discord_id = ?1 AND user_id != ?2)",
        params![p.id, user.id],
        |r| r.get(0),
    )?;
    if taken {
        return Ok(LinkOutcome::Taken);
    }
    let n = tx.execute(
        "INSERT INTO discord_links (discord_id, user_id, linked_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
        params![p.id, user.id, now()],
    )?;
    if n == 0 {
        return Ok(LinkOutcome::AlreadyLinked);
    }
    apply_discord_profile(&tx, user, p)?;
    tx.commit()?;
    Ok(LinkOutcome::Linked)
}

/// Unlinks Discord and ends every session. `false` (nothing done) unless the account keeps a password of its own:
/// never without a way to sign in. An account created from Discord has no link to remove.
pub fn unlink_discord(db: &Db, user: &User) -> Result<bool> {
    let mut c = db.conn();
    let tx = immediate(&mut c)?;
    let n = tx.execute(
        "DELETE FROM discord_links WHERE user_id = ?1
           AND EXISTS (SELECT 1 FROM passwords WHERE user_id = ?1 AND must_change = 0)",
        [user.id],
    )?;
    if n == 0 {
        return Ok(false);
    }
    // What came from Discord goes with it (an e-mail address verified by Discord included)
    let mut attrs = user.attrs();
    for k in ["discord_id", "discord_username", "avatar"] {
        attrs.remove(k);
    }
    tx.execute(
        "UPDATE users SET avatar = NULL, discord_username = NULL, email = NULL, email_verified = 0, attributes = ?,
         updated_at = ? WHERE id = ?",
        params![Value::Object(attrs).to_string(), now(), user.id],
    )?;
    end_everything(&tx, user.id)?;
    tx.commit()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_ids_are_never_discord_ids() {
        let (a, b) = (new_local_id(), new_local_id());
        assert_ne!(a, b);
        for id in [&a, &b] {
            assert!(is_local_id(id) && !valid_discord_id(id) && id.len() == LOCAL_PREFIX.len() + 32, "{id}");
        }
        assert!(!is_local_id("100000000000000001"));
    }
}
