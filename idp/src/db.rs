//! Base SQLite (rusqlite, une connexion WAL derrière un verrou) et migrations.
//!
//! Les migrations sont celles de l'ancien serveur (sqlx), suivies dans la même table `_sqlx_migrations` avec la même
//! empreinte SHA-384 : une base ouverte ici se rouvre telle quelle par l'ancien binaire (retour arrière), et une base de
//! l'ancien binaire n'est pas re-migrée.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use aws_lc_rs::digest;
use rusqlite::{Connection, OptionalExtension, params};

/// Requêtes de quelques microsecondes : exécutées sur place, verrou jamais gardé à travers un `.await`.
#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

impl Db {
    pub fn conn(&self) -> MutexGuard<'_, Connection> {
        // Un panic pendant une requête n'empoisonne pas la base : la connexion SQLite reste cohérente
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// (version, description, SQL) : même découpage et même description que sqlx (`0002_email_verified.sql` → 2, « email verified »).
const MIGRATIONS: [(i64, &str, &str); 3] = [
    (1, "init", include_str!("../migrations/0001_init.sql")),
    (2, "email verified", include_str!("../migrations/0002_email_verified.sql")),
    (3, "orphan app groups", include_str!("../migrations/0003_orphan_app_groups.sql")),
];

/// May a missing database be created? A new one means new signing keys and no account: harmless on a fresh install, a
/// silent disaster where one used to exist (wrong volume, deleted file).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewDb {
    /// Command line, or a server that has proof a database existed elsewhere (`Config`): never
    Never,
    /// Only if nothing beside it says that a database existed here (`marker_path`, leftover WAL)
    IfFresh,
    /// `IDP_ALLOW_NEW_DB=1`: yes, even in place of an empty or foreign file
    Always,
}

/// Marker written beside the database as soon as it has been opened once, and never removed: `idp.db` missing with its
/// marker present is a lost database, not a fresh install.
pub fn marker_path(path: &str) -> PathBuf {
    PathBuf::from(format!("{path}.exists"))
}

/// Trace of a former database at this path
fn trace_of_former(path: &str) -> Option<PathBuf> {
    [marker_path(path), PathBuf::from(format!("{path}-wal")), PathBuf::from(format!("{path}-journal"))]
        .into_iter()
        .find(|p| p.exists())
}

/// The database at `path`, or a trace that one existed: keys must not be generated again beside it
pub fn trace(path: &str) -> Option<PathBuf> {
    let db = PathBuf::from(path);
    if db.exists() { Some(db) } else { trace_of_former(path) }
}

fn check_missing(path: &str, new: NewDb) -> Result<()> {
    const HINT: &str =
        "restore it or fix the volume; IDP_ALLOW_NEW_DB=1 starts over with an empty database (new signing keys, no account)";
    match new {
        NewDb::Always => Ok(()),
        NewDb::Never => bail!("identity database {path} is missing: {HINT}"),
        NewDb::IfFresh => match trace_of_former(path) {
            Some(trace) => {
                bail!("identity database {path} is missing, but one existed here ({} is present): {HINT}", trace.display())
            }
            None => {
                tracing::info!("no identity database at {path}: fresh install, creating it");
                Ok(())
            }
        },
    }
}

fn write_marker(path: &str) {
    let marker = marker_path(path);
    if marker.exists() {
        return;
    }
    let text = "An identity database exists (or existed) beside this file. Keep it: without it, a missing database would be\n\
                taken for a fresh install and silently replaced by an empty one.\n";
    if let Err(e) = std::fs::write(&marker, text) {
        tracing::warn!("could not write {}: {e}; a lost database would be taken for a fresh install", marker.display());
    }
}

/// Opens the database (`:memory:` for the tests); creates it only as far as `new` allows.
pub fn open(path: &str, new: NewDb) -> Result<Db> {
    let memory = path == ":memory:";
    let missing = !memory && !Path::new(path).exists();
    if missing {
        check_missing(path, new)?;
    }
    let mut c = Connection::open(path).with_context(|| format!("opening {path}"))?;
    c.busy_timeout(Duration::from_secs(5))?;
    c.execute_batch(if memory {
        "PRAGMA foreign_keys = ON;"
    } else {
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;"
    })?;
    if !memory && !missing && new != NewDb::Always {
        // Un fichier vide ou une autre base (ex. `sqlite3` lancé sur un chemin absent) n'est pas une base d'identité :
        // la migrer créerait de nouvelles clés de signature en silence
        let known: i64 = c
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('_sqlx_migrations', 'signing_keys')",
                [],
                |r| r.get(0),
            )
            .context("reading the database")?;
        if known != 2 {
            bail!("{path} is not an identity database (empty?); IDP_ALLOW_NEW_DB=1 to initialize one in it");
        }
    }
    migrate(&mut c).context("migrations")?;
    c.execute_batch(EXTRA_SCHEMA).context("tables outside the migrations")?;
    if !memory {
        write_marker(path);
    }
    Ok(Db(Arc::new(Mutex::new(c))))
}

fn migrate(c: &mut Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS _sqlx_migrations (
            version BIGINT PRIMARY KEY,
            description TEXT NOT NULL,
            installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            success BOOLEAN NOT NULL,
            checksum BLOB NOT NULL,
            execution_time BIGINT NOT NULL
        );",
    )?;
    let applied: Vec<(i64, bool, Vec<u8>)> = c
        .prepare("SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (version, success, checksum) in &applied {
        if !success {
            bail!("migration {version} was left failed: check the database by hand");
        }
        match MIGRATIONS.iter().find(|m| m.0 == *version) {
            Some((_, _, sql)) if checksum.as_slice() == sha384(sql) => {}
            Some(_) => bail!("migration {version}: checksum differs from the one already applied"),
            // Base plus récente que ce binaire (migration ajoutée ailleurs) : on refuse plutôt que de deviner
            None => bail!("migration {version} is unknown to this version (database from a newer one?)"),
        }
    }
    for (version, description, sql) in MIGRATIONS {
        if applied.iter().any(|a| a.0 == version) {
            continue;
        }
        let start = std::time::Instant::now();
        let tx = c.transaction()?;
        tx.execute_batch(sql).with_context(|| format!("migration {version} ({description})"))?;
        tx.execute(
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (?, ?, 1, ?, ?)",
            params![version, description, sha384(sql), start.elapsed().as_nanos() as i64],
        )?;
        tx.commit()?;
        tracing::info!(version, description, "migration applied");
    }
    Ok(())
}

/// Tables ajoutées depuis la fusion dans le hub, HORS des migrations sqlx : une migration 4 empêcherait l'ancien binaire
/// (retour arrière) de rouvrir la base (« migration 4 appliquée mais inconnue »). Créées si absentes à chaque ouverture ;
/// l'ancien binaire les ignore (et ses suppressions d'apps les nettoient par la clé étrangère).
const EXTRA_SCHEMA: &str = "
-- Mode d'accès d'une app (privé par défaut, ligne absente = privé)
CREATE TABLE IF NOT EXISTS app_modes (
    app_id     INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    mode       TEXT    NOT NULL CHECK (mode IN ('private', 'closed')),
    message    TEXT,
    updated_at INTEGER NOT NULL
);
-- Local password of an account (Argon2id, PHC string). expires_at: temporary password only
CREATE TABLE IF NOT EXISTS passwords (
    user_id     INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    hash        TEXT    NOT NULL,
    must_change INTEGER NOT NULL DEFAULT 0,
    expires_at  INTEGER,
    updated_at  INTEGER NOT NULL
);
-- When all the sessions of an account were last ended: for apps that keep a session of their own (the hub)
CREATE TABLE IF NOT EXISTS session_ends (
    user_id  INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    ended_at INTEGER NOT NULL
);
-- Discord account linked to a local account (users.discord_id stays `local-…`: it is the OIDC `sub`)
CREATE TABLE IF NOT EXISTS discord_links (
    discord_id TEXT    PRIMARY KEY,
    user_id    INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    linked_at  INTEGER NOT NULL
) WITHOUT ROWID;
-- Discord link in progress: only completes in the session that started it
CREATE TABLE IF NOT EXISTS link_states (
    state_hash    BLOB    PRIMARY KEY,
    pkce_verifier TEXT    NOT NULL,
    session_hash  BLOB    NOT NULL REFERENCES sessions(id_hash) ON DELETE CASCADE,
    expires_at    INTEGER NOT NULL
) WITHOUT ROWID;
-- Secrets generated for the hub itself (`provision`), sealed with a key derived from IDP_SECRET_KEY
CREATE TABLE IF NOT EXISTS hub_credentials (
    name       TEXT    PRIMARY KEY,
    sealed     BLOB    NOT NULL,
    created_at INTEGER NOT NULL
);
-- admin_epoch: times an admin was made (`accounts::admin_epoch`). A database from before this table that has an admin,
-- even a deactivated one, starts at 1: its setup token from the environment is already dead
CREATE TABLE IF NOT EXISTS idp_meta (
    key   TEXT    PRIMARY KEY,
    value INTEGER NOT NULL
);
INSERT INTO idp_meta (key, value)
    SELECT 'admin_epoch', 1 FROM groups g JOIN user_groups ug ON ug.group_id = g.id WHERE g.name = 'admins' LIMIT 1
    ON CONFLICT(key) DO NOTHING;";

fn sha384(sql: &str) -> Vec<u8> {
    digest::digest(&digest::SHA384, sql.as_bytes()).as_ref().to_vec()
}

/// Purge des objets expirés (codes, tickets, sessions…) et du vieux journal.
pub async fn purge(db: &Db) -> Result<()> {
    let t = now();
    let c = db.conn();
    c.execute("DELETE FROM login_states WHERE expires_at < ?", [t])?;
    c.execute("DELETE FROM link_states WHERE expires_at < ?", [t])?;
    c.execute("DELETE FROM fa_tickets WHERE expires_at < ?", [t])?;
    // Codes gardés 10 min après expiration : détection de rejeu
    c.execute("DELETE FROM auth_codes WHERE expires_at < ?", [t - 600])?;
    c.execute("DELETE FROM fa_sessions WHERE expires_at < ?", [t])?;
    c.execute("DELETE FROM sessions WHERE expires_at < ?", [t])?;
    // Jetons tournés/révoqués gardés jusqu'à expiration de leur famille (détection de réutilisation)
    c.execute("DELETE FROM refresh_tokens WHERE expires_at < ?", [t - 86400])?;
    c.execute("DELETE FROM events WHERE at < ?", [t - crate::config::EVENTS_RETENTION])?;
    Ok(())
}

/// Une ligne ou rien (équivalent de `fetch_optional`).
pub fn optional<T>(r: rusqlite::Result<T>) -> rusqlite::Result<Option<T>> {
    r.optional()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_match_sqlx() {
        // Empreintes relevées dans la base de prod de l'ancien serveur (sqlx 0.9) : les mêmes fichiers, octet pour octet
        let hex = |v: Vec<u8>| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert!(hex(sha384(MIGRATIONS[0].2)).starts_with("b7aae7ebf12f99eb"));
        assert!(hex(sha384(MIGRATIONS[1].2)).starts_with("02f20a249b5de5ad"));
        assert!(hex(sha384(MIGRATIONS[2].2)).starts_with("776779ce4e69cbb0"));
    }

    #[test]
    fn migrations_idempotent_and_guarded() {
        let dir = std::env::temp_dir().join(format!("idp-db-{}", crate::crypto::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("idp.db");
        let p = path.to_str().unwrap();
        assert!(open(p, NewDb::Never).is_err(), "missing: never created by the command line");
        std::fs::write(&path, b"").unwrap();
        assert!(open(p, NewDb::Never).is_err() && open(p, NewDb::IfFresh).is_err(), "an empty file is not a fresh install");
        open(p, NewDb::Always).unwrap();
        let db = open(p, NewDb::Never).unwrap();
        let n: i64 = db.conn().query_row("SELECT count(*) FROM _sqlx_migrations WHERE success = 1", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 3);
        // Migration inconnue (base d'une version plus récente) : refus
        db.conn()
            .execute("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (99, 'x', 1, x'00', 0)", [])
            .unwrap();
        drop(db);
        assert!(open(p, NewDb::Always).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fresh_install_is_created_but_a_lost_database_is_not_replaced() {
        let dir = std::env::temp_dir().join(format!("idp-db-{}", crate::crypto::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("idp.db");
        let p = path.to_str().unwrap();
        // Fresh: created without IDP_ALLOW_NEW_DB, marker left beside it
        drop(open(p, NewDb::IfFresh).unwrap());
        assert!(path.exists() && marker_path(p).exists());
        // Database gone, marker still there: refused, and nothing created
        std::fs::remove_file(&path).unwrap();
        let e = open(p, NewDb::IfFresh).err().unwrap().to_string();
        assert!(e.contains("existed here") && e.contains("IDP_ALLOW_NEW_DB"), "{e}");
        assert!(!path.exists());
        // Without the marker, a leftover WAL says the same
        std::fs::remove_file(marker_path(p)).unwrap();
        std::fs::write(dir.join("idp.db-wal"), b"x").unwrap();
        assert!(open(p, NewDb::IfFresh).is_err());
        std::fs::remove_file(dir.join("idp.db-wal")).unwrap();
        // Database from before the marker: written at the first opening
        drop(open(p, NewDb::Always).unwrap());
        std::fs::remove_file(marker_path(p)).unwrap();
        drop(open(p, NewDb::Never).unwrap());
        assert!(marker_path(p).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
