//! Stockage : SQLite (WAL, `mail.db`) pour les comptes, dossiers, métadonnées des messages, fils, mots-clés,
//! états JMAP et les tables des sous-systèmes (file d'envoi, bannissements, bayésien, rapports, DKIM) ; fichiers
//! adressés par leur SHA-256 (`blobs/`) pour les messages bruts et les pièces envoyées.
//!
//! Une seule connexion d'écriture (transactions `IMMEDIATE`, sérialisées) et un petit lot de connexions de
//! lecture (chacune dans sa transaction : instantané cohérent). Les appels async passent par `spawn_blocking`.
//! Chaque écriture qui modifie un compte appelle `Tx::touch` : l'état JMAP du type avance et un `StateChange`
//! part vers les abonnés EventSource après la validation.

pub mod account;
pub mod blob;
pub mod email;
pub mod schema;

use crate::push::{Push, StateChange};
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use std::any::Any;
use std::collections::HashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

pub use blob::BlobStore;

/// Types JMAP dont l'état est suivi
pub const MAILBOX: &str = "Mailbox";
pub const EMAIL: &str = "Email";
pub const THREAD: &str = "Thread";
pub const IDENTITY: &str = "Identity";
pub const SUBMISSION: &str = "EmailSubmission";
pub const QUOTA: &str = "Quota";
/// Type de notification JMAP « nouveau message arrivé » (RFC 8621 §1.5)
pub const EMAIL_DELIVERY: &str = "EmailDelivery";

/// Connexions de lecture (au-delà, une lecture attend qu'une se libère : mémoire bornée, cache SQLite de 2 Mio chacune)
const MAX_READERS: usize = 4;
/// Attente maximale d'une connexion de lecture ; au-delà, une connexion de plus, fermée après usage (jamais d'interblocage)
const READER_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
/// Résultats mémorisés (totaux de requêtes, compteurs des dossiers), tous comptes confondus
const MEMO_MAX: usize = 512;

#[derive(Clone)]
pub struct Store(Arc<Inner>);

struct Inner {
    db_path: PathBuf,
    writer: Mutex<Connection>,
    readers: Mutex<Readers>,
    freed: Condvar,
    blobs: BlobStore,
    push: Push,
    /// (compte, clé) → (modseq du compte au calcul, valeur)
    memo: Mutex<HashMap<(String, String), Memo>>,
}

type Memo = (i64, Arc<dyn Any + Send + Sync>);

#[derive(Default)]
struct Readers {
    idle: Vec<Connection>,
    open: usize,
}

/// Transaction d'écriture : `Deref` vers la connexion, plus le suivi des états modifiés
pub struct Tx<'c> {
    tx: rusqlite::Transaction<'c>,
    bumped: BTreeMap<String, i64>,
    changed: BTreeMap<String, BTreeSet<&'static str>>,
}

impl<'c> Deref for Tx<'c> {
    type Target = rusqlite::Transaction<'c>;
    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl Tx<'_> {
    /// Marque des types JMAP comme modifiés pour un compte : un seul nouveau modseq par compte et par transaction
    pub fn touch(&mut self, account_id: &str, types: &[&'static str]) -> Result<i64> {
        let modseq = match self.bumped.get(account_id) {
            Some(m) => *m,
            None => {
                let m: i64 = self
                    .tx
                    .query_row("UPDATE accounts SET modseq = modseq + 1 WHERE id = ?1 RETURNING modseq", [account_id], |r| {
                        r.get(0)
                    })
                    .with_context(|| format!("account {account_id} not found"))?;
                self.bumped.insert(account_id.to_string(), m);
                m
            }
        };
        for t in types {
            self.tx.execute(
                "INSERT INTO states (account_id, type, modseq) VALUES (?1, ?2, ?3)
                 ON CONFLICT (account_id, type) DO UPDATE SET modseq = excluded.modseq",
                rusqlite::params![account_id, t, modseq],
            )?;
            self.changed.entry(account_id.to_string()).or_default().insert(t);
        }
        Ok(modseq)
    }
}

fn configure(c: &Connection) -> rusqlite::Result<()> {
    c.busy_timeout(std::time::Duration::from_secs(10))?;
    // FULL : un message accepté (250) est sur disque, même après une coupure de courant
    c.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA cache_size = -2048;
         PRAGMA temp_store = MEMORY;",
    )
}

/// État JMAP d'un type pour un compte (« 0 » s'il n'a jamais changé)
pub fn state(c: &Connection, account_id: &str, kind: &str) -> Result<String> {
    use rusqlite::OptionalExtension;
    let m: Option<i64> = c
        .query_row("SELECT modseq FROM states WHERE account_id = ?1 AND type = ?2", [account_id, kind], |r| r.get(0))
        .optional()?;
    Ok(m.unwrap_or(0).to_string())
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl Store {
    /// Ouvre (et crée ou met à niveau) le stockage dans `dir`
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let db_path = dir.join("mail.db");
        let mut writer = Connection::open(&db_path).with_context(|| format!("opening {}", db_path.display()))?;
        configure(&writer)?;
        schema::init(&mut writer)?;
        // Statistiques du planificateur (analyse seulement ce qui en a besoin)
        writer.execute_batch("PRAGMA optimize = 0x10002;")?;
        Ok(Self(Arc::new(Inner {
            db_path,
            writer: Mutex::new(writer),
            readers: Mutex::new(Readers::default()),
            freed: Condvar::new(),
            memo: Mutex::new(HashMap::new()),
            blobs: BlobStore::open(&dir.join("blobs"))?,
            push: Push::default(),
        })))
    }

    pub fn blobs(&self) -> &BlobStore {
        &self.0.blobs
    }

    pub fn push(&self) -> &Push {
        &self.0.push
    }

    fn open_reader(&self) -> Result<Connection> {
        let c =
            Connection::open_with_flags(&self.0.db_path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        configure(&c)?;
        Ok(c)
    }

    /// Connexion de lecture du lot (`true`) ou de secours au-delà du lot (`false`, fermée après usage)
    fn reader(&self) -> Result<(Connection, bool)> {
        let mut g = self.0.readers.lock().expect("lecteurs");
        let deadline = std::time::Instant::now() + READER_WAIT;
        loop {
            if let Some(c) = g.idle.pop() {
                return Ok((c, true));
            }
            if g.open < MAX_READERS {
                g.open += 1;
                drop(g);
                return match self.open_reader() {
                    Ok(c) => Ok((c, true)),
                    Err(e) => {
                        self.0.readers.lock().expect("lecteurs").open -= 1;
                        self.0.freed.notify_one();
                        Err(e)
                    }
                };
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                drop(g);
                tracing::warn!("storage: reads waiting for {READER_WAIT:?}, using a spare connection");
                return Ok((self.open_reader()?, false));
            }
            g = self.0.freed.wait_timeout(g, left).expect("lecteurs").0;
        }
    }

    /// Lecture dans une transaction (instantané cohérent), sur le fil courant (CLI, tests, code déjà bloquant)
    pub fn read_sync<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let (c, pooled) = self.reader()?;
        let r = c.execute_batch("BEGIN").map_err(anyhow::Error::from).and_then(|()| f(&c));
        let end = c.execute_batch("COMMIT");
        if pooled {
            let mut g = self.0.readers.lock().expect("lecteurs");
            if end.is_ok() {
                g.idle.push(c);
            } else {
                g.open -= 1;
            }
            drop(g);
            self.0.freed.notify_one();
        }
        let r = r?;
        end?;
        Ok(r)
    }

    /// Statistiques du planificateur à jour (tâche de fond horaire)
    pub fn optimize_sync(&self) -> Result<()> {
        self.0.writer.lock().expect("writer").execute_batch("PRAGMA optimize;")?;
        Ok(())
    }

    /// Valeur mémorisée tant que le compte n'a pas changé (modseq lu dans la même transaction de lecture) : totaux
    /// de requêtes, compteurs des dossiers. `key` doit décrire entièrement le calcul.
    pub fn memo<T: Clone + Send + Sync + 'static>(
        &self,
        c: &Connection,
        account_id: &str,
        key: &str,
        compute: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let modseq: i64 = c.query_row("SELECT modseq FROM accounts WHERE id = ?1", [account_id], |r| r.get(0))?;
        let k = (account_id.to_string(), key.to_string());
        if let Some((m, v)) = self.0.memo.lock().expect("memo").get(&k)
            && *m == modseq
            && let Some(v) = v.downcast_ref::<T>()
        {
            return Ok(v.clone());
        }
        let v = compute(c)?;
        let mut g = self.0.memo.lock().expect("memo");
        if g.len() >= MEMO_MAX {
            g.retain(|_, (m, _)| *m == modseq);
            if g.len() >= MEMO_MAX {
                g.clear();
            }
        }
        g.insert(k, (modseq, Arc::new(v.clone())));
        Ok(v)
    }

    /// Écriture en transaction `IMMEDIATE` ; erreur = tout est annulé. Les `StateChange` partent après validation.
    pub fn write_sync<T>(&self, f: impl FnOnce(&mut Tx) -> Result<T>) -> Result<T> {
        let (out, bumped, changed) = {
            let mut conn = self.0.writer.lock().expect("writer");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut t = Tx { tx, bumped: BTreeMap::new(), changed: BTreeMap::new() };
            let out = f(&mut t)?;
            let Tx { tx, bumped, changed } = t;
            tx.commit()?;
            (out, bumped, changed)
        };
        for (account_id, types) in changed {
            let modseq = bumped.get(&account_id).copied().unwrap_or(0).to_string();
            let changed = types.into_iter().map(|t| (t, modseq.clone())).collect();
            self.0.push.send(StateChange { account_id, changed });
        }
        Ok(out)
    }

    pub async fn read<T: Send + 'static>(&self, f: impl FnOnce(&Connection) -> Result<T> + Send + 'static) -> Result<T> {
        let s = self.clone();
        crate::i18n::blocking(move || s.read_sync(f)).await.context("read task")?
    }

    pub async fn write<T: Send + 'static>(&self, f: impl FnOnce(&mut Tx) -> Result<T> + Send + 'static) -> Result<T> {
        let s = self.clone();
        crate::i18n::blocking(move || s.write_sync(f)).await.context("write task")?
    }
}

#[cfg(test)]
pub(crate) mod testing {
    /// Dossier temporaire supprimé à la fin du test
    pub struct TempDir(pub std::path::PathBuf);

    impl TempDir {
        pub fn new(tag: &str) -> Self {
            let n: u64 = rand_u64();
            let p = std::env::temp_dir().join(format!("hub-mail-{tag}-{n:x}"));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub fn rand_u64() -> u64 {
        let mut b = [0u8; 8];
        aws_lc_rs::rand::fill(&mut b).unwrap();
        u64::from_le_bytes(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memo_invalide_a_chaque_changement_du_compte() {
        let d = testing::TempDir::new("memo");
        let s = account::tests_support::sample(&d.0);
        let count = |s: &Store| {
            let st = s.clone();
            s.read_sync(move |c| {
                st.memo(c, "a", "total", |c| {
                    Ok(c.query_row("SELECT count(*) FROM emails WHERE account_id = 'a'", [], |r| r.get::<_, i64>(0))?)
                })
            })
            .unwrap()
        };
        assert_eq!(count(&s), 0);
        let inbox = s.read_sync(|c| Ok(account::mailbox_by_role(c, "a", "inbox")?.unwrap())).unwrap();
        s.append_sync("a", b"Subject: x\r\n\r\nx\r\n", &[inbox], &[], None, true).unwrap();
        assert_eq!(count(&s), 1, "nouveau modseq : recalcul");
        // Un autre compte qui change ne touche pas le mémo d'alice
        let binbox = s.read_sync(|c| Ok(account::mailbox_by_role(c, "b", "inbox")?.unwrap())).unwrap();
        s.append_sync("b", b"Subject: y\r\n\r\ny\r\n", &[binbox], &[], None, true).unwrap();
        assert_eq!(count(&s), 1);
        // Plus de lectures simultanées que de connexions : elles attendent leur tour, aucune n'échoue
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let s = s.clone();
                std::thread::spawn(move || {
                    s.read_sync(|c| Ok(c.query_row("SELECT count(*) FROM emails", [], |r| r.get::<_, i64>(0))?))
                })
            })
            .collect();
        for h in handles {
            assert_eq!(h.join().unwrap().unwrap(), 2);
        }
        assert!(s.0.readers.lock().unwrap().open <= MAX_READERS);
    }
}
