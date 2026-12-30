//! First launch: one-time creation of the first admin (`/setup`), protected by a setup token.
//!
//! No active admin at startup → a token is needed: `IDP_SETUP_TOKEN`, else a random one printed in the logs. Whoever
//! reaches a new public install first cannot claim it without reading the logs or the environment.
//!
//! The token dies as soon as an admin exists, for good: it is tied to `accounts::admin_epoch`, which moves each time an
//! admin is made (setup, API, command line). `IDP_SETUP_TOKEN` often stays in the environment: it only works on a
//! database that never had an admin. If every admin is removed later, the next start prints a new random token.

use std::sync::Mutex;

use anyhow::Result;

use crate::accounts::{admin_epoch, has_active_admin};
use crate::crypto::{ct_eq, random_token, token_hash};
use crate::db::Db;

struct Pending {
    hash: Vec<u8>,
    epoch: i64,
    /// Random token to print; `None` when it came from the environment (never repeated in the logs)
    printed: Option<String>,
}

pub struct Setup(Mutex<Option<Pending>>);

impl Setup {
    pub fn open(db: &Db, env_token: Option<&str>) -> Result<Self> {
        if has_active_admin(db)? {
            return Ok(Self(Mutex::new(None)));
        }
        let epoch = admin_epoch(db)?;
        let pending = match env_token {
            Some(t) if epoch == 0 => Pending { hash: token_hash(t), epoch, printed: None },
            other => {
                if other.is_some() {
                    tracing::warn!("IDP_SETUP_TOKEN ignored: this database already had an admin; a new token is printed");
                }
                let t = random_token();
                Pending { hash: token_hash(&t), epoch, printed: Some(t) }
            }
        };
        Ok(Self(Mutex::new(Some(pending))))
    }

    /// Printed on stderr rather than logged: must show whatever RUST_LOG says.
    pub fn announce(&self, setup_url: &str) {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(p) = guard.as_ref() else { return };
        let token = p.printed.as_deref().unwrap_or("(the value of IDP_SETUP_TOKEN)");
        eprintln!(
            "\n================ FIRST LAUNCH ================\n\
             No admin account yet. Create it here:\n  {setup_url}\nSetup token:\n  {token}\n\
             ==============================================\n"
        );
    }

    /// Epoch of the token if setup is still open. Closes it for the life of the process once an admin exists; closed too
    /// when the database cannot answer.
    pub fn pending(&self, db: &Db) -> Option<i64> {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let issued = guard.as_ref()?.epoch;
        match (has_active_admin(db), admin_epoch(db)) {
            (Ok(false), Ok(e)) if e == issued => Some(issued),
            (Ok(_), Ok(_)) => {
                *guard = None;
                None
            }
            _ => None,
        }
    }

    /// Constant-time comparison (of digests)
    pub fn token_matches(&self, token: &str) -> bool {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().is_some_and(|p| ct_eq(&token_hash(token.trim()), &p.hash))
    }

    /// Random token waiting to be used (tests)
    pub fn printed_token(&self) -> Option<String> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|p| p.printed.clone())
    }
}
