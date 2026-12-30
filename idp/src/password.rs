//! Local passwords: Argon2id, bounded concurrency, policy, usernames, generated passwords.
//!
//! Parameters: 19 MiB, 2 passes, 1 lane (OWASP minimum for Argon2id). The hub runs in a 256 MB container: at most
//! `PARALLEL` hashes run at once (38 MiB), at most `QUEUE` more wait, and any further sign-in is told to retry.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Result, anyhow};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use tokio::sync::Semaphore;

use crate::crypto::random_bytes;

pub const MEMORY_KIB: u32 = 19 * 1024;
const PASSES: u32 = 2;
const LANES: u32 = 1;
/// Hashes computed at the same time, over the whole server
pub const PARALLEL: usize = 2;
/// Requests allowed to wait for a slot; beyond that, `Busy`
pub const QUEUE: usize = 16;

pub const MIN_CHARS: usize = 12;
pub const MAX_BYTES: usize = 256;

/// Hash of a random value nobody knows, same parameters as the real ones: verified when the username is unknown or the
/// account has no password, so that the answer takes the same time.
const DUMMY: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXJhbmRvbXNhbHQxNg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn argon2() -> Argon2<'static> {
    let params = Params::new(MEMORY_KIB, PASSES, LANES, None).expect("valid Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Blocking (tens of milliseconds, 19 MiB): in the server, go through `Hasher`.
pub fn hash_blocking(password: &str) -> Result<String> {
    let hash: PasswordHash = argon2()
        .hash_password_with_salt(password.as_bytes(), &random_bytes::<16>())
        .map_err(|e| anyhow!("password hashing: {e}"))?;
    Ok(hash.to_string())
}

fn verify_blocking(password: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| argon2().verify_password(password.as_bytes(), &h).is_ok())
}

/// Too many hashes already running or waiting: ask the client to retry
#[derive(Debug)]
pub struct Busy;

pub struct Hasher {
    slots: Arc<Semaphore>,
    /// Running + waiting
    admitted: Arc<Semaphore>,
    runs: AtomicU64,
}

impl Default for Hasher {
    fn default() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(PARALLEL)),
            admitted: Arc::new(Semaphore::new(PARALLEL + QUEUE)),
            runs: AtomicU64::new(0),
        }
    }
}

impl Hasher {
    async fn run<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> Result<T, Busy> {
        let admitted = self.admitted.clone().try_acquire_owned().map_err(|_| Busy)?;
        let slot = self.slots.clone().acquire_owned().await.map_err(|_| Busy)?;
        self.runs.fetch_add(1, Ordering::Relaxed);
        // The permits live in the blocking task: a client that disconnects does not free a slot still in use
        tokio::task::spawn_blocking(move || {
            let _permits = (admitted, slot);
            f()
        })
        .await
        .map_err(|_| Busy)
    }

    pub async fn hash(&self, password: &str) -> Result<String, Busy> {
        let password = password.to_string();
        self.run(move || hash_blocking(&password)).await?.map_err(|_| Busy)
    }

    /// Exactly one Argon2 computation whatever the input: no stored hash (unknown user, no password) or an oversized
    /// password is checked against `DUMMY` and always refused.
    pub async fn verify(&self, password: &str, stored: Option<&str>) -> Result<bool, Busy> {
        let usable = password.len() <= MAX_BYTES;
        let password = if usable { password.to_string() } else { String::new() };
        let phc = stored.filter(|_| usable).unwrap_or(DUMMY).to_string();
        let ok = self.run(move || verify_blocking(&password, &phc)).await?;
        Ok(ok && usable && stored.is_some())
    }

    /// Argon2 computations started so far (tests: same work for an unknown user and a wrong password)
    pub fn runs(&self) -> u64 {
        self.runs.load(Ordering::Relaxed)
    }
}

// --- Policy ----------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weak {
    TooShort,
    TooLong,
    TooSimple,
}

impl std::fmt::Display for Weak {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Weak::TooShort => write!(f, "password too short: at least {MIN_CHARS} characters"),
            Weak::TooLong => write!(f, "password too long: at most {MAX_BYTES} bytes"),
            Weak::TooSimple => write!(f, "password too simple: use more varied characters, and not the username"),
        }
    }
}

impl std::error::Error for Weak {}

pub fn check_policy(password: &str, username: &str) -> Result<(), Weak> {
    if password.chars().count() < MIN_CHARS {
        return Err(Weak::TooShort);
    }
    if password.len() > MAX_BYTES {
        return Err(Weak::TooLong);
    }
    let distinct: std::collections::HashSet<char> = password.chars().collect();
    if distinct.len() < 5 || password.eq_ignore_ascii_case(username) {
        return Err(Weak::TooSimple);
    }
    Ok(())
}

/// Username of a local account, normalized (lowercase): 2 to 32 of `[a-z0-9._-]`, starting with a letter or a digit,
/// with at least one letter (never mistaken for a Discord ID). `discord-` and `local-` are reserved for generated names.
pub fn normalize_username(raw: &str) -> Option<String> {
    let u = raw.trim().to_ascii_lowercase();
    let ok = (2..=32).contains(&u.len())
        && u.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && u.as_bytes()[0].is_ascii_alphanumeric()
        && u.bytes().any(|b| b.is_ascii_lowercase())
        && !u.starts_with("discord-")
        && !u.starts_with("local-");
    ok.then_some(u)
}

pub const USERNAME_RULE: &str = "username: 2 to 32 characters among a-z 0-9 . _ - with at least one letter, \
                                 not starting with discord- or local-";

/// Generated password: 100 bits, without look-alike characters, in groups of five.
pub fn generate() -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut out = String::with_capacity(23);
    for (i, b) in random_bytes::<20>().iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push('-');
        }
        out.push(ALPHABET[usize::from(b & 31)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_format_and_dummy_parameters() {
        let h = hash_blocking("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{h}");
        assert!(verify_blocking("correct horse battery", &h) && !verify_blocking("correct horse batterz", &h));
        // Same parameters and sizes: the dummy costs what a real hash costs
        assert_eq!(DUMMY.rsplit_once("$c29t").unwrap().0, h.rsplitn(3, '$').nth(2).unwrap());
        assert_eq!(DUMMY.len(), h.len());
        assert!(PasswordHash::new(DUMMY).is_ok());
        assert!(!verify_blocking("not a password", "garbage"));
    }

    #[tokio::test]
    async fn concurrency_is_bounded() {
        let h = Hasher::default();
        // Every admission taken: refused at once, no hash started
        let all = h.admitted.clone().try_acquire_many_owned((PARALLEL + QUEUE) as u32).unwrap();
        assert!(h.hash("correct horse battery").await.is_err());
        assert!(h.verify("x", None).await.is_err());
        assert_eq!(h.runs(), 0);
        drop(all);
        assert!(PARALLEL * MEMORY_KIB as usize <= 48 * 1024, "fits a 256 MB container");
        assert!(!h.verify("x", None).await.unwrap());
        assert!(!h.verify(&"x".repeat(MAX_BYTES + 1), Some(DUMMY)).await.unwrap());
        assert_eq!(h.runs(), 2, "one computation each, even without a stored hash");
        assert_eq!(h.admitted.available_permits(), PARALLEL + QUEUE, "permits given back");
    }

    #[test]
    fn policy() {
        assert_eq!(check_policy("short", "bob"), Err(Weak::TooShort));
        assert_eq!(check_policy(&"abcdef".repeat(60), "bob"), Err(Weak::TooLong));
        assert_eq!(check_policy("aaaaaaaaaaaaaaa", "bob"), Err(Weak::TooSimple));
        assert_eq!(check_policy("Administrator", "administrator"), Err(Weak::TooSimple));
        assert_eq!(check_policy("correct horse battery", "bob"), Ok(()));
        for _ in 0..50 {
            let p = generate();
            assert!(p.len() == 23 && check_policy(&p, "bob").is_ok(), "{p}");
        }
    }

    #[test]
    fn usernames() {
        assert_eq!(normalize_username(" Alice.B-1 ").as_deref(), Some("alice.b-1"));
        for bad in ["", "a", ".a", "-ab", "a b", "é-accent", "100000000000000001", "discord-1", "local-x", "a,b", "a/b", "<b>"] {
            assert!(normalize_username(bad).is_none(), "{bad}");
        }
        assert!(normalize_username(&"a".repeat(33)).is_none());
    }
}
