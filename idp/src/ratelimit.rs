//! Limitation de débit par IP (GCRA, comme l'ancienne version sur governor) + plafond global par catégorie.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// GCRA : `tat` = heure d'arrivée théorique de la prochaine requête ; refus si elle dépasse maintenant + tolérance.
struct Gcra {
    interval: Duration,
    tolerance: Duration,
}

impl Gcra {
    fn new(per_minute: u32, burst: u32) -> Self {
        let interval = Duration::from_secs(60) / per_minute.max(1);
        Self { interval, tolerance: interval * (burst.max(1) - 1) }
    }

    fn check(&self, tat: &mut Instant, now: Instant) -> bool {
        let start = (*tat).max(now);
        if start.duration_since(now) > self.tolerance {
            return false;
        }
        *tat = start + self.interval;
        true
    }
}

/// One GCRA per key
struct Keyed<K> {
    rate: Gcra,
    seen: Mutex<HashMap<K, Instant>>,
}

impl<K: Eq + Hash> Keyed<K> {
    fn new(per_minute: u32, burst: u32) -> Self {
        Self { rate: Gcra::new(per_minute, burst), seen: Mutex::new(HashMap::new()) }
    }

    fn check(&self, key: K, now: Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        self.rate.check(seen.entry(key).or_insert(now), now)
    }

    /// Forgets the keys back to their initial state (no debt left)
    fn retain_recent(&self) {
        let now = Instant::now();
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, tat| *tat > now);
    }
}

/// An IPv6 client owns at least a /64: counted as one, or it would have as many fresh addresses as it likes.
fn ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & (u128::MAX << 64)).into()),
    }
}

pub struct Limit {
    ips: Keyed<IpAddr>,
    global: Gcra,
    global_tat: Mutex<Instant>,
}

impl Limit {
    fn new(per_minute: u32, burst: u32, global_per_minute: u32) -> Self {
        Self {
            ips: Keyed::new(per_minute, burst),
            global: Gcra::new(global_per_minute, global_per_minute / 4),
            global_tat: Mutex::new(Instant::now()),
        }
    }

    pub fn check(&self, ip: Option<IpAddr>) -> bool {
        let now = Instant::now();
        let ip_ok = ip.is_none_or(|ip| self.ips.check(ip_key(ip), now));
        ip_ok && self.global.check(&mut self.global_tat.lock().unwrap_or_else(|e| e.into_inner()), now)
    }

    fn retain_recent(&self) {
        self.ips.retain_recent();
    }
}

/// Password attempts on one account, wherever they come from.
pub struct AccountLimit(Keyed<Vec<u8>>);

impl AccountLimit {
    fn new(per_minute: u32, burst: u32) -> Self {
        Self(Keyed::new(per_minute, burst))
    }

    /// Sign-in form. Keyed by the digest of the typed username, whether or not it exists: being limited says nothing
    /// about it.
    pub fn check_sign_in(&self, username: &str) -> bool {
        self.0.check(crate::crypto::sha256(format!("sign-in:{}", username.trim().to_lowercase()).as_bytes()), Instant::now())
    }

    /// Current password asked again on the account page. Counted apart: a stranger hammering the sign-in form must not
    /// keep the owner, already signed in, from changing the password.
    pub fn check_reauth(&self, user_id: i64) -> bool {
        self.0.check(crate::crypto::sha256(format!("reauth:{user_id}").as_bytes()), Instant::now())
    }
}

#[derive(Clone)]
pub struct Limits {
    /// Écran de connexion, démarrage/retour Discord, /authorize, /fa/start, /_id/callback
    pub login: Arc<Limit>,
    /// /token, /revoke, /userinfo
    pub token: Arc<Limit>,
    /// forward-auth sans session valide (les requêtes authentifiées ne sont pas limitées)
    pub forward_fail: Arc<Limit>,
    /// Every form that checks a password or the setup token
    pub password: Arc<Limit>,
    /// Password attempts per account (5 per minute after 10: about 7,000 a day at most, against 12 characters)
    pub account: Arc<AccountLimit>,
}

impl Limits {
    pub fn new() -> Self {
        Self {
            login: Arc::new(Limit::new(30, 20, 3000)),
            token: Arc::new(Limit::new(120, 40, 12000)),
            forward_fail: Arc::new(Limit::new(300, 100, 30000)),
            password: Arc::new(Limit::new(10, 15, 600)),
            account: Arc::new(AccountLimit::new(5, 10)),
        }
    }

    pub fn retain_recent(&self) {
        for l in [&self.login, &self.token, &self.forward_fail, &self.password] {
            l.retain_recent();
        }
        self.account.0.retain_recent();
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_ip_burst_then_blocked() {
        let l = Limit::new(10, 3, 100000);
        let a: IpAddr = "1.2.3.4".parse().unwrap();
        let b: IpAddr = "5.6.7.8".parse().unwrap();
        assert!(l.check(Some(a)) && l.check(Some(a)) && l.check(Some(a)));
        assert!(!l.check(Some(a)), "4e requête immédiate refusée");
        assert!(l.check(Some(b)), "autre IP non affectée");
    }

    #[test]
    fn ipv6_counted_by_64() {
        let l = Limit::new(10, 1, 100000);
        assert!(l.check(Some("2001:db8:1:2::1".parse().unwrap())));
        assert!(!l.check(Some("2001:db8:1:2:ffff::9".parse().unwrap())), "same /64");
        assert!(l.check(Some("2001:db8:1:3::1".parse().unwrap())), "another /64");
    }

    #[test]
    fn account_limit_ignores_case_and_origin() {
        let l = AccountLimit::new(5, 2);
        assert!(l.check_sign_in("alice") && l.check_sign_in(" Alice "));
        assert!(!l.check_sign_in("ALICE"));
        assert!(l.check_sign_in("bob"));
        // The account page has its own allowance, whatever is typed in the sign-in form
        assert!(!l.check_sign_in("alice") && l.check_reauth(1) && l.check_reauth(1) && !l.check_reauth(1));
    }

    #[test]
    fn gcra_refills_over_time() {
        let g = Gcra::new(60, 2);
        let t0 = Instant::now();
        let mut tat = t0;
        assert!(g.check(&mut tat, t0) && g.check(&mut tat, t0));
        assert!(!g.check(&mut tat, t0), "rafale de 2 épuisée");
        assert!(!g.check(&mut tat, t0 + Duration::from_millis(500)));
        assert!(g.check(&mut tat, t0 + Duration::from_secs(1)), "une requête par seconde rendue");
    }

    #[test]
    fn global_cap() {
        let l = Limit::new(1000, 1000, 8);
        let n = (0..20u8).filter(|i| l.check(Some(IpAddr::from([10, 0, 0, *i])))).count();
        assert_eq!(n, 2, "plafond global : rafale de global/4 quelle que soit l'IP");
    }

    #[test]
    fn retain_forgets_idle_ips() {
        let l = Limit::new(60, 5, 100000);
        l.check(Some("1.2.3.4".parse().unwrap()));
        l.ips.seen.lock().unwrap().insert("5.6.7.8".parse().unwrap(), Instant::now() - Duration::from_secs(5));
        l.retain_recent();
        assert_eq!(l.ips.seen.lock().unwrap().len(), 1);
    }
}
