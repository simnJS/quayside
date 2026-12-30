//! SMTP entrant (port 25 de l'hôte → `MAIL_SMTP_LISTEN`) : réception pour les domaines locaux seulement,
//! jamais de relais, pas d'AUTH (le webmail du hub envoie par l'API interne).
//!
//! - `session` : dialogue SMTP (PIPELINING, STARTTLS, SIZE, 8BITMIME, SMTPUTF8, ENHANCEDSTATUSCODES) ;
//! - `data` : lecture du message, refus des LF / CR nus (SMTP smuggling) ;
//! - `checks` : iprev, SPF, DKIM, DMARC (mail-auth), en-têtes ajoutés ;
//! - `budget` : mémoire commune des messages en cours de réception, partagée entre les réseaux ;
//! - ici : limites de connexions (par IP, par /24 ou /64, en tout) et de débit, bannissements (mémoire + table
//!   `smtp_bans`).
//!
//! Bannissements : une tentative AUTH ou une commande HTTP = robot, 24 h tout de suite ; LF nus et trop d'erreurs
//! = fautes, 3 fautes en 1 h = bannissement (1 h, puis ×4 à chaque récidive, 7 jours au plus) ; 10 connexions sans
//! EHLO en 10 min = 1 h. Relais refusés et destinataires inconnus ne bannissent jamais (sinon un tiers ferait
//! bannir les serveurs de Gmail ou d'Outlook en leur faisant livrer des adresses fausses) : la session est seulement
//! coupée après trop de refus. Une IP bannie reçoit 421 (temporaire). Les réseaux de confiance
//! (`MAIL_TRUSTED_NETWORKS`) ne sont jamais bannis ni limités.

pub mod budget;
pub mod checks;
pub mod data;
pub mod session;

use crate::config::Config;
use crate::store::{Store, now};
use crate::{Ctx, SharedCtx};
use anyhow::Result;
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// Connexions simultanées, en tout, par IP et par réseau (/24 en IPv4, /64 en IPv6)
const MAX_CONNECTIONS: usize = 200;
const MAX_PER_IP: usize = 5;
const MAX_PER_NET: usize = 20;
/// Messages par IP et par minute
const MAX_MESSAGES_PER_MINUTE: u32 = 30;
/// Fautes avant bannissement, dans la fenêtre
const FAULTS_BEFORE_BAN: usize = 3;
const FAULT_WINDOW: i64 = 3600;
/// Connexions sans EHLO avant bannissement, dans la fenêtre
const SILENT_BEFORE_BAN: usize = 10;
const SILENT_WINDOW: i64 = 600;
/// Durée de base d'un bannissement pour fautes, et maximale
const BAN_BASE: i64 = 3600;
const BAN_MAX: i64 = 7 * 86_400;
/// Robot avéré (AUTH, HTTP)
const BAN_ROBOT: i64 = 86_400;
/// Entrées mémorisées par table (au-delà, les plus vieilles sont oubliées au ménage)
const MAX_TRACKED: usize = 20_000;

pub fn schema(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS smtp_bans (
            ip TEXT PRIMARY KEY,
            until INTEGER NOT NULL,
            reason TEXT NOT NULL,
            hits INTEGER NOT NULL DEFAULT 1,
            updated INTEGER NOT NULL
         ) WITHOUT ROWID;",
    )?;
    Ok(())
}

/// Faute d'un client SMTP
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Tentative d'authentification sur le port 25 (jamais annoncée)
    Auth,
    /// Commande HTTP : scanner
    Http,
    /// LF ou CR nu (tentative de smuggling ou logiciel cassé)
    BareNewline,
    /// Trop d'erreurs de syntaxe
    Errors,
}

impl Fault {
    fn name(self) -> &'static str {
        match self {
            Fault::Auth => "auth",
            Fault::Http => "http",
            Fault::BareNewline => "LF nu",
            Fault::Errors => "erreurs",
        }
    }
}

#[derive(Default)]
struct Inner {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
    /// Réseau (/24, /64) → connexions
    per_net: HashMap<IpAddr, usize>,
    /// IP → (fin du bannissement, récidives)
    bans: HashMap<IpAddr, (i64, i64)>,
    /// IP → horodatages des fautes récentes
    faults: HashMap<IpAddr, Vec<i64>>,
    /// IP → horodatages des connexions sans EHLO
    silent: HashMap<IpAddr, Vec<i64>>,
    /// IP → (minute, messages)
    rate: HashMap<IpAddr, (i64, u32)>,
}

/// État partagé du SMTP entrant
pub struct Shared {
    trusted: Vec<(IpAddr, u8)>,
    /// Vérifications DNS (SPF, DKIM, DMARC, iprev, DNSBL) ; coupées si `MAIL_DNS=none`
    pub dns_checks: bool,
    /// Mémoire des messages en cours de réception
    data_budget: Arc<budget::DataBudget>,
    inner: Mutex<Inner>,
}

/// Réseau d'une IP pour les limites de connexions et de mémoire : /24 en IPv4, /64 en IPv6
pub fn net_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(a) => IpAddr::V4((u32::from(a) & 0xffff_ff00).into()),
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) & !((1u128 << 64) - 1)).into()),
    }
}

/// Réseau CIDR (`10.0.0.0/8`, `::1/128`, ou une adresse seule)
pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, bits) = match s.split_once('/') {
        Some((ip, b)) => (ip.trim().parse::<IpAddr>().ok()?, b.trim().parse::<u8>().ok()?),
        None => {
            let ip = s.trim().parse::<IpAddr>().ok()?;
            (ip, if ip.is_ipv4() { 32 } else { 128 })
        }
    };
    (bits <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, bits))
}

pub fn in_cidr(ip: IpAddr, (net, bits): (IpAddr, u8)) -> bool {
    match (ip.to_canonical(), net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => bits == 0 || (u32::from(a) ^ u32::from(n)) >> (32 - u32::from(bits)) == 0,
        (IpAddr::V6(a), IpAddr::V6(n)) => bits == 0 || (u128::from(a) ^ u128::from(n)) >> (128 - u32::from(bits)) == 0,
        _ => false,
    }
}

/// Place occupée dans les compteurs de connexions, rendue à la fin de la session
pub struct ConnGuard {
    shared: Arc<Ctx>,
    ip: IpAddr,
}

fn release(map: &mut HashMap<IpAddr, usize>, k: IpAddr) {
    if let Some(n) = map.get_mut(&k) {
        *n -= 1;
        if *n == 0 {
            map.remove(&k);
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut g = self.shared.smtp.inner.lock().expect("smtp");
        g.total = g.total.saturating_sub(1);
        release(&mut g.per_ip, self.ip);
        release(&mut g.per_net, net_of(self.ip));
    }
}

fn prune_times(v: &mut Vec<i64>, since: i64) {
    v.retain(|t| *t >= since);
}

impl Shared {
    pub fn new(cfg: &Config) -> Self {
        Self {
            trusted: cfg.trusted_networks.iter().filter_map(|n| parse_cidr(n)).collect(),
            dns_checks: cfg.dns != "none",
            data_budget: Arc::new(budget::DataBudget::new(cfg.max_message)),
            inner: Mutex::new(Inner::default()),
        }
    }

    pub fn trusted(&self, ip: IpAddr) -> bool {
        self.trusted.iter().any(|n| in_cidr(ip, *n))
    }

    /// Recharge les bannissements en cours depuis la table
    pub fn load(&self, c: &Connection) -> Result<usize> {
        let mut st = c.prepare("SELECT ip, until, hits FROM smtp_bans WHERE until > ?1")?;
        let rows: Vec<(String, i64, i64)> =
            st.query_map([now()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        let mut g = self.inner.lock().expect("smtp");
        for (ip, until, hits) in &rows {
            if let Ok(ip) = ip.parse() {
                g.bans.insert(ip, (*until, *hits));
            }
        }
        Ok(rows.len())
    }

    pub fn is_banned(&self, ip: IpAddr) -> bool {
        let g = self.inner.lock().expect("smtp");
        g.bans.get(&ip).is_some_and(|(until, _)| *until > now())
    }

    /// Réserve une place de connexion ; `Err` = trop de connexions (globales, de cette IP ou de son réseau)
    pub fn connect(ctx: &SharedCtx, ip: IpAddr) -> Result<ConnGuard, &'static str> {
        let mut g = ctx.smtp.inner.lock().expect("smtp");
        if g.total >= MAX_CONNECTIONS {
            return Err("too many connections, try again later");
        }
        let net = net_of(ip);
        if !ctx.smtp.trusted(ip) {
            if g.per_ip.get(&ip).copied().unwrap_or(0) >= MAX_PER_IP {
                return Err("too many connections from your address");
            }
            if g.per_net.get(&net).copied().unwrap_or(0) >= MAX_PER_NET {
                return Err("too many connections from your network");
            }
        }
        *g.per_ip.entry(ip).or_default() += 1;
        *g.per_net.entry(net).or_default() += 1;
        g.total += 1;
        Ok(ConnGuard { shared: ctx.clone(), ip })
    }

    /// Place pour un message de `size` octets de cette IP en ce moment (rien n'est réservé)
    pub fn has_room(&self, ip: IpAddr, size: usize) -> bool {
        size.div_ceil(1024) <= self.data_budget.room(ip, self.trusted(ip))
    }

    /// Réservation de mémoire pour un message de cette IP, vide au départ
    pub fn reservation(&self, ip: IpAddr) -> budget::Reservation {
        self.data_budget.reservation(ip, self.trusted(ip))
    }

    /// Compte un message de cette IP ; `false` = débit dépassé pour cette minute
    pub fn allow_message(&self, ip: IpAddr) -> bool {
        if self.trusted(ip) {
            return true;
        }
        let minute = now() / 60;
        let mut g = self.inner.lock().expect("smtp");
        let e = g.rate.entry(ip).or_insert((minute, 0));
        if e.0 != minute {
            *e = (minute, 0);
        }
        e.1 += 1;
        e.1 <= MAX_MESSAGES_PER_MINUTE
    }

    /// Bannit `ip` : `secs` pour un robot avéré, sinon durée qui croît avec les récidives. Renvoie la fin.
    pub fn ban(&self, store: &Store, ip: IpAddr, reason: &str, secs: Option<i64>) -> Option<i64> {
        if self.trusted(ip) {
            return None;
        }
        let t = now();
        let (until, hits) = {
            let mut g = self.inner.lock().expect("smtp");
            let hits = g.bans.get(&ip).map(|(_, h)| h + 1).unwrap_or(1);
            let dur = secs.unwrap_or_else(|| (BAN_BASE << (2 * (hits - 1).clamp(0, 8))).min(BAN_MAX));
            let until = t + dur;
            g.bans.insert(ip, (until, hits));
            g.faults.remove(&ip);
            g.silent.remove(&ip);
            (until, hits)
        };
        tracing::warn!("smtp: {ip} banned for {} h ({reason}, repeat {hits})", (until - t + 1799) / 3600);
        let (store, reason) = (store.clone(), reason.to_string());
        tokio::task::spawn_blocking(move || {
            let r = store.write_sync(|tx| {
                tx.execute(
                    "INSERT INTO smtp_bans (ip, until, reason, hits, updated) VALUES (?1, ?2, ?3, 1, ?4)
                     ON CONFLICT (ip) DO UPDATE SET until = excluded.until, reason = excluded.reason, hits = hits + 1,
                     updated = excluded.updated",
                    params![ip.to_string(), until, reason, now()],
                )?;
                Ok(())
            });
            if let Err(e) = r {
                tracing::error!("smtp: ban of {ip} not stored: {e:#}");
            }
        });
        Some(until)
    }

    /// Note une faute ; `true` si l'IP est maintenant bannie
    pub fn fault(&self, store: &Store, ip: IpAddr, f: Fault) -> bool {
        if self.trusted(ip) {
            return false;
        }
        if matches!(f, Fault::Auth | Fault::Http) {
            return self.ban(store, ip, f.name(), Some(BAN_ROBOT)).is_some();
        }
        let t = now();
        let n = {
            let mut g = self.inner.lock().expect("smtp");
            let v = g.faults.entry(ip).or_default();
            prune_times(v, t - FAULT_WINDOW);
            v.push(t);
            v.len()
        };
        n >= FAULTS_BEFORE_BAN && self.ban(store, ip, f.name(), None).is_some()
    }

    /// Note une connexion fermée sans EHLO ni HELO ; `true` si l'IP est maintenant bannie
    pub fn silent(&self, store: &Store, ip: IpAddr) -> bool {
        if self.trusted(ip) {
            return false;
        }
        let t = now();
        let n = {
            let mut g = self.inner.lock().expect("smtp");
            let v = g.silent.entry(ip).or_default();
            prune_times(v, t - SILENT_WINDOW);
            v.push(t);
            v.len()
        };
        n >= SILENT_BEFORE_BAN && self.ban(store, ip, "connections without EHLO", Some(BAN_BASE)).is_some()
    }

    /// Ménage : bannissements expirés, compteurs anciens ; mémoire bornée
    pub fn prune(&self) {
        let t = now();
        let mut g = self.inner.lock().expect("smtp");
        // Un bannissement expiré garde son nombre de récidives un jour (escalade), puis est oublié
        g.bans.retain(|_, (until, _)| *until > t - 86_400);
        g.faults.retain(|_, v| {
            prune_times(v, t - FAULT_WINDOW);
            !v.is_empty()
        });
        g.silent.retain(|_, v| {
            prune_times(v, t - SILENT_WINDOW);
            !v.is_empty()
        });
        g.rate.retain(|_, (minute, _)| *minute >= t / 60 - 1);
        for m in [g.faults.len(), g.silent.len(), g.rate.len()] {
            if m > MAX_TRACKED {
                tracing::warn!("smtp: {m} IP addresses tracked, counters reset");
                g.faults.clear();
                g.silent.clear();
                g.rate.clear();
                break;
            }
        }
    }
}

/// Fournit la configuration TLS du moment (certificats rechargeables)
pub type TlsProvider = Arc<dyn Fn(&Ctx) -> Option<Arc<rustls::ServerConfig>> + Send + Sync>;

pub async fn run(ctx: SharedCtx, listener: tokio::net::TcpListener) -> Result<()> {
    accept_loop(ctx, listener, Arc::new(|ctx: &Ctx| ctx.tls.server_config())).await
}

/// Refuse une connexion avec une réponse SMTP puis la ferme (sans rien lire)
async fn refuse(mut stream: tokio::net::TcpStream, line: String) {
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = stream.write_all(line.as_bytes()).await;
        let _ = stream.shutdown().await;
    })
    .await;
}

pub async fn accept_loop(ctx: SharedCtx, listener: tokio::net::TcpListener, tls: TlsProvider) -> Result<()> {
    {
        let s = ctx.store.clone();
        let c = ctx.clone();
        match tokio::task::spawn_blocking(move || s.read_sync(|db| c.smtp.load(db))).await? {
            Ok(0) => {}
            Ok(n) => tracing::info!("smtp: {n} current ban(s) loaded"),
            Err(e) => tracing::error!("smtp: cannot read the bans: {e:#}"),
        }
    }
    let c = ctx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        loop {
            tick.tick().await;
            c.smtp.prune();
            let s = c.store.clone();
            let _ = tokio::task::spawn_blocking(move || {
                s.write_sync(|tx| Ok(tx.execute("DELETE FROM smtp_bans WHERE until < ?1", [now() - 30 * 86_400])?))
            })
            .await;
        }
    });
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                // Plus de descripteurs, etc. : on souffle un peu au lieu de tourner à vide
                tracing::error!("smtp: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let ip = peer.ip().to_canonical();
        let _ = stream.set_nodelay(true);
        if ctx.smtp.is_banned(ip) {
            // Temporaire : un expéditeur légitime (IP partagée) réessaiera plus tard au lieu de renvoyer le message
            tokio::spawn(refuse(stream, format!("421 4.7.0 {} Access temporarily denied\r\n", ctx.cfg.hostname)));
            continue;
        }
        let guard = match Shared::connect(&ctx, ip) {
            Ok(g) => g,
            Err(msg) => {
                tokio::spawn(refuse(stream, format!("421 4.7.0 {} {msg}\r\n", ctx.cfg.hostname)));
                continue;
            }
        };
        let tls_config = tls(&ctx);
        let c = ctx.clone();
        tokio::spawn(async move {
            session::handle(c, stream, ip, tls_config).await;
            drop(guard);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reseaux() {
        let n = parse_cidr("172.16.0.0/12").unwrap();
        assert!(in_cidr("172.18.0.2".parse().unwrap(), n));
        assert!(!in_cidr("172.32.0.1".parse().unwrap(), n));
        assert!(in_cidr("::ffff:172.18.0.2".parse().unwrap(), n), "IPv4 mappée en IPv6");
        assert!(in_cidr("::1".parse().unwrap(), parse_cidr("::1/128").unwrap()));
        assert!(in_cidr("8.8.8.8".parse().unwrap(), parse_cidr("0.0.0.0/0").unwrap()));
        assert_eq!(parse_cidr("10.0.0.1"), Some(("10.0.0.1".parse().unwrap(), 32)));
        assert_eq!(parse_cidr("10.0.0.0/33"), None);
        assert_eq!(parse_cidr("x"), None);
        assert_eq!(net_of("192.0.2.77".parse().unwrap()), "192.0.2.0".parse::<IpAddr>().unwrap());
        assert_eq!(net_of("::ffff:192.0.2.77".parse().unwrap()), "192.0.2.0".parse::<IpAddr>().unwrap());
        assert_eq!(net_of("2001:db8:1:2:3:4:5:6".parse().unwrap()), "2001:db8:1:2::".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn limites_par_ip_et_par_reseau() {
        let d = crate::store::testing::TempDir::new("limites");
        let ctx = crate::serve::context(Config::test(&d.0)).unwrap();
        let ip = |n: u8| -> IpAddr { format!("192.0.2.{n}").parse().unwrap() };
        let mut held = Vec::new();
        for _ in 0..MAX_PER_IP {
            held.push(Shared::connect(&ctx, ip(1)).unwrap());
        }
        assert_eq!(Shared::connect(&ctx, ip(1)).err(), Some("too many connections from your address"));
        // Même /24 : 20 connexions en tout, quelle que soit l'IP
        for n in 0..(MAX_PER_NET - MAX_PER_IP) as u8 {
            held.push(Shared::connect(&ctx, ip(10 + n)).unwrap());
        }
        assert_eq!(Shared::connect(&ctx, ip(200)).err(), Some("too many connections from your network"));
        assert!(Shared::connect(&ctx, "198.51.100.1".parse().unwrap()).is_ok(), "autre réseau");
        held.pop();
        assert!(Shared::connect(&ctx, ip(200)).is_ok(), "place rendue");
    }

    #[tokio::test]
    async fn fautes_et_bannissements() {
        let d = crate::store::testing::TempDir::new("bans");
        let mut cfg = Config::test(&d.0);
        cfg.trusted_networks = vec!["10.0.0.0/8".into()];
        let store = Store::open(&d.0).unwrap();
        let s = Shared::new(&cfg);
        let (a, b, t): (IpAddr, IpAddr, IpAddr) =
            ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap(), "10.1.1.1".parse().unwrap());
        assert!(!s.fault(&store, a, Fault::BareNewline) && !s.fault(&store, a, Fault::Errors));
        assert!(s.fault(&store, a, Fault::Errors), "3e faute");
        assert!(s.is_banned(a));
        assert!(s.fault(&store, b, Fault::Auth), "robot : tout de suite");
        assert!(!s.fault(&store, t, Fault::Http) && !s.is_banned(t), "réseau de confiance");
        for _ in 0..SILENT_BEFORE_BAN - 1 {
            assert!(!s.silent(&store, "192.0.2.3".parse().unwrap()));
        }
        assert!(s.silent(&store, "192.0.2.3".parse().unwrap()));
        // Débit
        for _ in 0..MAX_MESSAGES_PER_MINUTE {
            assert!(s.allow_message(a));
        }
        assert!(!s.allow_message(a));
        // Escalade : la récidive dure plus longtemps
        let first = s.ban(&store, "192.0.2.9".parse().unwrap(), "test", None).unwrap();
        let second = s.ban(&store, "192.0.2.9".parse().unwrap(), "test", None).unwrap();
        assert!(second - now() >= 4 * (first - now()) - 2);
        // Persistance : rechargés depuis la table
        tokio::time::sleep(Duration::from_millis(200)).await;
        let s2 = Shared::new(&cfg);
        assert!(store.read_sync(|c| s2.load(c)).unwrap() >= 3);
        assert!(s2.is_banned(b));
        s.prune();
        assert!(s.is_banned(a));
    }
}
