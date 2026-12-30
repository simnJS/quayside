//! Budget mémoire commun des messages en cours de réception (contenu après DATA), compté en Kio.
//!
//! - une réservation suit le contenu réellement gardé : une taille annoncée (`SIZE=`) ne réserve rien ;
//! - un réseau (/24 en IPv4, /64 en IPv6) tient au plus la place d'un message de taille maximale ;
//! - le budget vaut au moins deux fois cette part ;
//! - le dernier huitième est gardé aux réseaux qui tiennent peu de mémoire : le courrier ordinaire passe toujours
//!   pendant que de gros messages arrivent.
//!
//! Les réseaux de confiance ne sont limités que par le budget entier.

use super::net_of;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// Budget minimal ; plus grand si `MAIL_MAX_MESSAGE` le demande
const MIN_TOTAL: usize = 64 << 20;

/// Budget en octets pour des messages de `max_message` octets au plus
pub const fn total(max_message: usize) -> usize {
    let two = max_message.saturating_mul(2);
    if two > MIN_TOTAL { two } else { MIN_TOTAL }
}

#[derive(Default)]
struct Held {
    used: usize,
    /// Réseau → Kio tenus (réseaux de confiance non comptés)
    per_net: HashMap<IpAddr, usize>,
}

pub struct DataBudget {
    total: usize,
    /// Part maximale d'un réseau
    share: usize,
    /// Fin du budget, ouverte seulement aux réseaux qui tiennent au plus `small`
    reserve: usize,
    small: usize,
    held: Mutex<Held>,
}

impl DataBudget {
    pub fn new(max_message: usize) -> Self {
        let share = max_message.div_ceil(1024);
        let total = total(max_message).div_ceil(1024);
        let reserve = total / 8;
        Self { total, share, reserve, small: reserve / 16, held: Mutex::new(Held::default()) }
    }

    /// Kio que `net` peut encore prendre (`None` = réseau de confiance)
    fn room_in(&self, held: &Held, net: Option<IpAddr>) -> usize {
        let free = self.total - held.used;
        let Some(net) = net else { return free };
        let mine = held.per_net.get(&net).copied().unwrap_or(0);
        let open = free.saturating_sub(self.reserve);
        let last = self.small.saturating_sub(mine).min(free);
        open.max(last).min(self.share.saturating_sub(mine))
    }

    /// Kio que cette adresse peut prendre en ce moment
    pub fn room(&self, ip: IpAddr, trusted: bool) -> usize {
        self.room_in(&self.held.lock().expect("budget"), (!trusted).then(|| net_of(ip)))
    }

    /// Réservation vide, à étendre avec le contenu reçu ; rendue quand elle est abandonnée
    pub fn reservation(self: &Arc<Self>, ip: IpAddr, trusted: bool) -> Reservation {
        Reservation { budget: self.clone(), net: (!trusted).then(|| net_of(ip)), kib: 0 }
    }

    /// Kio tenus en tout
    #[cfg(test)]
    pub fn used(&self) -> usize {
        self.held.lock().expect("budget").used
    }
}

/// Mémoire tenue par un message
pub struct Reservation {
    budget: Arc<DataBudget>,
    net: Option<IpAddr>,
    kib: usize,
}

impl Reservation {
    /// Ajuste la réservation à `kib` ; `false` = pas assez de place, rien n'a changé
    pub fn resize(&mut self, kib: usize) -> bool {
        if kib == self.kib {
            return true;
        }
        let mut held = self.budget.held.lock().expect("budget");
        if kib > self.kib && kib - self.kib > self.budget.room_in(&held, self.net) {
            return false;
        }
        held.used = held.used - self.kib + kib;
        if let Some(net) = self.net {
            let mine = held.per_net.entry(net).or_default();
            *mine = *mine - self.kib + kib;
            if *mine == 0 {
                held.per_net.remove(&net);
            }
        }
        self.kib = kib;
        true
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.resize(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1024;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn part_d_un_reseau() {
        let b = Arc::new(DataBudget::new(50 << 20));
        // Un message de taille maximale tient toujours dans la part d'un réseau
        assert_eq!(b.room(ip("192.0.2.1"), false), 50 * MIB);
        let mut a = b.reservation(ip("192.0.2.1"), false);
        assert!(a.resize(30 * MIB));
        // Même /24 : part commune
        let mut c = b.reservation(ip("192.0.2.200"), false);
        assert!(!c.resize(21 * MIB));
        assert!(c.resize(20 * MIB));
        assert_eq!(b.room(ip("192.0.2.3"), false), 0);
        assert_eq!(b.used(), 50 * MIB, "un refus ne prend rien");
        // Les autres réseaux gardent de la place pour de gros messages
        assert!(b.room(ip("198.51.100.1"), false) >= 37 * MIB);
        drop(a);
        assert_eq!(b.room(ip("192.0.2.3"), false), 30 * MIB, "part rendue");
        drop(c);
        assert_eq!(b.used(), 0);
        assert!(b.held.lock().unwrap().per_net.is_empty());
    }

    #[test]
    fn ipv6_par_64() {
        let b = Arc::new(DataBudget::new(50 << 20));
        let mut a = b.reservation(ip("2001:db8:1:2::1"), false);
        assert!(a.resize(50 * MIB));
        assert_eq!(b.room(ip("2001:db8:1:2:ffff:ffff:ffff:ffff"), false), 0, "même /64");
        assert!(b.room(ip("2001:db8:1:3::1"), false) > 0, "autre /64");
    }

    #[test]
    fn courrier_ordinaire_toujours_recu() {
        let b = Arc::new(DataBudget::new(50 << 20));
        let mut big: Vec<_> = (1..=4u8).map(|n| b.reservation(ip(&format!("203.0.{n}.1")), false)).collect();
        for r in &mut big {
            // Chacun prend tout ce qu'il peut
            let mut kib = 0;
            while r.resize(kib + 64) {
                kib += 64;
            }
        }
        // Un autre réseau dépose encore des messages ordinaires, pas un gros
        let mut r = b.reservation(ip("198.51.100.1"), false);
        assert!(!r.resize(20 * MIB));
        assert!(r.resize(500));
    }

    #[test]
    fn reseau_de_confiance_et_petit_budget() {
        let b = Arc::new(DataBudget::new(1 << 20));
        assert_eq!(b.room(ip("127.0.0.1"), true), 64 * MIB);
        let mut t = b.reservation(ip("127.0.0.1"), true);
        assert!(t.resize(64 * MIB));
        assert!(!t.resize(64 * MIB + 1), "jamais plus que le budget");
        assert_eq!(b.room(ip("192.0.2.1"), false), 0);
        assert!(t.resize(0));
        assert_eq!(b.room(ip("192.0.2.1"), false), MIB);
    }
}
