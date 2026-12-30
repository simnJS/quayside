//! Mémoire du serveur mail, pour un conteneur de 256 Mio. Au pire, tout à la fois :
//!
//! | Part | Mio | Compté par |
//! |---|---|---|
//! | messages en cours de réception (`MAIL_MAX_MESSAGE` par défaut) | 100 | `smtp::budget` |
//! | API : petites demandes | 16 | `Allowance` |
//! | API : grandes demandes, relectures de la file d'envoi | 104 | `Allowance` |
//! | reste : programme, SQLite, connexions, envois sortants (lus par morceaux) | 36 | `REST` |
//!
//! Un `MAIL_MAX_MESSAGE` de plus de 50 Mio demande un conteneur plus grand : trois fois ce qui dépasse (deux pour la
//! réception, une pour la grande voie, où un tel message doit pouvoir être relu).
//!
//! `Allowance` est commune à toutes les demandes de l'API. Chacune tient une `Claim` :
//!
//! - elle grandit avec ce qui est réellement en mémoire (corps, valeurs, message relu, réponse) et n'est rendue qu'une
//!   fois la réponse envoyée ou abandonnée ;
//! - jusqu'à `SMALL`, elle est prise dans une voie à part : les demandes ordinaires n'attendent pas les grandes ;
//! - un utilisateur a une part de chaque voie, il reste donc toujours de la place aux autres ;
//! - une demande n'attend de la place qu'en tenant au plus son corps, et pour un temps borné : si elle ne peut plus
//!   grandir en cours de route, elle rend ce qu'elle a construit avant d'attendre (`jmap::api`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::{Instant, timeout_at};

const MIB: usize = 1 << 20;
pub const CONTAINER: usize = 256 * MIB;
/// Taille d'un message par défaut (`MAIL_MAX_MESSAGE`)
const MAX_MESSAGE: usize = 50 * MIB;
const REST: usize = 36 * MIB;

const SMALL_LANE: usize = 16 * MIB;
const LARGE_LANE: usize = 104 * MIB;
/// Part d'un utilisateur dans chaque voie. Dans la grande : une conversation de 500 messages de 100 Ko, ou un brouillon
/// avec 50 Mo de pièces jointes (66 Mio une fois encodées). Les deux grandissent avec `MAIL_MAX_MESSAGE`.
const USER_SMALL: usize = 4 * MIB;
const USER_LARGE: usize = 72 * MIB;
const _: () = assert!(crate::smtp::budget::total(MAX_MESSAGE) + SMALL_LANE + LARGE_LANE + REST <= CONTAINER);

/// Taille d'une petite demande
const SMALL: usize = 2 * MIB;
/// Une demande grandit par pas
const STEP: usize = 64 << 10;
/// Coût fixe d'une demande en cours, morceaux de la réponse en route compris
pub const OVERHEAD: usize = 128 << 10;
/// Transfert de fichier en cours : tampons de la connexion et morceaux
pub const TRANSFER: usize = 512 << 10;

/// Attente de la place : requête JMAP (le webmail réessaie ensuite de lui-même), transfert de fichier (il ne le fait pas)
const REQUEST_WAIT: Duration = Duration::from_secs(10);
const TRANSFER_WAIT: Duration = Duration::from_secs(30);

/// Pourquoi une demande ne peut pas grandir
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Au-delà de ce qu'une seule demande peut prendre : réessayer ne sert à rien
    TooLarge,
    /// Pas de place en ce moment
    Busy,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self {
            Refusal::TooLarge => crate::i18n::t!("trop de données demandées à la fois", "too much data requested at once"),
            Refusal::Busy => crate::i18n::t!(
                "le serveur mail est très occupé, réessaie dans un instant",
                "the mail server is very busy, try again in a moment"
            ),
        })
    }
}

impl std::error::Error for Refusal {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Lanes {
    small: usize,
    large: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    Small,
    Large,
}

impl Lanes {
    fn of(&mut self, lane: Lane) -> &mut usize {
        match lane {
            Lane::Small => &mut self.small,
            Lane::Large => &mut self.large,
        }
    }
}

#[derive(Default)]
struct Held {
    all: Lanes,
    users: HashMap<String, Lanes>,
}

pub struct Allowance {
    held: Mutex<Held>,
    large_lane: usize,
    user_large: usize,
    /// De la place vient d'être rendue
    freed: Notify,
    pub request_wait: Duration,
    pub transfer_wait: Duration,
}

impl Default for Allowance {
    fn default() -> Self {
        Self::new(MAX_MESSAGE)
    }
}

impl Allowance {
    /// Pour des messages de `max_message` octets au plus
    pub fn new(max_message: usize) -> Self {
        let more = max_message.saturating_sub(MAX_MESSAGE).div_ceil(STEP).saturating_mul(STEP);
        Self {
            held: Mutex::default(),
            large_lane: LARGE_LANE.saturating_add(more),
            user_large: USER_LARGE.saturating_add(more),
            freed: Notify::new(),
            request_wait: REQUEST_WAIT,
            transfer_wait: TRANSFER_WAIT,
        }
    }

    /// Ce qu'une demande peut prendre au plus
    pub fn largest(&self) -> usize {
        self.user_large
    }

    /// Demande vide au nom de `user`
    pub fn claim(self: &Arc<Self>, user: &str) -> Arc<Claim> {
        self.open(user, false)
    }

    /// Demande vide pour un transfert, qui peut durer : prise d'abord dans la grande voie
    pub fn transfer(self: &Arc<Self>, user: &str) -> Arc<Claim> {
        self.open(user, true)
    }

    fn open(self: &Arc<Self>, user: &str, long: bool) -> Arc<Claim> {
        let state = State { used: 0, held: 0, lane: Lane::Small, wanted: 0 };
        Arc::new(Claim { allowance: self.clone(), user: user.to_string(), long, state: Mutex::new(state) })
    }

    /// Fait passer une demande de `from` octets à `to` ; un refus ne change rien, une baisse réussit toujours
    fn resize(&self, user: &str, long: bool, lane: Lane, from: usize, to: usize) -> Result<Lane, Refusal> {
        if to > from && to > self.user_large {
            return Err(Refusal::TooLarge);
        }
        let mut held = self.held.lock().expect("mémoire");
        let held = &mut *held;
        let mine = held.users.entry(user.to_string()).or_default();
        *held.all.of(lane) -= from;
        *mine.of(lane) -= from;
        let lanes: &[Lane] = match (to <= SMALL, long) {
            (true, false) => &[Lane::Small, Lane::Large],
            (true, true) => &[Lane::Large, Lane::Small],
            (false, _) => &[Lane::Large],
        };
        let fits = |l: &&Lane| match l {
            Lane::Small => held.all.small + to <= SMALL_LANE && mine.small + to <= USER_SMALL,
            Lane::Large => held.all.large + to <= self.large_lane && mine.large + to <= self.user_large,
        };
        let found = lanes.iter().find(fits).copied();
        let (now, size) = found.map_or((lane, from), |l| (l, to));
        *held.all.of(now) += size;
        *mine.of(now) += size;
        if *mine == Lanes::default() {
            held.users.remove(user);
        }
        if found.is_some() && (to < from || now != lane) {
            self.freed.notify_waiters();
        }
        found.ok_or(Refusal::Busy)
    }

    /// Personne n'attend : la place manque tout de suite
    #[cfg(test)]
    pub fn impatient() -> Self {
        Self { request_wait: Duration::ZERO, transfer_wait: Duration::ZERO, ..Self::default() }
    }

    /// Octets tenus en tout, et par `user`
    #[cfg(test)]
    pub fn used(&self, user: &str) -> (usize, usize) {
        let held = self.held.lock().unwrap();
        let sum = |l: Lanes| l.small + l.large;
        (sum(held.all), sum(held.users.get(user).copied().unwrap_or_default()))
    }
}

/// `n` arrondi au pas (les voies et les parts en sont des multiples)
fn stepped(n: usize) -> usize {
    n.checked_next_multiple_of(STEP).unwrap_or(n)
}

struct State {
    /// En mémoire en ce moment
    used: usize,
    /// Pris dans la voie : au moins `used`, ne baisse qu'avec `settle`
    held: usize,
    lane: Lane,
    /// Taille du dernier refus
    wanted: usize,
}

/// Mémoire d'une demande de l'API ; rendue quand plus rien ne s'en sert (réponse, tâche bloquante en cours)
pub struct Claim {
    allowance: Arc<Allowance>,
    user: String,
    long: bool,
    state: Mutex<State>,
}

impl Claim {
    fn resize(&self, s: &mut State, to: usize) -> Result<(), Refusal> {
        match self.allowance.resize(&self.user, self.long, s.lane, s.held, to) {
            Ok(lane) => {
                (s.lane, s.held) = (lane, to);
                Ok(())
            }
            Err(e) => {
                s.wanted = to;
                Err(e)
            }
        }
    }

    /// Compte `n` octets de plus, avant de les allouer ; n'attend jamais, et un refus ne change rien
    pub fn take(&self, n: usize) -> Result<(), Refusal> {
        let mut s = self.state.lock().expect("demande");
        let used = s.used.saturating_add(n);
        if used > s.held {
            self.resize(&mut s, stepped(used))?;
        }
        s.used = used;
        Ok(())
    }

    /// `n` octets ne sont plus en mémoire (la place reste à cette demande jusqu'à `settle`)
    pub fn give(&self, n: usize) {
        let mut s = self.state.lock().expect("demande");
        s.used = s.used.saturating_sub(n);
    }

    /// Rend la place qui ne sert plus
    pub fn settle(&self) {
        let mut s = self.state.lock().expect("demande");
        let to = stepped(s.used).min(s.held);
        let _ = self.resize(&mut s, to);
    }

    /// Octets en mémoire
    pub fn used(&self) -> usize {
        self.state.lock().expect("demande").used
    }

    /// Taille qui a été refusée en dernier
    pub fn wanted(&self) -> usize {
        self.state.lock().expect("demande").wanted
    }

    /// Attend jusqu'à `until` d'avoir `n` octets de plus que ce qui est en mémoire
    pub async fn wait_for(&self, n: usize, until: Instant) -> Result<(), Refusal> {
        loop {
            let mut freed = std::pin::pin!(self.allowance.freed.notified());
            freed.as_mut().enable();
            {
                let mut s = self.state.lock().expect("demande");
                let to = stepped(s.used.saturating_add(n));
                if to <= s.held {
                    return Ok(());
                }
                match self.resize(&mut s, to) {
                    Err(Refusal::Busy) => {}
                    r => return r,
                }
            }
            if timeout_at(until, freed).await.is_err() {
                return Err(Refusal::Busy);
            }
        }
    }

    /// `n` octets de travail, comptés jusqu'à l'abandon du `Working`
    pub fn working(self: &Arc<Self>, n: usize) -> Result<Working, Refusal> {
        self.take(n)?;
        Ok(Working { claim: Some(self.clone()), n })
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let s = self.state.get_mut().expect("demande");
        let _ = self.allowance.resize(&self.user, self.long, s.lane, s.held, 0);
    }
}

/// Mémoire de travail d'une demande
pub struct Working {
    claim: Option<Arc<Claim>>,
    n: usize,
}

impl Working {
    /// Travail non compté (budget sans demande : tests)
    pub fn free() -> Self {
        Self { claim: None, n: 0 }
    }

    /// Passe à `n` octets ; un refus ne change rien
    pub fn resize(&mut self, n: usize) -> Result<(), Refusal> {
        if let Some(c) = &self.claim {
            if n > self.n {
                c.take(n - self.n)?;
            } else {
                c.give(self.n - n);
            }
        }
        self.n = n;
        Ok(())
    }
}

impl Drop for Working {
    fn drop(&mut self) {
        let _ = self.resize(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    #[test]
    fn part_d_un_utilisateur() {
        let a = Arc::new(Allowance::default());
        let big = a.claim("a");
        assert_eq!(big.take(USER_LARGE + 1), Err(Refusal::TooLarge));
        assert_eq!(a.used("a"), (0, 0), "un refus ne prend rien");
        big.take(USER_LARGE).unwrap();
        // Sa part est prise : une autre grande demande de lui attend, pas ses petites
        let other = a.claim("a");
        assert_eq!(other.take(SMALL + 1), Err(Refusal::Busy));
        other.take(SMALL).unwrap();
        // Les autres utilisateurs gardent de la place pour de grandes demandes
        a.claim("b").take(LARGE_LANE - USER_LARGE).unwrap();
        drop((big, other));
        assert_eq!(a.used("a"), (0, 0));
        assert!(a.held.lock().unwrap().users.is_empty());
    }

    #[test]
    fn petites_demandes_a_part() {
        let a = Arc::new(Allowance::default());
        let (x, y) = (a.claim("a"), a.claim("b"));
        x.take(USER_LARGE).unwrap();
        y.take(LARGE_LANE - USER_LARGE).unwrap();
        // Grande voie pleine : chacun est encore servi pour ce qui est petit
        for user in ["a", "b", "c"] {
            let all: Vec<_> = (0..USER_SMALL / SMALL).map(|_| a.claim(user)).collect();
            assert!(all.iter().all(|c| c.take(SMALL).is_ok()), "{user}");
            assert_eq!(a.claim(user).take(1), Err(Refusal::Busy), "{user}");
        }
        a.claim("d").take(SMALL).unwrap();
        // Un transfert ne prend dans la petite voie que faute de place dans la grande
        drop(y);
        let t = a.transfer("d");
        t.take(TRANSFER).unwrap();
        assert_eq!(a.held.lock().unwrap().users["d"], Lanes { small: 0, large: TRANSFER });
    }

    #[test]
    fn place_gardee_puis_rendue() {
        let a = Arc::new(Allowance::default());
        let c = a.claim("a");
        let mut w = c.working(3 * MIB).unwrap();
        c.take(10).unwrap();
        w.resize(MIB).unwrap();
        assert_eq!(a.used("a").0, 3 * MIB + STEP, "gardée tant que la demande travaille");
        c.settle();
        assert_eq!(a.used("a").0, MIB + STEP);
        drop(w);
        c.settle();
        assert_eq!(a.held.lock().unwrap().users["a"], Lanes { small: STEP, large: 0 }, "revenue dans la petite voie");
        c.give(10);
        c.settle();
        assert_eq!(a.used("a"), (0, 0));
    }

    /// Un message de la plus grande taille réglée peut toujours être relu
    #[test]
    fn part_selon_la_taille_des_messages() {
        for max in [10 * MIB, MAX_MESSAGE, 200 * MIB + 1] {
            let a = Arc::new(Allowance::new(max));
            a.claim("a").take(max + OVERHEAD).unwrap();
            assert_eq!(a.claim("a").take(a.largest() + 1), Err(Refusal::TooLarge));
        }
    }

    #[tokio::test]
    async fn attente_bornee() {
        let a = Arc::new(Allowance::default());
        let (x, y) = (a.claim("a"), a.claim("a"));
        x.take(USER_LARGE).unwrap();
        // Délai passé : réponse immédiate, rien de pris
        assert_eq!(y.wait_for(3 * MIB, Instant::now()).await, Err(Refusal::Busy));
        assert_eq!(y.wanted(), 3 * MIB);
        // La place rendue réveille celle qui attend
        let mut wait = Box::pin(y.wait_for(3 * MIB, Instant::now() + Duration::from_secs(3600)));
        assert!(wait.as_mut().now_or_never().is_none());
        drop(x);
        wait.await.unwrap();
        assert_eq!(a.used("a").0, 3 * MIB);
        assert_eq!(y.wait_for(USER_LARGE + 1, Instant::now()).await, Err(Refusal::TooLarge));
    }
}
