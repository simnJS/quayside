//! Certificats : stockage `acme.json` au format de Traefik (lu aussi par `hub mail certs`), résolveur SNI rechargé à
//! chaud, certificat par défaut autosigné, commandes Let's Encrypt (HTTP-01 ou DNS-01 Cloudflare) et renouvellements.
//!
//! - `store` : format Traefik v3, reprise de l'acme.json de Traefik au premier démarrage, écriture atomique.
//! - `sni` : nom exact → certificat qui expire le plus tard, puis joker, sinon certificat autosigné.
//! - `plan` : quoi commander (hôtes non couverts par groupe, renouvellement à ensemble de noms constant).
//! - `acme` / `dns` : commande instant-acme, TXT par l'API Cloudflare, propagation vérifiée par DoH.
//! - `http01`: tokens served on port 80, and the check that a host leads here before ordering for it.
//!
//! Pas de rafale : une commande à la fois, attente croissante par ensemble de noms en échec (1 h → 24 h), au plus
//! 10 commandes par heure, hôte hors des zones du jeton réessayé une fois par jour. With HTTP-01, no order for a host
//! that does not lead here: only the check is done again, every 15 minutes.

mod acme;
mod dns;
mod http01;
mod plan;
mod sni;
mod store;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use rustls::sign::CertifiedKey;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// ACME challenge that proves a host is ours
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Challenge {
    /// TXT record through the Cloudflare API: wildcards possible, port 80 not needed
    Dns01,
    /// File served on port 80 of the host: any DNS provider, no wildcard
    Http01,
}

/// Réglages des certificats (variables d'environnement, voir `config.rs`)
#[derive(Clone, Debug)]
pub struct CertConfig {
    /// Stockage du proxy, format Traefik (`/data/acme.json`)
    pub store: PathBuf,
    /// acme.json de Traefik à reprendre au premier démarrage (lecture seule), si `store` n'existe pas encore
    pub import: Option<PathBuf>,
    /// Nom du résolveur dans acme.json (`cloudflare`, valeur de `CERT_RESOLVER` côté Traefik)
    pub resolver: String,
    /// Adresse de contact du compte ACME
    pub email: String,
    /// Annuaire ACME (Let's Encrypt production par défaut)
    pub directory: String,
    /// `PROXY_ACME_CHALLENGE`; by default DNS-01 with a Cloudflare token, HTTP-01 without
    pub challenge: Challenge,
    /// Jeton API Cloudflare (DNS edit), nécessaire à DNS-01 (vide = aucune commande)
    pub cloudflare_token: String,
    /// API Cloudflare (`https://api.cloudflare.com/client/v4`, modifiable pour les tests)
    pub cloudflare_api: String,
    /// Résolveur DoH pour vérifier la propagation des TXT (`https://cloudflare-dns.com/dns-query`)
    pub doh: String,
    /// Commandes désactivées (`PROXY_ACME=off`) : certificats existants seulement
    pub acme_enabled: bool,
    /// Renouveler quand il reste moins de tant de jours (30, comme Traefik pour des certificats de 90 jours)
    pub renew_before_days: i64,
}

/// État d'un certificat, pour le tableau de bord et `hub proxy certs`
#[derive(Clone, Debug, serde::Serialize)]
pub struct CertInfo {
    pub domains: Vec<String>,
    /// Fin de validité (RFC 3339) ; vide si aucun certificat (commande en attente ou en échec)
    pub not_after: String,
    /// Dernière erreur de commande/renouvellement, s'il y en a une
    pub error: Option<String>,
    /// Résolveur d'acme.json qui contient le certificat ; `None` : pas encore de certificat
    pub resolver: Option<String>,
    /// Au moins un de ses noms est encore servi par un routeur (sinon gardé mais plus renouvelé)
    pub wanted: bool,
}

/// Délais et limites (valeurs de production ; les tests les raccourcissent)
#[derive(Clone, Debug)]
struct Tuning {
    /// Regroupement des changements de `want` avant une vérification
    debounce: Duration,
    /// Vérification périodique (secondes)
    periodic: i64,
    /// Attente après un premier échec, doublée à chaque échec suivant jusqu'à `backoff_max` (secondes)
    backoff_min: i64,
    backoff_max: i64,
    /// Hôte hors des zones du jeton : prochain essai (secondes)
    out_of_zone_retry: i64,
    /// HTTP-01, host that does not lead here: next check (seconds; nothing is asked of Let's Encrypt)
    unreachable_retry: i64,
    /// HTTP-01: how that check finds the hosts
    lookup: http01::Lookup,
    /// Garde-fou global : commandes par heure glissante
    max_orders_per_hour: usize,
    /// Durée maximale d'une commande (TXT supprimés ensuite quoi qu'il arrive)
    order_timeout: Duration,
    timing: acme::Timing,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            debounce: Duration::from_secs(5),
            periodic: 12 * 3600,
            backoff_min: 3600,
            backoff_max: 24 * 3600,
            out_of_zone_retry: 24 * 3600,
            unreachable_retry: 15 * 60,
            lookup: http01::Lookup::Dns,
            max_orders_per_hour: 10,
            order_timeout: Duration::from_secs(15 * 60),
            timing: acme::Timing {
                dns_poll: Duration::from_secs(5),
                dns_timeout: Duration::from_secs(5 * 60),
                retry: instant_acme::RetryPolicy::new()
                    .initial_delay(Duration::from_secs(2))
                    .backoff(1.5)
                    .timeout(Duration::from_secs(5 * 60)),
            },
        }
    }
}

/// Échec d'une commande (ou hôte hors zone) : erreur gardée pour le tableau de bord, prochain essai
#[derive(Clone, Debug)]
struct Failure {
    names: Vec<String>,
    fails: u32,
    next_try: i64,
    error: String,
}

#[derive(Default)]
struct State {
    /// Groupes voulus, normalisés et triés
    wanted: Vec<Vec<String>>,
    /// Échecs par ensemble de noms (`plan::key`)
    failures: HashMap<String, Failure>,
    /// Hosts no order is placed for: not in a zone of the token (DNS-01), not leading here or wildcard (HTTP-01)
    set_aside: HashMap<String, Failure>,
    /// Dates des dernières commandes (garde-fou global)
    recent: VecDeque<i64>,
    /// TXT dont la suppression a échoué, réessayée au passage suivant
    leftovers: Vec<dns::TxtRecord>,
}

pub struct CertStore {
    cfg: CertConfig,
    tuning: Tuning,
    snapshot: Arc<ArcSwap<sni::Snapshot>>,
    default: Arc<CertifiedKey>,
    /// Lecture + remplacement de l'index, écriture du fichier : un rechargement ne doit pas effacer de l'index un
    /// certificat qu'on vient d'enregistrer
    file: Mutex<()>,
    state: Mutex<State>,
    wake: tokio::sync::Notify,
    http: reqwest::Client,
    account: tokio::sync::Mutex<Option<instant_acme::Account>>,
    /// HTTP-01 challenges being served
    tokens: http01::Tokens,
}

/// Secondes UTC
pub(crate) fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn rfc3339(t: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(t)
        .ok()
        .and_then(|d| d.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_default()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl CertStore {
    /// Ouvre le stockage (et reprend les certificats de Traefik au premier démarrage)
    pub fn open(cfg: CertConfig) -> Result<Arc<Self>> {
        Self::open_with(cfg, Tuning::default())
    }

    fn open_with(cfg: CertConfig, tuning: Tuning) -> Result<Arc<Self>> {
        crate::init_crypto();
        if let Some(import) = &cfg.import
            && store::import(&cfg.store, import)?
        {
            tracing::info!("certificates: {} imported into {}", import.display(), cfg.store.display());
        }
        let default = sni::default_cert()?;
        let certs = store::load(&cfg.store).context("certificats")?;
        log_loaded(&cfg.store, &certs);
        let snapshot = Arc::new(ArcSwap::from_pointee(sni::Snapshot::build(certs, default.clone())));
        let http = reqwest::Client::builder()
            .user_agent(concat!("hub-proxy/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("HTTP client")?;
        Ok(Arc::new(Self {
            cfg,
            tuning,
            snapshot,
            default,
            file: Mutex::new(()),
            state: Mutex::new(State::default()),
            wake: tokio::sync::Notify::new(),
            http,
            account: tokio::sync::Mutex::new(None),
            tokens: http01::Tokens::default(),
        }))
    }

    /// Résolveur SNI pour rustls : certificat exact, puis joker, sinon certificat par défaut autosigné
    pub fn resolver(self: &Arc<Self>) -> Arc<dyn rustls::server::ResolvesServerCert> {
        Arc::new(sni::Resolver(self.snapshot.clone()))
    }

    /// HTTP-01 answer for a path asked on port 80, if it is a challenge in progress
    pub fn challenge_answer(&self, path: &str) -> Option<String> {
        self.tokens.answer(path)
    }

    /// Relit le fichier (SIGHUP) ; garde l'état en place si le fichier est illisible
    pub fn reload(&self) -> Result<()> {
        let _g = lock(&self.file);
        let certs = store::load(&self.cfg.store)?;
        log_loaded(&self.cfg.store, &certs);
        self.snapshot.store(Arc::new(sni::Snapshot::build(certs, self.default.clone())));
        Ok(())
    }

    /// Groupes de domaines à couvrir (un groupe = un certificat, comme un routeur Traefik ; plus les noms imposés
    /// comme `PROXY_EXTRA_CERTS`). Appelé à chaque changement de configuration ; les commandes se font en tâche de fond.
    pub fn want(&self, groups: Vec<Vec<String>>) {
        let mut norm: Vec<Vec<String>> = Vec::new();
        for g in groups {
            let mut out: Vec<String> = Vec::new();
            for h in g {
                match plan::normalize(&h) {
                    Some(n) if !out.contains(&n) => out.push(n),
                    Some(_) => {}
                    None => tracing::debug!("certificates: name ignored: {h:?}"),
                }
            }
            if !out.is_empty() {
                norm.push(out);
            }
        }
        norm.sort();
        norm.dedup();
        let mut st = lock(&self.state);
        if st.wanted != norm {
            st.wanted = norm;
            drop(st);
            self.wake.notify_one();
        }
    }

    /// Tâche de fond : commandes manquantes et renouvellements, sans rafale (une commande à la fois)
    pub async fn run(self: Arc<Self>) {
        if !self.ordering_enabled() {
            tracing::info!(
                "certificates: ACME orders disabled ({}), existing certificates only",
                if self.cfg.acme_enabled { "empty Cloudflare token" } else { "PROXY_ACME=off" }
            );
            return std::future::pending().await;
        }
        let how = match self.cfg.challenge {
            Challenge::Dns01 => "DNS-01 (Cloudflare)",
            Challenge::Http01 => "HTTP-01 (port 80)",
        };
        tracing::info!("certificates: orders by {how} on {}", self.cfg.directory);
        loop {
            // Regroupe les changements rapprochés (démarrage, redéploiement de plusieurs conteneurs)
            tokio::time::sleep(self.tuning.debounce).await;
            let next = self.check().await;
            let wait = Duration::from_secs((next - now()).clamp(1, self.tuning.periodic) as u64);
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.wake.notified() => {}
            }
        }
    }

    pub fn summary(&self) -> Vec<CertInfo> {
        let snap = self.snapshot.load();
        let st = lock(&self.state);
        let wanted: HashSet<&str> = st.wanted.iter().flatten().map(String::as_str).collect();
        let failures: Vec<&Failure> = st.failures.values().chain(st.set_aside.values()).collect();
        let now = now();
        let mut out: Vec<CertInfo> = Vec::new();
        for c in &snap.certs {
            let error = c
                .problem
                .clone()
                .or_else(|| failures.iter().find(|f| f.names.iter().any(|n| c.names.contains(n))).map(|f| f.error.clone()));
            out.push(CertInfo {
                domains: c.names.clone(),
                not_after: c.not_after.map(rfc3339).unwrap_or_default(),
                error,
                resolver: Some(c.resolver.clone()),
                wanted: wanted.iter().any(|h| c.names.iter().any(|n| plan::covers(n, h))),
            });
        }
        // Noms voulus sans certificat valide : en échec, ou en attente de commande
        let valid = |h: &str| {
            snap.certs.iter().any(|c| c.usable_until().is_some_and(|t| t > now) && c.names.iter().any(|n| plan::covers(n, h)))
        };
        let mut shown: HashSet<&str> = HashSet::new();
        for f in &failures {
            if f.names.iter().any(|h| !valid(h)) {
                shown.extend(f.names.iter().map(String::as_str));
                out.push(CertInfo {
                    domains: f.names.clone(),
                    not_after: String::new(),
                    error: Some(f.error.clone()),
                    resolver: None,
                    wanted: true,
                });
            }
        }
        let mut missing: Vec<&str> = wanted.iter().copied().filter(|h| !valid(h) && !shown.contains(h)).collect();
        missing.sort_unstable();
        for h in missing {
            out.push(CertInfo {
                domains: vec![h.to_string()],
                not_after: String::new(),
                error: Some(if self.ordering_enabled() {
                    "no valid certificate: order pending".to_string()
                } else {
                    "no valid certificate (orders disabled)".to_string()
                }),
                resolver: None,
                wanted: true,
            });
        }
        out.sort_by(|a, b| a.domains.cmp(&b.domains));
        out
    }

    fn ordering_enabled(&self) -> bool {
        self.cfg.acme_enabled && (self.cfg.challenge == Challenge::Http01 || !self.cfg.cloudflare_token.trim().is_empty())
    }

    fn cloudflare(&self) -> dns::Cloudflare {
        dns::Cloudflare {
            http: self.http.clone(),
            api: self.cfg.cloudflare_api.clone(),
            token: self.cfg.cloudflare_token.trim().to_string(),
        }
    }

    /// Un passage : commandes dues, une à la fois. Renvoie la date (secondes UTC) du prochain passage nécessaire.
    async fn check(&self) -> i64 {
        let cf = self.cloudflare();
        let leftovers = std::mem::take(&mut lock(&self.state).leftovers);
        if !leftovers.is_empty() {
            let left = cf.cleanup(leftovers).await;
            lock(&self.state).leftovers.extend(left);
        }

        let now = now();
        let renew_before = self.cfg.renew_before_days.max(0) * 86_400;
        let jobs = {
            let snap = self.snapshot.load();
            let usable: Vec<(Vec<String>, i64)> =
                snap.certs.iter().filter_map(|c| Some((c.names.clone(), c.usable_until()?))).collect();
            let mut st = lock(&self.state);
            let wanted: HashSet<String> = st.wanted.iter().flatten().cloned().collect();
            // Oubli des échecs de noms qui ne sont plus voulus
            st.failures.retain(|_, f| f.names.iter().all(|n| wanted.contains(n)));
            st.set_aside.retain(|h, _| wanted.contains(h));
            plan::plan(&st.wanted, &usable, now, renew_before)
        };

        // DNS-01 : zones lues une fois par passage, seulement s'il y a quelque chose à commander
        let mut zones: Option<Result<Vec<dns::Zone>, String>> = None;
        let mut throttled = false;
        for job in jobs {
            // Hosts set aside, not due yet
            let names: Vec<String> = {
                let st = lock(&self.state);
                job.names.iter().filter(|h| st.set_aside.get(*h).is_none_or(|f| f.next_try <= now)).cloned().collect()
            };
            if names.is_empty() || self.waiting(&names, now) {
                continue;
            }
            let dns = self.cfg.challenge == Challenge::Dns01;
            if dns && zones.is_none() {
                let z = cf.zones().await.map_err(|e| format!("{e:#}"));
                if let Err(e) = &z {
                    tracing::error!("certificates: cannot read the Cloudflare zones: {e}");
                }
                zones = Some(z);
            }
            let zones = match &zones {
                Some(Ok(z)) => z.as_slice(),
                Some(Err(e)) => {
                    self.failed(&names, e, now);
                    continue;
                }
                None => &[],
            };
            let mut ok: Vec<String> = Vec::new();
            for h in names {
                let refused = if dns {
                    let known = dns::zone_for(zones, &h).is_some();
                    (!known).then(|| (format!("{h}: not in a zone the Cloudflare token can see"), self.tuning.out_of_zone_retry))
                } else {
                    self.http01_refusal(&h).await
                };
                match refused {
                    Some((error, retry)) => self.set_aside(&h, error, self::now() + retry),
                    None => {
                        lock(&self.state).set_aside.remove(&h);
                        ok.push(h);
                    }
                }
            }
            if ok.is_empty() || self.waiting(&ok, now) {
                continue;
            }
            if !self.take_slot(self::now()) {
                throttled = true;
                break;
            }
            // Un renouvellement amputé d'hôtes mis de côté garde l'ancien certificat (encore valide pour ceux-là)
            let replaces = if ok.len() == job.names.len() { job.replaces.as_deref() } else { None };
            match self.order(&cf, zones, &ok, replaces).await {
                Ok(not_after) => {
                    let renew = if job.replaces.is_some() { "renewed" } else { "obtained" };
                    tracing::info!("certificates: {} {renew}, valid until {}", ok.join(", "), rfc3339(not_after));
                    let mut st = lock(&self.state);
                    st.failures.remove(&plan::key(&ok));
                    for h in &ok {
                        st.set_aside.remove(h);
                    }
                }
                Err(e) => {
                    let e = format!("{e:#}");
                    tracing::error!("certificates: order for {}: {e}", ok.join(", "));
                    self.failed(&ok, &e, self::now());
                }
            }
        }
        self.next_check(self::now(), throttled)
    }

    /// En attente après un échec ?
    fn waiting(&self, names: &[String], now: i64) -> bool {
        lock(&self.state).failures.get(&plan::key(names)).is_some_and(|f| f.next_try > now)
    }

    fn failed(&self, names: &[String], error: &str, now: i64) {
        let mut st = lock(&self.state);
        let f = st.failures.entry(plan::key(names)).or_insert_with(|| Failure {
            names: names.to_vec(),
            fails: 0,
            next_try: now,
            error: String::new(),
        });
        f.fails += 1;
        f.next_try = now + plan::backoff(f.fails, self.tuning.backoff_min, self.tuning.backoff_max);
        f.error = error.to_string();
        tracing::warn!("certificates: next attempt for {} on {}", names.join(", "), rfc3339(f.next_try));
    }

    /// HTTP-01: why no order can succeed for this host (and when to look again), `None` if it can be ordered
    async fn http01_refusal(&self, host: &str) -> Option<(String, i64)> {
        if host.starts_with("*.") {
            let error = format!(
                "{host}: HTTP-01 cannot issue wildcard certificates; list the names one by one, or use DNS-01 \
                 (CF_DNS_API_TOKEN, zone hosted by Cloudflare)"
            );
            return Some((error, self.tuning.out_of_zone_retry));
        }
        match http01::reach(&self.tokens, &self.tuning.lookup, host).await {
            http01::Reach::Here => None,
            http01::Reach::Elsewhere(e) => {
                Some((format!("{e}; no certificate is ordered until its port 80 leads here"), self.tuning.unreachable_retry))
            }
            http01::Reach::Unknown(e) => {
                tracing::warn!("certificates: {host} cannot be checked from here ({e}), ordering anyway");
                None
            }
        }
    }

    /// No order for this host before `next_try`; logged when it is new or when the reason changes
    fn set_aside(&self, host: &str, error: String, next_try: i64) {
        let mut st = lock(&self.state);
        let changed = st.set_aside.get(host).is_none_or(|f| f.error != error);
        let f = st.set_aside.entry(host.to_string()).or_insert_with(|| Failure {
            names: vec![host.to_string()],
            fails: 0,
            next_try,
            error: error.clone(),
        });
        f.fails += 1;
        f.next_try = next_try;
        f.error.clone_from(&error);
        if changed {
            tracing::warn!("certificates: {error}");
        }
    }

    /// Garde-fou global : au plus `max_orders_per_hour` commandes par heure glissante
    fn take_slot(&self, now: i64) -> bool {
        let mut st = lock(&self.state);
        while st.recent.front().is_some_and(|&t| t <= now - 3600) {
            st.recent.pop_front();
        }
        if st.recent.len() >= self.tuning.max_orders_per_hour {
            tracing::warn!("certificates: {} orders within the hour, the next ones wait", self.tuning.max_orders_per_hour);
            return false;
        }
        st.recent.push_back(now);
        true
    }

    /// Prochain passage : vérification périodique, fin d'une attente, ou place libérée dans le garde-fou
    fn next_check(&self, now: i64, throttled: bool) -> i64 {
        let st = lock(&self.state);
        let mut next = now + self.tuning.periodic;
        for f in st.failures.values().chain(st.set_aside.values()) {
            if f.next_try > now {
                next = next.min(f.next_try);
            }
        }
        if throttled && let Some(&oldest) = st.recent.front() {
            next = next.min(oldest + 3600);
        }
        if !st.leftovers.is_empty() {
            next = next.min(now + self.tuning.backoff_min);
        }
        next
    }

    /// Compte ACME (chargé une fois)
    async fn account(&self) -> Result<instant_acme::Account> {
        let mut slot = self.account.lock().await;
        if let Some(a) = slot.as_ref() {
            return Ok(a.clone());
        }
        let path = store::account_path(&self.cfg.store);
        let a = acme::account(&self.http, &self.cfg.directory, &self.cfg.email, &path).await?;
        *slot = Some(a.clone());
        Ok(a)
    }

    /// Commande, enregistrement et rechargement de l'index ; TXT supprimés dans tous les cas. Renvoie la fin de
    /// validité du certificat obtenu.
    async fn order(
        &self,
        cf: &dns::Cloudflare,
        zones: &[dns::Zone],
        names: &[String],
        replaces: Option<&[String]>,
    ) -> Result<i64> {
        tracing::info!("certificates: order for {}", names.join(", "));
        let account = self.account().await?;
        let mut records = Vec::new();
        let solver = match self.cfg.challenge {
            Challenge::Dns01 => acme::Solver::Dns { cf, doh: &self.cfg.doh, zones, records: &mut records },
            Challenge::Http01 => acme::Solver::Http(&self.tokens),
        };
        let issued =
            tokio::time::timeout(self.tuning.order_timeout, acme::issue(&account, solver, names, self.tuning.timing)).await;
        let left = cf.cleanup(records).await;
        lock(&self.state).leftovers.extend(left);
        let issued = match issued {
            Ok(Ok(i)) => i,
            Ok(Err(e)) => {
                // Compte rechargé au prochain essai (compte supprimé, annuaire changé…)
                *self.account.lock().await = None;
                return Err(e);
            }
            Err(_) => anyhow::bail!("timed out ({} s)", self.tuning.order_timeout.as_secs()),
        };
        let (_, not_after) = sni::certified(issued.chain_pem.as_bytes(), issued.key_pem.as_bytes())
            .context("the certificate received is unusable")?;
        let _g = lock(&self.file);
        store::save(&self.cfg.store, &self.cfg.resolver, names, issued.chain_pem.as_bytes(), issued.key_pem.as_bytes(), replaces)
            .with_context(|| format!("writing {}", self.cfg.store.display()))?;
        let certs = store::load(&self.cfg.store)?;
        self.snapshot.store(Arc::new(sni::Snapshot::build(certs, self.default.clone())));
        Ok(not_after)
    }
}

fn log_loaded(path: &Path, certs: &[sni::Cert]) {
    let usable = certs.iter().filter(|c| c.key.is_some()).count();
    tracing::info!("certificates: {usable} usable out of {} in {}", certs.len(), path.display());
    for c in certs.iter().filter(|c| c.key.is_none()) {
        tracing::warn!("certificates: {} ({}) unusable: {}", c.names.join(", "), c.resolver, c.problem.as_deref().unwrap_or("?"));
    }
}

/// Certificats d'un acme.json, sans le processus du proxy (`hub proxy certs`)
pub fn list(path: &Path) -> Result<Vec<CertInfo>> {
    let mut out: Vec<CertInfo> = store::load(path)?
        .into_iter()
        .map(|c| CertInfo {
            domains: c.names,
            not_after: c.not_after.map(rfc3339).unwrap_or_default(),
            error: c.problem,
            resolver: Some(c.resolver),
            wanted: true,
        })
        .collect();
    out.sort_by(|a, b| a.domains.cmp(&b.domains));
    Ok(out)
}

/// Tableau lisible : fin de validité, jours restants, résolveur, noms, erreur
pub fn render(certs: &[CertInfo]) -> String {
    let now = now();
    let mut s = String::new();
    for c in certs {
        let until = time::OffsetDateTime::parse(&c.not_after, &time::format_description::well_known::Rfc3339).ok();
        let (date, days) = match until {
            Some(t) => (t.date().to_string(), format!("{:>4} d", (t.unix_timestamp() - now).div_euclid(86_400))),
            None => ("—".to_string(), "     ".to_string()),
        };
        let resolver = c.resolver.as_deref().unwrap_or("—");
        let mut line = format!("{date:<10}  {days}  {resolver:<12}  {}", c.domains.join(", "));
        if !c.wanted {
            line.push_str("  (not served any more)");
        }
        if let Some(e) = &c.error {
            line.push_str(&format!("\n{:>32}error: {e}", ""));
        }
        s.push_str(&line);
        s.push('\n');
    }
    s
}
