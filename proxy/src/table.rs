//! Table de routage compilée à partir de la configuration dynamique : routeurs du point d'entrée `websecure` triés
//! par priorité, règles analysées, middlewares compilés, services résolus. Reconstruite à chaque changement des
//! conteneurs puis échangée d'un bloc (les requêtes en cours gardent l'ancienne).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::middleware::{self, Compiled, Env};
use crate::model::{DynamicConfig, Middleware, Server};
use crate::rule::{ReqView, Rule};

pub struct Table {
    /// Routeurs de `websecure`, du plus prioritaire au moins prioritaire (puis par nom, pour un ordre stable)
    pub routes: Vec<Route>,
    pub config: Arc<DynamicConfig>,
    /// Erreurs de configuration et de compilation (journaux, tableau de bord)
    pub errors: Vec<String>,
    /// Middlewares compilés, réutilisés tels quels à la reconstruction suivante si leur définition ne change pas
    /// (l'état des `ratelimit`/`inflightreq` survit ainsi aux événements Docker)
    compiled: BTreeMap<String, Result<Arc<Compiled>, String>>,
}

pub struct Route {
    /// Nom qualifié (`hub@docker`)
    pub name: String,
    pub rule: Rule,
    pub priority: i64,
    pub middlewares: Vec<Arc<Compiled>>,
    /// La chaîne contient un forward-auth (`sso@docker`) : la fermeture d'un site public n'a pas à s'y ajouter
    pub forward_auth: bool,
    pub target: Target,
    /// Groupe de noms du certificat de ce routeur (`tls.domains`, sinon les `Host(…)` de la règle)
    pub cert_names: Vec<String>,
}

pub enum Target {
    Upstream(Arc<Upstream>),
    /// `api@internal` : tableau de bord du proxy
    Dashboard,
    /// `noop@internal`
    Noop,
    /// Routeur gardé mais fermé (503) : conflit, service ou middleware introuvable ou invalide
    Closed(String),
}

/// Service répartiteur (tourniquet entre les serveurs)
pub struct Upstream {
    pub name: String,
    pub servers: Vec<Server>,
    pub pass_host_header: bool,
    next: AtomicUsize,
}

impl Upstream {
    pub fn new(name: &str, servers: Vec<Server>, pass_host_header: bool) -> Self {
        Self { name: name.to_string(), servers, pass_host_header, next: AtomicUsize::new(0) }
    }

    pub fn pick(&self) -> Option<&Server> {
        match self.servers.len() {
            0 => None,
            1 => self.servers.first(),
            n => self.servers.get(self.next.fetch_add(1, Ordering::Relaxed) % n),
        }
    }
}

impl Table {
    pub fn empty() -> Self {
        Self { routes: Vec::new(), config: Arc::default(), errors: Vec::new(), compiled: BTreeMap::new() }
    }

    /// Premier routeur dont la règle prend la requête
    pub fn find(&self, req: &ReqView<'_>) -> Option<&Route> {
        self.routes.iter().find(|r| r.rule.matches(req))
    }

    /// Groupes de noms à couvrir par un certificat (un par routeur, sans doublon)
    pub fn cert_groups(&self) -> Vec<Vec<String>> {
        let mut seen = BTreeSet::new();
        self.routes
            .iter()
            .filter(|r| !r.cert_names.is_empty())
            .filter(|r| seen.insert(r.cert_names.clone()))
            .map(|r| r.cert_names.clone())
            .collect()
    }

    /// Compile la configuration ; `prev` = table précédente (middlewares inchangés réutilisés)
    pub fn build(cfg: DynamicConfig, prev: &Table, env: &Env) -> Table {
        let mut errors = cfg.errors.clone();
        let mut compiled = BTreeMap::new();
        for (name, def) in &cfg.middlewares {
            if matches!(def, Middleware::Chain { .. }) {
                continue;
            }
            let reuse = match (prev.config.middlewares.get(name), prev.compiled.get(name)) {
                (Some(old), Some(Ok(c))) if old == def => Some(c.clone()),
                _ => None,
            };
            let c = match reuse {
                Some(c) => Ok(c),
                None => middleware::compile(name, def, env).map(Arc::new),
            };
            if let Err(e) = &c {
                errors.push(format!("middleware {name}: {e}"));
            }
            compiled.insert(name.clone(), c);
        }

        let mut routes = Vec::new();
        for (name, r) in &cfg.routers {
            if !r.entrypoints.is_empty() && !r.entrypoints.iter().any(|e| e == "websecure") {
                continue;
            }
            let rule = match Rule::parse(&r.rule) {
                Ok(rule) => rule,
                Err(e) => {
                    errors.push(format!("router {name} dropped: rule {:?}: {e}", r.rule));
                    continue;
                }
            };
            let priority = r.priority.unwrap_or_else(|| rule.default_priority());
            let mws = middleware::resolve(&r.middlewares, &cfg.middlewares, &compiled);
            let forward_auth = uses_forward_auth(&r.middlewares, &cfg.middlewares, 0);
            let target = if let Some(e) = &r.error {
                Target::Closed(e.clone())
            } else if let Err(e) = &mws {
                Target::Closed(format!("middlewares: {e}"))
            } else {
                match r.service.as_str() {
                    "api@internal" => Target::Dashboard,
                    "noop@internal" => Target::Noop,
                    s => match cfg.services.get(s) {
                        Some(svc) => Target::Upstream(Arc::new(Upstream::new(s, svc.servers.clone(), svc.pass_host_header))),
                        None => Target::Closed(format!("service {s} introuvable")),
                    },
                }
            };
            if let Target::Closed(why) = &target {
                errors.push(format!("router {name} closed (503): {why}"));
            }
            let mut cert_names: Vec<String> = match &r.tls {
                Some(tls) if !tls.domains.is_empty() => tls
                    .domains
                    .iter()
                    .flat_map(|(main, sans)| std::iter::once(main.clone()).chain(sans.iter().cloned()))
                    .collect(),
                _ => rule.hosts(),
            };
            // Comme `getValidDomains` de Traefik : point final retiré, `*` seul refusé
            for h in &mut cert_names {
                *h = h.trim_end_matches('.').to_ascii_lowercase();
            }
            cert_names.retain(|h| is_dns_name(h));
            cert_names.dedup();
            routes.push(Route {
                name: name.clone(),
                rule,
                priority,
                middlewares: mws.unwrap_or_default(),
                forward_auth,
                target,
                cert_names,
            });
        }
        routes.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.name.cmp(&b.name)));
        Table { routes, config: Arc::new(cfg), errors, compiled }
    }
}

/// Un middleware de la liste (chaînes dépliées) est-il un forward-auth ?
fn uses_forward_auth(names: &[String], defs: &BTreeMap<String, Middleware>, depth: usize) -> bool {
    depth < 16
        && names.iter().any(|n| match defs.get(n) {
            Some(Middleware::ForwardAuth(_)) => true,
            Some(Middleware::Chain { middlewares }) => uses_forward_auth(middlewares, defs, depth + 1),
            _ => false,
        })
}

/// Nom de domaine pour lequel un certificat a un sens (pas une IP, au moins un point)
fn is_dns_name(h: &str) -> bool {
    h.contains('.')
        && h.parse::<std::net::IpAddr>().is_err()
        && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms_de_certificat() {
        assert!(is_dns_name("hub.example.com") && is_dns_name("*.example.com"));
        assert!(!is_dns_name("localhost") && !is_dns_name("1.2.3.4") && !is_dns_name("a b.fr"));
    }

    #[test]
    fn tourniquet() {
        let s = |p: u16| Server { scheme: "http".into(), addr: ([10, 0, 0, 1], p).into(), container: format!("c{p}") };
        let up = Upstream::new("x@docker", vec![s(1), s(2)], true);
        let picks: Vec<u16> = (0..4).map(|_| up.pick().unwrap().addr.port()).collect();
        assert_eq!(picks, [1, 2, 1, 2]);
        assert!(Upstream::new("vide@docker", vec![], true).pick().is_none());
    }
}
