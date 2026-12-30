//! Que commander ? Logique pure (sans réseau ni horloge) : noms voulus, certificats existants → commandes.
//!
//! - Un hôte est couvert si un certificat utilisable (de n'importe quel résolveur) le couvre, nom exact ou joker,
//!   avec plus de `renew_before` secondes restantes.
//! - Renouvellement : un certificat qui expire (ou a expiré) est recommandé avec le même ensemble de noms, moins ceux
//!   qui ne sont plus voulus ou déjà couverts ailleurs ; jamais éclaté en une commande par nom.
//! - Nouveaux noms : une commande par groupe (un groupe = les hôtes d'un routeur) pour ses hôtes non couverts.

use std::collections::{BTreeSet, HashSet};

/// Commande à passer
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Job {
    /// Noms du certificat, le premier devient `domain.main`
    pub names: Vec<String>,
    /// Renouvellement : noms du certificat remplacé (retiré de notre résolveur une fois le nouveau enregistré)
    pub replaces: Option<Vec<String>>,
}

/// Nom d'hôte normalisé (minuscules, sans point final, `*.` accepté en tête) ; `None` si Let's Encrypt ne peut pas le
/// certifier : vide, adresse IP, sans point, caractères invalides
pub(crate) fn normalize(host: &str) -> Option<String> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let base = h.strip_prefix("*.").unwrap_or(&h);
    if !base.contains('.') || base.len() > 253 {
        return None;
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    base.split('.').all(label_ok).then_some(h)
}

/// `name` (éventuellement `*.domaine`, un seul niveau) couvre-t-il `host` ? (un joker voulu n'est couvert que par
/// le même joker)
pub(crate) fn covers(name: &str, host: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(parent) => host.split_once('.').is_some_and(|(label, rest)| !label.is_empty() && rest == parent),
        None => name == host,
    }
}

/// Clé d'un ensemble de noms (attente après échec) : noms triés
pub(crate) fn key(names: &[String]) -> String {
    let mut v: Vec<&str> = names.iter().map(String::as_str).collect();
    v.sort_unstable();
    v.dedup();
    v.join(",")
}

/// Commandes nécessaires. `certs` : certificats utilisables, (noms, fin de validité en secondes UTC).
pub(crate) fn plan(groups: &[Vec<String>], certs: &[(Vec<String>, i64)], now: i64, renew_before: i64) -> Vec<Job> {
    let wanted: BTreeSet<&str> = groups.iter().flatten().map(String::as_str).collect();
    let fresh = |h: &str| certs.iter().any(|(names, until)| until - now > renew_before && names.iter().any(|n| covers(n, h)));
    let mut planned: HashSet<String> = HashSet::new();
    let mut jobs = Vec::new();

    // Renouvellements, du certificat le plus récent au plus ancien (un ancien doublon n'est pas recommandé)
    let mut expiring: Vec<&(Vec<String>, i64)> = certs.iter().filter(|(_, until)| until - now <= renew_before).collect();
    expiring.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (names, _) in expiring {
        let keep: Vec<String> =
            names.iter().filter(|n| wanted.contains(n.as_str()) && !planned.contains(*n) && !fresh(n)).cloned().collect();
        if keep.is_empty() {
            continue;
        }
        planned.extend(keep.iter().cloned());
        jobs.push(Job { names: keep, replaces: Some(names.clone()) });
    }

    // Nouveaux certificats, groupe par groupe
    for g in groups {
        let mut missing: Vec<String> = Vec::new();
        for h in g {
            if !planned.contains(h) && !fresh(h) && !missing.contains(h) {
                missing.push(h.clone());
            }
        }
        if missing.is_empty() {
            continue;
        }
        planned.extend(missing.iter().cloned());
        jobs.push(Job { names: missing, replaces: None });
    }
    jobs
}

/// Attente après `fails` échecs consécutifs : `min`, puis double à chaque échec, plafonnée à `max`
pub(crate) fn backoff(fails: u32, min: i64, max: i64) -> i64 {
    let shift = fails.saturating_sub(1).min(30);
    min.saturating_mul(1i64 << shift).min(max)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    const DAY: i64 = 86_400;

    #[test]
    fn noms() {
        assert_eq!(normalize(" WWW.Example.COM. ").as_deref(), Some("www.example.com"));
        assert_eq!(normalize("*.example.com").as_deref(), Some("*.example.com"));
        assert_eq!(normalize("localhost"), None);
        assert_eq!(normalize("192.168.1.1"), None);
        assert_eq!(normalize("::1"), None);
        assert_eq!(normalize("a_b.example.com"), None);
        assert_eq!(normalize("-a.example.com"), None);
        assert_eq!(normalize("a..example.com"), None);
        assert_eq!(normalize("a.*.example.com"), None);
        assert!(covers("*.example.com", "a.example.com"));
        assert!(!covers("*.example.com", "a.b.example.com"));
        assert!(!covers("*.example.com", "example.com"));
        assert!(covers("*.example.com", "*.example.com"));
        assert!(!covers("a.example.com", "*.example.com"));
        assert_eq!(key(&s(&["b", "a", "b"])), "a,b");
        assert_eq!(backoff(1, 3600, 86_400), 3600);
        assert_eq!(backoff(2, 3600, 86_400), 7200);
        assert_eq!(backoff(5, 3600, 86_400), 57_600);
        assert_eq!(backoff(6, 3600, 86_400), 86_400);
        assert_eq!(backoff(60, 3600, 86_400), 86_400);
    }

    #[test]
    fn couverts_rien_a_faire() {
        let certs = vec![(s(&["a.ex.test", "b.ex.test"]), 60 * DAY), (s(&["*.w.test"]), 40 * DAY)];
        let groups = vec![s(&["a.ex.test"]), s(&["b.ex.test", "x.w.test"])];
        assert!(plan(&groups, &certs, 0, 30 * DAY).is_empty());
    }

    #[test]
    fn nouveaux_par_groupe() {
        let certs = vec![(s(&["a.ex.test"]), 60 * DAY)];
        let groups = vec![s(&["a.ex.test", "c.ex.test", "d.ex.test"]), s(&["e.ex.test"]), s(&["c.ex.test"])];
        let jobs = plan(&groups, &certs, 0, 30 * DAY);
        assert_eq!(
            jobs,
            vec![Job { names: s(&["c.ex.test", "d.ex.test"]), replaces: None }, Job { names: s(&["e.ex.test"]), replaces: None },]
        );
    }

    #[test]
    fn renouvellement_meme_ensemble() {
        // Certificat multi-noms qui expire : une seule commande, même ordre ; z n'est plus voulu, y est couvert ailleurs
        let certs = vec![
            (s(&["m.ex.test", "n.ex.test", "z.ex.test", "y.ex.test"]), 10 * DAY),
            (s(&["y.ex.test"]), 80 * DAY),
            // Doublon plus ancien du même ensemble, déjà expiré : ignoré
            (s(&["m.ex.test", "n.ex.test", "z.ex.test"]), -5 * DAY),
        ];
        let groups = vec![s(&["m.ex.test"]), s(&["n.ex.test"]), s(&["y.ex.test"])];
        let jobs = plan(&groups, &certs, 0, 30 * DAY);
        assert_eq!(
            jobs,
            vec![Job {
                names: s(&["m.ex.test", "n.ex.test"]),
                replaces: Some(s(&["m.ex.test", "n.ex.test", "z.ex.test", "y.ex.test"])),
            }]
        );
        // Plus aucun nom voulu : rien
        assert!(plan(&[s(&["autre.ex.test"])], &[(s(&["a.ex.test"]), DAY)], 0, 30 * DAY).iter().all(|j| j.replaces.is_none()));
    }
}
