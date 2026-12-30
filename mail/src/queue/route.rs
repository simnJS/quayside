//! Où livrer un domaine : MX (repli sur le domaine lui-même, MX nul = refus), adresses IP joignables, exigence
//! TLS d'après MTA-STS.

use super::Outcome;
use super::mta_sts;
use crate::Ctx;
use crate::i18n::t;
use mail_auth::dns::NoCache;
use mail_auth::{DnsError, Error as DnsErr};
use std::net::{IpAddr, SocketAddr};

/// Exigence TLS d'une livraison
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tls {
    /// STARTTLS s'il est proposé, certificat non vérifié ; en clair sinon (ou si la négociation échoue)
    Opportunistic,
    /// MTA-STS `enforce` : STARTTLS obligatoire, certificat valide pour le nom du MX
    Required,
}

#[derive(Clone, Debug)]
pub struct Route {
    /// Noms des MX, par préférence
    pub hosts: Vec<String>,
    pub tls: Tls,
}

/// Adresse joignable depuis Internet (jamais de livraison vers le réseau local ou Docker : un MX qui y renvoie
/// serait une porte vers nos services internes)
pub fn routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || o[0] == 0
                // 100.64.0.0/10 (CGNAT), 192.0.0.0/24 (protocoles IETF), 198.18.0.0/15 (bancs), 240.0.0.0/4 (réservé)
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return routable(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                // 64:ff9b::/96 (NAT64) : renverrait vers n'importe quelle IPv4, privées comprises
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0])
                // 2001:db8::/32 (documentation)
                || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
    }
}

/// `ip` est-elle une adresse de cette machine (ou de ce conteneur) ? Une socket UDP « connectée » vers une adresse
/// locale prend cette même adresse comme source ; rien n'est envoyé.
pub fn is_local_ip(ip: IpAddr) -> bool {
    let bind: SocketAddr = match ip {
        IpAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let Ok(s) = std::net::UdpSocket::bind(bind) else { return false };
    s.connect(SocketAddr::new(ip, 9)).is_ok() && s.local_addr().is_ok_and(|a| a.ip() == ip)
}

/// Le MX `host` est-il ce serveur ? (nom d'hôte, ou un des noms servis en TLS, qui sont nos MX). Désactivable par
/// `MAIL_LOOP_CHECK=0` while moving from another server: our MX names still lead to the old one.
pub fn is_self(cfg: &crate::config::Config, host: &str) -> bool {
    if std::env::var("MAIL_LOOP_CHECK").is_ok_and(|v| v.trim() == "0") {
        return false;
    }
    let host = host.trim_end_matches('.');
    host.eq_ignore_ascii_case(&cfg.hostname) || cfg.tls_hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
}

fn nxdomain(e: &DnsErr) -> bool {
    matches!(e, DnsErr::Dns(DnsError::RecordNotFound(code)) if u16::from(*code) == 3)
}

fn not_found(e: &DnsErr) -> bool {
    matches!(e, DnsErr::Dns(DnsError::RecordNotFound(_)))
}

/// MX et exigence TLS d'un domaine destinataire ; `Err` = même issue pour tous ses destinataires
pub async fn resolve(ctx: &Ctx, domain: &str) -> Result<Route, Outcome> {
    let policy = mta_sts::policy(ctx, domain).await;
    let mut hosts: Vec<String> = match ctx.dns.mx_lookup(domain, None::<&NoCache>).await {
        Ok(set) => {
            let all: Vec<String> = set
                .records
                .iter()
                .flat_map(|mx| mx.exchanges.iter().map(|h| h.trim_end_matches('.').to_ascii_lowercase()))
                .collect();
            // MX nul (RFC 7505) : le domaine ne reçoit pas de courrier
            if all.iter().all(|h| h.is_empty()) {
                return Err(Outcome::Perm(t!(
                    "556 5.1.10 {domain} n'accepte pas de courrier (MX nul)",
                    "556 5.1.10 {domain} does not accept mail (null MX)"
                )));
            }
            all.into_iter().filter(|h| !h.is_empty()).collect()
        }
        Err(e) if nxdomain(&e) => {
            return Err(Outcome::Perm(t!(
                "550 5.1.2 domaine {domain} inexistant",
                "550 5.1.2 the domain {domain} does not exist"
            )));
        }
        // Pas de MX : le domaine lui-même (RFC 5321 §5.1)
        Err(e) if not_found(&e) => vec![domain.to_string()],
        Err(e) => {
            return Err(Outcome::Temp(t!(
                "451 4.4.3 DNS de {domain} indisponible : {e}",
                "451 4.4.3 DNS of {domain} unavailable: {e}"
            )));
        }
    };
    let mut tls = Tls::Opportunistic;
    if let Some(p) = policy.filter(mta_sts::Policy::enforced) {
        hosts.retain(|h| p.allows(h));
        if hosts.is_empty() {
            return Err(Outcome::Temp(t!(
                "451 4.7.5 MTA-STS : aucun MX de {domain} n'est autorisé par sa politique",
                "451 4.7.5 MTA-STS: no MX of {domain} is allowed by its policy"
            )));
        }
        tls = Tls::Required;
    }
    Ok(Route { hosts, tls })
}

/// Adresses d'un MX (IPv4 d'abord), port 25, 4 au plus ; vide si le nom ne résout pas ou vers rien de joignable
pub async fn addresses(ctx: &Ctx, host: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(v4) = ctx.dns.ipv4_lookup(host, None::<&NoCache>).await {
        out.extend(v4.records.iter().map(|ip| IpAddr::V4(*ip)));
    }
    if let Ok(v6) = ctx.dns.ipv6_lookup(host, None::<&NoCache>).await {
        out.extend(v6.records.iter().map(|ip| IpAddr::V6(*ip)));
    }
    out.into_iter().filter(|ip| routable(*ip) && !is_local_ip(*ip)).take(4).map(|ip| SocketAddr::new(ip, 25)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adresses_joignables() {
        for bad in [
            "127.0.0.1",
            "10.1.2.3",
            "172.18.0.2",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "198.18.0.1",
            "198.19.255.1",
            "240.0.0.1",
            "255.255.255.254",
            "192.0.0.8",
            "100.127.0.1",
            "64:ff9b::a00:1",
            "2001:db8::1",
        ] {
            assert!(!routable(bad.parse().unwrap()), "{bad}");
        }
        for good in ["9.9.9.9", "8.8.8.8", "198.20.0.1", "192.0.1.1", "2a00:1450:4007::1b", "::ffff:142.250.1.1"] {
            assert!(routable(good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn adresses_et_noms_locaux() {
        assert!(is_local_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_local_ip("8.8.8.8".parse().unwrap()));
        let mut cfg = crate::config::Config::test(std::path::Path::new("/tmp"));
        cfg.hostname = "mail.example.com".into();
        cfg.tls_hosts = vec!["mail.example.com".into(), "mail.example.org".into()];
        assert!(is_self(&cfg, "MAIL.example.org.") && is_self(&cfg, "mail.example.com"));
        assert!(!is_self(&cfg, "mx.google.com"));
    }
}
