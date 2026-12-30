//! IP du client derrière Traefik et Cloudflare.
//!
//! Même règle que le webmail du hub (`client_ip` de `server/src/mail.rs`) : `CF-Connecting-IP` n'est cru que si le
//! dernier saut de `X-Forwarded-For` (le pair vu par Traefik, qui n'accepte aucun en-tête reçu) est une plage de
//! Cloudflare. Avant la fusion, ce serveur croyait `CF-Connecting-IP` venu de n'importe qui : un client en accès
//! direct (hôte en DNS seul) choisissait son IP, contournait la limite de débit et faussait le journal d'audit.

use std::net::IpAddr;

use axum::http::HeaderMap;

/// Plages de Cloudflare (https://www.cloudflare.com/ips/, relevées le 2026-10-27 ; même liste que `server/src/mail.rs`)
pub const CLOUDFLARE: [&str; 22] = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

pub fn in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net, bits)) = cidr.split_once('/') else { return false };
    let (Ok(net), Ok(bits)) = (net.parse::<IpAddr>(), bits.parse::<u32>()) else { return false };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => bits == 0 || bits <= 32 && (u32::from(a) ^ u32::from(n)) >> (32 - bits) == 0,
        (IpAddr::V6(a), IpAddr::V6(n)) => bits == 0 || bits <= 128 && (u128::from(a) ^ u128::from(n)) >> (128 - bits) == 0,
        _ => false,
    }
}

pub fn is_cloudflare(ip: IpAddr) -> bool {
    CLOUDFLARE.iter().any(|c| in_cidr(ip, c))
}

/// IP du client : le pair vu par Traefik (dernier `X-Forwarded-For`, sinon pair TCP) ; si ce pair est Cloudflare,
/// l'IP qu'il annonce (`CF-Connecting-IP`). Un `CF-Connecting-IP` envoyé par un autre que Cloudflare est ignoré.
pub fn client_ip(headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
    let h = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let parse = |v: &str| v.trim().parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    let hop = h("x-forwarded-for").and_then(|v| v.rsplit(',').next()).and_then(parse).or(peer.map(|p| p.to_canonical()))?;
    if is_cloudflare(hop) { Some(h("cf-connecting-ip").and_then(parse).unwrap_or(hop)) } else { Some(hop) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn cf_header_trusted_only_from_cloudflare() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        // Accès direct (hôte en DNS seul) : CF-Connecting-IP falsifié ignoré, c'est le pair vu par Traefik qui compte
        let h = headers(&[("x-forwarded-for", "9.9.9.9, 1.1.1.1"), ("cf-connecting-ip", "2.2.2.2")]);
        assert_eq!(client_ip(&h, None), ip("1.1.1.1"));
        // Les X-Forwarded-For du client avant le dernier saut ne comptent jamais
        let h = headers(&[("x-forwarded-for", "2.2.2.2, 1.1.1.1")]);
        assert_eq!(client_ip(&h, None), ip("1.1.1.1"));
        // Derrière Cloudflare (pair dans 162.158.0.0/15) : l'IP annoncée par Cloudflare
        let h = headers(&[("x-forwarded-for", "9.9.9.9, 162.158.1.2"), ("cf-connecting-ip", "2.2.2.2")]);
        assert_eq!(client_ip(&h, None), ip("2.2.2.2"));
        let h = headers(&[("x-forwarded-for", "2606:4700::1"), ("cf-connecting-ip", "2001:db8::5")]);
        assert_eq!(client_ip(&h, None), ip("2001:db8::5"));
        // Cloudflare sans en-tête exploitable : son IP plutôt que rien
        let h = headers(&[("x-forwarded-for", "162.158.1.2"), ("cf-connecting-ip", "pas une ip")]);
        assert_eq!(client_ip(&h, None), ip("162.158.1.2"));
        // Sans X-Forwarded-For (appel direct sur le réseau Docker) : pair TCP ; CF-Connecting-IP ignoré
        let h = headers(&[("cf-connecting-ip", "2.2.2.2")]);
        assert_eq!(client_ip(&h, ip("172.18.0.2")), ip("172.18.0.2"));
        assert_eq!(client_ip(&HeaderMap::new(), None), None);
        // IPv4 vue en IPv6 (::ffff:a.b.c.d) ramenée en IPv4 : mêmes plages, même clé de limite de débit
        let h = headers(&[("x-forwarded-for", "::ffff:162.158.1.2"), ("cf-connecting-ip", "::ffff:2.2.2.2")]);
        assert_eq!(client_ip(&h, None), ip("2.2.2.2"));
    }

    #[test]
    fn cidr() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(in_cidr(ip("104.16.0.1"), "104.16.0.0/13") && in_cidr(ip("104.23.255.255"), "104.16.0.0/13"));
        assert!(!in_cidr(ip("104.24.0.0"), "104.16.0.0/13"));
        assert!(!in_cidr(ip("2606:4700::1"), "104.16.0.0/13"), "familles différentes");
        assert!(!in_cidr(ip("1.2.3.4"), "pas/une/plage"));
    }
}
