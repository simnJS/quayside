//! IP réelle du client et chemin des requêtes, normalisés une fois avant le routage.

use std::net::IpAddr;

use http::HeaderMap;
use percent_encoding::percent_decode_str;

/// Plages de Cloudflare : la liste du serveur d'identité (`idp::net::CLOUDFLARE`), la même que le webmail du hub
pub fn is_cloudflare(ip: IpAddr) -> bool {
    idp::net::is_cloudflare(ip.to_canonical())
}

/// IP réelle : `CF-Connecting-IP` seulement si le pair TCP est une plage de Cloudflare (sinon un client en accès
/// direct, hôte en DNS seul, choisirait son IP), sinon le pair
pub fn client_ip(peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let peer = peer.to_canonical();
    if is_cloudflare(peer)
        && let Some(ip) =
            headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return ip.to_canonical();
    }
    peer
}

/// Chemin nettoyé comme Traefik 3.7 (`sanitizePath`, vérifié sur Traefik 3.7) : encodages inutiles des caractères non
/// réservés décodés (`%6D` → `m`, `%2e` → `.`), segments `.` et `..` résolus, `//` fusionnés, `/` final gardé ;
/// les autres encodages (`%2F`, `%25`, `%3F`…) restent tels quels, un octet hors ASCII est encodé (`é` → `%C3%A9`).
/// Renvoie (chemin brut nettoyé, transmis au service ; chemin entièrement décodé, vu par les règles). `None` : `%00`,
/// refusé (400 comme Traefik).
pub fn clean_path(raw: &str) -> Option<(String, String)> {
    let raw = if raw.is_empty() { "/" } else { raw };
    let bytes = raw.as_bytes();
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut semi = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            match h * 16 + l {
                0 => return None,
                c if c.is_ascii_alphanumeric() || b"-._~".contains(&c) => semi.push(c as char),
                _ => {
                    semi.push('%');
                    semi.push(bytes[i + 1].to_ascii_uppercase() as char);
                    semi.push(bytes[i + 2].to_ascii_uppercase() as char);
                }
            }
            i += 3;
            continue;
        }
        match bytes[i] {
            b if b.is_ascii() => semi.push(b as char),
            b => semi.push_str(&format!("%{b:02X}")),
        }
        i += 1;
    }
    // Segments (un `%2F` encodé ne sépare pas)
    let trailing = semi.ends_with('/') || semi.ends_with("/.") || semi.ends_with("/..");
    let mut out: Vec<&str> = Vec::new();
    for seg in semi.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut cleaned = String::with_capacity(semi.len());
    for s in &out {
        cleaned.push('/');
        cleaned.push_str(s);
    }
    if cleaned.is_empty() || (trailing && !out.is_empty()) {
        cleaned.push('/');
    }
    let decoded = percent_decode_str(&cleaned).decode_utf8_lossy().into_owned();
    Some((cleaned, decoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(raw: &str) -> Option<(String, String)> {
        clean_path(raw)
    }

    #[test]
    fn chemins_nettoyes_comme_traefik() {
        // Observé sur Traefik 3.7 (X-Forwarded-Uri transmis au forward-auth)
        assert_eq!(c("/a/../math/x").unwrap().0, "/math/x");
        assert_eq!(c("//math").unwrap().0, "/math");
        assert_eq!(c("/%6Dath/x").unwrap(), ("/math/x".into(), "/math/x".into()));
        assert_eq!(c("/a/%2e%2e/math/x").unwrap().0, "/math/x");
        assert_eq!(c("/%2e%2e/math/x").unwrap().0, "/math/x");
        assert_eq!(c("/a%2Fmath").unwrap(), ("/a%2Fmath".into(), "/a/math".into()), "%2F ne sépare pas mais se décode");
        assert_eq!(c("/a%2fmath").unwrap().0, "/a%2Fmath");
        assert_eq!(c("/x/./y").unwrap().0, "/x/y");
        assert_eq!(c("/api//mcp").unwrap().0, "/api/mcp");
        assert!(c("/a%00b").is_none());
    }

    #[test]
    fn cas_limites() {
        assert_eq!(c("").unwrap().0, "/");
        assert_eq!(c("/").unwrap().0, "/");
        assert_eq!(c("/a/").unwrap().0, "/a/");
        assert_eq!(c("/a/..").unwrap().0, "/");
        assert_eq!(c("/../../etc").unwrap().0, "/etc");
        assert_eq!(c("/a/.").unwrap().0, "/a/");
        assert_eq!(c("/%zz").unwrap().0, "/%zz", "encodage invalide gardé tel quel");
        assert_eq!(c("/a%").unwrap().0, "/a%");
        assert_eq!(c("/caf%C3%A9").unwrap(), ("/caf%C3%A9".into(), "/café".into()));
        assert_eq!(c("/café/é").unwrap(), ("/caf%C3%A9/%C3%A9".into(), "/café/é".into()), "encodé comme par Go");
        assert_eq!(c("/a%25b").unwrap(), ("/a%25b".into(), "/a%b".into()));
    }

    #[test]
    fn ip_reelle() {
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", "2.2.2.2".parse().unwrap());
        assert_eq!(client_ip("9.9.9.9".parse().unwrap(), &h), "9.9.9.9".parse::<IpAddr>().unwrap(), "hors Cloudflare : ignoré");
        assert_eq!(client_ip("162.158.1.2".parse().unwrap(), &h), "2.2.2.2".parse::<IpAddr>().unwrap());
        assert_eq!(client_ip("::ffff:162.158.1.2".parse().unwrap(), &h), "2.2.2.2".parse::<IpAddr>().unwrap());
        assert_eq!(client_ip("162.158.1.2".parse().unwrap(), &HeaderMap::new()), "162.158.1.2".parse::<IpAddr>().unwrap());
    }
}
