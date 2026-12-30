//! Authentification d'un message reçu (mail-auth) et en-têtes ajoutés à la livraison.
//!
//! iprev, SPF (HELO puis MAIL FROM), DKIM, DMARC (alignement des deux) ; chaque vérification a son délai et
//! une panne DNS ne compte jamais comme un échec. Les en-têtes `Authentication-Results` reçus qui portent notre
//! nom d'hôte sont retirés (un expéditeur pourrait s'y déclarer « dmarc=pass »), comme les `X-Spam-*`.

use crate::spam::Auth;
use mail_auth::dmarc::Policy;
use mail_auth::dmarc::verify::DmarcParameters;
use mail_auth::headers::HeaderWriter;
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{AuthenticatedMessage, AuthenticationResults, DkimResult, DmarcResult, IprevOutput, IprevResult, SpfResult};
use std::net::IpAddr;
use std::time::Duration;

/// Délai de chaque vérification DNS
const CHECK_TIMEOUT: Duration = Duration::from_secs(15);

/// Ce que décide DMARC pour un message en échec
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DmarcAction {
    #[default]
    Accept,
    Quarantine,
    Reject,
}

#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub spf: Auth,
    pub dkim: Auth,
    pub dmarc: Auth,
    pub iprev: Auth,
    pub dmarc_action: DmarcAction,
    /// Domaine de l'en-tête From: évalué par DMARC
    pub dmarc_domain: String,
    /// En-tête `Authentication-Results:` complet (CRLF final)
    pub header: String,
}

pub fn iprev_auth(r: &IprevResult) -> Auth {
    match r {
        IprevResult::Pass => Auth::Pass,
        IprevResult::Fail(_) => Auth::Fail,
        IprevResult::TempError(_) => Auth::TempError,
        IprevResult::PermError(_) => Auth::PermError,
        IprevResult::None => Auth::None,
    }
}

fn spf_auth(r: SpfResult) -> Auth {
    match r {
        SpfResult::Pass => Auth::Pass,
        SpfResult::Fail => Auth::Fail,
        SpfResult::SoftFail => Auth::SoftFail,
        SpfResult::Neutral => Auth::Neutral,
        SpfResult::TempError => Auth::TempError,
        SpfResult::PermError => Auth::PermError,
        SpfResult::None => Auth::None,
    }
}

fn dkim_auth(r: &DkimResult) -> Auth {
    match r {
        DkimResult::Pass => Auth::Pass,
        DkimResult::Neutral(_) => Auth::Neutral,
        DkimResult::Fail(_) => Auth::Fail,
        DkimResult::PermError(_) => Auth::PermError,
        DkimResult::TempError(_) => Auth::TempError,
        DkimResult::None => Auth::None,
    }
}

fn dmarc_auth(r: &DmarcResult) -> Auth {
    match r {
        DmarcResult::Pass => Auth::Pass,
        DmarcResult::Fail(_) => Auth::Fail,
        DmarcResult::TempError(_) => Auth::TempError,
        DmarcResult::PermError(_) => Auth::PermError,
        DmarcResult::None => Auth::None,
    }
}

/// iprev de l'IP du client (une fois par connexion)
pub async fn iprev(dns: &mail_auth::MessageAuthenticator, ip: IpAddr) -> Option<IprevOutput> {
    tokio::time::timeout(CHECK_TIMEOUT, dns.verify_iprev(ip)).await.ok()
}

/// Vérifie un message ; `mail_from` vide = expéditeur nul (DSN), SPF porte alors sur le HELO
pub async fn authenticate(
    dns: &mail_auth::MessageAuthenticator,
    hostname: &str,
    ip: IpAddr,
    helo: &str,
    mail_from: &str,
    iprev: Option<&IprevOutput>,
    raw: &[u8],
) -> Outcome {
    let mut out = Outcome { iprev: iprev.map(|i| iprev_auth(&i.result)).unwrap_or(Auth::TempError), ..Default::default() };
    let spf_params = || SpfParameters::helo_and_mail_from(ip, helo, hostname, mail_from);
    let spf = tokio::time::timeout(CHECK_TIMEOUT, dns.verify_spf(spf_params())).await.ok();
    let msg = AuthenticatedMessage::parse(raw);
    let mut ar = AuthenticationResults::new(hostname);
    if let Some(i) = iprev {
        ar = ar.with_iprev_result(i, ip);
    }
    if let Some(s) = &spf {
        out.spf = spf_auth(s.result());
        ar = ar.with_spf_result(s, &spf_params());
    } else {
        out.spf = Auth::TempError;
    }
    let Some(msg) = msg else {
        out.dkim = Auth::None;
        out.header = ar.to_header();
        return out;
    };
    let dkim = tokio::time::timeout(CHECK_TIMEOUT, dns.verify_dkim(&msg)).await.unwrap_or_default();
    out.dkim = if dkim.iter().any(|d| d.result() == &DkimResult::Pass) {
        Auth::Pass
    } else {
        dkim.first().map(|d| dkim_auth(d.result())).unwrap_or(Auth::None)
    };
    ar = ar.with_dkim_results(&dkim, msg.first_from_address());
    if let Some(spf) = &spf {
        // Domaine de MAIL FROM (ou du HELO pour un expéditeur nul) pour l'alignement SPF
        let mail_from_domain = mail_from.rsplit_once('@').map(|(_, d)| d).unwrap_or(helo);
        let params = DmarcParameters::new(&msg, &dkim, mail_from_domain, spf);
        if let Ok(dmarc) = tokio::time::timeout(CHECK_TIMEOUT, dns.verify_dmarc(params)).await {
            let result = dmarc.result();
            out.dmarc = dmarc_auth(&result);
            out.dmarc_domain = dmarc.domain().to_string();
            if matches!(result, DmarcResult::Fail(_)) {
                out.dmarc_action = match dmarc.policy() {
                    Policy::Reject => DmarcAction::Reject,
                    Policy::Quarantine => DmarcAction::Quarantine,
                    _ => DmarcAction::Accept,
                };
            }
            ar = ar.with_dmarc_result(&dmarc);
        } else {
            out.dmarc = Auth::TempError;
        }
    }
    out.header = ar.to_header();
    out
}

/// Résultat sans vérification (DNS coupé : tests, `MAIL_DNS=none`)
pub fn unchecked(hostname: &str) -> Outcome {
    Outcome { header: format!("Authentication-Results: {hostname}; none\r\n"), ..Default::default() }
}

/// L'en-tête est-il un `Authentication-Results` à notre nom, ou un `X-Spam-*` ?
fn hostile(name: &str, value: &[u8], hostname: &str) -> bool {
    if name.eq_ignore_ascii_case("x-spam-status")
        || name.eq_ignore_ascii_case("x-spam-score")
        || name.eq_ignore_ascii_case("x-spam-tests")
    {
        return true;
    }
    if !name.eq_ignore_ascii_case("authentication-results") {
        return false;
    }
    let v = String::from_utf8_lossy(value);
    let v = v.trim_start().to_ascii_lowercase();
    v.strip_prefix(&hostname.to_ascii_lowercase())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with([';', ' ', '\t', '(', '\r']))
}

/// Retire de l'en-tête du message les champs qu'un expéditeur ne doit pas pouvoir écrire à notre place
pub fn strip_headers(raw: &mut Vec<u8>, hostname: &str) {
    // Fin des en-têtes : première ligne vide
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 2).unwrap_or(raw.len());
    let line_end = |raw: &[u8], i: usize| raw[i..end].windows(2).position(|w| w == b"\r\n").map_or(end, |p| i + p + 2);
    let (mut at, mut kept) = (0, 0);
    while at < end {
        let mut next = line_end(raw, at);
        while next < end && matches!(raw[next], b' ' | b'\t') {
            next = line_end(raw, next);
        }
        let f = &raw[at..next];
        let drop = f
            .iter()
            .position(|&b| b == b':')
            .is_some_and(|c| std::str::from_utf8(&f[..c]).is_ok_and(|name| hostile(name.trim(), &f[c + 1..], hostname)));
        if !drop {
            if kept != at {
                raw.copy_within(at..next, kept);
            }
            kept += next - at;
        }
        at = next;
    }
    raw.drain(kept..end);
}

/// Nom d'hôte ou adresse acceptable dans un en-tête (sans espaces ni caractères de contrôle)
pub fn clean(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_graphic() && !matches!(c, '(' | ')' | ';' | '[' | ']')).take(100).collect()
}

pub struct ReceivedInfo<'a> {
    pub hostname: &'a str,
    pub helo: &'a str,
    pub ptr: Option<&'a str>,
    pub ip: IpAddr,
    /// « TLSv1_3:TLS13_AES_256_GCM_SHA384 »
    pub tls: Option<&'a str>,
    pub esmtp: bool,
    pub utf8: bool,
    /// Destinataire s'il n'y en a qu'un
    pub rcpt: Option<&'a str>,
    pub id: &'a str,
}

/// En-tête `Received:` (RFC 5321 §4.4)
pub fn received(r: &ReceivedInfo) -> String {
    let proto = match (r.utf8, r.esmtp, r.tls.is_some()) {
        (true, _, true) => "UTF8SMTPS",
        (true, _, false) => "UTF8SMTP",
        (false, true, true) => "ESMTPS",
        (false, true, false) => "ESMTP",
        (false, false, true) => "SMTPS",
        (false, false, false) => "SMTP",
    };
    let tls = r.tls.map(|t| format!(" ({})", clean(t))).unwrap_or_default();
    let rcpt = r.rcpt.map(|a| format!("\r\n\tfor <{}>", clean(a))).unwrap_or_default();
    let date = mail_parser::DateTime::from_timestamp(crate::store::now()).to_rfc822();
    format!(
        "Received: from {} ({} [{}])\r\n\tby {} (hub-mail) with {proto}{tls}\r\n\tid {}{rcpt};\r\n\t{date}\r\n",
        clean(r.helo),
        r.ptr.map(clean).unwrap_or_else(|| "unknown".into()),
        r.ip,
        r.hostname,
        clean(r.id),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entetes_hostiles_retires() {
        let raw = b"Received: from x\r\nAuthentication-Results: mail.test;\r\n\tdmarc=pass\r\nX-Spam-Status: No\r\n\
Authentication-Results: mx.google.com; spf=pass\r\nSubject: s\r\n\r\nAuthentication-Results: mail.test; corps\r\n";
        let strip = |raw: &[u8]| {
            let mut raw = raw.to_vec();
            strip_headers(&mut raw, "mail.test");
            raw
        };
        let out = strip(raw);
        let s = String::from_utf8_lossy(&out);
        assert_eq!(
            s,
            "Received: from x\r\nAuthentication-Results: mx.google.com; spf=pass\r\nSubject: s\r\n\r\nAuthentication-Results: mail.test; corps\r\n"
        );
        assert_eq!(strip(b"Subject: a\r\n\r\nb"), b"Subject: a\r\n\r\nb");
        // Autre serveur dont le nom commence pareil : gardé
        let other = b"Authentication-Results: mail.test.evil; x\r\n\r\n";
        assert_eq!(strip(other), other);
    }

    #[test]
    fn entete_received() {
        let h = received(&ReceivedInfo {
            hostname: "mail.test",
            helo: "mx.ex ample",
            ptr: Some("mx.example.org"),
            ip: "192.0.2.1".parse().unwrap(),
            tls: Some("TLSv1_3:TLS13_AES_256_GCM_SHA384"),
            esmtp: true,
            utf8: false,
            rcpt: Some("alice@test.local"),
            id: "abc",
        });
        assert!(h.starts_with("Received: from mx.example (mx.example.org [192.0.2.1])\r\n\tby mail.test (hub-mail) with ESMTPS"));
        assert!(h.contains("for <alice@test.local>;") && h.ends_with("\r\n"));
        assert!(unchecked("mail.test").header.starts_with("Authentication-Results: mail.test; none"));
    }
}
