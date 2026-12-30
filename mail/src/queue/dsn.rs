//! Avis de non-distribution (DSN, RFC 3464) : `multipart/report; report-type=delivery-status`, de
//! `MAILER-DAEMON@<hôte>` vers l'expéditeur local, livré directement dans sa boîte (jamais remis en file). Texte et sujet dans la
//! langue par défaut (`HUB_DEFAULT_LANG`) ; la partie `message/delivery-status` ne change pas.

use crate::i18n::t;
use mail_builder::MessageBuilder;
use mail_builder::headers::content_type::ContentType;
use mail_builder::headers::raw::Raw;
use mail_builder::mime::{BodyPart, MimePart};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Échec définitif ou abandon
    Failed,
    /// Toujours en file après plusieurs heures
    Delayed,
}

/// Un destinataire dans l'avis
pub struct Rcpt<'a> {
    pub rcpt: &'a str,
    pub diagnostic: &'a str,
}

/// Code étendu (RFC 3463) trouvé dans le diagnostic, sinon générique
fn status(kind: Kind, diagnostic: &str) -> String {
    let found = diagnostic.split_whitespace().find(|w| {
        let p: Vec<&str> = w.split('.').collect();
        p.len() == 3
            && matches!(p[0], "2" | "4" | "5")
            && p[1..].iter().all(|x| !x.is_empty() && x.len() <= 3 && x.bytes().all(|b| b.is_ascii_digit()))
    });
    match (kind, found) {
        (Kind::Failed, Some(c)) if c.starts_with('5') => c.to_string(),
        (Kind::Failed, _) => "5.0.0".into(),
        (Kind::Delayed, Some(c)) if c.starts_with('4') => c.to_string(),
        (Kind::Delayed, _) => "4.0.0".into(),
    }
}

/// Taille gardée des en-têtes du message d'origine
pub const MAX_HEADERS: usize = 64 * 1024;

/// En-têtes du message d'origine (jusqu'à la ligne vide)
fn headers_of(raw: &[u8]) -> &[u8] {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 2)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| p + 1))
        .unwrap_or(raw.len());
    &raw[..end.min(MAX_HEADERS)]
}

fn rfc822(ts: i64) -> String {
    mail_parser::DateTime::from_timestamp(ts).to_rfc822()
}

/// Construit l'avis ; `arrival` = date de mise en file, `until` = date d'abandon (avis de retard)
#[allow(clippy::too_many_arguments)]
pub fn build(
    hostname: &str,
    kind: Kind,
    to: &str,
    original: &[u8],
    subject: Option<&str>,
    arrival: i64,
    until: i64,
    rcpts: &[Rcpt],
) -> Vec<u8> {
    let none = t!("(sans objet)", "(no subject)");
    let subject = subject.unwrap_or(&none);
    let list: String = rcpts.iter().map(|r| t!("  - {} : {}\n", "  - {}: {}\n", r.rcpt, r.diagnostic)).collect();
    let text = match kind {
        Kind::Failed => t!(
            "Ton message « {subject} » n'a pas pu être remis à :\n\n{list}\nC'est définitif : le serveur ne réessaiera pas.\n\
             Vérifie l'adresse, ou renvoie le message plus tard si l'erreur parle d'une boîte pleine.\n",
            "Your message \"{subject}\" could not be delivered to:\n\n{list}\nThis is final: the server will not try again.\n\
             Check the address, or send the message again later if the error is about a full mailbox.\n"
        ),
        Kind::Delayed => t!(
            "Ton message « {subject} » n'a pas encore pu être remis à :\n\n{list}\n\
             Le serveur réessaie régulièrement jusqu'au {} ; tu n'as rien à faire. \
             Tu seras prévenu s'il abandonne.\n",
            "Your message \"{subject}\" could not be delivered yet to:\n\n{list}\n\
             The server keeps trying until {}; you have nothing to do. \
             You will be told if it gives up.\n",
            rfc822(until)
        ),
    };
    let mut status_text = format!("Reporting-MTA: dns; {hostname}\r\nArrival-Date: {}\r\n", rfc822(arrival));
    let now = crate::store::now();
    for r in rcpts {
        let action = if kind == Kind::Failed { "failed" } else { "delayed" };
        status_text.push_str(&format!(
            "\r\nFinal-Recipient: rfc822; {}\r\nAction: {action}\r\nStatus: {}\r\nDiagnostic-Code: smtp; {}\r\nLast-Attempt-Date: {}\r\n",
            r.rcpt,
            status(kind, r.diagnostic),
            r.diagnostic.replace(['\r', '\n'], " "),
            rfc822(now)
        ));
        if kind == Kind::Delayed {
            status_text.push_str(&format!("Will-Retry-Until: {}\r\n", rfc822(until)));
        }
    }
    let report = MimePart::new(
        ContentType::new("multipart/report").attribute("report-type", "delivery-status"),
        BodyPart::Multipart(vec![
            MimePart::new("text/plain", BodyPart::Text(text.into())),
            MimePart::new("message/delivery-status", BodyPart::Binary(status_text.into_bytes().into())).transfer_encoding("7bit"),
            MimePart::new("text/rfc822-headers", BodyPart::Binary(headers_of(original).to_vec().into()))
                .transfer_encoding("8bit"),
        ]),
    );
    let title = match kind {
        Kind::Failed => t!("Non distribué : {subject}", "Not delivered: {subject}"),
        Kind::Delayed => t!("Distribution retardée : {subject}", "Delivery delayed: {subject}"),
    };
    let mut rnd = [0u8; 12];
    let _ = aws_lc_rs::rand::fill(&mut rnd);
    let id: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let daemon = format!("MAILER-DAEMON@{hostname}");
    MessageBuilder::new()
        .from((t!("Serveur mail", "Mail server"), daemon.clone()))
        .to(to)
        .subject(title)
        .message_id(format!("dsn.{id}@{hostname}"))
        .header("Auto-Submitted", Raw::new("auto-replied"))
        .body(report)
        .write_to_vec()
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;

    /// Mêmes rapports RFC 3464 dans les deux langues : seuls le sujet, l'expéditeur affiché et le texte changent
    #[test]
    fn avis_dans_les_deux_langues() {
        let notice = |lang, kind, subject: Option<&str>| {
            let sep = if lang == Lang::Fr { " :" } else { ":" };
            let (code, diag) = match kind {
                Kind::Failed => ("5.1.1", format!("mx.test{sep} 550 5.1.1 no such user")),
                Kind::Delayed => ("4.7.1", format!("mx.test{sep} 451 4.7.1 later")),
            };
            let rcpts = [Rcpt { rcpt: "bob@ailleurs.fr", diagnostic: &diag }];
            let raw = crate::i18n::with_lang(lang, || {
                build("mail.test", kind, "alice@test.local", b"Subject: x\r\n\r\n", subject, 1_800_000_000, 1_800_432_000, &rcpts)
            });
            let m = mail_parser::MessageParser::new().parse(&raw).unwrap();
            assert!(m.is_content_type("multipart", "report"));
            let s = String::from_utf8_lossy(&raw);
            let action = if kind == Kind::Failed { "failed" } else { "delayed" };
            for line in [
                "Reporting-MTA: dns; mail.test\r\n".to_string(),
                "Final-Recipient: rfc822; bob@ailleurs.fr\r\n".into(),
                format!("Action: {action}\r\n"),
                format!("Status: {code}\r\n"),
                format!("Diagnostic-Code: smtp; {diag}\r\n"),
            ] {
                assert!(s.contains(&line), "{line} absent de {s}");
            }
            assert_eq!(s.contains("Will-Retry-Until: "), kind == Kind::Delayed);
            let from = m.from().and_then(|f| f.first()).and_then(|a| a.name()).unwrap().to_string();
            (m.subject().unwrap().to_string(), from, m.body_text(0).unwrap().to_string())
        };
        let (subject, from, text) = notice(Lang::En, Kind::Failed, Some("Devis"));
        assert_eq!((subject.as_str(), from.as_str()), ("Not delivered: Devis", "Mail server"));
        assert!(text.contains("Your message \"Devis\" could not be delivered to:") && text.contains("This is final"), "{text}");
        let (subject, from, text) = notice(Lang::Fr, Kind::Failed, None);
        assert_eq!((subject.as_str(), from.as_str()), ("Non distribué : (sans objet)", "Serveur mail"));
        assert!(text.contains("Ton message « (sans objet) » n'a pas pu être remis à :"), "{text}");
        let (subject, _, text) = notice(Lang::En, Kind::Delayed, None);
        assert_eq!(subject, "Delivery delayed: (no subject)");
        assert!(text.contains("could not be delivered yet to:") && text.contains("keeps trying until"), "{text}");
        let (subject, _, text) = notice(Lang::Fr, Kind::Delayed, Some("Devis"));
        assert_eq!(subject, "Distribution retardée : Devis");
        assert!(text.contains("Le serveur réessaie régulièrement jusqu'au"), "{text}");
    }

    #[test]
    fn avis_lisible() {
        let original = b"From: alice@test.local\r\nTo: bob@ailleurs.fr\r\nSubject: Devis\r\n\r\nSecret\r\n";
        let french = |f: &dyn Fn() -> Vec<u8>| crate::i18n::with_lang(Lang::Fr, f);
        let raw = french(&|| {
            build(
                "mail.test",
                Kind::Failed,
                "alice@test.local",
                original,
                Some("Devis"),
                1_800_000_000,
                1_800_432_000,
                &[Rcpt { rcpt: "bob@ailleurs.fr", diagnostic: "mx.ailleurs.fr : 550 5.1.1 User unknown" }],
            )
        });
        let m = mail_parser::MessageParser::new().parse(&raw).unwrap();
        assert_eq!(m.subject(), Some("Non distribué : Devis"));
        assert!(m.is_content_type("multipart", "report"));
        let s = String::from_utf8_lossy(&raw);
        assert!(s.contains("report-type=delivery-status") || s.contains("report-type=\"delivery-status\""));
        assert!(
            s.contains("Status: 5.1.1") && s.contains("Action: failed") && s.contains("Final-Recipient: rfc822; bob@ailleurs.fr")
        );
        assert!(s.contains("Subject: Devis") && !s.contains("Secret"), "en-têtes d'origine seulement");
        assert!(s.contains("MAILER-DAEMON@mail.test") && s.contains("Auto-Submitted: auto-replied"));
        assert_eq!(status(Kind::Delayed, "451 4.7.1 try later"), "4.7.1");
        assert_eq!(status(Kind::Failed, "connexion refusée"), "5.0.0");
        assert_eq!(status(Kind::Failed, "version 1.2.3 450 4.2.0"), "5.0.0");
    }
}
