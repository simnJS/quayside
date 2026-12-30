//! Métadonnées d'un message brut (mail-parser) : ce que la liste du webmail affiche, les clés des fils et le
//! texte de la recherche. Le corps (parties, valeurs) est relu à la demande depuis le blob (`jmap`).

use mail_parser::{AddressList, MessageParser};
use serde::{Deserialize, Serialize};

/// Adresse JMAP (`EmailAddress`)
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Addr {
    pub name: Option<String>,
    pub email: String,
}

#[derive(Clone, Debug, Default)]
pub struct Meta {
    /// Message-ID, In-Reply-To, References : sans chevrons
    pub message_id: Vec<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub subject: Option<String>,
    /// Sujet sans « Re: », « Fwd: »… (rapprochement des fils)
    pub base_subject: String,
    /// En-tête Date en RFC 3339 avec son décalage (JMAP `sentAt`)
    pub sent_at: Option<String>,
    pub from: Vec<Addr>,
    pub sender: Vec<Addr>,
    pub to: Vec<Addr>,
    pub cc: Vec<Addr>,
    pub bcc: Vec<Addr>,
    pub reply_to: Vec<Addr>,
    /// 256 caractères au plus (JMAP `preview`)
    pub preview: String,
    pub has_attachment: bool,
    /// Recherche : adresses et noms, texte des corps (100 Kio au plus)
    pub index_addresses: String,
    pub index_body: String,
}

const PREVIEW: usize = 256;
const INDEX_BODY: usize = 100 * 1024;
const INDEX_ADDRESSES: usize = 8 * 1024;
/// Identifiants gardés par en-tête (In-Reply-To, References : les plus récents) ; un en-tête hostile de plusieurs Mo
/// ne doit pas coûter des milliers de requêtes sous le verrou d'écriture
const MAX_IDS: usize = 100;
/// Adresses gardées par en-tête (From, To, Cc…)
const MAX_ADDRS: usize = 1000;

fn addrs(list: Option<AddressList<'_>>) -> Vec<Addr> {
    let Some(list) = list else { return vec![] };
    list.mailboxes()
        .take(MAX_ADDRS)
        .filter_map(|m| {
            let email = m.address()?.trim().to_string();
            (!email.is_empty()).then(|| Addr { name: m.name().map(|n| n.trim().to_string()).filter(|n| !n.is_empty()), email })
        })
        .collect()
}

fn ids(list: Option<mail_parser::TextList<'_>>) -> Vec<String> {
    let mut v = ids_all(list);
    if v.len() > MAX_IDS {
        v.drain(..v.len() - MAX_IDS);
    }
    v
}

fn ids_all(list: Option<mail_parser::TextList<'_>>) -> Vec<String> {
    list.map(|l| {
        l.iter().map(|s| s.trim().trim_start_matches('<').trim_end_matches('>').to_string()).filter(|s| !s.is_empty()).collect()
    })
    .unwrap_or_default()
}

fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Identifiant de message normalisé (clé des fils)
pub fn norm_msgid(s: &str) -> String {
    s.trim().trim_start_matches('<').trim_end_matches('>').to_ascii_lowercase()
}

/// Analyseur des messages gardés. Un message joint encodé (base64) reste une pièce jointe, sans être ouvert : l'analyse
/// ne copie jamais le contenu.
pub fn parser() -> MessageParser {
    MessageParser::new().max_encoded_nesting(0)
}

/// Ajoute des en-têtes devant un message, sans en garder deux exemplaires
pub fn prepend(raw: &mut Vec<u8>, head: &[u8]) {
    raw.reserve_exact(head.len());
    raw.splice(0..0, head.iter().copied());
}

pub fn parse(raw: &[u8]) -> Meta {
    let Some(m) = parser().parse(raw) else { return Meta::default() };
    let mut meta = Meta {
        message_id: m
            .message_id()
            .map(|s| vec![s.trim().trim_start_matches('<').trim_end_matches('>').to_string()])
            .unwrap_or_default(),
        in_reply_to: ids(m.in_reply_to()),
        references: ids(m.references()),
        subject: m.subject().map(str::to_string),
        base_subject: m.thread_name().unwrap_or("").trim().to_lowercase(),
        sent_at: m.date().filter(|d| d.is_valid()).map(|d| d.to_rfc3339()),
        from: addrs(m.from()),
        sender: addrs(m.sender()),
        to: addrs(m.to()),
        cc: addrs(m.cc()),
        bcc: addrs(m.bcc()),
        reply_to: addrs(m.reply_to()),
        preview: m.body_preview(PREVIEW).map(|p| p.trim().to_string()).unwrap_or_default(),
        has_attachment: m.attachments().len() > 0,
        ..Default::default()
    };
    meta.message_id.retain(|s| !s.is_empty());
    let mut a = String::new();
    for x in meta.from.iter().chain(&meta.sender).chain(&meta.to).chain(&meta.cc).chain(&meta.bcc).chain(&meta.reply_to) {
        if let Some(n) = &x.name {
            a.push_str(n);
            a.push(' ');
        }
        a.push_str(&x.email);
        a.push(' ');
        if a.len() > INDEX_ADDRESSES {
            break;
        }
    }
    meta.index_addresses = a;
    // Préfixes décodés seulement : un corps texte de 50 Mo ne doit pas être décodé en entier pour l'index
    let mut body = String::new();
    for p in m.text_body().filter(|p| p.is_content_type("text", "plain") || p.content_type().is_none()) {
        if body.len() >= INDEX_BODY {
            break;
        }
        if let Some(t) = p.text_prefix_bytes(INDEX_BODY - body.len()) {
            body.push_str(clip(&t, INDEX_BODY - body.len()));
            body.push('\n');
        }
    }
    if body.trim().is_empty() {
        for p in m.html_body() {
            if body.len() >= INDEX_BODY {
                break;
            }
            // Le HTML prend plus de place que son texte : préfixe plus large, puis coupe
            if let Some(h) = p.text_prefix_bytes(4 * INDEX_BODY) {
                let t = mail_parser::html_to_text(&h);
                body.push_str(clip(&t, INDEX_BODY.saturating_sub(body.len())));
            }
        }
    }
    for p in m.attachments() {
        if let Some(n) = p.attachment_name() {
            body.push(' ');
            body.push_str(n);
        }
    }
    meta.index_body = body;
    meta
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadonnees() {
        let raw = b"From: Ann =?utf-8?q?L=C3=A9a?= <ann@example.com>\r\nTo: bob@test.local, \"Carl\" <carl@test.local>\r\n\
Subject: Re: Fwd: Projet\r\nDate: Tue, 27 Oct 2026 10:00:00 +0100\r\nMessage-ID: <abc@example.com>\r\n\
In-Reply-To: <x@y>\r\nReferences: <w@y> <x@y>\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBonjour, voici le fichier.\r\n\
--b\r\nContent-Type: application/pdf; name=devis.pdf\r\nContent-Disposition: attachment; filename=devis.pdf\r\n\
Content-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--b--\r\n";
        let m = parse(raw);
        assert_eq!(m.message_id, vec!["abc@example.com"]);
        assert_eq!(m.in_reply_to, vec!["x@y"]);
        assert_eq!(m.references, vec!["w@y", "x@y"]);
        assert_eq!(m.subject.as_deref(), Some("Re: Fwd: Projet"));
        assert_eq!(m.base_subject, "projet");
        assert_eq!(m.from, vec![Addr { name: Some("Ann Léa".into()), email: "ann@example.com".into() }]);
        assert_eq!(m.to.len(), 2);
        assert_eq!(m.to[1].name.as_deref(), Some("Carl"));
        assert!(m.sent_at.as_deref().unwrap().starts_with("2026-10-27T10:00:00"));
        assert!(m.has_attachment);
        assert!(m.preview.starts_with("Bonjour"));
        assert!(m.index_body.contains("devis.pdf"));
        assert!(m.index_addresses.contains("carl@test.local"));
        // Message illisible : métadonnées vides, pas de panique
        let _ = parse(b"\xff\xfe");
    }
}
