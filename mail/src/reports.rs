//! Rapports reçus : DMARC agrégés (RFC 7489 §7.2 : XML, souvent en zip ou gzip) et TLS-RPT (RFC 8460 : JSON,
//! souvent en gzip). Le SMTP entrant les repère dans les messages adressés à postmaster, en garde un résumé en table
//! (`reports`) et livre quand même le message à son destinataire.
//!
//! Mémoire bornée face à un rapport hostile : décompression limitée (`MAX_INFLATED`), une seule partie candidate
//! analysée, et éléments comptés sur le texte avant toute désérialisation (`MAX_ELEMENTS`) — au-delà, le rapport
//! est noté « trop gros, non analysé » sans être décodé (une structure décodée pèse bien plus que son texte).

use crate::store::{Store, now};
use anyhow::Result;
use mail_parser::MessageParser;
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::Read;

/// Taille maximale d'un rapport décompressé (un rapport réel pèse quelques Kio à quelques centaines de Kio)
const MAX_INFLATED: u64 = 4 << 20;
/// Éléments au plus avant désérialisation : `<record` en XML (DMARC), objets `{` en JSON (TLS-RPT) ; virgules en
/// JSON (tableaux de valeurs simples) au plus dix fois plus
const MAX_ELEMENTS: usize = 10_000;
/// Sources (DMARC) ou détails d'échec (TLS-RPT) gardés dans le résumé
const MAX_ITEMS: usize = 100;

pub fn schema(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY,
            kind TEXT NOT NULL,
            org TEXT NOT NULL,
            report_id TEXT NOT NULL,
            domain TEXT NOT NULL,
            date_begin INTEGER NOT NULL,
            date_end INTEGER NOT NULL,
            pass INTEGER NOT NULL,
            fail INTEGER NOT NULL,
            summary TEXT NOT NULL,
            received INTEGER NOT NULL,
            UNIQUE (kind, org, report_id)
         );
         CREATE INDEX IF NOT EXISTS reports_received ON reports(received DESC);",
    )?;
    Ok(())
}

/// Résumé d'un rapport
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    /// `dmarc` ou `tlsrpt`
    pub kind: &'static str,
    pub org: String,
    pub report_id: String,
    /// Domaine sur lequel porte le rapport (le nôtre)
    pub domain: String,
    pub begin: i64,
    pub end: i64,
    /// DMARC : messages alignés (DKIM ou SPF) ; TLS-RPT : sessions TLS réussies
    pub pass: i64,
    pub fail: i64,
    pub summary: Value,
}

// --- Décompression ----------------------------------------------------------------------------------------------

fn bounded(r: impl Read) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    r.take(MAX_INFLATED + 1).read_to_end(&mut out).ok()?;
    (out.len() as u64 <= MAX_INFLATED).then_some(out)
}

fn gunzip(data: &[u8]) -> Option<Vec<u8>> {
    bounded(flate2::read::MultiGzDecoder::new(data))
}

fn u16le(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u32le(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// Premier fichier d'une archive zip (de préférence en .xml), lu par le répertoire central : méthodes 0
/// (stocké) et 8 (deflate) seulement, pas de zip64 ni de chiffrement
pub fn unzip_first(zip: &[u8]) -> Option<Vec<u8>> {
    // Fin du répertoire central : signature PK\x05\x06, cherchée depuis la fin (commentaire de 64 Kio au plus)
    let min = zip.len().saturating_sub(22 + 65_535);
    let eocd = (min..=zip.len().checked_sub(22)?).rev().find(|&i| zip[i..].starts_with(b"PK\x05\x06"))?;
    let entries = u16le(zip, eocd + 10)?;
    let mut at = u32le(zip, eocd + 16)?;
    let mut chosen: Option<(usize, usize, usize, usize)> = None;
    for _ in 0..entries.min(64) {
        if !zip.get(at..)?.starts_with(b"PK\x01\x02") {
            return None;
        }
        let (flags, method) = (u16le(zip, at + 8)?, u16le(zip, at + 10)?);
        let (csize, usize_) = (u32le(zip, at + 20)?, u32le(zip, at + 24)?);
        let (name_len, extra_len, comment_len) = (u16le(zip, at + 28)?, u16le(zip, at + 30)?, u16le(zip, at + 32)?);
        let local = u32le(zip, at + 42)?;
        let name = zip.get(at + 46..at + 46 + name_len)?;
        let is_xml = name.to_ascii_lowercase().ends_with(b".xml");
        if flags & 1 == 0 && (method == 0 || method == 8) && (chosen.is_none() || is_xml) {
            chosen = Some((local, csize, method, usize_));
            if is_xml {
                break;
            }
        }
        at += 46 + name_len + extra_len + comment_len;
    }
    let (local, csize, method, _) = chosen?;
    if !zip.get(local..)?.starts_with(b"PK\x03\x04") {
        return None;
    }
    let start = local + 30 + u16le(zip, local + 26)? + u16le(zip, local + 28)?;
    let data = zip.get(start..start.checked_add(csize)?)?;
    match method {
        0 => (data.len() as u64 <= MAX_INFLATED).then(|| data.to_vec()),
        _ => bounded(flate2::read::DeflateDecoder::new(data)),
    }
}

/// Contenu décompressé d'après sa signature (zip, gzip ou brut)
fn inflate(data: &[u8]) -> Option<Vec<u8>> {
    if data.starts_with(b"PK\x03\x04") {
        unzip_first(data)
    } else if data.starts_with(&[0x1f, 0x8b]) {
        gunzip(data)
    } else {
        Some(data.to_vec())
    }
}

// --- DMARC ------------------------------------------------------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(default)]
struct Feedback {
    report_metadata: Metadata,
    policy_published: Published,
    record: Vec<Record>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Metadata {
    org_name: String,
    report_id: String,
    date_range: DateRange,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DateRange {
    begin: String,
    end: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Published {
    domain: String,
    p: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Record {
    row: Row,
    identifiers: Identifiers,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Row {
    source_ip: String,
    count: String,
    policy_evaluated: Evaluated,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Evaluated {
    disposition: String,
    dkim: String,
    spf: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Identifiers {
    header_from: String,
}

/// Rapport trop gros pour être décodé : noté sans être analysé (identifié par l'empreinte de son contenu)
fn oversized(kind: &'static str, data: &[u8], elements: usize) -> Report {
    tracing::warn!("{kind} report too large ({elements} elements, {} bytes), not parsed", data.len());
    Report {
        kind,
        org: String::new(),
        report_id: format!("trop-gros-{}", &crate::store::blob::sha256_hex(data)[..16]),
        domain: String::new(),
        begin: 0,
        end: 0,
        pass: 0,
        fail: 0,
        summary: json!({ "error": "rapport trop gros, non analysé", "elements": elements, "bytes": data.len() }),
    }
}

fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

/// Rapport DMARC agrégé (XML)
pub fn parse_dmarc(xml: &[u8]) -> Option<Report> {
    let text = std::str::from_utf8(xml).ok()?;
    if !text.contains("<feedback") {
        return None;
    }
    let records = count(xml, b"<record");
    if records > MAX_ELEMENTS {
        return Some(oversized("dmarc", xml, records));
    }
    let f: Feedback = quick_xml::de::from_str(text).ok()?;
    let num = |s: &str| s.trim().parse::<i64>().unwrap_or(0);
    let (mut pass, mut fail) = (0i64, 0i64);
    let mut sources = Vec::new();
    for r in &f.record {
        let ev = &r.row.policy_evaluated;
        let count = num(&r.row.count);
        let ok = ev.dkim.trim() == "pass" || ev.spf.trim() == "pass";
        if ok {
            pass += count;
        } else {
            fail += count;
        }
        if sources.len() < MAX_ITEMS {
            sources.push(json!({
                "ip": r.row.source_ip.trim(), "count": count, "disposition": ev.disposition.trim(),
                "dkim": ev.dkim.trim(), "spf": ev.spf.trim(), "header_from": r.identifiers.header_from.trim(),
            }));
        }
    }
    let m = &f.report_metadata;
    if m.report_id.trim().is_empty() && f.policy_published.domain.trim().is_empty() {
        return None;
    }
    Some(Report {
        kind: "dmarc",
        org: m.org_name.trim().to_string(),
        report_id: m.report_id.trim().to_string(),
        domain: f.policy_published.domain.trim().to_ascii_lowercase(),
        begin: num(&m.date_range.begin),
        end: num(&m.date_range.end),
        pass,
        fail,
        summary: json!({ "policy": f.policy_published.p.trim(), "records": f.record.len(), "sources": sources }),
    })
}

// --- TLS-RPT ----------------------------------------------------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct TlsReport {
    organization_name: String,
    report_id: String,
    date_range: TlsRange,
    policies: Vec<TlsPolicy>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct TlsRange {
    start_datetime: String,
    end_datetime: String,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct TlsPolicy {
    policy: TlsPolicyId,
    summary: TlsSummary,
    failure_details: Vec<Value>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct TlsPolicyId {
    policy_type: String,
    policy_domain: String,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case")]
struct TlsSummary {
    total_successful_session_count: i64,
    total_failure_session_count: i64,
}

fn rfc3339(s: &str) -> i64 {
    time::OffsetDateTime::parse(s.trim(), &time::format_description::well_known::Rfc3339).map(|t| t.unix_timestamp()).unwrap_or(0)
}

/// Rapport TLS-RPT (JSON)
pub fn parse_tlsrpt(data: &[u8]) -> Option<Report> {
    let (objects, commas) = (count(data, b"{"), count(data, b","));
    if objects > MAX_ELEMENTS || commas > 10 * MAX_ELEMENTS {
        // Seulement si ça ressemble à un rapport TLS (sinon : pas un rapport, rien à noter)
        return (count(data, b"\"report-id\"") > 0).then(|| oversized("tlsrpt", data, objects.max(commas)));
    }
    let r: TlsReport = serde_json::from_slice(data).ok()?;
    if r.report_id.is_empty() || r.policies.is_empty() {
        return None;
    }
    let (mut pass, mut fail) = (0, 0);
    let mut policies = Vec::new();
    for p in &r.policies {
        pass += p.summary.total_successful_session_count;
        fail += p.summary.total_failure_session_count;
        policies.push(json!({
            "domain": p.policy.policy_domain, "type": p.policy.policy_type,
            "success": p.summary.total_successful_session_count, "failure": p.summary.total_failure_session_count,
            "failures": p.failure_details.iter().take(MAX_ITEMS).collect::<Vec<_>>(),
        }));
    }
    Some(Report {
        kind: "tlsrpt",
        org: r.organization_name,
        report_id: r.report_id,
        domain: r.policies[0].policy.policy_domain.to_ascii_lowercase(),
        begin: rfc3339(&r.date_range.start_datetime),
        end: rfc3339(&r.date_range.end_datetime),
        pass,
        fail,
        summary: json!({ "policies": policies }),
    })
}

// --- Détection ----------------------------------------------------------------------------------------------------

/// Rapport DMARC ou TLS-RPT contenu dans un message, s'il y en a un ; seule la première partie candidate est
/// décodée (un message hostile ne fait pas décompresser cent pièces)
pub fn analyze(raw: &[u8]) -> Option<Report> {
    let m = MessageParser::new().parse(raw)?;
    for part in m.parts() {
        if part.is_multipart() || part.is_message() {
            continue;
        }
        let Some(ct) = part.content_type() else { continue };
        let (ty, sub) = (ct.ctype().to_ascii_lowercase(), ct.subtype().unwrap_or("").to_ascii_lowercase());
        let name = part.attachment_name().unwrap_or("").to_ascii_lowercase();
        if sub.starts_with("tlsrpt") || name.ends_with(".json.gz") || name.ends_with(".json") {
            return inflate(&part.decoded()).as_deref().and_then(parse_tlsrpt);
        }
        let dmarc_type = matches!(
            (ty.as_str(), sub.as_str()),
            ("application", "zip" | "x-zip-compressed" | "x-zip" | "gzip" | "x-gzip" | "xml" | "octet-stream") | ("text", "xml")
        );
        let dmarc_name = name.ends_with(".zip") || name.ends_with(".gz") || name.ends_with(".xml");
        if dmarc_type || dmarc_name {
            return inflate(&part.decoded()).as_deref().and_then(parse_dmarc);
        }
    }
    None
}

/// Garde un rapport (un même rapport reçu deux fois n'est gardé qu'une fois) ; `true` s'il est nouveau
pub fn save(c: &Connection, r: &Report) -> Result<bool> {
    let n = c.execute(
        "INSERT INTO reports (kind, org, report_id, domain, date_begin, date_end, pass, fail, summary, received)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) ON CONFLICT (kind, org, report_id) DO NOTHING",
        params![r.kind, r.org, r.report_id, r.domain, r.begin, r.end, r.pass, r.fail, r.summary.to_string(), now()],
    )?;
    Ok(n > 0)
}

/// Analyse un message reçu et garde son rapport ; bloquant (hors du runtime async)
pub fn ingest(store: &Store, raw: &[u8]) -> Result<Option<Report>> {
    let Some(r) = analyze(raw) else { return Ok(None) };
    let new = store.write_sync(|tx| save(tx, &r))?;
    if new {
        tracing::info!("{} report from {} for {}: {} passed, {} failed", r.kind, r.org, r.domain, r.pass, r.fail);
    }
    Ok(Some(r))
}

/// Derniers rapports reçus (pour l'admin)
pub fn list(c: &Connection, limit: usize) -> Result<Vec<Value>> {
    let mut st = c.prepare(
        "SELECT id, kind, org, report_id, domain, date_begin, date_end, pass, fail, summary, received
         FROM reports ORDER BY received DESC, id DESC LIMIT ?1",
    )?;
    let rows = st.query_map([limit as i64], |r| {
        Ok(json!({
            "id": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "org": r.get::<_, String>(2)?,
            "reportId": r.get::<_, String>(3)?, "domain": r.get::<_, String>(4)?, "begin": r.get::<_, i64>(5)?,
            "end": r.get::<_, i64>(6)?, "pass": r.get::<_, i64>(7)?, "fail": r.get::<_, i64>(8)?,
            "summary": serde_json::from_str::<Value>(&r.get::<_, String>(9)?).unwrap_or(Value::Null),
            "received": r.get::<_, i64>(10)?,
        }))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::Engine;
    use std::io::Write;

    pub const DMARC_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <report_id>1234567890</report_id>
    <date_range><begin>1761523200</begin><end>1761609599</end></date_range>
  </report_metadata>
  <policy_published><domain>example.com</domain><adkim>r</adkim><aspf>r</aspf><p>reject</p><pct>100</pct></policy_published>
  <record>
    <row><source_ip>203.0.113.39</source_ip><count>3</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results><dkim><domain>example.com</domain><result>pass</result></dkim><spf><domain>example.com</domain><result>pass</result></spf></auth_results>
  </record>
  <record>
    <row><source_ip>203.0.113.7</source_ip><count>2</count>
      <policy_evaluated><disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>example.com</header_from></identifiers>
  </record>
</feedback>"#;

    pub const TLSRPT_JSON: &str = r#"{"organization-name":"Google Inc.","date-range":{"start-datetime":"2026-10-26T00:00:00Z",
"end-datetime":"2026-10-26T23:59:59Z"},"contact-info":"smtp-tls-reporting@google.com","report-id":"2026-10-26T00:00:00Z_example.com",
"policies":[{"policy":{"policy-type":"sts","policy-string":["version: STSv1","mode: testing"],"policy-domain":"example.com",
"mx-host":["mail.example.com"]},"summary":{"total-successful-session-count":12,"total-failure-session-count":1},
"failure-details":[{"result-type":"certificate-expired","sending-mta-ip":"209.85.0.1","failed-session-count":1}]}]}"#;

    /// Archive zip d'un seul fichier (deflate), comme celles de Google
    pub fn zip_of(name: &str, data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        let comp = enc.finish().unwrap();
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let mut z = Vec::new();
        let header = |sig: &[u8], central: bool| {
            let mut h = sig.to_vec();
            if central {
                h.extend_from_slice(&20u16.to_le_bytes());
            }
            h.extend_from_slice(&20u16.to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&8u16.to_le_bytes());
            h.extend_from_slice(&[0, 0, 0, 0]);
            h.extend_from_slice(&crc.sum().to_le_bytes());
            h.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            if central {
                // Commentaire, disque, attributs interne et externe, position de l'en-tête local (0)
                h.extend_from_slice(&[0; 14]);
            }
            h
        };
        z.extend(header(b"PK\x03\x04", false));
        z.extend_from_slice(name.as_bytes());
        z.extend_from_slice(&comp);
        let cd = z.len();
        z.extend(header(b"PK\x01\x02", true));
        z.extend_from_slice(name.as_bytes());
        let cd_len = z.len() - cd;
        z.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        z.extend_from_slice(&(cd_len as u32).to_le_bytes());
        z.extend_from_slice(&(cd as u32).to_le_bytes());
        z.extend_from_slice(&[0, 0]);
        z
    }

    pub fn gzip_of(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    /// Message de rapport avec une pièce jointe encodée en base64
    pub fn report_mail(ctype: &str, filename: &str, data: &[u8]) -> Vec<u8> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(data);
        format!(
            "From: noreply-dmarc-support@google.com\r\nTo: postmaster@test.local\r\nSubject: Report domain: example.com\r\n\
Date: Tue, 27 Oct 2026 10:00:00 +0000\r\nMessage-ID: <r1@google.com>\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"x\"\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nRapport\r\n\
--x\r\nContent-Type: {ctype}; name=\"{filename}\"\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--x--\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn dmarc_zip_gzip_xml() {
        for raw in [
            report_mail(
                "application/zip",
                "google.com!example.com!1!2.zip",
                &zip_of("google.com!example.com.xml", DMARC_XML.as_bytes()),
            ),
            report_mail("application/gzip", "r.xml.gz", &gzip_of(DMARC_XML.as_bytes())),
            report_mail("text/xml", "r.xml", DMARC_XML.as_bytes()),
        ] {
            let r = analyze(&raw).expect("rapport DMARC");
            assert_eq!(
                (r.kind, r.org.as_str(), r.report_id.as_str(), r.domain.as_str()),
                ("dmarc", "google.com", "1234567890", "example.com")
            );
            assert_eq!((r.begin, r.end, r.pass, r.fail), (1761523200, 1761609599, 3, 2));
            assert_eq!(r.summary["sources"][1]["ip"], "203.0.113.7");
            assert_eq!(r.summary["policy"], "reject");
        }
        // Message ordinaire : rien
        assert!(analyze(b"From: a@b.c\r\nSubject: x\r\n\r\nbonjour\r\n").is_none());
        // Zip corrompu : rien, pas de panique
        assert!(unzip_first(b"PK\x03\x04nimportequoi").is_none());
        assert!(analyze(&report_mail("application/zip", "x.zip", b"PK\x03\x04\0\0")).is_none());
    }

    #[test]
    fn tlsrpt_et_table() {
        let raw = report_mail("application/tlsrpt+gzip", "google.com!example.com!1!2.json.gz", &gzip_of(TLSRPT_JSON.as_bytes()));
        let r = analyze(&raw).expect("rapport TLS");
        assert_eq!((r.kind, r.domain.as_str(), r.pass, r.fail), ("tlsrpt", "example.com", 12, 1));
        assert_eq!(r.begin, 1792972800);
        assert_eq!(r.summary["policies"][0]["failures"][0]["result-type"], "certificate-expired");
        let d = crate::store::testing::TempDir::new("rapports");
        let s = Store::open(&d.0).unwrap();
        assert!(ingest(&s, &raw).unwrap().is_some());
        assert!(ingest(&s, &raw).unwrap().is_some(), "doublon analysé mais pas regardé deux fois");
        let l = s.read_sync(|c| list(c, 10)).unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0]["kind"], "tlsrpt");
        assert_eq!(l[0]["summary"]["policies"][0]["success"], 12);
    }

    #[test]
    fn bombe_bornee() {
        let zeros = vec![0u8; (MAX_INFLATED + 10) as usize];
        assert!(gunzip(&gzip_of(&zeros)).is_none());
    }

    /// DMARC hostile : des centaines de milliers de `<record/>` (quelques Mo une fois décompressés, des centaines de
    /// Mo une fois décodés) ; au-delà de 4 Mo décompressés, rien du tout
    pub fn hostile_dmarc(records: usize) -> Vec<u8> {
        let mut xml =
            String::from("<feedback><report_metadata><org_name>evil</org_name><report_id>x</report_id></report_metadata>");
        xml.push_str(&"<record/>".repeat(records));
        xml.push_str("</feedback>");
        xml.into_bytes()
    }

    #[test]
    fn rapports_hostiles_non_decodes() {
        let t = std::time::Instant::now();
        // Sous la limite de décompression mais trop d'éléments : noté, pas décodé
        let xml = hostile_dmarc(400_000);
        assert!(xml.len() < MAX_INFLATED as usize);
        let r = analyze(&report_mail("application/gzip", "r.xml.gz", &gzip_of(&xml))).expect("noté");
        assert_eq!((r.kind, r.summary["error"].as_str()), ("dmarc", Some("rapport trop gros, non analysé")));
        assert_eq!(r.summary["elements"], 400_000);
        let mut json = String::from(r#"{"report-id":"x","policies":["#);
        json.push_str(&vec!["{}"; 500_000].join(","));
        json.push_str("]}");
        let r = analyze(&report_mail("application/tlsrpt+gzip", "r.json.gz", &gzip_of(json.as_bytes()))).expect("noté");
        assert_eq!((r.kind, r.summary["error"].as_str()), ("tlsrpt", Some("rapport trop gros, non analysé")));
        // Tableau de valeurs simples (pas d'objets) : les virgules comptent aussi
        let mut json = String::from(r#"{"report-id":"x","policies":[{"failure-details":["#);
        json.push_str(&vec!["1"; 400_000].join(","));
        json.push_str("]}]}");
        let r = analyze(&report_mail("application/tlsrpt+json", "r.json", json.as_bytes())).expect("noté");
        assert_eq!(r.summary["error"], "rapport trop gros, non analysé");
        // Au-delà de 4 Mo décompressés : rien n'est analysé
        assert!(analyze(&report_mail("application/gzip", "r.xml.gz", &gzip_of(&hostile_dmarc(2_000_000)))).is_none());
        // Seule la première partie candidate est décodée : une pièce invalide avant un vrai rapport le masque
        let raw = format!(
            "From: a@b.c\r\nTo: postmaster@test.local\r\nSubject: r\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n\
--x\r\nContent-Type: application/zip; name=a.zip\r\n\r\nPK\x03\x04n'importe quoi\r\n\
--x\r\nContent-Type: text/xml; name=b.xml\r\n\r\n{DMARC_XML}\r\n--x--\r\n"
        );
        assert!(analyze(raw.as_bytes()).is_none());
        assert!(t.elapsed() < std::time::Duration::from_secs(20), "analyse bornée : {:?}", t.elapsed());
    }
}
