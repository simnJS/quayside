//! Clés DKIM par domaine (RSA-SHA256 + Ed25519-SHA256, comme Stalwart), signature, enregistrements DNS.
//!
//! Cycle d'une paire de clés : `generate` (état `pending`, TXT à publier) → publication DNS (à la main, accord de
//! l'utilisateur) → `check` (le TXT publié correspond : `active`, les anciennes clés actives du même algorithme
//! passent `retired`). Seules les clés `active` signent : un message n'est jamais signé avec une clé absente du
//! DNS. Clés générées par aws-lc-rs (pas de crate `rsa`), clés privées PKCS#8 en base64 dans `mail.db`
//! (dossier de données en 700).

use crate::i18n::refuse;
use crate::store::{Tx, account, now};
use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use mail_auth::crypto::{Ed25519Key, RsaKey, Sha256};
use mail_auth::dkim::{Canonicalization, DkimSigner};
use mail_auth::headers::HeaderWriter;
use rusqlite::{Connection, params};
use serde::Serialize;

/// Enregistrement DNS à publier
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
}

pub const RSA: &str = "rsa-sha256";
pub const ED25519: &str = "ed25519-sha256";

/// En-têtes signés (les absents sont « sur-signés » : on ne pourra pas les ajouter après coup)
const SIGNED_HEADERS: [&str; 14] = [
    "From",
    "Sender",
    "Reply-To",
    "Subject",
    "Date",
    "Message-ID",
    "To",
    "Cc",
    "In-Reply-To",
    "References",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
    "List-Unsubscribe",
];

pub fn schema(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS dkim_keys (
            id INTEGER PRIMARY KEY,
            domain TEXT NOT NULL,
            selector TEXT NOT NULL,
            algorithm TEXT NOT NULL CHECK (algorithm IN ('rsa-sha256', 'ed25519-sha256')),
            private_key TEXT NOT NULL,
            public_key TEXT NOT NULL,
            created INTEGER NOT NULL,
            state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'active', 'retired')),
            UNIQUE (domain, selector)
        );
        CREATE INDEX IF NOT EXISTS dkim_keys_domain ON dkim_keys(domain, state);",
    )?;
    Ok(())
}

/// Une clé, sans sa partie privée (administration)
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct KeyInfo {
    pub domain: String,
    pub selector: String,
    pub algorithm: String,
    pub state: String,
    pub created: i64,
    pub record: DnsRecord,
}

fn record(domain: &str, selector: &str, algorithm: &str, public_key: &str) -> DnsRecord {
    let k = if algorithm == ED25519 { "ed25519" } else { "rsa" };
    DnsRecord {
        name: format!("{selector}._domainkey.{domain}"),
        kind: "TXT".into(),
        value: format!("v=DKIM1; k={k}; p={public_key}"),
    }
}

/// Toutes les clés (toutes les colonnes sauf la clé privée), domaine puis date
pub fn keys(c: &Connection) -> Result<Vec<KeyInfo>> {
    let mut st = c.prepare(
        "SELECT domain, selector, algorithm, state, created, public_key FROM dkim_keys ORDER BY domain, created, selector",
    )?;
    let rows = st.query_map([], |r| {
        let (domain, selector, algorithm): (String, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?);
        let public_key: String = r.get(5)?;
        Ok(KeyInfo {
            record: record(&domain, &selector, &algorithm, &public_key),
            domain,
            selector,
            algorithm,
            state: r.get(3)?,
            created: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// TXT de toutes les clés non retirées (à publier ou déjà publiées)
pub fn records(c: &Connection) -> Result<Vec<DnsRecord>> {
    Ok(keys(c)?.into_iter().filter(|k| k.state != "retired").map(|k| k.record).collect())
}

fn valid_prefix(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 20
        && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !p.starts_with('-')
        && !p.ends_with('-')
}

/// (PKCS#8 DER, valeur `p=`) d'une nouvelle clé RSA 2048
fn new_rsa() -> Result<(Vec<u8>, String)> {
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
    use aws_lc_rs::signature::KeyPair as _;
    let key = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).map_err(|_| anyhow!("RSA key generation"))?;
    let der: Pkcs8V1Der = key.as_der().map_err(|_| anyhow!("PKCS#8 RSA encoding"))?;
    // `p=` : SubjectPublicKeyInfo DER (comme `openssl rsa -pubout`), la forme que tous les vérificateurs lisent
    let spki: PublicKeyX509Der = key.public_key().as_der().map_err(|_| anyhow!("encoding the RSA public key"))?;
    Ok((der.as_ref().to_vec(), B64.encode(spki.as_ref())))
}

/// (PKCS#8 DER, valeur `p=`) d'une nouvelle clé Ed25519 (RFC 8463 : les 32 octets bruts de la clé publique)
fn new_ed25519() -> Result<(Vec<u8>, String)> {
    let der = Ed25519Key::generate_pkcs8().map_err(|e| anyhow!("Ed25519 key generation: {e}"))?;
    let public = Ed25519Key::from_pkcs8_maybe_unchecked_der(&der).map_err(|e| anyhow!("Ed25519 key: {e}"))?.public_key();
    Ok((der, B64.encode(public)))
}

/// Nouvelle paire de clés (RSA 2048 + Ed25519) pour `domain`, sélecteurs `<prefix>-rsa-<AAAAMMJJ>` et
/// `<prefix>-ed25519-<AAAAMMJJ>`, à l'état `pending` ; renvoie les TXT à publier. Régénérer le même jour remplace
/// des clés encore en attente, jamais une clé active.
pub fn generate(tx: &mut Tx, domain: &str, prefix: &str) -> Result<Vec<DnsRecord>> {
    let domain = domain.trim().to_ascii_lowercase();
    if !account::is_local_domain(tx, &domain)? {
        refuse!(unknown_domain, "domaine inconnu : {domain}", "unknown domain: {domain}");
    }
    if !valid_prefix(prefix) {
        refuse!(
            invalid_selector,
            "préfixe de sélecteur invalide : {prefix} (lettres minuscules, chiffres, tirets)",
            "invalid selector prefix: {prefix} (lowercase letters, digits, hyphens)"
        );
    }
    let today = time::OffsetDateTime::now_utc().date();
    let day = format!("{:04}{:02}{:02}", today.year(), u8::from(today.month()), today.day());
    let mut out = Vec::new();
    for (algorithm, kind) in [(RSA, "rsa"), (ED25519, "ed25519")] {
        let selector = format!("{prefix}-{kind}-{day}");
        let state: Option<String> = tx
            .query_row("SELECT state FROM dkim_keys WHERE domain = ?1 AND selector = ?2", params![domain, selector], |r| r.get(0))
            .ok();
        match state.as_deref() {
            Some("pending") => {
                tx.execute("DELETE FROM dkim_keys WHERE domain = ?1 AND selector = ?2", params![domain, selector])?;
            }
            Some(s) => refuse!(
                selector_taken,
                "le sélecteur {selector} existe déjà ({s}) : choisis un autre préfixe",
                "the selector {selector} already exists ({s}): choose another prefix"
            ),
            None => {}
        }
        let (der, public) = if algorithm == RSA { new_rsa()? } else { new_ed25519()? };
        tx.execute(
            "INSERT INTO dkim_keys (domain, selector, algorithm, private_key, public_key, created, state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending')",
            params![domain, selector, algorithm, B64.encode(&der), public, now()],
        )?;
        out.push(record(&domain, &selector, algorithm, &public));
    }
    Ok(out)
}

/// Passe en `active` les clés de `domain` dont le TXT est publié (`published` : sélecteurs vérifiés), et
/// retire les anciennes clés actives du même algorithme. Renvoie les sélecteurs activés.
pub fn apply_published(tx: &mut Tx, domain: &str, published: &[String]) -> Result<Vec<String>> {
    let mut activated = Vec::new();
    for sel in published {
        let row: Option<(String, String)> = tx
            .query_row("SELECT algorithm, state FROM dkim_keys WHERE domain = ?1 AND selector = ?2", params![domain, sel], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .ok();
        let Some((algorithm, state)) = row else { continue };
        if state != "pending" {
            continue;
        }
        tx.execute(
            "UPDATE dkim_keys SET state = 'retired' WHERE domain = ?1 AND algorithm = ?2 AND state = 'active'",
            params![domain, algorithm],
        )?;
        tx.execute("UPDATE dkim_keys SET state = 'active' WHERE domain = ?1 AND selector = ?2", params![domain, sel])?;
        activated.push(sel.clone());
    }
    Ok(activated)
}

/// Active sans vérifier le DNS les clés en attente de `domain` (tests, reprise manuelle)
pub fn activate(tx: &mut Tx, domain: &str) -> Result<Vec<String>> {
    let mut st = tx.prepare("SELECT selector FROM dkim_keys WHERE domain = ?1 AND state = 'pending' ORDER BY created")?;
    let pending: Vec<String> = st.query_map([domain], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    drop(st);
    apply_published(tx, domain, &pending)
}

/// Résultat de la vérification DNS d'une clé
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct KeyCheck {
    pub selector: String,
    pub algorithm: String,
    /// Le TXT publié contient bien cette clé publique
    pub published: bool,
    /// État après la vérification
    pub state: String,
}

/// Valeur `p=` d'un TXT DKIM (espaces et guillemets de découpage retirés)
fn published_key(txt: &[u8]) -> Option<String> {
    let s: String = String::from_utf8_lossy(txt).chars().filter(|c| !c.is_whitespace() && *c != '"').collect();
    s.split(';').find_map(|t| t.strip_prefix("p=").map(str::to_string)).filter(|p| !p.is_empty())
}

/// Vérifie dans le DNS les clés en attente et actives de `domain` ; active celles qui sont publiées
pub async fn check(ctx: &crate::Ctx, domain: &str) -> Result<Vec<KeyCheck>> {
    let domain = domain.trim().to_ascii_lowercase();
    let d = domain.clone();
    let candidates: Vec<(String, String, String, String)> = ctx
        .store
        .read(move |c| {
            let mut st = c.prepare(
                "SELECT selector, algorithm, public_key, state FROM dkim_keys WHERE domain = ?1 AND state != 'retired'
                 ORDER BY created",
            )?;
            let rows = st.query_map([&d], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await?;
    if candidates.is_empty() {
        refuse!(
            no_dkim_key,
            "aucune clé DKIM pour {domain} : `hub mail dkim new {domain}` d'abord",
            "no DKIM key for {domain}: run `hub mail dkim new {domain}` first"
        );
    }
    let mut published = Vec::new();
    for (selector, _, public, _) in &candidates {
        let txt = ctx.dns.txt_raw_lookup(format!("{selector}._domainkey.{domain}")).await;
        if txt.ok().as_deref().and_then(published_key).as_deref() == Some(public.as_str()) {
            published.push(selector.clone());
        }
    }
    let (d, p) = (domain.clone(), published.clone());
    ctx.store.write(move |tx| apply_published(tx, &d, &p)).await?;
    let states: Vec<(String, String)> = {
        let d = domain.clone();
        ctx.store
            .read(move |c| {
                let mut st = c.prepare("SELECT selector, state FROM dkim_keys WHERE domain = ?1")?;
                let rows = st.query_map([&d], |r| Ok((r.get(0)?, r.get(1)?)))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await?
    };
    Ok(candidates
        .into_iter()
        .map(|(selector, algorithm, _, _)| KeyCheck {
            published: published.contains(&selector),
            state: states.iter().find(|(s, _)| *s == selector).map(|(_, st)| st.clone()).unwrap_or_default(),
            selector,
            algorithm,
        })
        .collect())
}

/// En-têtes `DKIM-Signature:` (terminés par CRLF) à placer devant `raw`, pour le domaine de l'expéditeur ;
/// vide si le domaine n'a pas de clé active
pub fn sign(c: &Connection, domain: &str, raw: &[u8]) -> Result<String> {
    let domain = domain.trim().to_ascii_lowercase();
    let mut st = c.prepare_cached(
        "SELECT selector, algorithm, private_key FROM dkim_keys WHERE domain = ?1 AND state = 'active' ORDER BY algorithm DESC",
    )?;
    let keys: Vec<(String, String, String)> =
        st.query_map([&domain], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
    let mut out = String::new();
    for (selector, algorithm, private) in keys {
        let der = B64.decode(private.as_bytes()).context("unreadable DKIM key")?;
        let signature = if algorithm == RSA {
            let key = RsaKey::<Sha256>::from_key_der(rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()))
                .map_err(|e| anyhow!("RSA key {selector}: {e}"))?;
            DkimSigner::from_key(key)
                .domain(domain.as_str())
                .selector(selector.as_str())
                .headers(SIGNED_HEADERS)
                .header_canonicalization(Canonicalization::Relaxed)
                .body_canonicalization(Canonicalization::Relaxed)
                .sign(raw)
        } else {
            let key = Ed25519Key::from_pkcs8_maybe_unchecked_der(&der).map_err(|e| anyhow!("Ed25519 key {selector}: {e}"))?;
            DkimSigner::from_key(key)
                .domain(domain.as_str())
                .selector(selector.as_str())
                .headers(SIGNED_HEADERS)
                .header_canonicalization(Canonicalization::Relaxed)
                .body_canonicalization(Canonicalization::Relaxed)
                .sign(raw)
        };
        out.push_str(&signature.map_err(|e| anyhow!("DKIM signature ({selector}): {e}"))?.to_header());
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::store::testing::TempDir;
    use mail_auth::dkim::DomainKey;
    use mail_auth::dns::{DnsCache, NoCache, ResolverCache, TxtRecord, TxtRecordParser};
    use mail_auth::{AuthenticatedMessage, DkimResult, MessageAuthenticator};
    use std::borrow::Borrow;
    use std::collections::HashMap;
    use std::hash::Hash;
    use std::sync::Mutex;
    use std::time::Instant;

    /// Cache DNS de test : seuls les TXT, remplis à la main (aucune requête réseau pour eux)
    #[derive(Default)]
    pub(crate) struct TxtCache(Mutex<HashMap<Box<str>, TxtRecord>>);

    impl ResolverCache<Box<str>, TxtRecord> for TxtCache {
        fn get<Q>(&self, name: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            self.0.lock().unwrap().get(name).cloned()
        }
        fn remove<Q>(&self, name: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
            Q: Hash + Eq + ?Sized,
        {
            self.0.lock().unwrap().remove(name)
        }
        fn insert(&self, key: Box<str>, value: TxtRecord, _: Instant) {
            self.0.lock().unwrap().insert(key, value);
        }
    }

    impl DnsCache for TxtCache {
        type Txt = TxtCache;
        type Mx = NoCache;
        type Ipv4 = NoCache;
        type Ipv6 = NoCache;
        type Ptr = NoCache;
        fn txt(&self) -> Option<&Self::Txt> {
            Some(self)
        }
        fn mx(&self) -> Option<&Self::Mx> {
            None
        }
        fn ipv4(&self) -> Option<&Self::Ipv4> {
            None
        }
        fn ipv6(&self) -> Option<&Self::Ipv6> {
            None
        }
        fn ptr(&self) -> Option<&Self::Ptr> {
            None
        }
    }

    impl TxtCache {
        pub fn add_dkim(&self, r: &DnsRecord) {
            let key = DomainKey::parse(r.value.as_bytes()).expect("TXT DKIM");
            self.0.lock().unwrap().insert(format!("{}.", r.name).into_boxed_str(), TxtRecord::from(key));
        }
    }

    #[tokio::test]
    async fn generation_signature_verification() {
        crate::init_crypto();
        let d = TempDir::new("dkim");
        let s = crate::store::account::tests_support::sample(&d.0);
        let recs = s.write_sync(|tx| generate(tx, "test.local", "hub")).unwrap();
        assert_eq!(recs.len(), 2);
        assert!(recs[0].name.starts_with("hub-rsa-2") && recs[0].name.ends_with("._domainkey.test.local"));
        assert!(recs[0].value.starts_with("v=DKIM1; k=rsa; p=MII"), "SPKI DER : {}", recs[0].value);
        assert!(recs[1].value.starts_with("v=DKIM1; k=ed25519; p="));
        assert_eq!(B64.decode(recs[1].value.rsplit("p=").next().unwrap()).unwrap().len(), 32);
        assert!(s.write_sync(|tx| generate(tx, "ailleurs.fr", "hub")).is_err(), "domaine non local");
        assert!(s.write_sync(|tx| generate(tx, "test.local", "Hub!")).is_err(), "préfixe invalide");

        let raw = b"From: Alice <alice@test.local>\r\nTo: bob@example.com\r\nSubject: Bonjour\r\n\
Date: Tue, 27 Oct 2026 10:00:00 +0000\r\nMessage-ID: <1@test.local>\r\n\r\nCorps du message.\r\n";
        // En attente : aucune signature
        assert_eq!(s.read_sync(|c| sign(c, "test.local", raw)).unwrap(), "");
        // Régénérer le même jour remplace les clés en attente
        let again = s.write_sync(|tx| generate(tx, "test.local", "hub")).unwrap();
        assert_ne!(again[1].value, recs[1].value);
        assert_eq!(s.read_sync(records).unwrap().len(), 2);

        // Publication vérifiée d'une seule clé : seule elle s'active
        let ed_sel = again[1].name.split('.').next().unwrap().to_string();
        assert_eq!(s.write_sync(|tx| apply_published(tx, "test.local", std::slice::from_ref(&ed_sel))).unwrap(), vec![ed_sel]);
        let one = s.read_sync(|c| sign(c, "test.local", raw)).unwrap();
        assert_eq!(one.matches("DKIM-Signature:").count(), 1);
        assert_eq!(s.write_sync(|tx| activate(tx, "test.local")).unwrap().len(), 1);
        let headers = s.read_sync(|c| sign(c, "test.local", raw)).unwrap();
        assert_eq!(headers.matches("DKIM-Signature:").count(), 2);
        assert!(headers.contains("a=rsa-sha256") && headers.contains("a=ed25519-sha256"));
        assert!(headers.ends_with("\r\n"));

        // Vérification par mail-auth avec les TXT publiés (cache de test, pas de réseau)
        let cache = TxtCache::default();
        for r in &again {
            cache.add_dkim(r);
        }
        let signed = [headers.as_bytes(), raw.as_slice()].concat();
        let msg = AuthenticatedMessage::parse(&signed).unwrap();
        let auth = MessageAuthenticator::new_cloudflare().unwrap();
        let out = auth.verify_dkim(mail_auth::dns::Parameters::new(&msg).with_cache(&cache)).await;
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|o| o.result() == &DkimResult::Pass), "{:?}", out.iter().map(|o| o.result()).collect::<Vec<_>>());
        // Message modifié après signature : échec
        let tampered = [headers.as_bytes(), &raw[..raw.len() - 3], b"!\r\n"].concat();
        let msg = AuthenticatedMessage::parse(&tampered).unwrap();
        let out = auth.verify_dkim(mail_auth::dns::Parameters::new(&msg).with_cache(&cache)).await;
        assert!(out.iter().all(|o| o.result() != &DkimResult::Pass));

        // Nouvelle génération (autre préfixe) publiée : les anciennes clés actives sont retirées
        let next = s.write_sync(|tx| generate(tx, "test.local", "hub2")).unwrap();
        let sels: Vec<String> = next.iter().map(|r| r.name.split('.').next().unwrap().to_string()).collect();
        s.write_sync(|tx| apply_published(tx, "test.local", &sels)).unwrap();
        let all = s.read_sync(keys).unwrap();
        assert_eq!(all.iter().filter(|k| k.state == "active").count(), 2);
        assert_eq!(all.iter().filter(|k| k.state == "retired").count(), 2);
        assert_eq!(s.read_sync(records).unwrap().len(), 2, "les clés retirées ne sont plus listées à publier");
        assert!(s.read_sync(|c| sign(c, "test.local", raw)).unwrap().contains("s=hub2-"));
    }

    #[test]
    fn lecture_du_txt_publie() {
        assert_eq!(published_key(b"v=DKIM1; k=ed25519; p=abc+/=").as_deref(), Some("abc+/="));
        assert_eq!(published_key(b"v=DKIM1; k=rsa; p=MIIB AAA\" \"BBB").as_deref(), Some("MIIBAAABBB"));
        assert_eq!(published_key(b"v=DKIM1; p="), None);
    }
}
