//! Antispam du SMTP entrant : un score fait de règles (résultats SPF / DKIM / DMARC / iprev, en-têtes),
//! de listes noires DNS sur l'IP du client et d'un filtre bayésien appris des actions du webmail
//! (« indésirable » pose `$junk`, « pas indésirable » `$notjunk` : `learn`).
//!
//! Seuils : `JUNK` (Indésirables), `REJECT` (refus au DATA). Le bayésien ne compte qu'après assez d'exemples
//! des deux classes (`MIN_LEARNED`) ; tokens hachés (FNV-1a 64 bits, stable d'une version à l'autre).

use crate::store::Store;
use crate::store::blob::sha256_hex;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

/// Score à partir duquel le message va dans Indésirables
pub const JUNK: f64 = 5.0;
/// Score à partir duquel le message est refusé (550 5.7.1)
pub const REJECT: f64 = 12.0;
/// Exemples de chaque classe avant que le bayésien ne compte
pub const MIN_LEARNED: i64 = 20;
/// Tokens gardés par message
const MAX_TOKENS: usize = 2000;
/// Texte lu par message pour les tokens
const MAX_TEXT: usize = 64 * 1024;

pub fn schema(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS bayes_tokens (
            hash INTEGER PRIMARY KEY,
            spam INTEGER NOT NULL DEFAULT 0,
            ham INTEGER NOT NULL DEFAULT 0
         );
         -- Messages appris (empreinte du brut) : un message n'est compté qu'une fois, dans sa dernière classe
         CREATE TABLE IF NOT EXISTS bayes_learned (
            blob TEXT PRIMARY KEY,
            spam INTEGER NOT NULL,
            learned INTEGER NOT NULL
         ) WITHOUT ROWID;",
    )?;
    Ok(())
}

// --- Bayésien ---------------------------------------------------------------------------------------------------

fn fnv(s: &str) -> i64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h as i64
}

fn words(text: &str, prefix: &str, out: &mut BTreeSet<String>) {
    for w in text.split(|c: char| !c.is_alphanumeric()) {
        let n = w.chars().count();
        if !(3..=24).contains(&n) || (n > 8 && w.chars().all(|c| c.is_ascii_digit())) {
            continue;
        }
        if out.len() >= MAX_TOKENS {
            return;
        }
        out.insert(format!("{prefix}{}", w.to_lowercase()));
    }
}

/// Domaines des liens d'un texte
fn link_domains(text: &str, out: &mut BTreeSet<String>) {
    for (i, _) in text.match_indices("://") {
        let before = &text[..i];
        if !(before.ends_with("http") || before.ends_with("https")) {
            continue;
        }
        let host: String = text[i + 3..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '.' || *c == '-')
            .take(100)
            .collect::<String>()
            .to_lowercase();
        if host.contains('.') && out.len() < MAX_TOKENS {
            out.insert(format!("u:{host}"));
        }
    }
}

/// Tokens d'un message (sujet, domaine de l'expéditeur, mots du corps, domaines des liens), uniques
pub fn tokens(raw: &[u8]) -> Vec<i64> {
    let Some(m) = crate::message::parser().parse(raw) else { return vec![] };
    let mut set = BTreeSet::new();
    if let Some(s) = m.subject() {
        words(s, "s:", &mut set);
    }
    if let Some(a) = m.from().and_then(|f| f.first()).and_then(|f| f.address().map(str::to_ascii_lowercase))
        && let Some((_, d)) = a.rsplit_once('@')
    {
        set.insert(format!("f:{d}"));
    }
    // Préfixes décodés seulement : un corps de 50 Mo n'est pas décodé en entier pour en lire 64 Kio
    let mut text = String::new();
    for p in m.text_body() {
        if text.len() >= MAX_TEXT {
            break;
        }
        if let Some(t) = p.text_prefix_bytes(MAX_TEXT - text.len()) {
            text.push_str(&t);
            text.push('\n');
        }
    }
    let mut html = String::new();
    for p in m.html_body() {
        if html.len() >= MAX_TEXT {
            break;
        }
        if let Some(h) = p.text_prefix_bytes(MAX_TEXT - html.len()) {
            html.push_str(&h);
        }
    }
    if text.trim().is_empty() {
        text = mail_parser::html_to_text(&html);
    }
    let mut end = text.len().min(MAX_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    words(&text[..end], "", &mut set);
    link_domains(&text[..end], &mut set);
    link_domains(&html, &mut set);
    set.iter().map(|t| fnv(t)).collect()
}

/// Le message est-il passé par notre SMTP entrant ? Seul lui pose `X-Spam-Status` en tête (ceux qui arrivent sont
/// retirés à la réception, et un brouillon du webmail n'a pas d'en-têtes libres)
fn received_here(raw: &[u8]) -> bool {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len());
    raw[..end].split(|&b| b == b'\n').any(|l| l.len() > 14 && l[..14].eq_ignore_ascii_case(b"x-spam-status:"))
}

/// Apprend un message reçu comme indésirable (`spam = true`) ou légitime ; idempotent (empreinte du message),
/// un message déjà appris dans l'autre classe y est retiré. Un message qui n'est pas passé par notre SMTP
/// (brouillon, envoi) est ignoré : un utilisateur ne peut pas empoisonner le filtre commun avec ses propres textes.
/// Bloquant (appeler hors du runtime async).
pub fn learn(store: &Store, raw: &[u8], spam: bool) -> Result<()> {
    if !received_here(raw) {
        tracing::debug!("Bayesian filter: message not received over SMTP, not learned");
        return Ok(());
    }
    learn_unchecked(store, raw, spam)
}

/// `learn` sans le contrôle de provenance (tests, amorçage)
pub(crate) fn learn_unchecked(store: &Store, raw: &[u8], spam: bool) -> Result<()> {
    let hash = sha256_hex(raw);
    let toks = tokens(raw);
    store.write_sync(|tx| {
        let prev: Option<i64> =
            tx.query_row("SELECT spam FROM bayes_learned WHERE blob = ?1", [&hash], |r| r.get(0)).optional()?;
        match prev {
            Some(p) if (p != 0) == spam => return Ok(()),
            Some(p) => {
                let col = if p != 0 { "spam" } else { "ham" };
                let mut st = tx.prepare_cached(&format!("UPDATE bayes_tokens SET {col} = max(0, {col} - 1) WHERE hash = ?1"))?;
                for t in &toks {
                    st.execute([t])?;
                }
            }
            None => {}
        }
        let (s, h) = if spam { (1, 0) } else { (0, 1) };
        let mut st = tx.prepare_cached(
            "INSERT INTO bayes_tokens (hash, spam, ham) VALUES (?1, ?2, ?3)
             ON CONFLICT (hash) DO UPDATE SET spam = spam + excluded.spam, ham = ham + excluded.ham",
        )?;
        for t in &toks {
            st.execute(params![t, s, h])?;
        }
        drop(st);
        tx.execute(
            "INSERT INTO bayes_learned (blob, spam, learned) VALUES (?1, ?2, ?3)
             ON CONFLICT (blob) DO UPDATE SET spam = excluded.spam, learned = excluded.learned",
            params![hash, spam, crate::store::now()],
        )?;
        tx.execute("DELETE FROM bayes_tokens WHERE spam <= 0 AND ham <= 0", [])?;
        Ok(())
    })
}

/// Messages appris (indésirables, légitimes)
pub fn learned(c: &Connection) -> Result<(i64, i64)> {
    Ok(c.query_row("SELECT coalesce(sum(spam), 0), coalesce(sum(1 - spam), 0) FROM bayes_learned", [], |r| {
        Ok((r.get(0)?, r.get(1)?))
    })?)
}

/// Probabilité que la somme `x2` d'un khi² à `v` degrés (pair) soit dépassée
fn chi2q(x2: f64, v: usize) -> f64 {
    let m = x2 / 2.0;
    let mut term = (-m).exp();
    let mut sum = term;
    for i in 1..v / 2 {
        term *= m / i as f64;
        sum += term;
    }
    sum.min(1.0)
}

/// Probabilité d'indésirable (0 à 1) d'après les tokens ; `None` tant que le filtre n'a pas assez appris.
/// Combinaison de Fisher-Robinson (comme SpamBayes) sur les 150 tokens les plus marqués.
pub fn classify(c: &Connection, toks: &[i64]) -> Result<Option<f64>> {
    let (ns, nh) = learned(c)?;
    if ns < MIN_LEARNED || nh < MIN_LEARNED {
        return Ok(None);
    }
    let mut st = c.prepare_cached("SELECT spam, ham FROM bayes_tokens WHERE hash = ?1")?;
    let mut probs: Vec<f64> = Vec::new();
    for t in toks {
        let Some((s, h)) = st.query_row([t], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))).optional()? else { continue };
        let n = (s + h) as f64;
        if n <= 0.0 {
            continue;
        }
        let (ps, ph) = (s as f64 / ns as f64, h as f64 / nh as f64);
        let p = ps / (ps + ph);
        // Robinson : tire vers 0,5 les tokens peu vus
        let f = (0.5 + n * p) / (1.0 + n);
        if (f - 0.5).abs() > 0.1 {
            probs.push(f.clamp(0.0001, 0.9999));
        }
    }
    if probs.is_empty() {
        return Ok(Some(0.5));
    }
    probs.sort_by(|a, b| (b - 0.5).abs().total_cmp(&(a - 0.5).abs()));
    probs.truncate(150);
    let n = probs.len();
    let s = 1.0 - chi2q(-2.0 * probs.iter().map(|p| (1.0 - p).ln()).sum::<f64>(), 2 * n);
    let h = 1.0 - chi2q(-2.0 * probs.iter().map(|p| p.ln()).sum::<f64>(), 2 * n);
    Ok(Some(((s - h + 1.0) / 2.0).clamp(0.0, 1.0)))
}

// --- Listes noires DNS ------------------------------------------------------------------------------------------

/// Nom à interroger pour `ip` dans `zone` (octets, ou quartets en IPv6, à l'envers)
pub fn dnsbl_name(ip: IpAddr, zone: &str) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.{zone}.", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::with_capacity(64 + zone.len() + 2);
            for b in v6.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s.push_str(zone);
            s.push('.');
            s
        }
    }
}

/// Code de liste : seuls les 127.0.0.0/8 comptent ; 127.255.255.x (Spamhaus : requête refusée, résolveur public
/// ou quota) = pas de verdict
pub fn listed_code(answers: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    answers.iter().copied().find(|a| a.octets()[0] == 127 && !(a.octets()[1] == 255 && a.octets()[2] == 255))
}

/// IP qu'aucune liste publique ne connaît (réseaux privés, boucle locale…)
fn not_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified(),
        IpAddr::V6(v) => {
            v.is_loopback() || v.is_unspecified() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Listes qui citent `ip` (zone, code) ; une erreur DNS ou un délai dépassé ne compte jamais contre l'expéditeur
pub async fn dnsbl(dns: &mail_auth::MessageAuthenticator, zones: &[String], ip: IpAddr) -> Vec<(String, Ipv4Addr)> {
    if zones.is_empty() || not_public(ip) {
        return vec![];
    }
    let lookups = zones.iter().map(|z| async move {
        let name = dnsbl_name(ip, z);
        match tokio::time::timeout(Duration::from_secs(5), dns.ipv4_lookup_raw(&name)).await {
            Ok(Ok(e)) => listed_code(&e.entry).map(|code| (z.clone(), code)),
            _ => None,
        }
    });
    futures_util::future::join_all(lookups).await.into_iter().flatten().collect()
}

// --- Score --------------------------------------------------------------------------------------------------------

/// Résultat d'une vérification d'authentification, vu par l'antispam
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Auth {
    /// Pas vérifié (DNS coupé, tests)
    #[default]
    Unchecked,
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
    TempError,
    PermError,
}

#[derive(Clone, Debug, Default)]
pub struct Signals {
    pub spf: Auth,
    pub dkim: Auth,
    pub dmarc: Auth,
    pub iprev: Auth,
    /// Listes noires qui citent l'IP (zone, code)
    pub dnsbl: Vec<(String, Ipv4Addr)>,
    /// Probabilité bayésienne, `None` si le filtre n'a pas assez appris
    pub bayes: Option<f64>,
    pub missing_date: bool,
    pub missing_message_id: bool,
    pub missing_from: bool,
    pub caps_subject: bool,
    /// Nom affiché de l'expéditeur qui contient une autre adresse (« paypal@paypal.com <x@ailleurs.ru> »)
    pub from_name_spoof: bool,
    pub html_only: bool,
    /// Message illisible
    pub malformed: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Verdict {
    pub score: f64,
    pub tests: Vec<String>,
}

impl Verdict {
    fn add(&mut self, test: &str, points: f64) {
        if points != 0.0 {
            self.score += points;
            self.tests.push(test.to_string());
        }
    }

    /// Valeur de `X-Spam-Status`
    pub fn status(&self) -> String {
        format!(
            "{}, score={:.1} required={JUNK:.1} tests={}",
            if self.score >= JUNK { "Yes" } else { "No" },
            self.score,
            if self.tests.is_empty() { "none".to_string() } else { self.tests.join(",") }
        )
    }
}

/// Signaux tirés du seul contenu (en-têtes, structure) ; les résultats d'authentification restent `Unchecked`
pub fn content_signals(raw: &[u8]) -> Signals {
    let Some(m) = crate::message::parser().parse(raw) else { return Signals { malformed: true, ..Default::default() } };
    let from = m.from().and_then(|f| f.first());
    let from_addr = from.and_then(|f| f.address()).unwrap_or("").to_ascii_lowercase();
    let from_name = from.and_then(|f| f.name()).unwrap_or("").to_ascii_lowercase();
    let subject = m.subject().unwrap_or("");
    let letters: Vec<char> = subject.chars().filter(|c| c.is_alphabetic()).collect();
    let has_plain = m.parts().any(|p| p.is_content_type("text", "plain"));
    let has_html = m.parts().any(|p| p.is_content_type("text", "html"));
    // Adresse dans le nom affiché d'un autre domaine que l'adresse réelle
    let spoof = from_name
        .split(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == '"')
        .any(|w| w.split_once('@').is_some_and(|(_, d)| d.contains('.') && !from_addr.ends_with(&format!("@{d}"))));
    Signals {
        missing_date: m.date().is_none(),
        missing_message_id: m.message_id().is_none(),
        missing_from: from_addr.is_empty(),
        caps_subject: letters.len() >= 10 && letters.iter().all(|c| !c.is_lowercase()),
        from_name_spoof: spoof,
        html_only: has_html && !has_plain,
        ..Default::default()
    }
}

fn auth_points(test: &str, a: Auth, v: &mut Verdict, fail: f64, soft: f64, none: f64, pass: f64) {
    match a {
        Auth::Unchecked | Auth::TempError => {}
        Auth::Pass => v.add(&format!("{test}_PASS"), pass),
        Auth::Fail => v.add(&format!("{test}_FAIL"), fail),
        Auth::SoftFail => v.add(&format!("{test}_SOFTFAIL"), soft),
        Auth::Neutral => v.add(&format!("{test}_NEUTRAL"), none),
        Auth::None => v.add(&format!("{test}_NONE"), none),
        Auth::PermError => v.add(&format!("{test}_PERMERROR"), none.max(0.5)),
    }
}

pub fn score(s: &Signals) -> Verdict {
    let mut v = Verdict::default();
    auth_points("SPF", s.spf, &mut v, 3.0, 1.0, 0.5, 0.0);
    auth_points("DKIM", s.dkim, &mut v, 2.0, 1.0, 0.5, -0.5);
    auth_points("DMARC", s.dmarc, &mut v, 3.0, 1.0, 0.0, -1.0);
    // iprev : PermError = pas de PTR du tout
    match s.iprev {
        Auth::Fail => v.add("IPREV_FAIL", 1.5),
        Auth::PermError | Auth::None => v.add("NO_PTR", 2.0),
        _ => {}
    }
    for (zone, code) in &s.dnsbl {
        let (name, points) = match zone.as_str() {
            "zen.spamhaus.org" => match code.octets()[3] {
                // PBL : plages d'abonnés qui ne devraient pas envoyer directement
                10 | 11 => ("RBL_SPAMHAUS_PBL".to_string(), 2.0),
                _ => ("RBL_SPAMHAUS".to_string(), 6.0),
            },
            "bl.spamcop.net" => ("RBL_SPAMCOP".to_string(), 3.0),
            "psbl.surriel.com" => ("RBL_PSBL".to_string(), 2.5),
            z => (format!("RBL_{}", z.split('.').next().unwrap_or("X").to_ascii_uppercase()), 3.0),
        };
        v.add(&name, points);
    }
    if let Some(p) = s.bayes {
        let (name, points) = match p {
            p if p >= 0.99 => ("BAYES_99", 5.5),
            p if p >= 0.95 => ("BAYES_95", 4.0),
            p if p >= 0.80 => ("BAYES_80", 2.0),
            p if p <= 0.01 => ("BAYES_00", -3.0),
            p if p <= 0.10 => ("BAYES_10", -1.5),
            _ => ("BAYES_50", 0.0),
        };
        v.add(name, points);
    }
    if s.missing_date {
        v.add("MISSING_DATE", 1.0);
    }
    if s.missing_message_id {
        v.add("MISSING_MID", 1.0);
    }
    if s.missing_from {
        v.add("MISSING_FROM", 2.0);
    }
    if s.caps_subject {
        v.add("SUBJ_ALL_CAPS", 1.0);
    }
    if s.from_name_spoof {
        v.add("FROM_NAME_HAS_ADDR", 1.5);
    }
    if s.html_only {
        v.add("MIME_HTML_ONLY", 0.5);
    }
    if s.malformed {
        v.add("MALFORMED", 3.0);
    }
    v.score = (v.score * 10.0).round() / 10.0;
    v
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::store::testing::TempDir;

    pub fn spam_mail(i: usize) -> Vec<u8> {
        format!(
            "From: Promo <promo{i}@deals.example>\r\nTo: alice@test.local\r\nSubject: Viagra casino bitcoin offre {i}\r\n\
Date: Tue, 27 Oct 2026 10:00:00 +0000\r\nMessage-ID: <s{i}@deals.example>\r\n\r\n\
Gagnez au casino, viagra pas cher, bitcoin gratuit, cliquez https://deals.example/x{i} maintenant gratuit casino.\r\n"
        )
        .into_bytes()
    }

    pub fn ham_mail(i: usize) -> Vec<u8> {
        format!(
            "From: Collègue <bob{i}@work.example>\r\nTo: alice@test.local\r\nSubject: Réunion projet planning {i}\r\n\
Date: Tue, 27 Oct 2026 10:00:00 +0000\r\nMessage-ID: <h{i}@work.example>\r\n\r\n\
Bonjour, la réunion du projet est déplacée à jeudi, ordre du jour : planning, budget et compte rendu.\r\n"
        )
        .into_bytes()
    }

    /// Apprend 25 indésirables et 25 messages légitimes
    pub fn train(s: &Store) {
        for i in 0..25 {
            learn_unchecked(s, &spam_mail(i), true).unwrap();
            learn_unchecked(s, &ham_mail(i), false).unwrap();
        }
    }

    /// Message tel que livré par notre SMTP (en-tête `X-Spam-Status` en tête)
    fn received(raw: Vec<u8>) -> Vec<u8> {
        [b"X-Spam-Status: No, score=0.0\r\n".to_vec(), raw].concat()
    }

    #[test]
    fn bayesien() {
        let d = TempDir::new("bayes");
        let s = Store::open(&d.0).unwrap();
        // Pas assez appris : pas de verdict
        learn_unchecked(&s, &spam_mail(0), true).unwrap();
        assert_eq!(s.read_sync(|c| classify(c, &tokens(&spam_mail(99)))).unwrap(), None);
        train(&s);
        assert_eq!(s.read_sync(learned).unwrap(), (25, 25));
        // Idempotent ; bascule de classe propre
        learn(&s, &received(spam_mail(3)), true).unwrap();
        assert_eq!(s.read_sync(learned).unwrap(), (26, 25));
        learn(&s, &received(spam_mail(3)), true).unwrap();
        assert_eq!(s.read_sync(learned).unwrap(), (26, 25));
        learn(&s, &received(spam_mail(3)), false).unwrap();
        assert_eq!(s.read_sync(learned).unwrap(), (25, 26));
        learn(&s, &received(spam_mail(3)), true).unwrap();
        assert_eq!(s.read_sync(learned).unwrap(), (26, 25));
        // Brouillon ou envoi du webmail (pas passé par le SMTP) : ignoré
        learn(&s, &ham_mail(77), false).unwrap();
        learn(&s, b"Subject: x\r\nX-Spam-Status-Faux: oui\r\n\r\nX-Spam-Status: dans le corps\r\n", false).unwrap();
        assert_eq!(s.read_sync(learned).unwrap(), (26, 25));
        assert!(received_here(b"x-spam-status: No\r\n\r\n") && !received_here(b"Subject: a\r\n\r\nX-Spam-Status: No\r\n"));
        let p_spam = s.read_sync(|c| classify(c, &tokens(&spam_mail(99)))).unwrap().unwrap();
        let p_ham = s.read_sync(|c| classify(c, &tokens(&ham_mail(99)))).unwrap().unwrap();
        assert!(p_spam > 0.99, "{p_spam}");
        assert!(p_ham < 0.01, "{p_ham}");
    }

    #[test]
    fn regles_et_seuils() {
        let clean = content_signals(&ham_mail(1));
        assert!(!clean.missing_date && !clean.missing_message_id && !clean.caps_subject && !clean.from_name_spoof);
        assert!(score(&clean).score < JUNK);
        let raw = b"From: \"service@paypal.com\" <x@evil.example>\r\nSubject: URGENT ACCOUNT LOCKED\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n";
        let s = content_signals(raw);
        assert!(s.missing_date && s.missing_message_id && s.caps_subject && s.from_name_spoof && s.html_only);
        let v = score(&Signals { spf: Auth::Fail, dmarc: Auth::Fail, ..s });
        assert!(v.score >= JUNK, "{v:?}");
        assert!(v.status().starts_with("Yes, score="));
        let v = score(&Signals {
            dnsbl: vec![
                ("zen.spamhaus.org".into(), Ipv4Addr::new(127, 0, 0, 2)),
                ("bl.spamcop.net".into(), Ipv4Addr::new(127, 0, 0, 2)),
            ],
            bayes: Some(0.999),
            ..Default::default()
        });
        assert!(v.score >= REJECT, "{v:?}");
        assert_eq!(score(&Signals { dkim: Auth::Pass, dmarc: Auth::Pass, ..Default::default() }).score, -1.5);
        assert!(content_signals(b"\xff").malformed || content_signals(b"\xff").missing_from);
    }

    #[test]
    fn listes_noires() {
        assert_eq!(dnsbl_name("192.0.2.5".parse().unwrap(), "zen.spamhaus.org"), "5.2.0.192.zen.spamhaus.org.");
        assert!(dnsbl_name("2001:db8::1".parse().unwrap(), "x.org").starts_with("1.0.0.0.0.0.0.0."));
        assert!(dnsbl_name("2001:db8::1".parse().unwrap(), "x.org").ends_with(".8.b.d.0.1.0.0.2.x.org."));
        assert_eq!(listed_code(&[Ipv4Addr::new(127, 255, 255, 254)]), None, "résolveur public refusé par Spamhaus");
        assert_eq!(listed_code(&[Ipv4Addr::new(8, 8, 8, 8)]), None);
        assert_eq!(listed_code(&[Ipv4Addr::new(127, 0, 0, 4)]), Some(Ipv4Addr::new(127, 0, 0, 4)));
        assert!(
            not_public("10.1.2.3".parse().unwrap())
                && not_public("::1".parse().unwrap())
                && !not_public("8.8.8.8".parse().unwrap())
        );
    }
}
