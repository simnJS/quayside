//! MTA-STS (RFC 8461) des domaines destinataires : TXT `_mta-sts.<domaine>`, politique HTTPS
//! `https://mta-sts.<domaine>/.well-known/mta-sts.txt`, gardée en table jusqu'à son `max_age`. En `enforce`, on ne
//! livre qu'aux MX de la politique, en TLS avec un certificat valide pour leur nom.

use crate::Ctx;
use crate::store::now;
use anyhow::{Result, bail};
use mail_auth::dns::NoCache;
use mail_auth::mta_sts::MtaStsRecord;
use rusqlite::{OptionalExtension, params};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// Plafond de la RFC (un an) et taille maximale d'une politique
const MAX_AGE: u64 = 31_557_600;
const MAX_POLICY: usize = 64 * 1024;
/// Après un échec de récupération, pas de nouvel essai pour ce domaine avant ce délai (s)
const RETRY_AFTER_FAILURE: i64 = 3600;
/// Délai total d'une récupération (DNS + HTTPS) : le livreur n'attend jamais plus
const FETCH_TIMEOUT: Duration = Duration::from_secs(25);
/// Domaines retenus dans le cache des échecs (au-delà, il est vidé)
const MAX_FAILURES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Enforce,
    Testing,
    None,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::Enforce => "enforce",
            Mode::Testing => "testing",
            Mode::None => "none",
        }
    }

    fn parse(s: &str) -> Option<Mode> {
        match s {
            "enforce" => Some(Mode::Enforce),
            "testing" => Some(Mode::Testing),
            "none" => Some(Mode::None),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// `id` du TXT au moment de la lecture
    pub id: String,
    pub mode: Mode,
    /// Noms de MX autorisés (`mx.example.com` ou `*.example.com`, minuscules)
    pub mx: Vec<String>,
    pub max_age: u64,
}

pub fn schema(c: &rusqlite::Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS mta_sts_policies (
            domain TEXT PRIMARY KEY,
            id TEXT NOT NULL,
            mode TEXT NOT NULL,
            mx TEXT NOT NULL,
            max_age INTEGER NOT NULL,
            fetched INTEGER NOT NULL
        ) WITHOUT ROWID;",
    )?;
    Ok(())
}

/// Analyse le texte d'une politique (`version: STSv1`, `mode`, `mx`, `max_age`)
pub fn parse_policy(id: &str, text: &str) -> Result<Policy> {
    let (mut version, mut mode, mut max_age, mut mx) = (None, None, None, Vec::new());
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "version" => version = Some(v.to_string()),
            "mode" => mode = Mode::parse(v),
            "max_age" => max_age = v.parse::<u64>().ok(),
            "mx" if !v.is_empty() => mx.push(v.trim_end_matches('.').to_ascii_lowercase()),
            _ => {}
        }
    }
    if version.as_deref() != Some("STSv1") {
        bail!("MTA-STS policy: version missing or unknown");
    }
    let Some(mode) = mode else { bail!("MTA-STS policy: mode missing or unknown") };
    let Some(max_age) = max_age else { bail!("MTA-STS policy: max_age missing") };
    if mode != Mode::None && mx.is_empty() {
        bail!("MTA-STS policy: no mx");
    }
    Ok(Policy { id: id.to_string(), mode, mx, max_age: max_age.min(MAX_AGE) })
}

impl Policy {
    /// Le MX `host` est-il autorisé ? (`*.example.com` couvre exactement un niveau de plus)
    pub fn allows(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.mx.iter().any(|p| match p.strip_prefix("*.") {
            Some(base) => host.split_once('.').is_some_and(|(label, rest)| !label.is_empty() && rest == base),
            None => *p == host,
        })
    }

    pub fn enforced(&self) -> bool {
        self.mode == Mode::Enforce
    }
}

async fn cached(ctx: &Ctx, domain: &str) -> Option<Policy> {
    let d = domain.to_string();
    ctx.store
        .read(move |c| {
            Ok(c.query_row("SELECT id, mode, mx, max_age, fetched FROM mta_sts_policies WHERE domain = ?1", [&d], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })
            .optional()?)
        })
        .await
        .ok()
        .flatten()
        .and_then(|(id, mode, mx, max_age, fetched)| {
            (fetched + max_age > now()).then(|| Policy {
                id,
                mode: Mode::parse(&mode).unwrap_or(Mode::None),
                mx: serde_json::from_str(&mx).unwrap_or_default(),
                max_age: max_age as u64,
            })
        })
}

async fn store(ctx: &Ctx, domain: &str, p: &Policy) {
    let (d, p) = (domain.to_string(), p.clone());
    let r = ctx
        .store
        .write(move |tx| {
            tx.execute(
                "INSERT INTO mta_sts_policies (domain, id, mode, mx, max_age, fetched) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (domain) DO UPDATE SET id = excluded.id, mode = excluded.mode, mx = excluded.mx,
                 max_age = excluded.max_age, fetched = excluded.fetched",
                params![d, p.id, p.mode.as_str(), serde_json::to_string(&p.mx)?, p.max_age as i64, now()],
            )?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        tracing::warn!("MTA-STS: policy of {domain} not stored: {e:#}");
    }
}

/// Échecs récents de récupération (domaine → fin de l'attente) : une politique illisible, trop grosse ou un serveur
/// muet ne sont pas réinterrogés à chaque essai de livraison
fn failures() -> &'static Mutex<HashMap<String, i64>> {
    static F: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    F.get_or_init(Mutex::default)
}

fn failed_recently(domain: &str) -> bool {
    failures().lock().expect("mta-sts").get(domain).is_some_and(|until| *until > now())
}

fn note_failure(domain: &str) {
    let mut f = failures().lock().expect("mta-sts");
    if f.len() >= MAX_FAILURES {
        f.retain(|_, until| *until > now());
        if f.len() >= MAX_FAILURES {
            f.clear();
        }
    }
    f.insert(domain.to_string(), now() + RETRY_AFTER_FAILURE);
}

/// Adresse du serveur de politique : résolue ici, et refusée si elle mène au réseau local, à Docker ou à nous-mêmes
async fn policy_host(ctx: &Ctx, host: &str) -> Result<SocketAddr> {
    match super::route::addresses(ctx, host).await.first() {
        Some(a) => Ok(SocketAddr::new(a.ip(), 443)),
        None => bail!("{host}: no reachable address"),
    }
}

/// Corps lu en flux, coupé au-delà de `max` octets (un serveur qui envoie sans fin ne remplit pas la mémoire)
async fn read_capped(mut res: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    if res.content_length().is_some_and(|n| n as usize > max) {
        bail!("policy too large");
    }
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        if body.len() + chunk.len() > max {
            bail!("policy too large");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn fetch(ctx: &Ctx, domain: &str, id: &str) -> Result<Policy> {
    let host = format!("mta-sts.{domain}");
    let addr = policy_host(ctx, &host).await?;
    let url = format!("https://{host}/.well-known/mta-sts.txt");
    // Client propre à cette récupération : le nom est épinglé sur l'adresse vérifiée (pas de seconde résolution)
    let http = reqwest::Client::builder()
        .user_agent("hub-mail (MTA-STS)")
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(10))
        // RFC 8461 §3.3 : pas de redirection
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&host, addr)
        .build()?;
    let res = http.get(&url).send().await?;
    if !res.status().is_success() {
        bail!("{url}: HTTP {}", res.status().as_u16());
    }
    let ctype = res.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    if !ctype.starts_with("text/plain") {
        bail!("{url}: type {ctype} (text/plain expected)");
    }
    let body = read_capped(res, MAX_POLICY).await.map_err(|e| anyhow::anyhow!("{url}: {e}"))?;
    parse_policy(id, &String::from_utf8_lossy(&body))
}

/// Politique en vigueur pour `domain` (None : pas de politique ou mode `none`). Une politique gardée et encore
/// valide sert si le DNS ou le serveur HTTPS ne répond pas (RFC 8461 §5.1).
pub async fn policy(ctx: &Ctx, domain: &str) -> Option<Policy> {
    let saved = cached(ctx, domain).await;
    let txt = ctx.dns.txt_lookup::<MtaStsRecord>(format!("_mta-sts.{domain}"), None::<&NoCache>).await;
    let current = match txt {
        Ok(rec) if saved.as_ref().is_some_and(|p| p.id == rec.id) => saved,
        Ok(_) if failed_recently(domain) => saved,
        Ok(rec) => match tokio::time::timeout(FETCH_TIMEOUT, fetch(ctx, domain, &rec.id)).await {
            Ok(Ok(p)) => {
                store(ctx, domain, &p).await;
                Some(p)
            }
            Ok(Err(e)) => {
                note_failure(domain);
                tracing::info!("MTA-STS of {domain} unreadable ({e:#}): stored policy kept if still valid");
                saved
            }
            Err(_) => {
                note_failure(domain);
                tracing::info!("MTA-STS of {domain}: timed out, stored policy kept if still valid");
                saved
            }
        },
        Err(_) => saved,
    };
    current.filter(|p| p.mode != Mode::None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serveur HTTP local qui envoie un corps découpé sans fin : la lecture s'arrête à la limite
    #[tokio::test]
    async fn corps_borne_et_echecs_memorises() {
        use axum::body::{Body, Bytes};
        let small = "version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 86400\n";
        let app = axum::Router::new()
            .route(
                "/sans-fin",
                axum::routing::get(|| async {
                    let endless = futures_util::stream::repeat_with(|| Ok::<_, std::io::Error>(Bytes::from(vec![b'a'; 8192])));
                    Body::from_stream(endless)
                }),
            )
            .route("/petit", axum::routing::get(move || async move { small }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let http = reqwest::Client::new();
        let r = http.get(format!("{base}/sans-fin")).send().await.unwrap();
        let e = tokio::time::timeout(Duration::from_secs(10), read_capped(r, MAX_POLICY)).await.unwrap().unwrap_err();
        assert!(e.to_string().contains("too large"));
        let r = http.get(format!("{base}/petit")).send().await.unwrap();
        let body = read_capped(r, MAX_POLICY).await.unwrap();
        assert!(parse_policy("1", &String::from_utf8_lossy(&body)).unwrap().enforced());
        // Échec mémorisé une heure, domaine par domaine
        assert!(!failed_recently("echec.test"));
        note_failure("echec.test");
        assert!(failed_recently("echec.test") && !failed_recently("autre.test"));
    }

    #[test]
    fn analyse_et_mx() {
        let p = parse_policy(
            "20261027",
            "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.mx.example.com.\r\nmax_age: 604800\r\n",
        )
        .unwrap();
        assert!(p.enforced());
        assert_eq!(p.max_age, 604_800);
        assert!(p.allows("mail.example.com") && p.allows("MAIL.example.com."));
        assert!(p.allows("a.mx.example.com"));
        assert!(!p.allows("a.b.mx.example.com"), "un seul niveau pour le joker");
        assert!(!p.allows("mx.example.com") && !p.allows("autre.fr"));
        let t = parse_policy("x", "version: STSv1\nmode: testing\nmx: a.fr\nmax_age: 99999999999\n").unwrap();
        assert_eq!((t.mode, t.max_age), (Mode::Testing, MAX_AGE));
        assert!(parse_policy("x", "mode: enforce\nmx: a.fr\nmax_age: 1\n").is_err(), "version manquante");
        assert!(parse_policy("x", "version: STSv1\nmode: enforce\nmax_age: 1\n").is_err(), "aucun mx");
        assert!(parse_policy("x", "version: STSv1\nmode: strict\nmx: a.fr\nmax_age: 1\n").is_err());
        assert_eq!(parse_policy("x", "version: STSv1\nmode: none\nmax_age: 1\n").unwrap().mode, Mode::None);
    }
}
