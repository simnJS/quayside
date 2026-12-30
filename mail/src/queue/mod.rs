//! File d'envoi : signature DKIM, livraison locale immédiate, MX + STARTTLS + MTA-STS pour le reste, nouvelles
//! tentatives (2 min → 3 h, abandon après 5 jours), avis de non-distribution (DSN).
//!
//! Tables : `queue_messages` (un envoi : expéditeur d'enveloppe, blob signé, référencé dans `blobs`) et
//! `queue_rcpts` (un destinataire : statut, tentatives, prochain essai). Un lot pris par le livreur reçoit un
//! « bail » (prochain essai repoussé de 15 min) : après un arrêt brutal, il est simplement repris plus tard.
//! Jamais de relais : l'expéditeur d'enveloppe et l'en-tête From doivent être d'un domaine du serveur.

mod client;
mod dsn;
pub mod mta_sts;
mod route;

use crate::deliver::{self, DeliverError, Folder};
use crate::i18n::{self, refusal, refuse, t};
use crate::store::{account, now};
use crate::{Ctx, SharedCtx};
use anyhow::{Context, Result};
use axum::body::Bytes;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tokio::time::Instant;

/// Délais entre les essais (s), puis toutes les 3 h
const RETRY: [i64; 7] = [120, 300, 600, 1200, 2400, 3600, 7200];
const RETRY_LATER: i64 = 3 * 3600;
/// Abandon (DSN d'échec) et avis de retard
const GIVE_UP: i64 = 5 * 86_400;
const DELAY_NOTICE: i64 = 4 * 3600;
/// Bail d'un lot en cours de livraison
const LEASE: i64 = 900;
/// Envois terminés gardés pour l'administration
const KEEP_DONE: i64 = 7 * 86_400;
/// Livraisons simultanées : en tout, et par domaine destinataire
const GLOBAL: usize = 8;
const PER_DOMAIN: usize = 2;
/// Nom de la file dans la mémoire commune (jamais un compte), et attente de la place d'un message à livrer ici
const MEMORY_USER: &str = " queue";
const LOCAL_WAIT: Duration = Duration::from_secs(300);

/// Issue d'une livraison pour un destinataire
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    /// Échec passager : nouvel essai plus tard
    Temp(String),
    /// Échec définitif (5xx, boîte inconnue…)
    Perm(String),
}

/// Destinataires distants par heure et par compte, par défaut (`MAIL_SEND_LIMIT_HOUR`, 0 = sans limite) : un compte
/// du hub détourné ne peut pas arroser Internet avec nos signatures DKIM
const SEND_LIMIT_HOUR: usize = 200;

#[derive(Clone, Default)]
pub struct Handle {
    notify: Arc<Notify>,
    /// Limite d'envoi par compte et par heure (destinataires hors du serveur), 0 = aucune
    limit_hour: Arc<std::sync::atomic::AtomicUsize>,
    /// Tests : tous les domaines distants sont livrés à ce serveur (nom, adresse, exigence TLS)
    #[cfg(test)]
    test_route: Arc<Mutex<Option<(String, std::net::SocketAddr, route::Tls)>>>,
}

impl Handle {
    pub fn new() -> Self {
        let limit = std::env::var("MAIL_SEND_LIMIT_HOUR").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(SEND_LIMIT_HOUR);
        let h = Self::default();
        h.set_limit_hour(limit);
        h
    }

    pub fn set_limit_hour(&self, n: usize) {
        self.limit_hour.store(n, std::sync::atomic::Ordering::Relaxed);
    }

    fn limit_hour(&self) -> usize {
        self.limit_hour.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn wake(&self) {
        self.notify.notify_one();
    }

    pub async fn wait(&self) {
        self.notify.notified().await
    }
}

pub fn schema(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS queue_messages (
            id INTEGER PRIMARY KEY,
            account_id TEXT,
            mail_from TEXT NOT NULL,
            blob TEXT NOT NULL,
            size INTEGER NOT NULL,
            created INTEGER NOT NULL,
            msgid TEXT,
            subject TEXT,
            done INTEGER
        );
        CREATE INDEX IF NOT EXISTS queue_messages_done ON queue_messages(done);
        CREATE TABLE IF NOT EXISTS queue_rcpts (
            queue_id INTEGER NOT NULL REFERENCES queue_messages(id) ON DELETE CASCADE,
            rcpt TEXT NOT NULL,
            domain TEXT NOT NULL,
            local INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'failed', 'cancelled')),
            attempts INTEGER NOT NULL DEFAULT 0,
            next_try INTEGER NOT NULL,
            last_error TEXT,
            delay_notified INTEGER NOT NULL DEFAULT 0,
            updated INTEGER NOT NULL,
            PRIMARY KEY (queue_id, rcpt)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS queue_rcpts_due ON queue_rcpts(status, next_try);",
    )?;
    mta_sts::schema(c)
}

/// Délai avant l'essai suivant, `attempts` comptant celui qui vient d'échouer
fn next_delay(attempts: i64) -> i64 {
    usize::try_from(attempts - 1).ok().and_then(|i| RETRY.get(i).copied()).unwrap_or(RETRY_LATER)
}

/// Fin des en-têtes (après la ligne vide), ou longueur totale si le message n'a pas de corps
fn header_end(raw: &[u8]) -> usize {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
        .unwrap_or(raw.len())
}

/// Retire sur place un en-tête (toutes ses occurrences, lignes de continuation comprises)
pub fn strip_header(raw: &mut Vec<u8>, name: &str) {
    let end = header_end(raw);
    let (mut at, mut kept) = (0, 0);
    let mut skipping = false;
    while at < end {
        let next = raw[at..end].iter().position(|b| *b == b'\n').map_or(end, |i| at + i + 1);
        let line = &raw[at..next];
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            skipping = line
                .iter()
                .position(|b| *b == b':')
                .is_some_and(|colon| line[..colon].trim_ascii_end().eq_ignore_ascii_case(name.as_bytes()));
        }
        if !skipping {
            raw.copy_within(at..next, kept);
            kept += next - at;
        }
        at = next;
    }
    raw.drain(kept..end);
}

fn split(addr: &str) -> Option<(&str, &str)> {
    addr.rsplit_once('@').filter(|(l, d)| !l.is_empty() && account::valid_domain(d))
}

/// Destinataires valides, sans doublon, domaine en minuscules
fn normalize_rcpts(rcpts: &[String], max: usize) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for r in rcpts {
        let r = r.trim().trim_start_matches('<').trim_end_matches('>');
        let Some((local, domain)) = r.rsplit_once('@') else {
            refuse!(invalid_recipient, "destinataire invalide : {r}", "invalid recipient: {r}")
        };
        let domain = domain.to_ascii_lowercase();
        if local.is_empty()
            || local.len() > 64
            || !account::valid_domain(&domain)
            || local.bytes().any(|b| b <= b' ' || b"<>,;\"\\".contains(&b))
        {
            refuse!(invalid_recipient, "destinataire invalide : {r}", "invalid recipient: {r}");
        }
        let addr = format!("{local}@{domain}");
        if !out.iter().any(|x| x.eq_ignore_ascii_case(&addr)) {
            out.push(addr);
        }
    }
    if out.is_empty() {
        refuse!(no_recipient, "aucun destinataire", "no recipient");
    }
    if out.len() > max {
        refuse!(
            too_many_recipients,
            "trop de destinataires ({} pour {max} au plus)",
            "too many recipients ({}, at most {max})",
            out.len()
        );
    }
    Ok(out)
}

/// Refuse un envoi qui ferait dépasser à `account_id` sa limite de destinataires distants sur l'heure écoulée
fn check_send_limit(c: &Connection, account_id: &str, remote: usize, limit: usize) -> Result<()> {
    if limit == 0 || remote == 0 {
        return Ok(());
    }
    let sent: i64 = c.query_row(
        "SELECT count(*) FROM queue_rcpts r JOIN queue_messages m ON m.id = r.queue_id
         WHERE m.account_id = ?1 AND r.local = 0 AND m.created > ?2",
        params![account_id, now() - 3600],
        |r| r.get(0),
    )?;
    if sent as usize + remote > limit {
        refuse!(
            send_limit,
            "limite d'envoi atteinte : {limit} destinataires hors du serveur par heure et par boîte ({sent} sur la dernière heure), \
             réessaie plus tard",
            "sending limit reached: {limit} recipients outside this server per hour and per mailbox ({sent} in the last hour), \
             try again later"
        );
    }
    Ok(())
}

/// Met un message en file : signe (DKIM du domaine de `From:`), livre tout de suite les destinataires locaux, met
/// les autres en file pour le livreur. Renvoie l'id de l'envoi.
pub async fn submit(ctx: &Ctx, account_id: Option<&str>, mail_from: &str, rcpts: &[String], mut raw: Vec<u8>) -> Result<i64> {
    let mail_from = mail_from.trim().trim_start_matches('<').trim_end_matches('>').to_ascii_lowercase();
    let rcpts = normalize_rcpts(rcpts, ctx.cfg.max_recipients)?;
    if raw.len() > ctx.cfg.max_message {
        refuse!(
            message_too_large,
            "message trop gros ({} octets pour {} au plus)",
            "message too large ({} bytes, at most {})",
            raw.len(),
            ctx.cfg.max_message
        );
    }
    strip_header(&mut raw, "bcc");
    let head = mail_parser::MessageParser::new().parse_headers(&raw);
    let from =
        head.as_ref().and_then(|m| m.from()).and_then(|f| f.first()).and_then(|m| m.address().map(str::to_ascii_lowercase));
    let subject = head.as_ref().and_then(|m| m.subject()).map(str::to_string);
    let msgid = head.as_ref().and_then(|m| m.message_id()).map(str::to_string);
    drop(head);
    let Some(from) = from else { refuse!(invalid_from, "en-tête From absent", "missing From header") };

    // Contrôles et signature (lecture), puis blob, puis mise en file (écriture)
    let (mf, fr, acc, limit) = (mail_from.clone(), from.clone(), account_id.map(str::to_string), ctx.queue.limit_hour());
    let ((signed, rcpts), locals) = ctx
        .store
        .read(move |c| {
            if !mf.is_empty() && !split(&mf).is_some_and(|(_, d)| account::is_local_domain(c, d).unwrap_or(false)) {
                refuse!(
                    relay_refused,
                    "relais refusé : {mf} n'est pas une adresse d'un domaine du serveur",
                    "relaying refused: {mf} is not an address of a domain of this server"
                );
            }
            let Some((_, from_domain)) = split(&fr) else {
                refuse!(invalid_from, "en-tête From invalide : {fr}", "invalid From header: {fr}")
            };
            if !account::is_local_domain(c, from_domain)? {
                refuse!(
                    relay_refused,
                    "relais refusé : l'en-tête From ({fr}) n'est pas d'un domaine du serveur",
                    "relaying refused: the From header ({fr}) is not of a domain of this server"
                );
            }
            let mut locals = HashSet::new();
            for r in &rcpts {
                if account::is_local_domain(c, split(r).map(|(_, d)| d).unwrap_or(""))? {
                    locals.insert(r.clone());
                }
            }
            if let Some(acc) = &acc {
                check_send_limit(c, acc, rcpts.len() - locals.len(), limit)?;
            }
            let sig = crate::dkim::sign(c, from_domain, &raw)?;
            crate::message::prepend(&mut raw, sig.as_bytes());
            Ok(((Bytes::from(raw), rcpts), locals))
        })
        .await?;
    let s = ctx.store.clone();
    let content = signed.clone();
    let hash = tokio::task::spawn_blocking(move || s.blobs().put(&content)).await??;
    let (account_id, size, t) = (account_id.map(str::to_string), signed.len() as i64, now());
    let (rc, lc, mf) = (rcpts.clone(), locals.clone(), mail_from.clone());
    let id = ctx
        .store
        .write(move |tx| {
            tx.execute(
                "INSERT INTO blobs (hash, size, refs, created) VALUES (?1, ?2, 1, ?3) ON CONFLICT (hash) DO UPDATE SET refs = refs + 1",
                params![hash, size, t],
            )?;
            tx.execute(
                "INSERT INTO queue_messages (account_id, mail_from, blob, size, created, msgid, subject) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![account_id, mf, hash, size, t, msgid, subject],
            )?;
            let id = tx.last_insert_rowid();
            for r in &rc {
                let local = lc.contains(r);
                // Destinataires locaux : livrés juste après (bail pour que le livreur ne les prenne pas en même temps)
                tx.execute(
                    "INSERT INTO queue_rcpts (queue_id, rcpt, domain, local, next_try, updated) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![id, r, split(r).map(|(_, d)| d).unwrap_or(""), local, if local { t + LEASE } else { t }, t],
                )?;
            }
            Ok(id)
        })
        .await?;
    let local: Vec<String> = rcpts.iter().filter(|r| locals.contains(*r)).cloned().collect();
    if !local.is_empty() {
        // Diagnostics gardés dans la file et avis : langue par défaut, comme pour le livreur, pas celle de la requête
        i18n::scope(i18n::default_lang(), async {
            let results = deliver_local(ctx, &local, &signed).await;
            record(ctx, id, results).await
        })
        .await?;
    }
    if local.len() < rcpts.len() {
        ctx.queue.wake();
    }
    Ok(id)
}

/// Livraison dans les boîtes du serveur ; postmaster@<domaine> sans alias va à `MAIL_POSTMASTER`
async fn deliver_local(ctx: &Ctx, rcpts: &[String], raw: &Bytes) -> Vec<(String, Outcome)> {
    let mut out = Vec::with_capacity(rcpts.len());
    for r in rcpts {
        let mut res = deliver::to_address(&ctx.store, r, raw.clone(), Folder::Inbox, vec![]).await;
        let postmaster = r.split('@').next().is_some_and(|l| l.eq_ignore_ascii_case("postmaster"));
        if matches!(res, Err(DeliverError::NoSuchUser)) && postmaster && !r.eq_ignore_ascii_case(&ctx.cfg.postmaster) {
            res = deliver::to_address(&ctx.store, &ctx.cfg.postmaster, raw.clone(), Folder::Inbox, vec![]).await;
        }
        out.push((
            r.clone(),
            match res {
                Ok(_) => Outcome::Delivered,
                Err(DeliverError::NoSuchUser) => {
                    Outcome::Perm(t!("{} : 550 5.1.1 boîte inconnue", "{}: 550 5.1.1 unknown mailbox", ctx.cfg.hostname))
                }
                Err(DeliverError::OverQuota) => {
                    Outcome::Perm(t!("{} : 552 5.2.2 boîte pleine", "{}: 552 5.2.2 mailbox full", ctx.cfg.hostname))
                }
                Err(DeliverError::Internal(e)) => {
                    tracing::error!("local delivery to {r}: {e:#}");
                    Outcome::Temp(t!("{} : 451 4.3.0 erreur interne", "{}: 451 4.3.0 internal error", ctx.cfg.hostname))
                }
            },
        ));
    }
    out
}

/// Livraison vers un domaine distant : MX dans l'ordre, chaque adresse, jusqu'à une réponse définitive
async fn deliver_remote(ctx: &Ctx, domain: &str, mail_from: &str, rcpts: &[String], blob: &str) -> Vec<(String, Outcome)> {
    let all = |o: Outcome| rcpts.iter().map(|r| (r.clone(), o.clone())).collect::<Vec<_>>();
    #[cfg(test)]
    let test_route = ctx.queue.test_route.lock().unwrap().clone();
    #[cfg(not(test))]
    let test_route: Option<(String, std::net::SocketAddr, route::Tls)> = None;
    let targets: Vec<(String, Vec<std::net::SocketAddr>, route::Tls)> = match test_route {
        Some((host, addr, tls)) => vec![(host, vec![addr], tls)],
        None => match route::resolve(ctx, domain).await {
            Err(o) => return all(o),
            Ok(r) => {
                let mut v = Vec::new();
                for h in r.hosts.iter().take(5) {
                    v.push((h.clone(), route::addresses(ctx, h).await, r.tls));
                }
                v
            }
        },
    };
    let content = match ctx.store.blobs().path(blob) {
        Ok(p) => p,
        Err(e) => return all(Outcome::Temp(e.to_string())),
    };
    let mut last = Outcome::Temp(t!("451 4.4.4 aucun MX joignable pour {domain}", "451 4.4.4 no MX of {domain} can be reached"));
    for (host, addrs, tls) in targets {
        if route::is_self(&ctx.cfg, &host) {
            last = Outcome::Temp(t!(
                "451 4.4.6 le MX de {domain} est ce serveur (boucle)",
                "451 4.4.6 the MX of {domain} is this server (loop)"
            ));
            continue;
        }
        for addr in addrs {
            match client::send(&ctx.cfg.hostname, &host, addr, tls, mail_from, rcpts, &content).await {
                Ok(results) => return results,
                Err(client::Fail::Perm(e)) => return all(Outcome::Perm(e)),
                Err(client::Fail::Temp(e) | client::Fail::Handshake(e)) => {
                    tracing::info!("delivery to {domain} through {host} ({addr}): {e}");
                    last = Outcome::Temp(e);
                }
            }
        }
    }
    all(last)
}

/// Ce qu'il faut annoncer à l'expéditeur après un enregistrement
struct Notices {
    mail_from: String,
    blob: String,
    subject: Option<String>,
    created: i64,
    failed: Vec<(String, String)>,
    delayed: Vec<(String, String)>,
}

/// Enregistre les issues d'un lot, planifie les nouveaux essais, envoie les DSN
async fn record(ctx: &Ctx, queue_id: i64, results: Vec<(String, Outcome)>) -> Result<()> {
    let n = ctx
        .store
        .write(move |tx| {
            let (mail_from, blob, subject, created): (String, String, Option<String>, i64) = tx
                .query_row("SELECT mail_from, blob, subject, created FROM queue_messages WHERE id = ?1", [queue_id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .with_context(|| refusal!(unknown_entry, "envoi introuvable", "queue entry not found"))?;
            let t = now();
            let mut n = Notices { mail_from, blob, subject, created, failed: vec![], delayed: vec![] };
            for (rcpt, o) in results {
                let row: Option<(i64, i64)> = tx
                    .query_row(
                        "SELECT attempts, delay_notified FROM queue_rcpts WHERE queue_id = ?1 AND rcpt = ?2 AND status = 'pending'",
                        params![queue_id, rcpt],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                // Annulé entre-temps : rien à enregistrer
                let Some((attempts, notified)) = row else { continue };
                let attempts = attempts + 1;
                let (status, next_try, error, notified) = match o {
                    Outcome::Delivered => ("delivered", t, None, notified),
                    Outcome::Perm(e) => {
                        n.failed.push((rcpt.clone(), e.clone()));
                        ("failed", t, Some(e), notified)
                    }
                    Outcome::Temp(e) if t - n.created >= GIVE_UP => {
                        n.failed.push((rcpt.clone(), t!("abandon après 5 jours : {e}", "given up after 5 days: {e}")));
                        ("failed", t, Some(e), notified)
                    }
                    Outcome::Temp(e) => {
                        let mut notified = notified;
                        if t - n.created >= DELAY_NOTICE && notified == 0 {
                            n.delayed.push((rcpt.clone(), e.clone()));
                            notified = 1;
                        }
                        ("pending", t + next_delay(attempts), Some(e), notified)
                    }
                };
                tx.execute(
                    "UPDATE queue_rcpts SET status = ?3, attempts = ?4, next_try = ?5, last_error = ?6, delay_notified = ?7,
                         updated = ?8 WHERE queue_id = ?1 AND rcpt = ?2",
                    params![queue_id, rcpt, status, attempts, next_try, error, notified, t],
                )?;
            }
            close_if_done(tx, queue_id)?;
            Ok(n)
        })
        .await?;
    notify(ctx, n).await;
    Ok(())
}

/// Marque l'envoi terminé quand plus aucun destinataire n'attend
fn close_if_done(tx: &Connection, queue_id: i64) -> Result<()> {
    tx.execute(
        "UPDATE queue_messages SET done = ?2 WHERE id = ?1 AND done IS NULL
           AND NOT EXISTS (SELECT 1 FROM queue_rcpts WHERE queue_id = ?1 AND status = 'pending')",
        params![queue_id, now()],
    )?;
    Ok(())
}

/// DSN d'échec et de retard, livrés dans la boîte de l'expéditeur (jamais pour un expéditeur vide)
async fn notify(ctx: &Ctx, n: Notices) {
    if n.mail_from.is_empty() || (n.failed.is_empty() && n.delayed.is_empty()) {
        return;
    }
    let s = ctx.store.clone();
    let blob = n.blob.clone();
    // L'avis ne reprend que les en-têtes
    let head = move || -> Result<Vec<u8>> {
        let mut head = Vec::new();
        s.blobs().open_file(&blob)?.take(dsn::MAX_HEADERS as u64).read_to_end(&mut head)?;
        Ok(head)
    };
    let original = tokio::task::spawn_blocking(head).await.ok().and_then(Result::ok).unwrap_or_default();
    for (kind, list) in [(dsn::Kind::Failed, &n.failed), (dsn::Kind::Delayed, &n.delayed)] {
        if list.is_empty() {
            continue;
        }
        let rcpts: Vec<dsn::Rcpt> = list.iter().map(|(r, d)| dsn::Rcpt { rcpt: r, diagnostic: d }).collect();
        let raw = dsn::build(
            &ctx.cfg.hostname,
            kind,
            &n.mail_from,
            &original,
            n.subject.as_deref(),
            n.created,
            n.created + GIVE_UP,
            &rcpts,
        );
        if let Err(e) = deliver::to_address(&ctx.store, &n.mail_from, raw, Folder::Inbox, vec![]).await {
            tracing::warn!("DSN for {} not delivered: {e}", n.mail_from);
        }
    }
}

/// Un lot : destinataires d'un envoi pour un même domaine
struct Job {
    queue_id: i64,
    domain: String,
    local: bool,
    rcpts: Vec<String>,
}

/// Prend les destinataires à livrer (bail posé dans la même transaction)
async fn claim(ctx: &Ctx) -> Result<Vec<Job>> {
    ctx.store
        .write(|tx| {
            let t = now();
            let mut st = tx.prepare(
                "SELECT queue_id, domain, local, rcpt FROM queue_rcpts WHERE status = 'pending' AND next_try <= ?1
                 ORDER BY next_try LIMIT 500",
            )?;
            let rows: Vec<(i64, String, bool, String)> =
                st.query_map([t], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<rusqlite::Result<_>>()?;
            drop(st);
            let mut jobs: BTreeMap<(i64, String, bool), Vec<String>> = BTreeMap::new();
            for (q, d, l, r) in rows {
                tx.execute("UPDATE queue_rcpts SET next_try = ?3 WHERE queue_id = ?1 AND rcpt = ?2", params![q, r, t + LEASE])?;
                jobs.entry((q, d, l)).or_default().push(r);
            }
            Ok(jobs.into_iter().map(|((queue_id, domain, local), rcpts)| Job { queue_id, domain, local, rcpts }).collect())
        })
        .await
}

async fn run_job(ctx: SharedCtx, job: Job) -> Result<()> {
    let (q, s) = (job.queue_id, ctx.store.clone());
    let (mail_from, blob): (String, String) = s
        .read(move |c| {
            Ok(c.query_row("SELECT mail_from, blob FROM queue_messages WHERE id = ?1", [q], |r| Ok((r.get(0)?, r.get(1)?)))?)
        })
        .await?;
    let results = if job.local {
        // Relu en entier, dans la mémoire commune ; sans place, le lot est repris à la fin de son bail
        let claim = ctx.memory.claim(MEMORY_USER);
        claim.wait_for(s.blobs().size(&blob)?, Instant::now() + LOCAL_WAIT).await?;
        let raw = Bytes::from(tokio::task::spawn_blocking(move || s.blobs().get(&blob)).await??);
        deliver_local(&ctx, &job.rcpts, &raw).await
    } else {
        deliver_remote(&ctx, &job.domain, &mail_from, &job.rcpts, &blob).await
    };
    record(&ctx, job.queue_id, results).await
}

/// Envois terminés depuis plus de 7 jours : ligne supprimée, blob libéré pour le ramasse-miettes
async fn purge(ctx: &Ctx) -> Result<usize> {
    ctx.store
        .write(|tx| {
            let limit = now() - KEEP_DONE;
            tx.execute(
                "UPDATE blobs SET refs = refs - (SELECT count(*) FROM queue_messages q WHERE q.blob = blobs.hash AND q.done < ?1)
                 WHERE hash IN (SELECT blob FROM queue_messages WHERE done < ?1)",
                [limit],
            )?;
            Ok(tx.execute("DELETE FROM queue_messages WHERE done < ?1", [limit])?)
        })
        .await
}

/// Livreur : réveillé par `wake` ou au prochain essai prévu, jusqu'à l'arrêt du processus
pub async fn run(ctx: SharedCtx) -> Result<()> {
    let global = Arc::new(Semaphore::new(GLOBAL));
    let domains: Arc<Mutex<HashMap<String, Arc<Semaphore>>>> = Arc::default();
    let mut last_purge: Option<std::time::Instant> = None;
    loop {
        match claim(&ctx).await {
            Ok(jobs) => {
                for job in jobs {
                    let sem = {
                        let mut m = domains.lock().unwrap();
                        m.entry(if job.local { String::new() } else { job.domain.clone() })
                            .or_insert_with(|| Arc::new(Semaphore::new(PER_DOMAIN)))
                            .clone()
                    };
                    let (ctx, global, domains) = (ctx.clone(), global.clone(), domains.clone());
                    tokio::spawn(async move {
                        let (Ok(_d), Ok(_g)) = (sem.acquire().await, global.acquire().await) else { return };
                        let (q, d) = (job.queue_id, job.domain.clone());
                        if let Err(e) = run_job(ctx, job).await {
                            tracing::error!("queue: batch {q} to {d}: {e:#}");
                        }
                        drop((_d, _g));
                        // Sémaphore d'un domaine inactif : oublié
                        let mut m = domains.lock().unwrap();
                        if m.get(&d).is_some_and(|s| Arc::strong_count(s) == 2) {
                            m.remove(&d);
                        }
                    });
                }
            }
            Err(e) => tracing::error!("queue: cannot be read: {e:#}"),
        }
        if last_purge.is_none_or(|t| t.elapsed() > std::time::Duration::from_secs(3600)) {
            last_purge = Some(std::time::Instant::now());
            match purge(&ctx).await {
                Ok(0) => {}
                Ok(n) => tracing::info!("queue: {n} entry(ies) finished more than 7 days ago removed"),
                Err(e) => tracing::error!("queue: cleanup failed: {e:#}"),
            }
        }
        let next: Option<i64> = ctx
            .store
            .read(|c| Ok(c.query_row("SELECT min(next_try) FROM queue_rcpts WHERE status = 'pending'", [], |r| r.get(0))?))
            .await
            .unwrap_or(None);
        let wait = next.map(|n| (n - now()).clamp(1, 60)).unwrap_or(60) as u64;
        tokio::select! {
            _ = ctx.queue.wait() => {}
            _ = tokio::time::sleep(std::time::Duration::from_secs(wait)) => {}
        }
    }
}

/// État de la file (200 envois les plus récents) pour l'administration
pub fn list(c: &Connection) -> Result<Vec<Value>> {
    let mut st = c.prepare(
        "SELECT id, account_id, mail_from, size, created, msgid, subject, done FROM queue_messages ORDER BY created DESC, id DESC LIMIT 200",
    )?;
    let mut msgs: Vec<(i64, Value)> = st
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            Ok((
                id,
                json!({ "id": id, "account": r.get::<_, Option<String>>(1)?, "from": r.get::<_, String>(2)?,
                    "size": r.get::<_, i64>(3)?, "created": r.get::<_, i64>(4)?, "messageId": r.get::<_, Option<String>>(5)?,
                    "subject": r.get::<_, Option<String>>(6)?, "done": r.get::<_, Option<i64>>(7)? }),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut rs = c.prepare_cached(
        "SELECT rcpt, status, attempts, next_try, last_error, local FROM queue_rcpts WHERE queue_id = ?1 ORDER BY rcpt",
    )?;
    for (id, m) in &mut msgs {
        let rcpts: Vec<Value> = rs
            .query_map([*id], |r| {
                Ok(json!({ "rcpt": r.get::<_, String>(0)?, "status": r.get::<_, String>(1)?, "attempts": r.get::<_, i64>(2)?,
                    "nextTry": r.get::<_, i64>(3)?, "lastError": r.get::<_, Option<String>>(4)?, "local": r.get::<_, bool>(5)? }))
            })?
            .collect::<rusqlite::Result<_>>()?;
        m["recipients"] = Value::Array(rcpts);
    }
    Ok(msgs.into_iter().map(|(_, m)| m).collect())
}

/// Réessaie tout de suite les destinataires en attente d'un envoi (appeler `Handle::wake` ensuite) ; renvoie leur nombre
pub fn retry_now(tx: &mut crate::store::Tx, id: i64) -> Result<usize> {
    Ok(tx.execute("UPDATE queue_rcpts SET next_try = ?2 WHERE queue_id = ?1 AND status = 'pending'", params![id, now()])?)
}

/// Annule les destinataires en attente d'un envoi (sans DSN) ; renvoie leur nombre
pub fn cancel(tx: &mut crate::store::Tx, id: i64) -> Result<usize> {
    // Gardé en base : langue par défaut, comme les autres diagnostics
    let reason = i18n::with_lang(i18n::default_lang(), || t!("annulé", "cancelled"));
    let n = tx.execute(
        "UPDATE queue_rcpts SET status = 'cancelled', updated = ?2, last_error = ?3 WHERE queue_id = ?1 AND status = 'pending'",
        params![id, now(), reason],
    )?;
    close_if_done(tx, id)?;
    Ok(n)
}

#[cfg(test)]
mod tests;
