//! Migration depuis Stalwart par JMAP (clé d'API admin) : domaines, boîtes (mêmes identifiants), alias, boîtes
//! d'équipe et membres, partages, identités, dossiers, messages (brut, date de réception, mots-clés, dossiers, fils).
//!
//! `hub mail import --from http://stalwart:8080 --key-file <fichier> [--accounts a@x,b@y | --domains d1,d2]
//!  [--skip a@x] [--sync new|mirror [--every <s>]] [--dry-run] [--concurrency 1-4]`
//! - sans `--sync` (premier import) et `--sync new` : ajoute ce qui manque (boîtes, alias, membres, partages,
//!   dossiers, messages pas encore copiés) ; ne modifie ni ne supprime rien. Relançable sans doublon (table
//!   `import_map` : id Stalwart → id local, par compte) ;
//! - `--sync mirror` : Stalwart fait foi (noms, quotas, alias / membres / partages retirés, dossiers renommés,
//!   déplacés ou supprimés, mots-clés et dossiers des messages, messages supprimés chez Stalwart supprimés ici) ;
//! - `--skip a@x,b@y`: accounts left out, such as the administration account of Stalwart (none by default);
//! - `--dry-run` : lit tout chez Stalwart (sans télécharger les messages), compte ce qui serait copié, n'écrit rien ;
//! - `--every <s>` (avec `--sync`) : une passe toutes les `s` secondes jusqu'à SIGTERM (une passe en échec est journalisée et la boucle continue).
//!
//! `hub mail import --reverse --since <RFC 3339> --from … --key-file … [--accounts …] [--dry-run]` : retour arrière,
//! repousse dans Stalwart les messages arrivés ou créés ici depuis `--since` qui ne viennent pas de Stalwart
//! (upload + `Email/import` dans le dossier correspondant, sinon la boîte de réception), une seule fois chacun.
//!
//! Vérification finale : pour chaque compte et chaque dossier de Stalwart, messages chez Stalwart → présents ici ;
//! code de sortie non nul au moindre écart. La clé n'est jamais affichée.

mod client;
#[cfg(test)]
mod tests;

pub use client::Client;
use client::{SrcAccount, SrcEmail, SrcIdentity, SrcMailbox};

use crate::config::Config;
use crate::message::Meta;
use crate::store::account::{self, Kind, NewAccount};
use crate::store::email::{self, NewEmail};
use crate::store::{IDENTITY, MAILBOX, Store, Tx};
use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Messages écrits par transaction
const BATCH: usize = 25;
/// Lignes de journal gardées en mémoire (le service `--every` tourne des jours)
const LOG_KEEP: usize = 2000;

pub fn schema(c: &Connection) -> Result<()> {
    c.execute_batch(
        "-- Correspondance Stalwart → local (même id de compte des deux côtés) : kind = mailbox, email, thread,
         -- identity ; `pushed` = message local repoussé vers Stalwart (retour arrière), src = id local
         CREATE TABLE IF NOT EXISTS import_map (
             kind TEXT NOT NULL,
             account_id TEXT NOT NULL,
             src TEXT NOT NULL,
             dst INTEGER NOT NULL,
             PRIMARY KEY (kind, account_id, src)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS import_map_dst ON import_map(kind, account_id, dst);",
    )?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Premier import : ajoute ce qui manque
    Full,
    /// Relance : ajoute ce qui manque, ne touche à rien d'autre
    New,
    /// Stalwart fait foi : ajoute, met à jour, supprime
    Mirror,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub from: String,
    pub accounts: Option<Vec<String>>,
    pub domains: Option<Vec<String>>,
    /// Addresses never copied nor pushed back (`--skip`), e.g. the administration account of Stalwart
    pub skip: Vec<String>,
    pub mode: Mode,
    pub dry_run: bool,
    /// Requêtes simultanées vers Stalwart (1 à 4)
    pub concurrency: usize,
    /// Premier délai avant un nouvel essai (doublé à chaque fois)
    pub retry_base: Duration,
    /// Quota des boîtes sans quota chez Stalwart
    pub default_quota: i64,
    /// Retour arrière : messages locaux reçus depuis (secondes UTC)
    pub reverse_since: Option<i64>,
    /// Boucle des modes `--sync` (secondes entre deux passes)
    pub every: Option<u64>,
}

impl Options {
    pub fn new(from: &str) -> Self {
        Self {
            from: from.to_string(),
            accounts: None,
            domains: None,
            skip: Vec::new(),
            mode: Mode::Full,
            dry_run: false,
            concurrency: 3,
            retry_base: Duration::from_millis(500),
            default_quota: 0,
            reverse_since: None,
            every: None,
        }
    }

    fn in_scope(&self, address: &str) -> bool {
        if self.skip.iter().any(|a| a == address) {
            return false;
        }
        match (&self.accounts, &self.domains) {
            (Some(list), _) => list.iter().any(|a| a == address),
            (None, Some(d)) => d.iter().any(|d| d == account::domain_of(address)),
            _ => true,
        }
    }
}

/// Journal : `tracing` + dernières lignes gardées (tests, rapport)
#[derive(Clone, Default)]
pub struct Log(Arc<Mutex<VecDeque<String>>>);

impl Log {
    fn keep(&self, s: String) {
        let mut l = self.0.lock().expect("journal");
        if l.len() >= LOG_KEEP {
            l.pop_front();
        }
        l.push_back(s);
    }

    pub fn info(&self, m: impl Into<String>) {
        let m = m.into();
        tracing::info!("{m}");
        self.keep(m);
    }

    pub fn warn(&self, m: impl Into<String>) {
        let m = m.into();
        tracing::warn!("{m}");
        self.keep(format!("⚠ {m}"));
    }

    pub fn lines(&self) -> Vec<String> {
        self.0.lock().expect("journal").iter().cloned().collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderCheck {
    pub path: String,
    pub src: usize,
    pub local: usize,
}

#[derive(Clone, Debug, Default)]
pub struct AccountReport {
    pub id: String,
    pub address: String,
    pub created: bool,
    pub folders: usize,
    pub folders_created: usize,
    pub copied: usize,
    pub already: usize,
    pub failed: usize,
    pub updated: usize,
    pub deleted: usize,
    pub bytes: u64,
    pub checks: Vec<FolderCheck>,
    pub src_total: usize,
    pub local_total: usize,
    pub error: Option<String>,
}

impl AccountReport {
    fn ok(&self) -> bool {
        self.error.is_none()
            && self.failed == 0
            && self.local_total >= self.src_total
            && self.checks.iter().all(|c| c.local >= c.src)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub dry_run: bool,
    pub accounts: Vec<AccountReport>,
    /// Comptes non copiés (identifiant ou adresse déjà pris ici)
    pub conflicts: Vec<String>,
}

impl Report {
    /// Tout est là (un essai à blanc n'échoue que sur une erreur de lecture)
    pub fn ok(&self) -> bool {
        if self.dry_run {
            return self.accounts.iter().all(|a| a.error.is_none());
        }
        self.conflicts.is_empty() && self.accounts.iter().all(AccountReport::ok)
    }

    pub fn src_total(&self) -> usize {
        self.accounts.iter().map(|a| a.src_total).sum()
    }

    pub fn local_total(&self) -> usize {
        self.accounts.iter().map(|a| a.local_total).sum()
    }
}

/// Human-readable size ("3.4 MiB")
pub fn human(n: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{v:.1} {}", units[i]) }
}

// --- Ligne de commande -----------------------------------------------------------------------------------------

/// Clé d'API dans un fichier : `STALWART_API_KEY=…`, `STALWART_TOKEN=…` (stalwart-cli.env) ou la clé seule
pub fn read_key(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read the key file {}", path.display()))?;
    let unquote = |v: &str| v.trim().trim_matches('"').trim_matches('\'').to_string();
    for line in text.lines().map(str::trim) {
        for k in ["STALWART_API_KEY=", "STALWART_TOKEN="] {
            if let Some(v) = line.strip_prefix(k).map(unquote).filter(|v| !v.is_empty()) {
                return Ok(v);
            }
        }
    }
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    match lines.as_slice() {
        [one] if !one.contains('=') => Ok(unquote(one)),
        _ => bail!("no key in {} (STALWART_API_KEY=…, STALWART_TOKEN=… or the key alone)", path.display()),
    }
}

fn list(v: &str) -> Vec<String> {
    v.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect()
}

/// Options et fichier de clé d'après les arguments
pub fn parse_args(args: &[String]) -> Result<(Options, PathBuf)> {
    let mut o = Options::new("");
    let mut key = None;
    let mut sync = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| it.next().cloned().ok_or_else(|| anyhow!("{name}: value missing"));
        match a.as_str() {
            "--from" => o.from = val("--from")?,
            "--key-file" => key = Some(PathBuf::from(val("--key-file")?)),
            "--accounts" => o.accounts = Some(list(&val("--accounts")?)),
            "--domains" => o.domains = Some(list(&val("--domains")?)),
            "--skip" => o.skip.extend(list(&val("--skip")?)),
            "--sync" => {
                sync = true;
                o.mode = match val("--sync")?.as_str() {
                    "new" => Mode::New,
                    "mirror" => Mode::Mirror,
                    m => bail!("--sync: \"new\" or \"mirror\", not \"{m}\""),
                }
            }
            "--dry-run" => o.dry_run = true,
            "--concurrency" => o.concurrency = val("--concurrency")?.parse().context("--concurrency: number from 1 to 4")?,
            "--every" => o.every = Some(val("--every")?.parse().context("--every: seconds")?),
            "--reverse" => o.reverse_since = o.reverse_since.or(Some(i64::MIN)),
            "--since" => {
                let s = val("--since")?;
                o.reverse_since = Some(
                    client::parse_date(&s).ok_or_else(|| anyhow!("--since: RFC 3339 date expected (2026-10-28T09:00:00Z)"))?,
                )
            }
            x => bail!("unknown argument: {x}"),
        }
    }
    if o.from.is_empty() {
        bail!("--from <Stalwart URL> is missing (e.g. http://stalwart:8080)");
    }
    let Some(key) = key else { bail!("--key-file <file> is missing") };
    if o.accounts.is_some() && o.domains.is_some() {
        bail!("--accounts or --domains, not both");
    }
    if !(1..=4).contains(&o.concurrency) {
        bail!("--concurrency: from 1 to 4 (Stalwart limits simultaneous requests)");
    }
    match o.reverse_since {
        Some(i64::MIN) => bail!("--reverse needs --since <RFC 3339 date>"),
        Some(_) if !args.iter().any(|a| a == "--reverse") => bail!("--since only works with --reverse"),
        Some(_) if sync || o.every.is_some() => bail!("--reverse cannot be combined with --sync or --every"),
        _ => {}
    }
    if o.every.is_some() && !sync {
        bail!("--every only works with --sync new|mirror");
    }
    if o.every == Some(0) {
        bail!("--every: at least 1 second");
    }
    Ok((o, key))
}

pub async fn cli(cfg: Config, args: Vec<String>) -> Result<()> {
    let (mut opts, key_file) = parse_args(&args)?;
    opts.default_quota = i64::try_from(cfg.default_quota).unwrap_or(0);
    let key = read_key(&key_file)?;
    let log = Log::default();
    // Essai à blanc : rien n'est créé (pas même mail.db s'il n'existe pas encore)
    let store = if opts.dry_run && !cfg.data_dir.join("mail.db").exists() { None } else { Some(Store::open(&cfg.data_dir)?) };
    if opts.reverse_since.is_some() {
        let Some(store) = store else { bail!("reverse import: no mail store in {}", cfg.data_dir.display()) };
        let r = reverse(&opts, &key, &store, &log).await?;
        if !r.ok() {
            bail!("reverse import incomplete: {} message(s) out of {} pushed back", r.pushed(), r.to_push());
        }
        return Ok(());
    }
    if let Some(secs) = opts.every {
        let stop = async {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        };
        run_every(&opts, &key, store.as_ref(), &log, Duration::from_secs(secs), stop).await;
        return Ok(());
    }
    let r = run(&opts, &key, store.as_ref(), &log).await?;
    if !r.ok() {
        bail!(
            "check: differences ({} message(s) in Stalwart, {} here, {} conflict(s)), see the log",
            r.src_total(),
            r.local_total(),
            r.conflicts.len()
        );
    }
    Ok(())
}

/// Boucle des modes `--sync` : une passe, attente, nouvelle passe, jusqu'à `stop`
pub async fn run_every(
    opts: &Options,
    key: &str,
    store: Option<&Store>,
    log: &Log,
    every: Duration,
    stop: impl Future<Output = ()>,
) {
    tokio::pin!(stop);
    let mut n = 0u64;
    loop {
        n += 1;
        tokio::select! {
            r = run(opts, key, store, log) => match r {
                Ok(r) if r.ok() => {}
                Ok(r) => log.warn(format!("pass {n}: differences ({} in Stalwart, {} here)", r.src_total(), r.local_total())),
                Err(e) => log.warn(format!("pass {n} failed: {e:#}")),
            },
            _ = &mut stop => break,
        }
        tokio::select! {
            _ = tokio::time::sleep(every) => {}
            _ = &mut stop => break,
        }
    }
    log.info(format!("stop requested after {n} pass(es)"));
}

// --- Copie ------------------------------------------------------------------------------------------------------

/// Chemin lisible d'un dossier de Stalwart (`Parent/Enfant`)
fn paths(src: &[SrcMailbox]) -> HashMap<String, String> {
    let by_id: HashMap<&str, &SrcMailbox> = src.iter().map(|m| (m.id.as_str(), m)).collect();
    src.iter()
        .map(|m| {
            let mut parts = vec![m.name.clone()];
            let mut cur = m;
            for _ in 0..64 {
                match cur.parent_id.as_deref().and_then(|p| by_id.get(p)) {
                    Some(p) => {
                        parts.push(p.name.clone());
                        cur = p;
                    }
                    None => break,
                }
            }
            parts.reverse();
            (m.id.clone(), parts.join("/"))
        })
        .collect()
}

/// Parents d'abord ; à chaque niveau les dossiers à rôle d'abord
fn ordered(src: &[SrcMailbox]) -> Vec<SrcMailbox> {
    let ids: HashSet<&str> = src.iter().map(|m| m.id.as_str()).collect();
    let mut done: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    loop {
        let mut level: Vec<&SrcMailbox> = src
            .iter()
            .filter(|m| !done.contains(&m.id))
            .filter(|m| m.parent_id.as_deref().is_none_or(|p| done.contains(p) || !ids.contains(p)))
            .collect();
        if level.is_empty() {
            break;
        }
        level.sort_by_key(|m| (m.role.is_none(), m.sort_order));
        for m in level {
            done.insert(m.id.clone());
            out.push(m.clone());
        }
    }
    // Cycle de parents (ne devrait pas exister) : à la racine
    for m in src {
        if !done.contains(&m.id) {
            out.push(m.clone());
        }
    }
    out
}

fn map_get(c: &Connection, kind: &str, account_id: &str) -> Result<HashMap<String, i64>> {
    let mut st = c.prepare("SELECT src, dst FROM import_map WHERE kind = ?1 AND account_id = ?2")?;
    Ok(st.query_map([kind, account_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?)
}

fn map_set(tx: &Tx, kind: &str, account_id: &str, src: &str, dst: i64) -> Result<()> {
    tx.execute(
        "INSERT INTO import_map (kind, account_id, src, dst) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (kind, account_id, src) DO UPDATE SET dst = excluded.dst",
        params![kind, account_id, src, dst],
    )?;
    Ok(())
}

struct FolderSync {
    map: HashMap<String, i64>,
    created: usize,
    warnings: Vec<String>,
}

/// Dossiers de Stalwart → dossiers locaux (associés par rôle, puis par nom sous le même parent, sinon créés)
fn sync_mailboxes(tx: &mut Tx, account_id: &str, src: &[SrcMailbox], mirror: bool) -> Result<FolderSync> {
    let mut map: HashMap<String, i64> = HashMap::new();
    for (s, d) in map_get(tx, "mailbox", account_id)? {
        let ok: Option<i64> = tx
            .query_row("SELECT 1 FROM mailboxes WHERE id = ?1 AND account_id = ?2", params![d, account_id], |r| r.get(0))
            .optional()?;
        if ok.is_some() {
            map.insert(s, d);
        } else {
            tx.execute("DELETE FROM import_map WHERE kind = 'mailbox' AND account_id = ?1 AND src = ?2", params![account_id, s])?;
        }
    }
    let mut out = FolderSync { map: HashMap::new(), created: 0, warnings: vec![] };
    let mut changed = false;
    for m in ordered(src) {
        let parent = m.parent_id.as_deref().and_then(|p| map.get(p)).copied();
        let name = if m.name.trim().is_empty() { crate::i18n::t!("Sans nom", "Unnamed") } else { m.name.trim().to_string() };
        if let Some(&dst) = map.get(&m.id) {
            let role: Option<String> = tx.query_row("SELECT role FROM mailboxes WHERE id = ?1", [dst], |r| r.get(0))?;
            if mirror && role.is_none() {
                let r = tx.execute(
                    "UPDATE mailboxes SET name = ?1, parent_id = ?2, sort_order = ?3
                     WHERE id = ?4 AND (name IS NOT ?1 OR parent_id IS NOT ?2 OR sort_order IS NOT ?3)",
                    params![name, parent, m.sort_order, dst],
                );
                match r {
                    Ok(n) => changed |= n > 0,
                    Err(e) => out.warnings.push(format!("folder \"{name}\" not renamed/moved ({e})")),
                }
            }
            continue;
        }
        let taken: HashSet<i64> = map.values().copied().collect();
        let mut dst = None;
        if let Some(role) = &m.role
            && let Some(id) = account::mailbox_by_role(tx, account_id, role)?
            && !taken.contains(&id)
        {
            dst = Some(id);
        }
        if dst.is_none() {
            let same: Option<(i64, Option<String>)> = tx
                .query_row(
                    "SELECT id, role FROM mailboxes WHERE account_id = ?1 AND ifnull(parent_id, 0) = ifnull(?2, 0) AND name = ?3",
                    params![account_id, parent, name],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((id, local_role)) = same.filter(|(id, _)| !taken.contains(id)) {
                // Dossier simple chez Stalwart (rôle refusé autrefois) ou à rôle sans équivalent ici : le rôle suit
                if let Some(role) = &m.role
                    && local_role.is_none()
                    && account::mailbox_by_role(tx, account_id, role)?.is_none()
                {
                    tx.execute("UPDATE mailboxes SET role = ?1 WHERE id = ?2", params![role, id])?;
                    changed = true;
                }
                dst = Some(id);
            }
        }
        if dst.is_none() && parent.is_none() {
            dst = account::default_mailbox_by_french_name(tx, account_id, &name)?.filter(|id| !taken.contains(id));
        }
        let dst = match dst {
            Some(d) => d,
            None => {
                let role = match &m.role {
                    Some(r) if account::mailbox_by_role(tx, account_id, r)?.is_none() => Some(r.clone()),
                    _ => None,
                };
                let mut n = 1;
                loop {
                    let candidate = if n == 1 { name.clone() } else { format!("{name} ({n})") };
                    let free: i64 = tx.query_row(
                        "SELECT NOT EXISTS (SELECT 1 FROM mailboxes WHERE account_id = ?1 AND ifnull(parent_id, 0) = ifnull(?2, 0) AND name = ?3)",
                        params![account_id, parent, candidate],
                        |r| r.get(0),
                    )?;
                    if free != 0 {
                        tx.execute(
                            "INSERT INTO mailboxes (account_id, parent_id, name, role, sort_order) VALUES (?1, ?2, ?3, ?4, ?5)",
                            params![account_id, parent, candidate, role, m.sort_order],
                        )?;
                        break;
                    }
                    n += 1;
                }
                out.created += 1;
                changed = true;
                tx.last_insert_rowid()
            }
        };
        map_set(tx, "mailbox", account_id, &m.id, dst)?;
        map.insert(m.id.clone(), dst);
    }
    if changed {
        tx.touch(account_id, &[MAILBOX])?;
    }
    out.map = map;
    Ok(out)
}

/// Fil local d'un fil de Stalwart (créé au besoin)
fn thread_of(tx: &mut Tx, account_id: &str, src_thread: &str) -> Result<i64> {
    if src_thread.is_empty() {
        return email::new_thread(tx, account_id);
    }
    let t: Option<i64> = tx
        .query_row(
            "SELECT m.dst FROM import_map m JOIN threads t ON t.id = m.dst AND t.account_id = m.account_id
             WHERE m.kind = 'thread' AND m.account_id = ?1 AND m.src = ?2",
            params![account_id, src_thread],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(t) = t {
        return Ok(t);
    }
    let t = email::new_thread(tx, account_id)?;
    map_set(tx, "thread", account_id, src_thread, t)?;
    Ok(t)
}

struct Item {
    src: SrcEmail,
    hash: String,
    size: i64,
    meta: Meta,
    mailboxes: Vec<i64>,
}

fn insert_items(tx: &mut Tx, account_id: &str, items: &[Item]) -> Result<()> {
    for it in items {
        let thread = thread_of(tx, account_id, &it.src.thread_id)?;
        let received_at = if it.src.received_at > 0 { it.src.received_at } else { crate::store::now() };
        let added = email::add(
            tx,
            &NewEmail {
                account_id,
                hash: &it.hash,
                size: it.size,
                meta: &it.meta,
                mailbox_ids: &it.mailboxes,
                keywords: &it.src.keywords,
                received_at,
                thread_id: Some(thread),
            },
        )?;
        map_set(tx, "email", account_id, &it.src.id, added.id)?;
    }
    Ok(())
}

fn apply_identities(tx: &mut Tx, account_id: &str, list: &[SrcIdentity], replace_default: bool) -> Result<usize> {
    let mapped = map_get(tx, "identity", account_id)?;
    if replace_default && mapped.is_empty() {
        tx.execute("DELETE FROM identities WHERE account_id = ?1", [account_id])?;
    }
    let mut n = 0;
    for i in list {
        let json = |v: &Option<Value>| v.as_ref().map(|v| v.to_string());
        let exists = match mapped.get(&i.id) {
            Some(d) => tx
                .query_row("SELECT 1 FROM identities WHERE id = ?1 AND account_id = ?2", params![d, account_id], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()?
                .map(|_| *d),
            None => None,
        };
        match exists {
            Some(d) => {
                n += tx.execute(
                    "UPDATE identities SET name = ?1, email = ?2, reply_to = ?3, bcc = ?4, text_signature = ?5, html_signature = ?6
                     WHERE id = ?7 AND (name IS NOT ?1 OR email IS NOT ?2 OR reply_to IS NOT ?3 OR bcc IS NOT ?4
                                        OR text_signature IS NOT ?5 OR html_signature IS NOT ?6)",
                    params![i.name, i.email, json(&i.reply_to), json(&i.bcc), i.text_signature, i.html_signature, d],
                )?;
            }
            None => {
                tx.execute(
                    "INSERT INTO identities (account_id, name, email, reply_to, bcc, text_signature, html_signature)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![account_id, i.name, i.email, json(&i.reply_to), json(&i.bcc), i.text_signature, i.html_signature],
                )?;
                let id = tx.last_insert_rowid();
                map_set(tx, "identity", account_id, &i.id, id)?;
                n += 1;
            }
        }
    }
    if n > 0 {
        tx.touch(account_id, &[IDENTITY])?;
    }
    Ok(n)
}

/// Une passe : structure, puis chaque compte (identités, dossiers, messages), puis alias / membres / partages
pub async fn run(opts: &Options, key: &str, store: Option<&Store>, log: &Log) -> Result<Report> {
    let client = Client::connect(&opts.from, key.to_string(), opts.concurrency, opts.retry_base).await?;
    let quiet = opts.every.is_some();
    let domains: HashMap<String, String> = client
        .objects("Domain")
        .await?
        .iter()
        .filter_map(|d| {
            let (id, name) = (d.get("id")?.as_str()?, d.get("name")?.as_str()?);
            Some((id.to_string(), name.trim().to_ascii_lowercase()))
        })
        .collect();
    let all: Vec<SrcAccount> =
        client.objects("Account").await?.iter().filter_map(|a| client::parse_account(a, &domains)).collect();
    let scope: Vec<SrcAccount> = all.iter().filter(|a| opts.in_scope(&a.address)).cloned().collect();
    if let Some(wanted) = &opts.accounts {
        for w in wanted.iter().filter(|w| !scope.iter().any(|a| &a.address == *w)) {
            log.warn(format!("{w}: no such mailbox in Stalwart (or skipped)"));
        }
    }
    let mut scope_domains: BTreeSet<String> = scope.iter().map(|a| account::domain_of(&a.address).to_string()).collect();
    match (&opts.accounts, &opts.domains) {
        (None, None) => scope_domains.extend(domains.values().cloned()),
        (None, Some(d)) => scope_domains.extend(domains.values().filter(|n| d.contains(n)).cloned()),
        _ => {}
    }
    let mut report = Report { dry_run: opts.dry_run, ..Default::default() };
    if !quiet {
        log.info(format!(
            "Stalwart {}: {} domain(s), {} mailbox(es); scope: {} mailbox(es) on {}{}",
            opts.from,
            domains.len(),
            all.len(),
            scope.len(),
            scope_domains.iter().cloned().collect::<Vec<_>>().join(", "),
            if opts.dry_run { " (dry run)" } else { "" }
        ));
    }

    // 1. Domaines et boîtes
    let mut created: HashSet<String> = HashSet::new();
    let mut usable: Vec<SrcAccount> = Vec::new();
    match store {
        Some(store) if !opts.dry_run => {
            let (plan, doms, mode, default_quota) = (scope.clone(), scope_domains.clone(), opts.mode, opts.default_quota);
            let (made, conflicts, warnings) = store
                .write(move |tx| {
                    let (mut made, mut conflicts, mut warnings) = (HashSet::new(), Vec::new(), Vec::new());
                    for d in &doms {
                        if account::valid_domain(d) {
                            account::add_domain(tx, d)?;
                        } else {
                            warnings.push(format!("domain ignored (invalid name): {d}"));
                        }
                    }
                    for a in &plan {
                        let kind = if a.group { Kind::Group } else { Kind::User };
                        match account::by_id(tx, &a.id)? {
                            Some(l) if l.address == a.address => {
                                if mode == Mode::Mirror {
                                    if l.name != a.name {
                                        account::set_name(tx, &a.id, &a.name)?;
                                    }
                                    if a.quota > 0 && l.quota != a.quota {
                                        tx.execute("UPDATE accounts SET quota = ?1 WHERE id = ?2", params![a.quota, a.id])?;
                                    }
                                    if l.kind != kind {
                                        account::set_kind(tx, &a.id, kind)?;
                                    }
                                }
                            }
                            Some(l) => {
                                conflicts.push(format!("{}: id {} is already used here by {}", a.address, a.id, l.address))
                            }
                            None => {
                                if let Some(owner) = account::resolve(tx, &a.address)? {
                                    conflicts.push(format!("{}: address already used here (account {owner})", a.address));
                                } else if !crate::ids::valid_account(&a.id) || !account::valid_address(&a.address) {
                                    conflicts.push(format!("{} (id {}): id or address not valid here", a.address, a.id));
                                } else if !account::is_local_domain(tx, account::domain_of(&a.address))? {
                                    conflicts.push(format!("{}: domain not created", a.address));
                                } else {
                                    let quota = if a.quota > 0 { a.quota } else { default_quota };
                                    account::create(
                                        tx,
                                        NewAccount { id: Some(&a.id), address: &a.address, kind, name: &a.name, quota },
                                    )?;
                                    made.insert(a.id.clone());
                                }
                            }
                        }
                    }
                    Ok((made, conflicts, warnings))
                })
                .await?;
            for w in warnings {
                log.warn(w);
            }
            for c in &conflicts {
                log.warn(format!("conflict, mailbox not copied: {c}"));
            }
            created = made;
            report.conflicts = conflicts;
            for a in &scope {
                if !report.conflicts.iter().any(|c| c.starts_with(&format!("{} ", a.address))) {
                    usable.push(a.clone());
                }
            }
        }
        _ => {
            for a in &scope {
                let exists = match store {
                    Some(s) => {
                        let id = a.id.clone();
                        s.read(move |c| account::by_id(c, &id)).await?.is_some()
                    }
                    None => false,
                };
                if !exists {
                    created.insert(a.id.clone());
                }
                usable.push(a.clone());
            }
        }
    }

    // 2. Chaque boîte
    let mut shares: HashMap<String, BTreeSet<String>> = HashMap::new();
    for a in &usable {
        let mut r = AccountReport {
            id: a.id.clone(),
            address: a.address.clone(),
            created: created.contains(&a.id),
            ..Default::default()
        };
        match sync_account(&client, opts, store, a, &mut r, log).await {
            Ok(granted) => {
                shares.insert(a.id.clone(), granted);
            }
            Err(e) => r.error = Some(format!("{e:#}")),
        }
        print_account(&r, opts, log);
        report.accounts.push(r);
    }

    // 3. Alias, membres des équipes, partages (toutes les boîtes du périmètre existent)
    if let Some(store) = store.filter(|_| !opts.dry_run) {
        let ok: Vec<SrcAccount> = usable.iter().filter(|a| shares.contains_key(&a.id)).cloned().collect();
        let (all, domains, mirror) = (all.clone(), domains.clone(), opts.mode == Mode::Mirror);
        let warnings = store.write(move |tx| links(tx, &ok, &all, &domains, &shares, mirror)).await?;
        for w in warnings {
            log.warn(w);
        }
    }
    let (src, local) = (report.src_total(), report.local_total());
    if !quiet || !report.ok() {
        log.info(if report.dry_run {
            format!("total: {src} message(s) in Stalwart, {local} already here, {} to copy (dry run)", src.saturating_sub(local))
        } else if report.ok() {
            format!("total: {src} message(s) in Stalwart → {local} here; everything is there")
        } else {
            format!("total: {src} message(s) in Stalwart → {local} here; ⚠ DIFFERENCES, see above")
        });
    }
    Ok(report)
}

fn print_account(r: &AccountReport, opts: &Options, log: &Log) {
    let quiet = opts.every.is_some();
    let busy = r.copied + r.updated + r.deleted + r.failed + r.folders_created > 0;
    if quiet && !busy && r.ok() {
        return;
    }
    if let Some(e) = &r.error {
        log.warn(format!("{} (id {}): failed: {e}", r.address, r.id));
        return;
    }
    let mut line = format!(
        "{} (id {}{}): {} folder(s) ({} created), {} message(s): {} {}, {} already here, {} failed, {}",
        r.address,
        r.id,
        if r.created { ", new mailbox" } else { "" },
        r.folders,
        r.folders_created,
        r.src_total,
        r.copied,
        if opts.dry_run { "to copy" } else { "copied" },
        r.already,
        r.failed,
        human(r.bytes)
    );
    if r.updated + r.deleted > 0 {
        line.push_str(&format!("; {} updated, {} deleted", r.updated, r.deleted));
    }
    log.info(line);
    for c in &r.checks {
        if quiet && c.local >= c.src {
            continue;
        }
        let tag = if opts.dry_run {
            "      "
        } else if c.local >= c.src {
            "ok    "
        } else {
            "DIFFERENCE "
        };
        log.info(format!("   {tag} {:<40} {:>6} → {:<6}", c.path, c.src, c.local));
    }
}

/// Une boîte : identités, dossiers, messages, (miroir) mises à jour et suppressions, vérification.
/// Renvoie les comptes avec qui Stalwart partage ses dossiers.
async fn sync_account(
    client: &Client,
    opts: &Options,
    store: Option<&Store>,
    a: &SrcAccount,
    r: &mut AccountReport,
    log: &Log,
) -> Result<BTreeSet<String>> {
    let acc = a.id.clone();
    let mirror = opts.mode == Mode::Mirror;
    let write = store.filter(|_| !opts.dry_run);

    // Identités : remplacent l'identité par défaut d'une boîte créée ici ; mises à jour en miroir
    if let Some(store) = write
        && (r.created || mirror)
    {
        match client.identities(&acc).await {
            Ok(list) if !list.is_empty() => {
                let (acc2, replace) = (acc.clone(), r.created);
                store.write(move |tx| apply_identities(tx, &acc2, &list, replace)).await?;
            }
            Ok(_) => {}
            Err(e) => log.warn(format!("{}: identities unreadable, default identity kept ({e:#})", a.address)),
        }
    }

    // Dossiers
    let src_boxes = client.mailboxes(&acc).await?;
    r.folders = src_boxes.len();
    let granted: BTreeSet<String> = if a.group {
        BTreeSet::new()
    } else {
        src_boxes.iter().flat_map(|m| m.share_with.iter().cloned()).filter(|g| g != &acc).collect()
    };
    let box_map: HashMap<String, i64> = match write {
        Some(store) => {
            let (acc2, src2) = (acc.clone(), src_boxes.clone());
            let fs = store.write(move |tx| sync_mailboxes(tx, &acc2, &src2, mirror)).await?;
            r.folders_created = fs.created;
            for w in fs.warnings {
                log.warn(format!("{}: {w}", a.address));
            }
            fs.map
        }
        None => {
            let known = match store {
                Some(s) => {
                    let acc2 = acc.clone();
                    s.read(move |c| map_get(c, "mailbox", &acc2)).await?
                }
                None => HashMap::new(),
            };
            r.folders_created = src_boxes.iter().filter(|m| !known.contains_key(&m.id)).count();
            known
        }
    };

    // Messages : métadonnées de tout le compte (petites), bruts un par un
    let ids = client.email_ids(&acc).await?;
    let mut src: Vec<SrcEmail> = Vec::with_capacity(ids.len());
    for chunk in ids.chunks(client.page) {
        src.extend(client.emails(&acc, chunk).await?.0);
    }
    r.src_total = src.len();
    let present: HashMap<String, i64> = match store {
        Some(s) => {
            let acc2 = acc.clone();
            s.read(move |c| {
                let mut st = c.prepare(
                    "SELECT m.src, e.id FROM import_map m JOIN emails e ON e.id = m.dst AND e.account_id = m.account_id
                     WHERE m.kind = 'email' AND m.account_id = ?1",
                )?;
                Ok(st.query_map([&acc2], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<HashMap<String, i64>>>()?)
            })
            .await?
        }
        None => HashMap::new(),
    };
    let missing: Vec<SrcEmail> = src.iter().filter(|e| !present.contains_key(&e.id)).cloned().collect();
    r.already = src.len() - missing.len();
    if opts.dry_run {
        r.copied = missing.len();
        r.bytes = missing.iter().map(|e| e.size.max(0) as u64).sum();
    } else if let Some(store) = write {
        for chunk in missing.chunks(BATCH) {
            copy_batch(client, opts, store, a, &box_map, chunk, r, log).await?;
        }
        if mirror {
            mirror_emails(client, store, a, &box_map, &src, &present, r, log).await?;
            mirror_folders(store, &acc, &src_boxes, log, &a.address).await?;
        }
    }

    // Vérification : chaque dossier de Stalwart → messages présents ici dans le dossier correspondant
    let seen: HashSet<(String, i64)> = match store {
        Some(s) => {
            let acc2 = acc.clone();
            s.read(move |c| {
                let mut st = c.prepare(
                    "SELECT m.src, em.mailbox_id FROM import_map m
                     JOIN emails e ON e.id = m.dst AND e.account_id = m.account_id
                     JOIN email_mailboxes em ON em.email_id = e.id
                     WHERE m.kind = 'email' AND m.account_id = ?1",
                )?;
                Ok(st
                    .query_map([&acc2], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<HashSet<(String, i64)>>>()?)
            })
            .await?
        }
        None => HashSet::new(),
    };
    let in_local: HashSet<&str> = seen.iter().map(|(s, _)| s.as_str()).collect();
    r.local_total = src.iter().filter(|e| in_local.contains(e.id.as_str())).count();
    let names = paths(&src_boxes);
    let mut checks: Vec<FolderCheck> = src_boxes
        .iter()
        .map(|m| {
            let local_box = box_map.get(&m.id).copied();
            let mine: Vec<&SrcEmail> = src.iter().filter(|e| e.mailbox_ids.contains(&m.id)).collect();
            // `--sync new` : les utilisateurs rangent déjà ici, seule la présence compte ; sinon même dossier
            let local = if opts.mode == Mode::New {
                mine.iter().filter(|e| in_local.contains(e.id.as_str())).count()
            } else {
                mine.iter().filter(|e| local_box.is_some_and(|lb| seen.contains(&(e.id.clone(), lb)))).count()
            };
            if mine.len() as i64 != m.total_emails && !opts.dry_run {
                log.warn(format!(
                    "{} / {}: Stalwart announces {} message(s), {} listed",
                    a.address,
                    names[&m.id],
                    m.total_emails,
                    mine.len()
                ));
            }
            FolderCheck { path: names[&m.id].clone(), src: mine.len(), local }
        })
        .collect();
    checks.sort_by(|x, y| x.path.cmp(&y.path));
    r.checks = checks;
    Ok(granted)
}

/// Télécharge (en parallèle, borné) et enregistre un lot de messages ; un message qui casse le lot est isolé
#[allow(clippy::too_many_arguments)]
async fn copy_batch(
    client: &Client,
    opts: &Options,
    store: &Store,
    a: &SrcAccount,
    box_map: &HashMap<String, i64>,
    chunk: &[SrcEmail],
    r: &mut AccountReport,
    log: &Log,
) -> Result<()> {
    let acc = a.id.as_str();
    let fetched: Vec<Result<(SrcEmail, String, i64, Meta)>> = futures_util::stream::iter(chunk.iter().cloned())
        .map(|e| async move {
            let raw = client.download(acc, &e.blob_id).await?;
            let s = store.clone();
            let (hash, size, meta) = tokio::task::spawn_blocking(move || -> Result<(String, i64, Meta)> {
                let hash = s.blobs().put(&raw)?;
                Ok((hash, raw.len() as i64, crate::message::parse(&raw)))
            })
            .await??;
            Ok((e, hash, size, meta))
        })
        .buffer_unordered(opts.concurrency)
        .collect()
        .await;
    let mut items = Vec::new();
    for f in fetched {
        match f {
            Ok((src, hash, size, meta)) => {
                let mailboxes: BTreeSet<i64> = src.mailbox_ids.iter().filter_map(|m| box_map.get(m)).copied().collect();
                if mailboxes.is_empty() {
                    r.failed += 1;
                    log.warn(format!("{}: message {} has no folder known here, not copied", a.address, src.id));
                    continue;
                }
                items.push(Item { src, hash, size, meta, mailboxes: mailboxes.into_iter().collect() });
            }
            Err(e) => {
                r.failed += 1;
                log.warn(format!("{}: message not copied ({e:#})", a.address));
            }
        }
    }
    if items.is_empty() {
        return Ok(());
    }
    let items = Arc::new(items);
    let (acc2, all) = (acc.to_string(), items.clone());
    let batch = store.write(move |tx| insert_items(tx, &acc2, &all)).await;
    if batch.is_ok() {
        r.copied += items.len();
        r.bytes += items.iter().map(|i| i.size.max(0) as u64).sum::<u64>();
        return Ok(());
    }
    // Le lot a échoué (rien n'est écrit) : un par un, pour isoler le fautif
    for i in 0..items.len() {
        let (acc2, all) = (acc.to_string(), items.clone());
        match store.write(move |tx| insert_items(tx, &acc2, &all[i..=i])).await {
            Ok(()) => {
                r.copied += 1;
                r.bytes += items[i].size.max(0) as u64;
            }
            Err(e) => {
                r.failed += 1;
                log.warn(format!("{}: message {} not stored ({e:#})", a.address, items[i].src.id));
            }
        }
    }
    Ok(())
}

/// Mise à jour d'un message en miroir : id local, nouveaux mots-clés, nouveaux dossiers
type Update = (i64, Option<BTreeSet<String>>, Option<BTreeSet<i64>>);

/// Miroir : mots-clés et dossiers des messages déjà copiés, messages disparus de Stalwart
#[allow(clippy::too_many_arguments)]
async fn mirror_emails(
    client: &Client,
    store: &Store,
    a: &SrcAccount,
    box_map: &HashMap<String, i64>,
    src: &[SrcEmail],
    present: &HashMap<String, i64>,
    r: &mut AccountReport,
    log: &Log,
) -> Result<()> {
    let acc = a.id.clone();
    let (kw, mb) = {
        let acc2 = acc.clone();
        store
            .read(move |c| {
                let mut kw: HashMap<i64, BTreeSet<String>> = HashMap::new();
                let mut st = c.prepare(
                    "SELECT k.email_id, k.keyword FROM email_keywords k JOIN emails e ON e.id = k.email_id WHERE e.account_id = ?1",
                )?;
                for row in st.query_map([&acc2], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))? {
                    let (id, k) = row?;
                    kw.entry(id).or_default().insert(k);
                }
                let mut mb: HashMap<i64, BTreeSet<i64>> = HashMap::new();
                let mut st = c.prepare(
                    "SELECT em.email_id, em.mailbox_id FROM email_mailboxes em JOIN emails e ON e.id = em.email_id WHERE e.account_id = ?1",
                )?;
                for row in st.query_map([&acc2], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
                    let (id, m) = row?;
                    mb.entry(id).or_default().insert(m);
                }
                Ok((kw, mb))
            })
            .await?
    };
    let mut updates: Vec<Update> = Vec::new();
    for e in src {
        let Some(&dst) = present.get(&e.id) else { continue };
        let want_kw: BTreeSet<String> = e.keywords.iter().filter_map(|k| email::norm_keyword(k)).collect();
        let want_mb: BTreeSet<i64> = e.mailbox_ids.iter().filter_map(|m| box_map.get(m)).copied().collect();
        let k = (kw.get(&dst).cloned().unwrap_or_default() != want_kw).then_some(want_kw);
        let m = (!want_mb.is_empty() && mb.get(&dst).cloned().unwrap_or_default() != want_mb).then_some(want_mb);
        if k.is_some() || m.is_some() {
            updates.push((dst, k, m));
        }
    }
    r.updated = updates.len();
    if !updates.is_empty() {
        let acc2 = acc.clone();
        store
            .write(move |tx| {
                for (id, k, m) in &updates {
                    if let Some(k) = k {
                        email::set_keywords(tx, &acc2, *id, k)?;
                    }
                    if let Some(m) = m {
                        email::set_mailboxes(tx, &acc2, *id, m)?;
                    }
                }
                Ok(())
            })
            .await?;
    }
    // Disparus de l'énumération : supprimés seulement si Stalwart confirme (`notFound`)
    let listed: HashSet<&str> = src.iter().map(|e| e.id.as_str()).collect();
    let gone: Vec<String> = present.keys().filter(|s| !listed.contains(s.as_str())).cloned().collect();
    let mut confirmed: Vec<String> = Vec::new();
    for chunk in gone.chunks(client.page) {
        let (still, not_found) = client.emails(&acc, chunk).await?;
        if !still.is_empty() {
            log.warn(format!("{}: {} message(s) missing from the list but still in Stalwart, kept", a.address, still.len()));
        }
        confirmed.extend(not_found);
    }
    if !confirmed.is_empty() {
        let dsts: Vec<(String, i64)> = confirmed.iter().filter_map(|s| present.get(s).map(|d| (s.clone(), *d))).collect();
        let acc2 = acc.clone();
        let n = store
            .write(move |tx| {
                let ids: Vec<i64> = dsts.iter().map(|(_, d)| *d).collect();
                let done = email::destroy(tx, &acc2, &ids)?;
                for (s, _) in &dsts {
                    tx.execute("DELETE FROM import_map WHERE kind = 'email' AND account_id = ?1 AND src = ?2", params![acc2, s])?;
                }
                Ok(done.len())
            })
            .await?;
        r.deleted = n;
    }
    Ok(())
}

/// Miroir : dossiers disparus de Stalwart supprimés ici s'ils sont vides, sans rôle et sans sous-dossier
async fn mirror_folders(store: &Store, acc: &str, src: &[SrcMailbox], log: &Log, address: &str) -> Result<()> {
    let listed: HashSet<String> = src.iter().map(|m| m.id.clone()).collect();
    let acc2 = acc.to_string();
    let kept = store
        .write(move |tx| {
            let mut kept = Vec::new();
            let mut changed = false;
            for (s, d) in map_get(tx, "mailbox", &acc2)? {
                if listed.contains(&s) {
                    continue;
                }
                let (role, emails, children): (Option<String>, i64, i64) = match tx
                    .query_row(
                        "SELECT role, (SELECT count(*) FROM email_mailboxes WHERE mailbox_id = ?1),
                                (SELECT count(*) FROM mailboxes WHERE parent_id = ?1)
                         FROM mailboxes WHERE id = ?1 AND account_id = ?2",
                        params![d, acc2],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?
                {
                    Some(x) => x,
                    None => {
                        tx.execute(
                            "DELETE FROM import_map WHERE kind = 'mailbox' AND account_id = ?1 AND src = ?2",
                            params![acc2, s],
                        )?;
                        continue;
                    }
                };
                if role.is_none() && emails == 0 && children == 0 {
                    tx.execute("DELETE FROM mailboxes WHERE id = ?1", [d])?;
                    tx.execute(
                        "DELETE FROM import_map WHERE kind = 'mailbox' AND account_id = ?1 AND src = ?2",
                        params![acc2, s],
                    )?;
                    changed = true;
                } else {
                    kept.push(d);
                }
            }
            if changed {
                tx.touch(&acc2, &[MAILBOX])?;
            }
            Ok(kept)
        })
        .await?;
    if !kept.is_empty() {
        log.warn(format!("{address}: {} folder(s) deleted in Stalwart kept here (role, messages or subfolders)", kept.len()));
    }
    Ok(())
}

/// Alias, membres des boîtes d'équipe, partages ; en miroir, retire ce que Stalwart n'a plus
fn links(
    tx: &mut Tx,
    scope: &[SrcAccount],
    all: &[SrcAccount],
    domains: &HashMap<String, String>,
    shares: &HashMap<String, BTreeSet<String>>,
    mirror: bool,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    for a in scope {
        // Alias activés
        let want: BTreeSet<String> = a
            .aliases
            .iter()
            .filter(|x| x.enabled)
            .filter_map(|x| domains.get(&x.domain_id).map(|d| format!("{}@{d}", x.local)))
            .collect();
        let have: BTreeSet<String> = account::aliases_of(tx, &a.id)?.into_iter().collect();
        for al in want.difference(&have) {
            if let Err(e) = account::add_alias(tx, &a.id, al) {
                warnings.push(format!("{}: alias {al} not created ({e:#})", a.address));
            }
        }
        if mirror {
            for al in have.difference(&want) {
                account::remove_alias(tx, &a.id, al)?;
            }
        }
        // Membres d'une boîte d'équipe
        if a.group {
            let want: BTreeSet<String> = all.iter().filter(|u| u.member_of.contains(&a.id)).map(|u| u.id.clone()).collect();
            let have: BTreeSet<String> = account::members_of(tx, &a.id)?.into_iter().map(|m| m.id).collect();
            for m in want.difference(&have) {
                match account::by_id(tx, m)? {
                    None => warnings.push(format!("{}: member {m} is outside the scope, added by a later pass", a.address)),
                    Some(_) => {
                        if let Err(e) = account::set_member(tx, &a.id, m, true) {
                            warnings.push(format!("{}: member {m} not added ({e:#})", a.address));
                        }
                    }
                }
            }
            if mirror {
                for m in have.difference(&want) {
                    account::set_member(tx, &a.id, m, false)?;
                }
            }
        }
        // Partages de la boîte d'une personne
        if let Some(want) = shares.get(&a.id).filter(|_| !a.group) {
            let have: BTreeSet<String> = account::grantees_of(tx, &a.id)?.into_iter().map(|g| g.id).collect();
            for g in want.difference(&have) {
                match account::by_id(tx, g)? {
                    None => warnings.push(format!("{}: share with {g} is outside the scope, done by a later pass", a.address)),
                    Some(_) => {
                        if let Err(e) = account::set_share(tx, &a.id, g, true) {
                            warnings.push(format!("{}: share with {g} not done ({e:#})", a.address));
                        }
                    }
                }
            }
            if mirror {
                for g in have.difference(want) {
                    account::set_share(tx, &a.id, g, false)?;
                }
            }
        }
    }
    Ok(warnings)
}

// --- Retour arrière -----------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct ReverseAccount {
    pub id: String,
    pub address: String,
    pub to_push: usize,
    pub pushed: usize,
    pub failed: usize,
    /// Boîte absente de Stalwart (créée ici) : rien ne peut y être repoussé
    pub missing: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ReverseReport {
    pub dry_run: bool,
    pub accounts: Vec<ReverseAccount>,
}

impl ReverseReport {
    pub fn to_push(&self) -> usize {
        self.accounts.iter().map(|a| a.to_push).sum()
    }

    pub fn pushed(&self) -> usize {
        self.accounts.iter().map(|a| a.pushed).sum()
    }

    pub fn ok(&self) -> bool {
        self.dry_run || self.accounts.iter().all(|a| a.failed == 0 && a.pushed >= a.to_push && (!a.missing || a.to_push == 0))
    }
}

struct LocalEmail {
    id: i64,
    blob: String,
    received_at: i64,
    keywords: Vec<String>,
    mailboxes: Vec<i64>,
}

/// Repousse dans Stalwart les messages locaux reçus depuis `--since` qui ne viennent pas de Stalwart
pub async fn reverse(opts: &Options, key: &str, store: &Store, log: &Log) -> Result<ReverseReport> {
    let since = opts.reverse_since.ok_or_else(|| anyhow!("--since is missing"))?;
    let client = Client::connect(&opts.from, key.to_string(), opts.concurrency, opts.retry_base).await?;
    let remote: HashSet<String> =
        client.objects("Account").await?.iter().filter_map(|a| a.get("id")?.as_str().map(str::to_string)).collect();
    let locals = store.read(account::all).await?;
    let mut report = ReverseReport { dry_run: opts.dry_run, ..Default::default() };
    log.info(format!(
        "reverse import to {}: messages received here since {}{}",
        opts.from,
        client::format_date(since),
        if opts.dry_run { " (dry run)" } else { "" }
    ));
    for l in locals.iter().filter(|l| opts.in_scope(&l.address)) {
        let acc = l.id.clone();
        let acc2 = acc.clone();
        let emails: Vec<LocalEmail> = store
            .read(move |c| {
                let mut st = c.prepare(
                    "SELECT e.id, e.blob, e.received_at FROM emails e
                     WHERE e.account_id = ?1 AND e.received_at >= ?2
                       AND NOT EXISTS (SELECT 1 FROM import_map m WHERE m.kind = 'email' AND m.account_id = e.account_id AND m.dst = e.id)
                       AND NOT EXISTS (SELECT 1 FROM import_map m WHERE m.kind = 'pushed' AND m.account_id = e.account_id AND m.dst = e.id)
                     ORDER BY e.received_at, e.id",
                )?;
                let rows: Vec<(i64, String, i64)> =
                    st.query_map(params![acc2, since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
                rows.into_iter()
                    .map(|(id, blob, received_at)| {
                        Ok(LocalEmail {
                            id,
                            blob,
                            received_at,
                            keywords: email::keywords(c, id)?.into_iter().collect(),
                            mailboxes: email::mailboxes(c, id)?.into_iter().collect(),
                        })
                    })
                    .collect()
            })
            .await?;
        let mut r = ReverseAccount { id: acc.clone(), address: l.address.clone(), to_push: emails.len(), ..Default::default() };
        if !remote.contains(&acc) {
            r.missing = true;
            if r.to_push > 0 {
                log.warn(format!("{} (id {acc}): mailbox not in Stalwart, {} message(s) not pushed back", l.address, r.to_push));
            }
            report.accounts.push(r);
            continue;
        }
        if emails.is_empty() || opts.dry_run {
            if r.to_push > 0 {
                log.info(format!("{} (id {acc}): {} message(s) to push back", l.address, r.to_push));
            }
            report.accounts.push(r);
            continue;
        }
        // Dossier Stalwart de chaque dossier local (correspondance de l'import), sinon la boîte de réception
        let src_boxes = client.mailboxes(&acc).await?;
        let listed: HashSet<&str> = src_boxes.iter().map(|m| m.id.as_str()).collect();
        let inbox = src_boxes.iter().find(|m| m.role.as_deref() == Some("inbox")).or(src_boxes.first()).map(|m| m.id.clone());
        let Some(inbox) = inbox else { bail!("{}: no folder in Stalwart", l.address) };
        let acc2 = acc.clone();
        let back: HashMap<i64, String> =
            store.read(move |c| Ok(map_get(c, "mailbox", &acc2)?.into_iter().map(|(s, d)| (d, s)).collect())).await?;
        let back: HashMap<i64, String> = back.into_iter().filter(|(_, s)| listed.contains(s.as_str())).collect();
        let results: Vec<(i64, Result<String>)> = futures_util::stream::iter(emails)
            .map(|e| {
                let (client, store, acc, inbox, back) = (&client, store.clone(), acc.as_str(), inbox.as_str(), &back);
                async move {
                    let res = async {
                        let s = store.clone();
                        let blob = e.blob.clone();
                        let raw = tokio::task::spawn_blocking(move || s.blobs().get(&blob)).await??;
                        let uploaded = client.upload(acc, raw.into()).await?;
                        let first =
                            e.mailboxes.iter().filter_map(|m| back.get(m)).next().cloned().unwrap_or_else(|| inbox.to_string());
                        client.import_email(acc, &uploaded, &first, &e.keywords, e.received_at).await
                    }
                    .await;
                    (e.id, res)
                }
            })
            .buffer_unordered(opts.concurrency)
            .collect()
            .await;
        let mut done: Vec<(i64, String)> = Vec::new();
        for (id, res) in results {
            match res {
                Ok(remote_id) => done.push((id, remote_id)),
                Err(e) => {
                    r.failed += 1;
                    log.warn(format!("{}: local message {} not pushed back ({e:#})", l.address, crate::ids::email(id)));
                }
            }
        }
        r.pushed = done.len();
        let acc2 = acc.clone();
        store
            .write(move |tx| {
                for (id, remote_id) in &done {
                    map_set(tx, "pushed", &acc2, &id.to_string(), *id)?;
                    tx.execute(
                        "INSERT INTO import_map (kind, account_id, src, dst) VALUES ('email', ?1, ?2, ?3) ON CONFLICT DO NOTHING",
                        params![acc2, remote_id, id],
                    )?;
                }
                Ok(())
            })
            .await?;
        log.info(format!(
            "{} (id {acc}): {} message(s) to push back, {} pushed, {} failed",
            l.address, r.to_push, r.pushed, r.failed
        ));
        report.accounts.push(r);
    }
    log.info(format!(
        "total: {} message(s) to push back, {} pushed{}",
        report.to_push(),
        report.pushed(),
        if report.ok() { "" } else { "; ⚠ DIFFERENCES" }
    ));
    Ok(report)
}
