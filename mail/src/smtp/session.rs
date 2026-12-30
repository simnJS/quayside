//! Une connexion SMTP entrante, de la bannière au QUIT.
//!
//! Réponses SMTP en anglais (elles finissent dans les rapports de non-remise lus partout dans le monde) ;
//! journaux en français. Les réponses sont groupées tant que le client a déjà envoyé la commande suivante
//! (PIPELINING) et envoyées avant toute attente de lecture.

use super::Fault;
use super::budget::Reservation;
use super::checks::{self, DmarcAction, Outcome};
use super::data::{DataError, DataParser};
use crate::SharedCtx;
use crate::deliver::{self, DeliverError, Folder};
use crate::spam;
use crate::store::account;
use bytes::Bytes;
use smtp_proto::{Error as ProtoError, MAIL_SMTPUTF8, Request};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskCx, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

/// Attente maximale d'une ligne de commande complète, ou de l'envoi d'une réponse
const IDLE: Duration = Duration::from_secs(300);
/// Attente maximale avant EHLO / HELO (connexions qui ne disent rien : place libérée vite)
const PRE_EHLO_IDLE: Duration = Duration::from_secs(60);
/// Débit minimal du contenu après DATA : `DATA_STEP` octets par `DATA_WINDOW` (environ 550 o/s). La fenêtre est l'attente
/// d'un bloc de données de la RFC 5321 (§4.5.3.2.5) : une liaison lente ou une pause de moins de 3 min passent
const DATA_WINDOW: Duration = Duration::from_secs(180);
const DATA_STEP: usize = 96 * 1024;
/// Durée maximale d'une session
const SESSION_MAX: Duration = Duration::from_secs(1800);
/// Poignée de main TLS
const TLS_HANDSHAKE: Duration = Duration::from_secs(30);
/// Longueur maximale d'une ligne de commande (RFC 5321 : 512, plus les paramètres d'extension)
const MAX_LINE: usize = 4096;
/// Erreurs de commande avant coupure
const MAX_ERRORS: u32 = 10;
/// Destinataires refusés (inconnus, relais) dans une session avant coupure (collecte d'adresses) ; jamais de
/// bannissement pour ça : un tiers pourrait faire bannir un gros serveur d'envoi en lui faisant livrer des adresses fausses
const MAX_REJECTED: u32 = 10;
/// Messages par session
const MAX_MESSAGES: u32 = 100;
/// Taille des lectures réseau
const CHUNK: usize = 16 * 1024;

/// Flux TCP en clair ou en TLS (après STARTTLS)
enum Conn {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for Conn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut TaskCx<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut TaskCx<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskCx<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_flush(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskCx<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Attentes d'une session (les tests en passent d'autres)
#[derive(Clone, Copy)]
struct Waits {
    /// Ligne de commande complète
    command: Duration,
    /// `DATA_STEP` octets de contenu
    data: Duration,
}

/// Rythme du contenu après DATA : l'échéance ne recule qu'une fois `DATA_STEP` octets reçus
struct Pace {
    window: Duration,
    deadline: Instant,
    missing: usize,
}

impl Pace {
    fn new(now: Instant, window: Duration) -> Self {
        Self { window, deadline: now + window, missing: DATA_STEP }
    }

    fn received(&mut self, now: Instant, n: usize) {
        if n >= self.missing {
            *self = Self::new(now, self.window);
        } else {
            self.missing -= n;
        }
    }
}

/// Fin de session demandée par le traitement d'une commande
enum Next {
    Continue,
    Close,
}

/// Destinataire accepté
struct Rcpt {
    address: String,
    account_id: String,
}

struct Session {
    ctx: SharedCtx,
    ip: IpAddr,
    conn: Option<Conn>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    /// Octets reçus pas encore traités (`buf[pos..]`)
    buf: Vec<u8>,
    pos: usize,
    /// Réponses en attente d'envoi
    out: Vec<u8>,
    started: Instant,
    waits: Waits,
    /// « TLSv1_3:TLS13_AES_256_GCM_SHA384 » après STARTTLS
    tls: Option<String>,
    helo: Option<String>,
    esmtp: bool,
    /// Expéditeur de la transaction en cours (`Some("")` = expéditeur nul)
    mail_from: Option<String>,
    utf8: bool,
    /// Taille annoncée par `MAIL FROM … SIZE=` (0 si absente)
    size_hint: usize,
    rcpts: Vec<Rcpt>,
    errors: u32,
    rejected: u32,
    messages: u32,
    /// iprev, calculé au premier message
    iprev: Option<Option<mail_auth::IprevOutput>>,
    /// Listes noires, interrogées au premier message
    dnsbl: Option<Vec<(String, std::net::Ipv4Addr)>>,
}

/// Réponse sur une ligne
fn line(code: u16, text: &str) -> String {
    format!("{code} {text}\r\n")
}

fn is_http(l: &[u8]) -> bool {
    const VERBS: [&[u8]; 8] = [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"PATCH "];
    VERBS.iter().any(|v| l.len() >= v.len() && l[..v.len()].eq_ignore_ascii_case(v))
}

fn random_id() -> String {
    let mut b = [0u8; 8];
    let _ = aws_lc_rs::rand::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Session {
    fn reply(&mut self, s: &str) {
        self.out.extend_from_slice(s.as_bytes());
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        let conn = self.conn.as_mut().expect("connection");
        tokio::time::timeout(IDLE, async {
            conn.write_all(&self.out).await?;
            conn.flush().await
        })
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write too slow"))??;
        self.out.clear();
        Ok(())
    }

    /// Lit davantage d'octets (après avoir envoyé les réponses en attente), jusqu'à `deadline` ou la fin de la durée
    /// de session ; `false` = fin de connexion
    async fn fill(&mut self, deadline: Instant) -> std::io::Result<bool> {
        self.flush().await?;
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let wait = deadline.min(self.started + SESSION_MAX).saturating_duration_since(Instant::now());
        // `timeout` lit d'abord ce qui est déjà arrivé : une échéance passée se vérifie avant
        if wait.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "too slow"));
        }
        let start = self.buf.len();
        self.buf.resize(start + CHUNK, 0);
        let conn = self.conn.as_mut().expect("connection");
        let r = tokio::time::timeout(wait, conn.read(&mut self.buf[start..])).await;
        let n = match r {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                self.buf.truncate(start);
                return Err(e);
            }
            Err(_) => {
                self.buf.truncate(start);
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "idle"));
            }
        };
        self.buf.truncate(start + n);
        Ok(n > 0)
    }

    /// Ligne de commande suivante (avec son LF) ; `None` = connexion fermée. L'attente vaut pour la ligne entière.
    async fn read_line(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let wait = if self.helo.is_none() { PRE_EHLO_IDLE.min(self.waits.command) } else { self.waits.command };
        let deadline = Instant::now() + wait;
        loop {
            if let Some(i) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let l = self.buf[self.pos..self.pos + i + 1].to_vec();
                self.pos += i + 1;
                return Ok(Some(l));
            }
            if self.buf.len() - self.pos > MAX_LINE {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "line too long"));
            }
            if !self.fill(deadline).await? {
                return Ok(None);
            }
        }
    }

    /// Contenu après DATA, jusqu'à `<CRLF>.<CRLF>`, au rythme minimal de `Pace`. La réservation suit la mémoire
    /// réellement gardée ; sans place, le contenu est abandonné (`DataParser::discarded`) et sa mémoire rendue.
    async fn read_data(&mut self, held: &mut Reservation) -> std::io::Result<Result<DataParser, DataError>> {
        let mut p = DataParser::new(self.ctx.cfg.max_message);
        let mut pace = Pace::new(Instant::now(), self.waits.data);
        loop {
            let r = p.feed(&self.buf[self.pos..]);
            // Capacité réelle du tampon : nulle dès que le contenu n'est plus gardé (trop gros, abandonné)
            if !held.resize(p.out.capacity().div_ceil(1024)) {
                tracing::warn!("smtp: no message memory left for {}, message dropped (452)", self.ip);
                p.discard();
                held.resize(0);
            }
            match r {
                Err(e) => return Ok(Err(e)),
                Ok(Some(n)) => {
                    self.pos += n;
                    return Ok(Ok(p));
                }
                Ok(None) => self.pos = self.buf.len(),
            }
            if !self.fill(pace.deadline).await? {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "connection closed during DATA"));
            }
            // `fill` a retiré ce qui était déjà traité : le tampon ne contient que les octets nouveaux
            pace.received(Instant::now(), self.buf.len());
        }
    }

    fn reset(&mut self) {
        self.mail_from = None;
        self.utf8 = false;
        self.size_hint = 0;
        self.rcpts.clear();
    }

    /// Un destinataire est une adresse de rapports (postmaster@<domaine local>, `MAIL_POSTMASTER`) : seuls ces
    /// messages sont analysés comme rapports DMARC / TLS-RPT
    fn report_recipient(&self) -> bool {
        self.rcpts
            .iter()
            .any(|r| r.address == "postmaster" || r.address.starts_with("postmaster@") || r.address == self.ctx.cfg.postmaster)
    }

    /// Destinataire refusé (inconnu ou relais) : coupure après trop de refus dans la session, sans bannissement
    fn rejected(&mut self) -> Next {
        self.rejected += 1;
        if self.rejected >= MAX_REJECTED {
            tracing::info!("smtp: {}: {} recipients refused, session closed", self.ip, self.rejected);
            self.reply(&line(421, &format!("4.7.0 {} Too many rejected recipients, closing connection", self.ctx.cfg.hostname)));
            return Next::Close;
        }
        Next::Continue
    }

    fn store(&self) -> &crate::store::Store {
        &self.ctx.store
    }

    /// Faute de protocole ; coupe la session si l'IP vient d'être bannie
    fn fault(&mut self, f: Fault) -> Next {
        if self.ctx.smtp.fault(self.store(), self.ip, f) {
            self.reply(&line(421, &format!("4.7.0 {} Too many errors, closing connection", self.ctx.cfg.hostname)));
            return Next::Close;
        }
        Next::Continue
    }

    fn syntax_error(&mut self, code: u16, text: &str) -> Next {
        self.errors += 1;
        self.reply(&line(code, text));
        if self.errors >= MAX_ERRORS {
            self.reply(&line(421, &format!("4.7.0 {} Too many errors, closing connection", self.ctx.cfg.hostname)));
            self.ctx.smtp.fault(&self.ctx.store, self.ip, Fault::Errors);
            return Next::Close;
        }
        Next::Continue
    }

    fn ehlo_reply(&self, host: &str) -> String {
        let mut ext = vec![
            format!("{} at your service, {}", self.ctx.cfg.hostname, checks::clean(host)),
            "PIPELINING".into(),
            format!("SIZE {}", self.ctx.cfg.max_message),
            "8BITMIME".into(),
            "SMTPUTF8".into(),
            "ENHANCEDSTATUSCODES".into(),
        ];
        if self.tls.is_none() && self.tls_config.is_some() {
            ext.push("STARTTLS".into());
        }
        let last = ext.len() - 1;
        ext.iter().enumerate().map(|(i, e)| format!("250{}{e}\r\n", if i == last { ' ' } else { '-' })).collect()
    }

    async fn starttls(&mut self) -> Next {
        if self.tls.is_some() {
            self.reply(&line(503, "5.5.1 Already in TLS"));
            return Next::Continue;
        }
        let Some(cfg) = self.tls_config.clone() else {
            self.reply(&line(454, "4.7.0 TLS not available"));
            return Next::Continue;
        };
        self.reply(&line(220, "2.0.0 Ready to start TLS"));
        if self.flush().await.is_err() {
            return Next::Close;
        }
        // Commandes envoyées avant la poignée de main : injection (CVE-2011-0411), jetées
        if self.pos < self.buf.len() {
            tracing::warn!("smtp: {} sent commands before the TLS handshake, ignored", self.ip);
        }
        self.buf.clear();
        self.pos = 0;
        let Some(Conn::Plain(tcp)) = self.conn.take() else { return Next::Close };
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
        match tokio::time::timeout(TLS_HANDSHAKE, acceptor.accept(tcp)).await {
            Ok(Ok(tls)) => {
                let (_, c) = tls.get_ref();
                let version = c.protocol_version().map(|v| format!("{v:?}")).unwrap_or_default();
                let suite = c.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or_default();
                self.tls = Some(format!("{version}:{suite}"));
                self.conn = Some(Conn::Tls(Box::new(tls)));
                // RFC 3207 : tout l'état SMTP est oublié, nouvelle EHLO obligatoire
                self.helo = None;
                self.esmtp = false;
                self.reset();
                Next::Continue
            }
            Ok(Err(e)) => {
                tracing::debug!("smtp: TLS handshake with {} failed: {e}", self.ip);
                Next::Close
            }
            Err(_) => Next::Close,
        }
    }

    async fn rcpt(&mut self, address: String) -> Next {
        if self.mail_from.is_none() {
            self.reply(&line(503, "5.5.1 MAIL first"));
            return Next::Continue;
        }
        if self.rcpts.len() >= self.ctx.cfg.max_recipients {
            self.reply(&line(452, "4.5.3 Too many recipients"));
            return Next::Continue;
        }
        let address = address.trim().to_lowercase();
        let (local, domain) = match address.rsplit_once('@') {
            Some((l, d)) => (l.to_string(), d.trim_end_matches('.').to_string()),
            // RFC 5321 §4.5.1 : `RCPT TO:<postmaster>` sans domaine est toujours accepté
            None if address == "postmaster" => ("postmaster".into(), String::new()),
            None => return self.syntax_error(501, "5.1.3 Bad recipient address syntax"),
        };
        let postmaster_fallback = self.ctx.cfg.postmaster.clone();
        let lookup = {
            let (local, domain, address) = (local.clone(), domain.clone(), address.clone());
            self.store()
                .read(move |c| {
                    if !domain.is_empty() && !account::is_local_domain(c, &domain)? {
                        return Ok(Err(false));
                    }
                    let mut id = if domain.is_empty() { None } else { account::resolve(c, &address)? };
                    if id.is_none() && local == "postmaster" {
                        id = account::resolve(c, &postmaster_fallback)?;
                    }
                    let Some(id) = id else { return Ok(Err(true)) };
                    let acc = account::by_id(c, &id)?;
                    Ok(Ok((id, acc.is_some_and(|a| a.quota > 0 && a.used >= a.quota))))
                })
                .await
        };
        match lookup {
            Ok(Ok((_, true))) => self.reply(&line(452, "4.2.2 Mailbox full, try again later")),
            Ok(Ok((account_id, false))) => {
                if !self.rcpts.iter().any(|r| r.address == address) {
                    self.rcpts.push(Rcpt { address, account_id });
                }
                self.reply(&line(250, "2.1.5 Recipient OK"));
            }
            Ok(Err(false)) => {
                self.reply(&line(554, "5.7.1 Relaying denied"));
                return self.rejected();
            }
            Ok(Err(true)) => {
                self.reply(&line(550, "5.1.1 No such user here"));
                return self.rejected();
            }
            Err(e) => {
                tracing::error!("smtp: looking up recipient {address}: {e:#}");
                self.reply(&line(451, "4.3.0 Temporary local error"));
            }
        }
        Next::Continue
    }

    async fn data(&mut self) -> Next {
        if self.mail_from.is_none() {
            self.reply(&line(503, "5.5.1 MAIL first"));
            return Next::Continue;
        }
        if self.rcpts.is_empty() {
            self.reply(&line(554, "5.5.1 No valid recipients"));
            return Next::Continue;
        }
        // Taille annoncée sans place en ce moment : refus temporaire avant l'envoi. Elle ne réserve rien.
        if !self.ctx.smtp.has_room(self.ip, self.size_hint) {
            self.reply(&line(452, "4.3.1 Insufficient system storage, try again later"));
            return Next::Continue;
        }
        let mut held = self.ctx.smtp.reservation(self.ip);
        self.reply(&line(354, "Start mail input; end with <CRLF>.<CRLF>"));
        let parsed = match self.read_data(&mut held).await {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                let what = if e == DataError::BareLf { "LF" } else { "CR" };
                tracing::warn!("smtp: {} sent a bare {what} in DATA, session closed", self.ip);
                self.reply(&line(521, &format!("5.5.2 {} Error: bare <{what}> received", self.ctx.cfg.hostname)));
                self.ctx.smtp.fault(&self.ctx.store, self.ip, Fault::BareNewline);
                return Next::Close;
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                tracing::info!("smtp: {} sent its message too slowly, session closed", self.ip);
                self.reply(&line(421, &format!("4.4.2 {} Timeout, closing connection", self.ctx.cfg.hostname)));
                return Next::Close;
            }
            Err(_) => return Next::Close,
        };
        self.messages += 1;
        if parsed.too_big() {
            self.reset();
            self.reply(&line(552, "5.3.4 Message too big"));
            return Next::Continue;
        }
        if parsed.discarded() {
            self.reset();
            self.reply(&line(452, "4.3.1 Insufficient system storage, try again later"));
            return Next::Continue;
        }
        // La réservation reste prise pendant le traitement : le message est encore en mémoire
        let reply = self.process(parsed.out).await;
        drop(held);
        self.reply(&reply);
        self.reset();
        Next::Continue
    }

    /// Vérifie, note et livre un message ; renvoie la réponse SMTP. Mémoire : un seul
    /// exemplaire du message, partagé par `Bytes` avec les analyses, puis, en-têtes ajoutés, entre les comptes.
    async fn process(&mut self, mut raw: Vec<u8>) -> String {
        let ctx = self.ctx.clone();
        let host = ctx.cfg.hostname.as_str();
        let helo = self.helo.clone().unwrap_or_default();
        let mail_from = self.mail_from.clone().unwrap_or_default();
        let id = random_id();
        checks::strip_headers(&mut raw, host);
        let raw = Bytes::from(raw);
        // Authentification et listes noires (DNS) ; contenu et bayésien (CPU + SQLite)
        let outcome: Outcome = if ctx.smtp.dns_checks {
            if self.iprev.is_none() {
                self.iprev = Some(checks::iprev(&ctx.dns, self.ip).await);
            }
            if self.dnsbl.is_none() {
                self.dnsbl = Some(spam::dnsbl(&ctx.dns, &ctx.cfg.dnsbl, self.ip).await);
            }
            let iprev = self.iprev.as_ref().and_then(Option::as_ref);
            checks::authenticate(&ctx.dns, host, self.ip, &helo, &mail_from, iprev, &raw).await
        } else {
            checks::unchecked(host)
        };
        let (store, content) = (ctx.store.clone(), raw.clone());
        let local = tokio::task::spawn_blocking(move || {
            let mut s = spam::content_signals(&content);
            let toks = spam::tokens(&content);
            s.bayes = store.read_sync(|c| spam::classify(c, &toks)).unwrap_or_else(|e| {
                tracing::error!("smtp: Bayesian filter unavailable: {e:#}");
                None
            });
            s
        })
        .await;
        let mut signals = local.unwrap_or_default();
        signals.spf = outcome.spf;
        signals.dkim = outcome.dkim;
        signals.dmarc = outcome.dmarc;
        signals.iprev = outcome.iprev;
        signals.dnsbl = self.dnsbl.clone().unwrap_or_default();
        let verdict = spam::score(&signals);
        let summary = format!(
            "{} ({helo}) <{mail_from}> → {} destinataire(s), {} o, score {:.1} [{}]",
            self.ip,
            self.rcpts.len(),
            raw.len(),
            verdict.score,
            verdict.tests.join(",")
        );
        if outcome.dmarc_action == DmarcAction::Reject {
            tracing::info!("smtp: refused (DMARC p=reject of {}): {summary}", outcome.dmarc_domain);
            return line(550, &format!("5.7.1 Email rejected per DMARC policy for {}", checks::clean(&outcome.dmarc_domain)));
        }
        if verdict.score >= spam::REJECT {
            tracing::info!("smtp: refused (spam): {summary}");
            return line(550, "5.7.1 Message rejected as spam");
        }
        // Rapports DMARC / TLS-RPT d'un message accepté (pas des indésirables) adressé à postmaster : gardés en table,
        // livrés quand même
        if verdict.score < spam::JUNK && self.report_recipient() {
            let (store, content) = (ctx.store.clone(), raw.clone());
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(e) = crate::reports::ingest(&store, &content) {
                    tracing::error!("smtp: unreadable report: {e:#}");
                }
            })
            .await;
        }
        let folder = if verdict.score >= spam::JUNK || outcome.dmarc_action == DmarcAction::Quarantine {
            Folder::Junk
        } else {
            Folder::Inbox
        };
        // En-têtes ajoutés devant le message
        let single = (self.rcpts.len() == 1).then(|| self.rcpts[0].address.as_str());
        let ptr = self
            .iprev
            .as_ref()
            .and_then(Option::as_ref)
            .and_then(|i| i.ptr.as_ref())
            .and_then(|p| p.first())
            .map(|p| p.trim_end_matches('.').to_string());
        let mut head = format!("Return-Path: <{}>\r\n", checks::clean(&mail_from));
        head.push_str(&checks::received(&checks::ReceivedInfo {
            hostname: host,
            helo: &helo,
            ptr: ptr.as_deref(),
            ip: self.ip,
            tls: self.tls.as_deref(),
            esmtp: self.esmtp,
            utf8: self.utf8,
            rcpt: single,
            id: &id,
        }));
        head.push_str(&outcome.header);
        head.push_str(&format!("X-Spam-Status: {}\r\nX-Spam-Score: {:.1}\r\n", verdict.status(), verdict.score));
        // Les analyses sont finies : `raw` est seul à tenir le contenu, qui n'est pas recopié
        let mut full = Vec::from(raw);
        crate::message::prepend(&mut full, head.as_bytes());
        // Partagé entre les comptes destinataires (pas une copie par compte)
        let full = Bytes::from(full);
        // Une copie par compte (un alias et l'adresse principale du même compte = une seule)
        let mut accounts: Vec<&str> = self.rcpts.iter().map(|r| r.account_id.as_str()).collect();
        accounts.sort_unstable();
        accounts.dedup();
        let (mut ok, mut quota, mut failed, mut internal) = (0, 0, 0, 0);
        for acc in &accounts {
            let mut r = deliver::to_account(&ctx.store, acc, full.clone(), folder, vec![]).await;
            if matches!(r, Err(DeliverError::Internal(_))) {
                r = deliver::to_account(&ctx.store, acc, full.clone(), folder, vec![]).await;
            }
            match r {
                Ok(_) => ok += 1,
                Err(DeliverError::OverQuota) => quota += 1,
                Err(DeliverError::NoSuchUser) => failed += 1,
                Err(DeliverError::Internal(e)) => {
                    tracing::error!("smtp: delivery of {id} to account {acc} failed: {e:#}");
                    internal += 1;
                }
            }
        }
        let place = if folder == Folder::Junk { "Junk" } else { "Inbox" };
        // Une panne locale sur une seule copie : l'expéditeur doit réessayer (un doublon vaut mieux qu'un mail perdu)
        if internal > 0 {
            tracing::warn!(
                "smtp: {id} delivered to {ok} mailbox(es), {internal} local failure(s): 451, the sender will try again"
            );
            return line(451, "4.3.0 Temporary local error, try again later");
        }
        if ok == 0 {
            tracing::warn!("smtp: {id} not delivered ({quota} full mailbox(es), {failed} failure(s)): {summary}");
            return if quota > 0 && failed == 0 {
                line(552, "5.2.2 Mailbox full")
            } else {
                line(451, "4.3.0 Temporary local error, try again later")
            };
        }
        if quota + failed > 0 {
            tracing::error!(
                "smtp: {id} delivered to {ok} mailbox(es) out of {} ({quota} full, {failed} failure(s))",
                accounts.len()
            );
        }
        tracing::info!("smtp: {id} delivered ({place}): {summary}");
        line(250, &format!("2.0.0 Message accepted, id {id}"))
    }

    /// AUTH n'est jamais annoncé sur le port 25 : qui l'essaie est un robot qui cherche des mots de passe
    fn auth_attempt(&mut self) -> Next {
        tracing::info!("smtp: {} tried AUTH on port 25, banned", self.ip);
        self.ctx.smtp.fault(&self.ctx.store, self.ip, Fault::Auth);
        self.reply(&line(554, "5.7.1 Authentication not available"));
        Next::Close
    }

    /// Traite une ligne de commande
    async fn command(&mut self, l: Vec<u8>) -> Next {
        if is_http(&l) {
            tracing::info!("smtp: {} speaks HTTP, banned", self.ip);
            self.ctx.smtp.fault(&self.ctx.store, self.ip, Fault::Http);
            self.reply(&line(554, "5.7.1 This is an SMTP server"));
            return Next::Close;
        }
        // Avant l'analyse : smtp-proto refuse `AUTH` sans mécanisme connu et l'adresse sans domaine
        let squeezed: Vec<u8> = l.iter().filter(|b| !b.is_ascii_whitespace()).map(u8::to_ascii_uppercase).collect();
        if squeezed.starts_with(b"AUTH") && l.get(4).is_none_or(|b| b.is_ascii_whitespace()) {
            return self.auth_attempt();
        }
        if squeezed == b"RCPTTO:<POSTMASTER>" {
            return self.rcpt("postmaster".into()).await;
        }
        let req = match Request::parse(&mut l.iter()) {
            Ok(r) => r.into_owned(),
            Err(ProtoError::UnknownCommand) => return self.syntax_error(500, "5.5.1 Unrecognized command"),
            Err(ProtoError::InvalidSenderAddress) => return self.syntax_error(501, "5.1.7 Bad sender address syntax"),
            Err(ProtoError::InvalidRecipientAddress) => return self.syntax_error(501, "5.1.3 Bad recipient address syntax"),
            Err(ProtoError::SyntaxError { syntax }) => return self.syntax_error(501, &format!("5.5.4 Syntax: {syntax}")),
            Err(ProtoError::InvalidParameter { param }) => {
                return self.syntax_error(501, &format!("5.5.4 Invalid parameter {}", checks::clean(param)));
            }
            Err(ProtoError::UnsupportedParameter { param }) => {
                return self.syntax_error(555, &format!("5.5.4 Unsupported parameter {}", checks::clean(&param)));
            }
            Err(_) => return self.syntax_error(500, "5.5.2 Syntax error"),
        };
        match req {
            Request::Ehlo { host } => {
                self.reset();
                self.reply(&self.ehlo_reply(&host));
                self.helo = Some(host);
                self.esmtp = true;
            }
            Request::Helo { host } => {
                self.reset();
                self.reply(&line(250, &self.ctx.cfg.hostname.clone()));
                self.helo = Some(host);
                self.esmtp = false;
            }
            Request::StartTls => return self.starttls().await,
            Request::Mail { from } => {
                if self.helo.is_none() {
                    self.reply(&line(503, "5.5.1 Send EHLO/HELO first"));
                } else if self.mail_from.is_some() {
                    self.reply(&line(503, "5.5.1 Nested MAIL command"));
                } else if self.messages >= MAX_MESSAGES {
                    self.reply(&line(421, "4.7.0 Too many messages in this session"));
                    return Next::Close;
                } else if from.size > self.ctx.cfg.max_message {
                    self.reply(&line(552, "5.3.4 Message too big"));
                } else if !self.ctx.smtp.has_room(self.ip, from.size) {
                    // Mémoire des messages en cours déjà prise : l'expéditeur réessaiera
                    self.reply(&line(452, "4.3.1 Insufficient system storage, try again later"));
                } else if !self.ctx.smtp.allow_message(self.ip) {
                    self.reply(&line(451, "4.7.1 Too many messages, slow down"));
                } else {
                    self.size_hint = from.size;
                    self.utf8 = from.flags & MAIL_SMTPUTF8 != 0;
                    self.mail_from = Some(from.address.trim().to_string());
                    self.reply(&line(250, "2.1.0 Sender OK"));
                }
            }
            Request::Rcpt { to } => return self.rcpt(to.address).await,
            Request::Data => return self.data().await,
            Request::Rset => {
                self.reset();
                self.reply(&line(250, "2.0.0 Reset OK"));
            }
            Request::Noop { .. } => self.reply(&line(250, "2.0.0 OK")),
            Request::Quit => {
                self.reply(&line(221, &format!("2.0.0 {} Bye", self.ctx.cfg.hostname)));
                return Next::Close;
            }
            Request::Vrfy { .. } => self.reply(&line(252, "2.1.5 Cannot VRFY user, but will accept message")),
            Request::Help { .. } => self.reply(&line(214, "2.0.0 https://www.rfc-editor.org/rfc/rfc5321")),
            Request::Auth { .. } => return self.auth_attempt(),
            Request::Expn { .. } => self.reply(&line(502, "5.5.1 EXPN not available")),
            Request::Bdat { .. } | Request::Lhlo { .. } | Request::Etrn { .. } | Request::Atrn { .. } | Request::Burl { .. } => {
                return self.syntax_error(502, "5.5.1 Command not implemented");
            }
        }
        Next::Continue
    }
}

/// Sert une connexion jusqu'au bout
pub async fn handle(ctx: SharedCtx, stream: TcpStream, ip: IpAddr, tls_config: Option<Arc<rustls::ServerConfig>>) {
    serve(ctx, stream, ip, tls_config, Waits { command: IDLE, data: DATA_WINDOW }).await
}

async fn serve(ctx: SharedCtx, stream: TcpStream, ip: IpAddr, tls_config: Option<Arc<rustls::ServerConfig>>, waits: Waits) {
    let mut s = Session {
        ip,
        conn: Some(Conn::Plain(stream)),
        tls_config,
        buf: Vec::new(),
        pos: 0,
        out: Vec::new(),
        started: Instant::now(),
        waits,
        tls: None,
        helo: None,
        esmtp: false,
        mail_from: None,
        utf8: false,
        size_hint: 0,
        rcpts: Vec::new(),
        errors: 0,
        rejected: 0,
        messages: 0,
        iprev: None,
        dnsbl: None,
        ctx,
    };
    s.reply(&line(220, &format!("{} ESMTP ready", s.ctx.cfg.hostname)));
    loop {
        let l = match s.read_line().await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                s.reply(&line(500, "5.5.2 Line too long"));
                let _ = s.fault(Fault::Errors);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                s.reply(&line(421, &format!("4.4.2 {} Timeout, closing connection", s.ctx.cfg.hostname)));
                break;
            }
            Err(_) => break,
        };
        if let Next::Close = s.command(l).await {
            break;
        }
    }
    let _ = s.flush().await;
    if s.helo.is_none() && s.tls.is_none() {
        s.ctx.smtp.silent(&s.ctx.store, ip);
    }
    if let Some(mut c) = s.conn.take() {
        let _ = tokio::time::timeout(Duration::from_secs(5), c.shutdown()).await;
    }
}

#[cfg(test)]
mod tests;
