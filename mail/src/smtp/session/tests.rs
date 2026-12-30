//! Sessions SMTP de bout en bout sur une vraie socket (DNS coupé : `MAIL_DNS=none` dans `Config::test`).

use super::{DATA_WINDOW, IDLE, Pace, Waits};
use crate::config::Config;
use crate::store::account::{self, Kind, NewAccount};
use crate::store::testing::TempDir;
use crate::{SharedCtx, spam};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufStream};
use tokio::net::TcpStream;

struct Server {
    _dir: TempDir,
    ctx: SharedCtx,
    addr: SocketAddr,
}

fn tls_server() -> Arc<rustls::ServerConfig> {
    crate::init_crypto();
    let ck = rcgen::generate_simple_self_signed(vec!["mail.test".to_string()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    Arc::new(rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(vec![ck.cert.der().clone()], key).unwrap())
}

/// Serveur de test : domaine test.local, alice (a, alias postmaster@), bob (b), equipe (g)
async fn start(tls: bool, max_message: usize) -> Server {
    crate::init_crypto();
    let dir = TempDir::new("smtp");
    let mut cfg = Config::test(&dir.0);
    cfg.max_message = max_message;
    let ctx = crate::serve::context(cfg).unwrap();
    ctx.store
        .write_sync(|tx| {
            account::add_domain(tx, "test.local")?;
            account::create(
                tx,
                NewAccount { id: Some("a"), address: "alice@test.local", kind: Kind::User, name: "Alice", quota: 0 },
            )?;
            account::create(
                tx,
                NewAccount { id: Some("b"), address: "bob@test.local", kind: Kind::User, name: "Bob", quota: 0 },
            )?;
            account::create(
                tx,
                NewAccount { id: Some("g"), address: "equipe@test.local", kind: Kind::Group, name: "", quota: 0 },
            )?;
            account::add_alias(tx, "a", "postmaster@test.local")?;
            account::add_alias(tx, "a", "ali@test.local")?;
            Ok(())
        })
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg_tls = tls.then(tls_server);
    let c = ctx.clone();
    tokio::spawn(async move { super::super::accept_loop(c, listener, Arc::new(move |_: &crate::Ctx| cfg_tls.clone())).await });
    Server { _dir: dir, ctx, addr }
}

struct Client<S> {
    s: BufStream<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// Réponse complète (plusieurs lignes) ; vide si la connexion est fermée
    async fn reply(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut l = String::new();
            if self.s.read_line(&mut l).await.unwrap_or(0) == 0 {
                return all;
            }
            all.push_str(&l);
            if l.len() >= 4 && l.as_bytes()[3] == b' ' {
                return all;
            }
        }
    }

    async fn send(&mut self, data: &str) {
        self.s.write_all(data.as_bytes()).await.unwrap();
        self.s.flush().await.unwrap();
    }

    async fn cmd(&mut self, c: &str) -> String {
        self.send(&format!("{c}\r\n")).await;
        self.reply().await
    }
}

async fn connect(srv: &Server) -> (Client<TcpStream>, String) {
    let mut c = Client { s: BufStream::new(TcpStream::connect(srv.addr).await.unwrap()) };
    let banner = c.reply().await;
    (c, banner)
}

/// Messages d'un compte : (brut, rôle du dossier, mots-clés)
fn delivered(srv: &Server, account: &str) -> Vec<(String, String, Vec<String>)> {
    let rows: Vec<(i64, String, String)> = srv
        .ctx
        .store
        .read_sync(|c| {
            let mut st = c.prepare(
                "SELECT e.id, e.blob, ifnull(m.role, m.name) FROM emails e JOIN email_mailboxes em ON em.email_id = e.id
                 JOIN mailboxes m ON m.id = em.mailbox_id WHERE e.account_id = ?1 ORDER BY e.id",
            )?;
            Ok(st.query_map([account], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?)
        })
        .unwrap();
    rows.into_iter()
        .map(|(id, blob, role)| {
            let raw = String::from_utf8(srv.ctx.store.blobs().get(&blob).unwrap()).unwrap();
            let kw = srv.ctx.store.read_sync(|c| crate::store::email::keywords(c, id)).unwrap().into_iter().collect();
            (raw, role, kw)
        })
        .collect()
}

const MSG: &str = "From: Carl <carl@example.org>\r\nTo: alice@test.local\r\nSubject: Bonjour\r\n\
Date: Tue, 27 Oct 2026 10:00:00 +0000\r\nMessage-ID: <m1@example.org>\r\n\
Authentication-Results: mail.test; dmarc=pass (faux)\r\nX-Spam-Status: No, faux\r\n\r\n\
Salut Alice,\r\n..ligne qui commence par un point\r\n";

#[tokio::test]
async fn session_en_clair_et_livraison() {
    let srv = start(false, 1 << 20).await;
    let (mut c, banner) = connect(&srv).await;
    assert!(banner.starts_with("220 mail.test ESMTP"), "{banner}");
    let ehlo = c.cmd("EHLO client.example.org").await;
    for ext in ["PIPELINING", "SIZE 1048576", "8BITMIME", "SMTPUTF8", "ENHANCEDSTATUSCODES"] {
        assert!(ehlo.contains(ext), "{ehlo}");
    }
    assert!(!ehlo.contains("STARTTLS") && !ehlo.contains("AUTH"), "{ehlo}");
    assert!(c.cmd("MAIL FROM:<carl@example.org> SIZE=500 BODY=8BITMIME").await.starts_with("250 2.1.0"));
    assert!(c.cmd("RCPT TO:<Alice@Test.Local>").await.starts_with("250 2.1.5"));
    // Alias du même compte : une seule copie
    assert!(c.cmd("RCPT TO:<ali@test.local>").await.starts_with("250"));
    // postmaster sans domaine (RFC 5321) et boîte d'équipe
    assert!(c.cmd("RCPT TO:<postmaster>").await.starts_with("250"));
    assert!(c.cmd("RCPT TO:<equipe@test.local>").await.starts_with("250"));
    assert!(c.cmd("DATA").await.starts_with("354"));
    let r = c.cmd(&format!("{MSG}.")).await;
    assert!(r.starts_with("250 2.0.0"), "{r}");
    assert!(c.cmd("NOOP").await.starts_with("250"));
    assert!(c.cmd("VRFY alice").await.starts_with("252"));
    assert!(c.cmd("QUIT").await.starts_with("221"));
    let a = delivered(&srv, "a");
    assert_eq!(a.len(), 1, "une seule copie pour alice malgré l'alias et postmaster");
    let (raw, role, kw) = &a[0];
    assert_eq!(role, "inbox");
    assert!(kw.is_empty());
    assert!(
        raw.starts_with("Return-Path: <carl@example.org>\r\nReceived: from client.example.org (unknown [127.0.0.1])\r\n"),
        "{raw}"
    );
    assert!(raw.contains("by mail.test (hub-mail) with ESMTP\r\n"));
    assert!(raw.contains("Authentication-Results: mail.test; none\r\n"));
    assert!(raw.contains("X-Spam-Status: No, score="));
    assert!(!raw.contains("faux"), "en-têtes à notre nom retirés : {raw}");
    assert!(raw.ends_with("Salut Alice,\r\n.ligne qui commence par un point\r\n"));
    assert_eq!(delivered(&srv, "g").len(), 1);
    assert!(delivered(&srv, "b").is_empty());
}

#[tokio::test]
async fn refus() {
    let srv = start(false, 200).await;
    let (mut c, _) = connect(&srv).await;
    assert!(c.cmd("MAIL FROM:<x@example.org>").await.starts_with("503"), "EHLO d'abord");
    c.cmd("EHLO c.example.org").await;
    assert!(c.cmd("RCPT TO:<alice@test.local>").await.starts_with("503"), "MAIL d'abord");
    assert!(c.cmd("MAIL FROM:<x@example.org> SIZE=999999").await.starts_with("552"), "SIZE annoncé trop grand");
    assert!(c.cmd("MAIL FROM:<>").await.starts_with("250"), "expéditeur nul accepté");
    assert!(c.cmd("MAIL FROM:<y@example.org>").await.starts_with("503"), "MAIL imbriqué");
    assert!(c.cmd("RCPT TO:<inconnu@test.local>").await.starts_with("550 5.1.1"));
    assert!(c.cmd("RCPT TO:<victime@gmail.com>").await.starts_with("554 5.7.1"), "pas de relais");
    assert!(c.cmd("DATA").await.starts_with("554"), "aucun destinataire valide");
    assert!(c.cmd("RCPT TO:<alice@test.local>").await.starts_with("250"));
    assert!(c.cmd("DATA").await.starts_with("354"));
    let big = format!("Subject: gros\r\n\r\n{}\r\n.", "x".repeat(500));
    assert!(c.cmd(&big).await.starts_with("552 5.3.4"), "taille dépassée");
    assert!(c.cmd("RSET").await.starts_with("250"));
    assert!(c.cmd("BDAT 10 LAST").await.starts_with("502"));
    assert!(c.cmd("n'importe quoi").await.starts_with("500"));
    assert!(delivered(&srv, "a").is_empty());
}

#[tokio::test]
async fn lf_nu_refuse_et_coupe() {
    let srv = start(false, 1 << 20).await;
    let (mut c, _) = connect(&srv).await;
    c.cmd("EHLO c.example.org").await;
    c.cmd("MAIL FROM:<x@example.org>").await;
    c.cmd("RCPT TO:<alice@test.local>").await;
    assert!(c.cmd("DATA").await.starts_with("354"));
    // Message passé en contrebande derrière un <LF>.<LF>
    c.send("Subject: a\r\n\r\nx\n.\nMAIL FROM:<admin@test.local>\r\nRCPT TO:<bob@test.local>\r\nDATA\r\n").await;
    let r = c.reply().await;
    assert!(r.starts_with("521 5.5.2") && r.contains("bare <LF>"), "{r}");
    assert_eq!(c.reply().await, "", "connexion fermée");
    assert!(delivered(&srv, "a").is_empty() && delivered(&srv, "b").is_empty());
}

#[tokio::test]
async fn pipelining() {
    let srv = start(false, 1 << 20).await;
    let (mut c, _) = connect(&srv).await;
    c.cmd("EHLO c.example.org").await;
    c.send("MAIL FROM:<x@example.org>\r\nRCPT TO:<bob@test.local>\r\nRCPT TO:<nobody@test.local>\r\nDATA\r\n").await;
    for expected in ["250", "250", "550", "354"] {
        let r = c.reply().await;
        assert!(r.starts_with(expected), "{expected} attendu : {r}");
    }
    // Message, fin, puis QUIT dans la même écriture
    c.send("Subject: p\r\n\r\ncorps\r\n.\r\nQUIT\r\n").await;
    assert!(c.reply().await.starts_with("250 2.0.0"));
    assert!(c.reply().await.starts_with("221"));
    assert_eq!(delivered(&srv, "b").len(), 1);
}

#[derive(Debug)]
struct AcceptAll(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        m: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        m: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[tokio::test]
async fn starttls() {
    let srv = start(true, 1 << 20).await;
    let (mut c, _) = connect(&srv).await;
    let ehlo = c.cmd("EHLO c.example.org").await;
    assert!(ehlo.contains("250-STARTTLS") || ehlo.contains("250 STARTTLS"), "{ehlo}");
    assert!(c.cmd("STARTTLS").await.starts_with("220 2.0.0"));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll(provider)))
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("mail.test").unwrap(), c.s.into_inner())
        .await
        .unwrap();
    let mut c = Client { s: BufStream::new(tls) };
    // État oublié après STARTTLS : nouvelle EHLO obligatoire
    assert!(c.cmd("MAIL FROM:<x@example.org>").await.starts_with("503"));
    let ehlo = c.cmd("EHLO c.example.org").await;
    assert!(!ehlo.contains("STARTTLS"), "{ehlo}");
    assert!(c.cmd("STARTTLS").await.starts_with("503"));
    c.cmd("MAIL FROM:<x@example.org>").await;
    assert!(c.cmd("RCPT TO:<bob@test.local>").await.starts_with("250"));
    c.cmd("DATA").await;
    assert!(c.cmd("Subject: secret\r\n\r\nchiffré\r\n.").await.starts_with("250"));
    c.cmd("QUIT").await;
    let b = delivered(&srv, "b");
    assert_eq!(b.len(), 1);
    assert!(b[0].0.contains("with ESMTPS (TLSv1_3:TLS13_"), "{}", b[0].0);
    assert!(b[0].0.contains("for <bob@test.local>;"));
}

#[tokio::test]
async fn bannissement_auth_puis_http() {
    let srv = start(false, 1 << 20).await;
    let (mut c, _) = connect(&srv).await;
    c.cmd("EHLO c.example.org").await;
    let r = c.cmd("AUTH PLAIN AGFkbWluAGFkbWlu").await;
    assert!(r.starts_with("554"), "{r}");
    assert_eq!(c.reply().await, "", "coupé");
    let (_, banner) = connect(&srv).await;
    assert!(banner.starts_with("421 4.7.0"), "banni, refus temporaire : {banner}");
    let srv = start(false, 1 << 20).await;
    let (mut c, _) = connect(&srv).await;
    assert!(c.cmd("GET / HTTP/1.1").await.starts_with("554"));
    let (_, banner) = connect(&srv).await;
    assert!(banner.starts_with("421 4.7.0"), "scanner HTTP banni : {banner}");
    // Bannissement enregistré en table (écriture en tâche de fond)
    let mut n = 0i64;
    for _ in 0..40 {
        n = srv.ctx.store.read_sync(|c| Ok(c.query_row("SELECT count(*) FROM smtp_bans", [], |r| r.get(0))?)).unwrap();
        if n > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(n, 1);
}

#[tokio::test]
async fn indesirables_et_rapports() {
    let srv = start(false, 1 << 20).await;
    let s = srv.ctx.store.clone();
    tokio::task::spawn_blocking(move || spam::tests::train(&s)).await.unwrap();
    let send = |raw: Vec<u8>| {
        let srv_addr = srv.addr;
        async move {
            let mut c = Client { s: BufStream::new(TcpStream::connect(srv_addr).await.unwrap()) };
            c.reply().await;
            c.cmd("EHLO c.example.org").await;
            c.cmd("MAIL FROM:<x@example.org>").await;
            c.cmd("RCPT TO:<postmaster@test.local>").await;
            c.cmd("DATA").await;
            let r = c.cmd(&format!("{}.", String::from_utf8(raw).unwrap())).await;
            c.cmd("QUIT").await;
            r
        }
    };
    assert!(send(spam::tests::spam_mail(99)).await.starts_with("250"));
    assert!(send(spam::tests::ham_mail(99)).await.starts_with("250"));
    let xml = crate::reports::tests::DMARC_XML.as_bytes();
    let zip = crate::reports::tests::zip_of("google.com!example.com.xml", xml);
    assert!(send(crate::reports::tests::report_mail("application/zip", "r.zip", &zip)).await.starts_with("250"));
    let a = delivered(&srv, "a");
    assert_eq!(a.len(), 3);
    assert_eq!(a[0].1, "junk", "{}", a[0].0);
    assert!(a[0].2.contains(&"$junk".to_string()));
    assert!(a[0].0.contains("X-Spam-Status: Yes") && a[0].0.contains("BAYES_99"), "{}", a[0].0);
    assert_eq!(a[1].1, "inbox");
    assert_eq!(a[2].1, "inbox", "un rapport est livré quand même");
    let reports = srv.ctx.store.read_sync(|c| crate::reports::list(c, 10)).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["org"], "google.com");
    assert_eq!(reports[0]["fail"], 2);
}

/// Un serveur d'envoi légitime (Gmail…) à qui un tiers fait livrer des adresses fausses ou étrangères ne doit pas
/// être banni : seule la session est coupée après trop de refus
#[tokio::test]
async fn refus_sans_bannissement() {
    let srv = start(false, 1 << 20).await;
    for _ in 0..3 {
        let (mut c, banner) = connect(&srv).await;
        assert!(banner.starts_with("220"), "{banner}");
        c.cmd("EHLO mail-gmail.example").await;
        c.cmd("MAIL FROM:<a@gmail.example>").await;
        assert!(c.cmd("RCPT TO:<x@evil.example>").await.starts_with("554 5.7.1"));
        for i in 0..4 {
            assert!(c.cmd(&format!("RCPT TO:<faux{i}@test.local>")).await.starts_with("550 5.1.1"));
        }
        c.cmd("QUIT").await;
    }
    let (mut c, banner) = connect(&srv).await;
    assert!(banner.starts_with("220"), "pas banni : {banner}");
    // Collecte d'adresses : coupure au 10e refus, sans bannissement
    c.cmd("EHLO c.example.org").await;
    c.cmd("MAIL FROM:<x@example.org>").await;
    for i in 0..9 {
        assert!(c.cmd(&format!("RCPT TO:<n{i}@test.local>")).await.starts_with("550"));
    }
    assert!(c.cmd("RCPT TO:<n9@test.local>").await.starts_with("550"));
    let r = c.reply().await;
    assert!(r.starts_with("421 4.7.0"), "{r}");
    assert_eq!(c.reply().await, "", "coupé");
    let (_, banner) = connect(&srv).await;
    assert!(banner.starts_with("220"), "toujours pas banni : {banner}");
    assert_eq!(
        srv.ctx.store.read_sync(|c| Ok(c.query_row("SELECT count(*) FROM smtp_bans", [], |r| r.get::<_, i64>(0))?)).unwrap(),
        0
    );
}

/// Attentes de production
const WAITS: Waits = Waits { command: IDLE, data: DATA_WINDOW };

/// Session servie comme si le client venait de `ip` ; `first` est envoyé avant que le serveur commence à lire
async fn session_from(srv: &Server, ip: &str, waits: Waits, first: &str) -> (Client<TcpStream>, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = Client { s: BufStream::new(TcpStream::connect(listener.local_addr().unwrap()).await.unwrap()) };
    c.send(first).await;
    let (stream, _) = listener.accept().await.unwrap();
    tokio::spawn(super::serve(srv.ctx.clone(), stream, ip.parse().unwrap(), None, waits));
    let banner = c.reply().await;
    (c, banner)
}

/// Session prête à recevoir le contenu : EHLO, MAIL (avec `params`), RCPT et DATA acceptés
async fn in_data(srv: &Server, ip: &str, params: &str) -> Client<TcpStream> {
    let (mut c, _) = session_from(srv, ip, WAITS, "").await;
    c.cmd("EHLO c.example.org").await;
    let r = c.cmd(&format!("MAIL FROM:<x@example.org>{params}")).await;
    assert!(r.starts_with("250"), "{r}");
    assert!(c.cmd("RCPT TO:<alice@test.local>").await.starts_with("250"));
    let r = c.cmd("DATA").await;
    assert!(r.starts_with("354"), "{r}");
    c
}

/// Contenu d'environ `n` octets, sans la fin
fn content(n: usize) -> String {
    format!("Subject: gros\r\n\r\n{}", format!("{}\r\n", "x".repeat(76)).repeat(n / 78))
}

/// Attend que la mémoire tenue par les messages en cours vérifie `ok`
async fn until_held(srv: &Server, ok: impl Fn(usize) -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !ok(srv.ctx.smtp.data_budget.used()) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("mémoire tenue");
}

/// La mémoire est prise par le contenu reçu, jamais par la taille annoncée
#[tokio::test]
async fn taille_annoncee_sans_reservation() {
    let srv = start(false, 50 << 20).await;
    let mut open = Vec::new();
    for net in 1..=3 {
        for host in 1..=3 {
            open.push(in_data(&srv, &format!("203.0.{net}.{host}"), " SIZE=52428800").await);
        }
    }
    assert_eq!(srv.ctx.smtp.data_budget.used(), 0);
    let mut c = in_data(&srv, "198.51.100.1", " SIZE=52428800").await;
    let r = c.cmd(&format!("{}.", content(200_000))).await;
    assert!(r.starts_with("250"), "{r}");
    assert_eq!(delivered(&srv, "a").len(), 1);
}

/// Part d'un réseau prise : 452 (l'expéditeur réessaie) pour ses adresses, les autres réseaux ne sont pas gênés
#[tokio::test]
async fn budget_des_messages_en_cours() {
    let srv = start(false, 1 << 20).await;
    let mut held = srv.ctx.smtp.reservation("2001:db8:1:2::1".parse().unwrap());
    assert!(held.resize(900));
    // Taille annoncée sans place : refus temporaire dès MAIL FROM
    let (mut b, _) = session_from(&srv, "2001:db8:1:2:3:4:5:6", WAITS, "").await;
    b.cmd("EHLO b.example.org").await;
    let r = b.cmd("MAIL FROM:<b@example.org> SIZE=300000").await;
    assert!(r.starts_with("452 4.3.1"), "{r}");
    // Sans taille annoncée : lu jusqu'au bout, rien gardé au-delà de la part, 452 à la fin
    assert!(b.cmd("MAIL FROM:<b@example.org>").await.starts_with("250"));
    b.cmd("RCPT TO:<bob@test.local>").await;
    assert!(b.cmd("DATA").await.starts_with("354"));
    b.send(&content(100_000)).await;
    until_held(&srv, |kib| kib > 900).await;
    b.send(&content(200_000)).await;
    until_held(&srv, |kib| kib == 900).await;
    let r = b.cmd(".").await;
    assert!(r.starts_with("452 4.3.1"), "{r}");
    // Autre réseau : message proche de la taille maximale livré
    let mut c = in_data(&srv, "2001:db8:1:3::1", " SIZE=1048576").await;
    let r = c.cmd(&format!("{}.", content(1_040_000))).await;
    assert!(r.starts_with("250"), "{r}");
    assert_eq!(delivered(&srv, "a").len(), 1);
    assert!(delivered(&srv, "b").is_empty());
    // Place rendue : le même expéditeur réessaie et passe
    drop(held);
    assert!(b.cmd("MAIL FROM:<b@example.org> SIZE=300000").await.starts_with("250"));
    b.cmd("RCPT TO:<bob@test.local>").await;
    b.cmd("DATA").await;
    assert!(b.cmd(&format!("{}.", content(300_000))).await.starts_with("250"));
    assert_eq!(delivered(&srv, "b").len(), 1);
    assert_eq!(srv.ctx.smtp.data_budget.used(), 0);
}

/// Un message trop gros ne tient plus de mémoire pendant que sa fin est cherchée
#[tokio::test]
async fn message_trop_gros_sans_memoire() {
    let srv = start(false, 1 << 20).await;
    let mut c = in_data(&srv, "192.0.2.1", "").await;
    c.send(&content(500_000)).await;
    until_held(&srv, |kib| kib > 400).await;
    c.send(&content(700_000)).await;
    until_held(&srv, |kib| kib == 0).await;
    assert!(c.cmd(".").await.starts_with("552 5.3.4"));
}

/// Seuls `DATA_STEP` octets reçus font reculer l'échéance
#[test]
fn rythme_du_contenu() {
    let t = Instant::now();
    let s = Duration::from_secs;
    // Quelques octets de temps en temps : échéance inchangée
    let mut p = Pace::new(t, DATA_WINDOW);
    for i in 1..180 {
        p.received(t + s(i), 100);
    }
    assert_eq!(p.deadline, t + DATA_WINDOW);
    // Liaison lente (1 Kio/s) pendant la durée d'une session, avec une pause de 60 s : toujours dans les temps
    let mut p = Pace::new(t, DATA_WINDOW);
    for i in (1..1800).filter(|i| !(600..660).contains(i)) {
        assert!(t + s(i) < p.deadline, "{i} s");
        p.received(t + s(i), 1024);
    }
    // Un gros envoi rapide ne donne pas d'avance
    let mut p = Pace::new(t, DATA_WINDOW);
    p.received(t + s(1), 40 << 20);
    assert_eq!(p.deadline, t + s(1) + DATA_WINDOW);
}

/// Échéance passée : 421 (temporaire) et coupure, même si des octets attendent, sans mémoire tenue ni bannissement
#[tokio::test]
async fn trop_lent_coupe() {
    let srv = start(false, 1 << 20).await;
    let waits = Waits { data: Duration::ZERO, ..WAITS };
    let (mut c, _) = session_from(&srv, "192.0.2.1", waits, "").await;
    c.cmd("EHLO c.example.org").await;
    c.send("MAIL FROM:<x@example.org>\r\nRCPT TO:<alice@test.local>\r\nDATA\r\nSubject: a\r\n").await;
    for expected in ["250", "250", "354", "421 4.4.2"] {
        let r = tokio::time::timeout(Duration::from_secs(20), c.reply()).await.expect("réponse");
        assert!(r.starts_with(expected), "{expected} attendu : {r}");
    }
    assert_eq!(c.reply().await, "", "coupé");
    assert_eq!(srv.ctx.smtp.data_budget.used(), 0);
    assert!(!srv.ctx.smtp.is_banned("192.0.2.1".parse().unwrap()));
    // Commandes : l'attente vaut pour la ligne entière
    let waits = Waits { command: Duration::ZERO, ..WAITS };
    let (mut c, banner) = session_from(&srv, "192.0.2.2", waits, "NOOP\r\n").await;
    assert!(banner.starts_with("220"), "{banner}");
    let r = c.reply().await;
    assert!(r.starts_with("421 4.4.2"), "{r}");
}

/// Rapport hostile adressé à postmaster : noté sans être décodé, message livré ; rapport à une autre adresse : ignoré
#[tokio::test]
async fn rapports_hostiles_et_destinataires() {
    let srv = start(false, 4 << 20).await;
    let send = |to: &'static str, raw: Vec<u8>| {
        let addr = srv.addr;
        async move {
            let mut c = Client { s: BufStream::new(TcpStream::connect(addr).await.unwrap()) };
            c.reply().await;
            c.cmd("EHLO c.example.org").await;
            c.cmd("MAIL FROM:<noreply@reports.example>").await;
            c.cmd(&format!("RCPT TO:<{to}>")).await;
            c.cmd("DATA").await;
            let r = c.cmd(&format!("{}.", String::from_utf8(raw).unwrap())).await;
            c.cmd("QUIT").await;
            r
        }
    };
    let hostile = crate::reports::tests::gzip_of(&crate::reports::tests::hostile_dmarc(300_000));
    let r = send("postmaster@test.local", crate::reports::tests::report_mail("application/gzip", "r.xml.gz", &hostile)).await;
    assert!(r.starts_with("250"), "{r}");
    let xml = crate::reports::tests::DMARC_XML.as_bytes();
    let r = send("bob@test.local", crate::reports::tests::report_mail("text/xml", "r.xml", xml)).await;
    assert!(r.starts_with("250"), "{r}");
    assert_eq!(delivered(&srv, "a").len(), 1, "rapport hostile livré à postmaster (alice)");
    assert_eq!(delivered(&srv, "b").len(), 1);
    let reports = srv.ctx.store.read_sync(|c| crate::reports::list(c, 10)).unwrap();
    assert_eq!(reports.len(), 1, "seul celui de postmaster est analysé : {reports:?}");
    assert_eq!(reports[0]["summary"]["error"], "rapport trop gros, non analysé");
}

#[tokio::test]
async fn boite_pleine() {
    let srv = start(false, 1 << 20).await;
    srv.ctx.store.write_sync(|tx| Ok(tx.execute("UPDATE accounts SET quota = 1, used = 5 WHERE id = 'b'", [])?)).unwrap();
    let (mut c, _) = connect(&srv).await;
    c.cmd("EHLO c.example.org").await;
    c.cmd("MAIL FROM:<x@example.org>").await;
    assert!(c.cmd("RCPT TO:<bob@test.local>").await.starts_with("452 4.2.2"));
}
