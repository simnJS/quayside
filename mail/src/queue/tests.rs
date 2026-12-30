//! Tests de la file d'envoi : aucun réseau extérieur, un faux serveur SMTP local tient lieu de MX.

use super::*;
use crate::config::Config;
use crate::store::testing::TempDir;
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// Faux MX : réponse choisie aux RCPT TO, STARTTLS facultatif (certificat autosigné), journal des échanges
#[derive(Clone)]
struct Fake {
    rcpt_reply: &'static str,
    tls: Option<Arc<rustls::ServerConfig>>,
    log: Arc<Mutex<Vec<String>>>,
    data: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    fn new(rcpt_reply: &'static str, starttls: bool) -> Self {
        crate::init_crypto();
        let tls = starttls.then(|| {
            let ck = rcgen::generate_simple_self_signed(vec!["mx.ailleurs.test".to_string()]).unwrap();
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
            Arc::new(
                rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(vec![ck.cert.der().clone()], key).unwrap(),
            )
        });
        Self { rcpt_reply, tls, log: Arc::default(), data: Arc::default() }
    }

    async fn start(&self) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let f = self.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = l.accept().await {
                let f = f.clone();
                tokio::spawn(async move {
                    let mut s = BufReader::new(sock);
                    s.write_all(b"220 mx.ailleurs.test ESMTP\r\n").await.unwrap();
                    if f.session(&mut s, f.tls.is_some(), "").await {
                        let acceptor = tokio_rustls::TlsAcceptor::from(f.tls.clone().unwrap());
                        let Ok(tls) = acceptor.accept(s.into_inner()).await else { return };
                        f.session(&mut BufReader::new(tls), false, "tls:").await;
                    }
                });
            }
        });
        addr
    }

    /// Dialogue SMTP ; `true` si le client demande STARTTLS
    async fn session<S: AsyncRead + AsyncWrite + Unpin>(&self, s: &mut BufReader<S>, offer_tls: bool, tag: &str) -> bool {
        loop {
            let mut line = String::new();
            if s.read_line(&mut line).await.unwrap_or(0) == 0 {
                return false;
            }
            let cmd = line.trim_end().to_string();
            self.log.lock().unwrap().push(format!("{tag}{cmd}"));
            let up = cmd.to_ascii_uppercase();
            let reply: String = if up.starts_with("EHLO") {
                format!("250-mx.ailleurs.test\r\n{}250 8BITMIME\r\n", if offer_tls { "250-STARTTLS\r\n" } else { "" })
            } else if up == "STARTTLS" {
                s.write_all(b"220 go\r\n").await.unwrap();
                return true;
            } else if up.starts_with("MAIL FROM") {
                "250 ok\r\n".into()
            } else if up.starts_with("RCPT TO") {
                format!("{}\r\n", self.rcpt_reply)
            } else if up == "DATA" {
                s.write_all(b"354 go\r\n").await.unwrap();
                let mut body = String::new();
                loop {
                    let mut l = String::new();
                    if s.read_line(&mut l).await.unwrap_or(0) == 0 || l == ".\r\n" {
                        break;
                    }
                    body.push_str(&l);
                }
                self.data.lock().unwrap().push(format!("{tag}{body}"));
                "250 2.0.0 accepté\r\n".into()
            } else if up == "QUIT" {
                let _ = s.write_all(b"221 bye\r\n").await;
                return false;
            } else {
                "500 inconnu\r\n".into()
            };
            s.write_all(reply.as_bytes()).await.unwrap();
        }
    }
}

fn ctx(d: &TempDir) -> SharedCtx {
    crate::init_crypto();
    let _ = crate::store::account::tests_support::sample(&d.0);
    crate::serve::context(Config::test(&d.0)).unwrap()
}

fn route_to(ctx: &SharedCtx, addr: SocketAddr, tls: route::Tls) {
    *ctx.queue.test_route.lock().unwrap() = Some(("mx.ailleurs.test".into(), addr, tls));
}

/// Livre tout ce qui est dû, sans le livreur en tâche de fond
async fn drain(ctx: &SharedCtx) -> usize {
    let jobs = claim(ctx).await.unwrap();
    let n = jobs.len();
    for j in jobs {
        run_job(ctx.clone(), j).await.unwrap();
    }
    n
}

fn msg(to: &str) -> Vec<u8> {
    format!(
        "From: Alice <alice@test.local>\r\nTo: {to}\r\nBcc: secret@ailleurs.test,\r\n  autre@ailleurs.test\r\nSubject: Devis\r\n\
         Date: Tue, 27 Oct 2026 10:00:00 +0000\r\nMessage-ID: <m1@test.local>\r\n\r\nBonjour.\r\n.ligne qui commence par un point\r\n"
    )
    .into_bytes()
}

fn rcpt_row(ctx: &SharedCtx, id: i64, rcpt: &str) -> (String, i64, i64, Option<String>) {
    let r = rcpt.to_string();
    ctx.store
        .read_sync(|c| {
            Ok(c.query_row(
                "SELECT status, attempts, next_try, last_error FROM queue_rcpts WHERE queue_id = ?1 AND rcpt = ?2",
                params![id, r],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })
        .unwrap()
}

/// Sujets des messages d'un compte
fn subjects(ctx: &SharedCtx, account: &str) -> Vec<String> {
    let a = account.to_string();
    ctx.store
        .read_sync(|c| {
            let mut st = c.prepare("SELECT ifnull(subject, '') FROM emails WHERE account_id = ?1 ORDER BY id")?;
            Ok(st.query_map([a], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
        })
        .unwrap()
}

#[test]
fn utilitaires() {
    let raw = b"From: a@b.fr\r\nBcc: x@y.fr,\r\n z@y.fr\r\nBCC : w@y.fr\r\nSubject: s\r\n\r\nBcc: dans le corps\r\n";
    let mut out = raw.to_vec();
    strip_header(&mut out, "bcc");
    assert_eq!(out, b"From: a@b.fr\r\nSubject: s\r\n\r\nBcc: dans le corps\r\n");
    let mut out = b"BCC: x@y\r\n\r\ncorps".to_vec();
    strip_header(&mut out, "bcc");
    assert_eq!(out, b"\r\ncorps");
    assert_eq!(next_delay(1), 120);
    assert_eq!(next_delay(7), 7200);
    assert_eq!(next_delay(30), RETRY_LATER);
    assert_eq!(normalize_rcpts(&["<Bob@Ailleurs.FR>".into(), "Bob@ailleurs.fr".into()], 10).unwrap(), vec!["Bob@ailleurs.fr"]);
    assert!(normalize_rcpts(&["pas une adresse".into()], 10).is_err());
    assert!(normalize_rcpts(&[], 10).is_err());
    assert!(normalize_rcpts(&["a@x.fr".into(), "b@x.fr".into()], 1).is_err());
}

#[tokio::test]
async fn refus_du_relais() {
    let d = TempDir::new("queue-relais");
    let ctx = ctx(&d);
    let e = submit(&ctx, Some("a"), "alice@ailleurs.fr", &["bob@test.local".into()], msg("bob@test.local")).await.unwrap_err();
    assert!(e.to_string().contains("relaying refused"), "{e}");
    let forged = String::from_utf8(msg("bob@test.local")).unwrap().replace("alice@test.local", "patron@banque.fr").into_bytes();
    let e = submit(&ctx, Some("a"), "alice@test.local", &["bob@test.local".into()], forged).await.unwrap_err();
    assert!(e.to_string().contains("From"), "{e}");
    assert!(submit(&ctx, Some("a"), "alice@test.local", &["x".into()], msg("x")).await.is_err());
}

#[tokio::test]
async fn livraison_locale_immediate_et_dsn() {
    let d = TempDir::new("queue-local");
    let ctx = ctx(&d);
    let id = submit(
        &ctx,
        Some("a"),
        "alice@test.local",
        &["bob@test.local".into(), "equipe@test.local".into(), "inconnu@test.local".into(), "postmaster@test.local".into()],
        msg("bob@test.local"),
    )
    .await
    .unwrap();
    assert_eq!(rcpt_row(&ctx, id, "bob@test.local").0, "delivered");
    assert_eq!(rcpt_row(&ctx, id, "equipe@test.local").0, "delivered");
    let (status, _, _, err) = rcpt_row(&ctx, id, "inconnu@test.local");
    assert_eq!(status, "failed");
    assert!(err.unwrap().contains("5.1.1"));
    // postmaster@ sans alias : vers MAIL_POSTMASTER (postmaster@test.local, lui-même sans boîte ici) → échec
    assert_eq!(rcpt_row(&ctx, id, "postmaster@test.local").0, "failed");
    assert_eq!(subjects(&ctx, "b"), vec!["Devis"]);
    assert_eq!(subjects(&ctx, "g"), vec!["Devis"]);
    // Copie reçue sans Bcc, mais avec la ligne pointée intacte
    let blob: String =
        ctx.store.read_sync(|c| Ok(c.query_row("SELECT blob FROM emails WHERE account_id = 'b'", [], |r| r.get(0))?)).unwrap();
    let raw = String::from_utf8(ctx.store.blobs().get(&blob).unwrap()).unwrap();
    assert!(!raw.to_ascii_lowercase().contains("bcc") && !raw.contains("secret@"), "{raw}");
    assert!(raw.contains("\r\n.ligne qui commence"));
    // DSN pour les échecs, dans la boîte d'Alice
    assert_eq!(subjects(&ctx, "a"), vec!["Not delivered: Devis"]);
    let done: Option<i64> =
        ctx.store.read_sync(|c| Ok(c.query_row("SELECT done FROM queue_messages WHERE id = ?1", [id], |r| r.get(0))?)).unwrap();
    assert!(done.is_some(), "envoi terminé");
    assert_eq!(claim(&ctx).await.unwrap().len(), 0, "rien pour le livreur");
}

#[tokio::test]
async fn livraison_distante_starttls_et_dkim() {
    let d = TempDir::new("queue-tls");
    let ctx = ctx(&d);
    ctx.store
        .write_sync(|tx| {
            crate::dkim::generate(tx, "test.local", "hub")?;
            crate::dkim::activate(tx, "test.local")
        })
        .unwrap();
    let fake = Fake::new("250 2.1.5 ok", true);
    route_to(&ctx, fake.start().await, route::Tls::Opportunistic);
    let id = submit(
        &ctx,
        Some("a"),
        "alice@test.local",
        &["bob@ailleurs.test".into(), "bob@test.local".into()],
        msg("bob@ailleurs.test"),
    )
    .await
    .unwrap();
    assert_eq!(rcpt_row(&ctx, id, "bob@test.local").0, "delivered", "local : tout de suite");
    assert_eq!(rcpt_row(&ctx, id, "bob@ailleurs.test").0, "pending");
    assert_eq!(drain(&ctx).await, 1);
    assert_eq!(rcpt_row(&ctx, id, "bob@ailleurs.test").0, "delivered");
    let log = fake.log.lock().unwrap().clone();
    assert!(log.contains(&"STARTTLS".to_string()), "{log:?}");
    assert!(log.iter().any(|l| l == "tls:MAIL FROM:<alice@test.local>"), "{log:?}");
    assert!(log.iter().any(|l| l == "tls:RCPT TO:<bob@ailleurs.test>"), "{log:?}");
    let data = fake.data.lock().unwrap().clone();
    assert_eq!(data.len(), 1);
    assert!(data[0].starts_with("tls:DKIM-Signature:"), "{}", &data[0][..80]);
    assert_eq!(data[0].matches("DKIM-Signature:").count(), 2);
    assert!(!data[0].contains("secret@"), "Bcc retiré");
    // Transparence : la ligne commençant par un point est doublée sur le fil
    assert!(data[0].contains("\r\n..ligne qui commence"));
    // Vérification DKIM de ce qui est parti (le point doublé retiré comme le ferait le serveur)
    let wire = data[0].trim_start_matches("tls:").replace("\r\n..", "\r\n.");
    let cache = crate::dkim::tests::TxtCache::default();
    for r in ctx.store.read_sync(crate::dkim::records).unwrap() {
        cache.add_dkim(&r);
    }
    let m = mail_auth::AuthenticatedMessage::parse(wire.as_bytes()).unwrap();
    let out = ctx.dns.verify_dkim(mail_auth::dns::Parameters::new(&m).with_cache(&cache)).await;
    assert!(out.iter().all(|o| o.result() == &mail_auth::DkimResult::Pass) && out.len() == 2);
    let l = ctx.store.read_sync(list).unwrap();
    assert_eq!(l[0]["recipients"].as_array().map(Vec::len), Some(2));
    assert!(l[0]["done"].is_i64());
}

#[tokio::test]
async fn nouvel_essai_apres_451_puis_abandon() {
    let d = TempDir::new("queue-451");
    let ctx = ctx(&d);
    let fake = Fake::new("451 4.7.1 réessaie plus tard", false);
    route_to(&ctx, fake.start().await, route::Tls::Opportunistic);
    let id = submit(&ctx, Some("a"), "alice@test.local", &["bob@ailleurs.test".into()], msg("bob@ailleurs.test")).await.unwrap();
    drain(&ctx).await;
    let (status, attempts, next_try, err) = rcpt_row(&ctx, id, "bob@ailleurs.test");
    assert_eq!((status.as_str(), attempts), ("pending", 1));
    assert!((next_try - now() - 120).abs() <= 2, "prochain essai dans 2 min");
    assert!(err.unwrap().contains("451 4.7.1"));
    assert!(!fake.log.lock().unwrap().iter().any(|l| l == "DATA"), "pas de DATA sans destinataire accepté");
    assert_eq!(drain(&ctx).await, 0, "pas avant l'heure");
    // Réessai forcé
    assert_eq!(ctx.store.write_sync(|tx| retry_now(tx, id)).unwrap(), 1);
    assert_eq!(drain(&ctx).await, 1);
    assert_eq!(rcpt_row(&ctx, id, "bob@ailleurs.test").1, 2);
    assert!(subjects(&ctx, "a").is_empty(), "pas encore d'avis");
    // Toujours en échec après 5 h : avis de retard, une seule fois
    ctx.store.write_sync(|tx| Ok(tx.execute("UPDATE queue_messages SET created = created - 5 * 3600", [])?)).unwrap();
    for _ in 0..2 {
        ctx.store.write_sync(|tx| retry_now(tx, id)).unwrap();
        drain(&ctx).await;
    }
    assert_eq!(subjects(&ctx, "a"), vec!["Delivery delayed: Devis"]);
    // Après 5 jours : abandon et DSN d'échec
    ctx.store.write_sync(|tx| Ok(tx.execute("UPDATE queue_messages SET created = created - 5 * 86400", [])?)).unwrap();
    ctx.store.write_sync(|tx| retry_now(tx, id)).unwrap();
    drain(&ctx).await;
    assert_eq!(rcpt_row(&ctx, id, "bob@ailleurs.test").0, "failed");
    assert_eq!(subjects(&ctx, "a"), vec!["Delivery delayed: Devis", "Not delivered: Devis"]);
}

#[tokio::test]
async fn dsn_apres_550() {
    let d = TempDir::new("queue-550");
    let ctx = ctx(&d);
    let fake = Fake::new("550 5.1.1 utilisateur inconnu", false);
    route_to(&ctx, fake.start().await, route::Tls::Opportunistic);
    let id = submit(&ctx, Some("a"), "alice@test.local", &["bob@ailleurs.test".into()], msg("bob@ailleurs.test")).await.unwrap();
    drain(&ctx).await;
    let (status, _, _, err) = rcpt_row(&ctx, id, "bob@ailleurs.test");
    assert_eq!(status, "failed");
    assert!(err.unwrap().contains("550 5.1.1"));
    assert_eq!(subjects(&ctx, "a"), vec!["Not delivered: Devis"]);
    let blob: String =
        ctx.store.read_sync(|c| Ok(c.query_row("SELECT blob FROM emails WHERE account_id = 'a'", [], |r| r.get(0))?)).unwrap();
    let raw = String::from_utf8_lossy(&ctx.store.blobs().get(&blob).unwrap()).into_owned();
    assert!(raw.contains("Status: 5.1.1") && raw.contains("Final-Recipient: rfc822; bob@ailleurs.test"));
    // Pas de DSN pour un DSN (expéditeur vide)
    let id2 = submit(&ctx, None, "", &["bob@ailleurs.test".into()], msg("bob@ailleurs.test")).await.unwrap();
    drain(&ctx).await;
    assert_eq!(rcpt_row(&ctx, id2, "bob@ailleurs.test").0, "failed");
    assert_eq!(subjects(&ctx, "a").len(), 1);
    assert!(fake.log.lock().unwrap().iter().any(|l| l == "MAIL FROM:<>"));
}

#[tokio::test]
async fn tls_exige_refuse_un_certificat_autosigne() {
    let d = TempDir::new("queue-sts");
    let ctx = ctx(&d);
    let fake = Fake::new("250 ok", true);
    route_to(&ctx, fake.start().await, route::Tls::Required);
    let id = submit(&ctx, Some("a"), "alice@test.local", &["bob@ailleurs.test".into()], msg("bob@ailleurs.test")).await.unwrap();
    drain(&ctx).await;
    let (status, _, _, err) = rcpt_row(&ctx, id, "bob@ailleurs.test");
    assert_eq!(status, "pending", "MTA-STS : jamais en clair ni avec un certificat invalide");
    assert!(err.unwrap().contains("TLS"));
    assert!(fake.data.lock().unwrap().is_empty());
    // Sans STARTTLS proposé : refus aussi
    let plain = Fake::new("250 ok", false);
    route_to(&ctx, plain.start().await, route::Tls::Required);
    ctx.store.write_sync(|tx| retry_now(tx, id)).unwrap();
    drain(&ctx).await;
    assert!(rcpt_row(&ctx, id, "bob@ailleurs.test").3.unwrap().contains("MTA-STS"));
    // Annulation : plus rien en attente, envoi terminé, visible dans la liste
    assert_eq!(ctx.store.write_sync(|tx| cancel(tx, id)).unwrap(), 1);
    assert_eq!(rcpt_row(&ctx, id, "bob@ailleurs.test").0, "cancelled");
    let l = ctx.store.read_sync(list).unwrap();
    assert_eq!(l[0]["id"], id);
    assert!(l[0]["done"].is_i64());
    assert_eq!(l[0]["recipients"][0]["status"], "cancelled");
}

#[tokio::test]
async fn livreur_en_tache_de_fond() {
    let d = TempDir::new("queue-run");
    let ctx = ctx(&d);
    let fake = Fake::new("250 ok", false);
    route_to(&ctx, fake.start().await, route::Tls::Opportunistic);
    let worker = tokio::spawn(run(ctx.clone()));
    let id = submit(&ctx, Some("a"), "alice@test.local", &["bob@ailleurs.test".into()], msg("bob@ailleurs.test")).await.unwrap();
    for _ in 0..100 {
        if rcpt_row(&ctx, id, "bob@ailleurs.test").0 == "delivered" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    worker.abort();
    assert_eq!(rcpt_row(&ctx, id, "bob@ailleurs.test").0, "delivered");
    // Purge : un envoi terminé depuis plus de 7 jours disparaît et libère son blob
    ctx.store.write_sync(|tx| Ok(tx.execute("UPDATE queue_messages SET done = done - 8 * 86400", [])?)).unwrap();
    assert_eq!(purge(&ctx).await.unwrap(), 1);
    let refs: i64 = ctx.store.read_sync(|c| Ok(c.query_row("SELECT min(refs) FROM blobs", [], |r| r.get(0))?)).unwrap();
    assert_eq!(refs, 0);
}

#[tokio::test]
async fn limite_d_envoi_par_compte() {
    let d = TempDir::new("queue-limite");
    let ctx = ctx(&d);
    ctx.queue.set_limit_hour(3);
    let to = |n: usize| (0..n).map(|i| format!("dest{i}@ailleurs.test")).collect::<Vec<String>>();
    submit(&ctx, Some("a"), "alice@test.local", &to(2), msg("dest0@ailleurs.test")).await.unwrap();
    // 2 + 2 > 3 : refusé, avec un message lisible
    let e = submit(&ctx, Some("a"), "alice@test.local", &to(2), msg("dest0@ailleurs.test")).await.unwrap_err();
    assert!(e.to_string().contains("sending limit reached"), "{e}");
    // Les destinataires du serveur ne comptent pas, ni les envois d'une autre boîte
    submit(&ctx, Some("a"), "alice@test.local", &["bob@test.local".into()], msg("bob@test.local")).await.unwrap();
    let from_bob = String::from_utf8(msg("x@ailleurs.test")).unwrap().replace("alice@test.local", "bob@test.local").into_bytes();
    submit(&ctx, Some("b"), "bob@test.local", &to(3), from_bob).await.unwrap();
    // 0 = sans limite
    ctx.queue.set_limit_hour(0);
    submit(&ctx, Some("a"), "alice@test.local", &to(5), msg("dest0@ailleurs.test")).await.unwrap();
}

#[tokio::test]
async fn mx_qui_designe_ce_serveur() {
    let d = TempDir::new("queue-boucle");
    let ctx = ctx(&d);
    let fake = Fake::new("250 2.1.5 ok", false);
    // Le MX porte un des noms servis en TLS (ici mail.test) : aucune connexion, nouvel essai plus tard
    let addr = fake.start().await;
    *ctx.queue.test_route.lock().unwrap() = Some(("MAIL.test.".into(), addr, route::Tls::Opportunistic));
    let id = submit(&ctx, Some("a"), "alice@test.local", &["x@ailleurs.test".into()], msg("x@ailleurs.test")).await.unwrap();
    drain(&ctx).await;
    let (status, _, _, err) = rcpt_row(&ctx, id, "x@ailleurs.test");
    assert_eq!(status, "pending");
    assert!(err.unwrap().contains("is this server (loop)"));
    assert!(fake.log.lock().unwrap().is_empty(), "aucune connexion vers soi-même");
}

/// Avis et diagnostics de la file : langue par défaut (celle du livreur), même si la requête est dans une autre
#[tokio::test]
async fn avis_dans_la_langue_par_defaut() {
    use crate::i18n::{Lang, default_lang, scope};
    let d = TempDir::new("queue-langue");
    let ctx = ctx(&d);
    let bodies = |n: usize| {
        let blobs: Vec<String> = ctx
            .store
            .read_sync(|c| {
                let mut st = c.prepare("SELECT blob FROM emails WHERE account_id = 'a' ORDER BY id")?;
                Ok(st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
            })
            .unwrap();
        let raw = ctx.store.blobs().get(&blobs[n]).unwrap();
        let m = mail_parser::MessageParser::new().parse(&raw).unwrap();
        m.body_text(0).unwrap().to_string()
    };
    assert_eq!(default_lang(), Lang::En);
    // Refus : langue de la requête ; avis de l'envoi local : langue par défaut
    let to = ["inconnu@test.local".to_string()];
    let refused = scope(Lang::Fr, submit(&ctx, Some("a"), "alice@ailleurs.fr", &to, msg(&to[0]))).await.unwrap_err();
    assert!(refused.to_string().starts_with("relais refusé : alice@ailleurs.fr"), "{refused}");
    let id = scope(Lang::Fr, submit(&ctx, Some("a"), "alice@test.local", &to, msg(&to[0]))).await.unwrap();
    assert_eq!(rcpt_row(&ctx, id, &to[0]).3.as_deref(), Some("mail.test: 550 5.1.1 unknown mailbox"));
    assert_eq!(subjects(&ctx, "a"), ["Not delivered: Devis"]);
    assert!(bodies(0).contains("  - inconnu@test.local: mail.test: 550 5.1.1 unknown mailbox"), "{}", bodies(0));

    // Livreur d'un serveur réglé en français
    let fake = Fake::new("550 5.1.1 nobody", false);
    route_to(&ctx, fake.start().await, route::Tls::Opportunistic);
    let to = ["bob@ailleurs.test".to_string()];
    let id = submit(&ctx, Some("a"), "alice@test.local", &to, msg(&to[0])).await.unwrap();
    for j in claim(&ctx).await.unwrap() {
        scope(Lang::Fr, run_job(ctx.clone(), j)).await.unwrap();
    }
    assert_eq!(rcpt_row(&ctx, id, &to[0]).3.as_deref(), Some("mx.ailleurs.test : 550 5.1.1 nobody"));
    assert_eq!(subjects(&ctx, "a")[1], "Non distribué : Devis");
    assert!(bodies(1).contains("C'est définitif"), "{}", bodies(1));

    // Annulation
    let id = submit(&ctx, Some("a"), "alice@test.local", &to, msg(&to[0])).await.unwrap();
    assert_eq!(scope(Lang::Fr, ctx.store.write(move |tx| cancel(tx, id))).await.unwrap(), 1);
    assert_eq!(rcpt_row(&ctx, id, &to[0]).3.as_deref(), Some("cancelled"));
}
