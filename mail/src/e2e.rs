//! Bout en bout sur de vrais ports (127.0.0.1) : `serve::start` lance SMTP, livreur, API interne et web public.
//! Un message reçu en SMTP se lit en JMAP ; un envoi du webmail (brouillon + EmailSubmission) passe par la file et
//! arrive dans la boîte locale du destinataire, qui le voit en direct sur son EventSource.

use crate::config::Config;
use crate::store::account;
use crate::store::testing::TempDir;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub(crate) struct Server {
    pub _dir: TempDir,
    pub ctx: crate::SharedCtx,
    pub run: crate::serve::Running,
    pub http: reqwest::Client,
}

/// Serveur complet sur des ports éphémères, jeu d'essai `tests_support::sample`, 127.0.0.1 de confiance
pub(crate) async fn server(tag: &str) -> Server {
    crate::init_crypto();
    let dir = TempDir::new(tag);
    drop(account::tests_support::sample(&dir.0));
    let mut cfg = Config::test(&dir.0);
    cfg.trusted_networks = vec!["127.0.0.0/8".into()];
    let ctx = crate::serve::context(cfg).unwrap();
    let run = crate::serve::start(ctx.clone()).await.unwrap();
    Server { _dir: dir, ctx, run, http: reqwest::Client::new() }
}

impl Server {
    pub async fn jmap(&self, user: &str, calls: Value) -> Value {
        let body = json!({ "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
                           "methodCalls": calls });
        let r = self
            .http
            .post(format!("http://{}/jmap/", self.run.api))
            .bearer_auth(&self.ctx.cfg.api_secret)
            .header("X-Hub-User", user)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.status());
        r.json().await.unwrap()
    }

    pub fn mailbox(&self, account: &str, role: &str) -> String {
        let (a, r) = (account.to_string(), role.to_string());
        crate::ids::mailbox(self.ctx.store.read_sync(move |c| Ok(account::mailbox_by_role(c, &a, &r)?.unwrap())).unwrap())
    }
}

pub(crate) fn pick<'a>(v: &'a Value, id: &str) -> &'a Value {
    let r = v["methodResponses"].as_array().unwrap().iter().find(|r| r[2] == id).unwrap_or_else(|| panic!("{id} absent : {v}"));
    assert_ne!(r[0], "error", "{v}");
    &r[1]
}

/// Client SMTP minimal : envoie un message et renvoie la réponse finale au DATA
pub(crate) async fn smtp_send(addr: std::net::SocketAddr, from: &str, to: &[&str], raw: &[u8]) -> String {
    let s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    async fn reply(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
        let mut all = String::new();
        loop {
            let mut l = String::new();
            r.read_line(&mut l).await.unwrap();
            all.push_str(&l);
            if l.len() < 4 || l.as_bytes()[3] != b'-' {
                return all;
            }
        }
    }
    assert!(reply(&mut r).await.starts_with("220"));
    w.write_all(b"EHLO client.test\r\n").await.unwrap();
    assert!(reply(&mut r).await.starts_with("250"));
    w.write_all(format!("MAIL FROM:<{from}>\r\n").as_bytes()).await.unwrap();
    assert!(reply(&mut r).await.starts_with("250"));
    for t in to {
        w.write_all(format!("RCPT TO:<{t}>\r\n").as_bytes()).await.unwrap();
        let x = reply(&mut r).await;
        assert!(x.starts_with("250"), "{x}");
    }
    w.write_all(b"DATA\r\n").await.unwrap();
    assert!(reply(&mut r).await.starts_with("354"));
    w.write_all(raw).await.unwrap();
    w.write_all(b".\r\n").await.unwrap();
    let out = reply(&mut r).await;
    w.write_all(b"QUIT\r\n").await.unwrap();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reception_lecture_envoi_temps_reel() {
    let s = server("e2e").await;
    // Réception SMTP → visible en JMAP dans la boîte de réception d'alice
    let raw =
        b"From: Ext <ext@ailleurs.fr>\r\nTo: alice@test.local\r\nSubject: Bonjour Alice\r\nMessage-ID: <e2e-1@ailleurs.fr>\r\n\
Date: Tue, 27 Oct 2026 10:00:00 +0000\r\n\r\nUn message venu de l'exterieur.\r\n";
    let r = smtp_send(s.run.smtp, "ext@ailleurs.fr", &["alice@test.local"], raw).await;
    assert!(r.starts_with("250"), "{r}");
    let inbox = s.mailbox("a", "inbox");
    let v = s
        .jmap(
            "alice@test.local",
            json!([["Email/query", { "accountId": "a", "filter": { "inMailbox": inbox }, "collapseThreads": true, "calculateTotal": true }, "q"],
                   ["Email/get", { "accountId": "a", "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
                     "properties": ["subject", "from", "preview"] }, "g"]]),
        )
        .await;
    assert_eq!(pick(&v, "q")["total"], 1);
    let e = &pick(&v, "g")["list"][0];
    assert_eq!(e["subject"], "Bonjour Alice");
    assert_eq!(e["from"][0]["email"], "ext@ailleurs.fr");

    // Bob écoute ses changements en direct
    let mut es = s
        .http
        .get(format!("http://{}/jmap/eventsource/?types=*&closeafter=no&ping=30", s.run.api))
        .bearer_auth(&s.ctx.cfg.api_secret)
        .header("X-Hub-User", "bob@test.local")
        .send()
        .await
        .unwrap();
    assert!(es.status().is_success());

    // Alice écrit à Bob depuis le webmail : brouillon + envoi + rangement dans Envoyés
    let ids = s.jmap("alice@test.local", json!([["Identity/get", { "accountId": "a" }, "i"]])).await;
    let identity = pick(&ids, "i")["list"][0]["id"].as_str().unwrap().to_string();
    let (drafts, sent) = (s.mailbox("a", "drafts"), s.mailbox("a", "sent"));
    let v = s
        .jmap(
            "alice@test.local",
            json!([
                ["Email/set", { "accountId": "a", "create": { "d": {
                    "mailboxIds": { &drafts: true }, "keywords": { "$draft": true, "$seen": true },
                    "from": [{ "name": "Alice", "email": "alice@test.local" }], "to": [{ "email": "bob@test.local" }],
                    "subject": "Réunion demain", "bodyValues": { "b": { "value": "Salut Bob, à demain." } },
                    "textBody": [{ "partId": "b", "type": "text/plain" }] } } }, "e"],
                ["EmailSubmission/set", { "accountId": "a", "create": { "s": { "identityId": identity, "emailId": "#d" } },
                    "onSuccessUpdateEmail": { "#s": { format!("mailboxIds/{drafts}"): null, format!("mailboxIds/{sent}"): true,
                                                       "keywords/$draft": null } } }, "s"]
            ]),
        )
        .await;
    assert!(pick(&v, "s")["created"]["s"].is_object(), "{v}");
    // Rangé dans Envoyés
    let v =
        s.jmap("alice@test.local", json!([["Email/query", { "accountId": "a", "filter": { "inMailbox": sent } }, "q"]])).await;
    assert_eq!(pick(&v, "q")["ids"].as_array().unwrap().len(), 1);
    // Bob le reçoit (livraison locale immédiate) et l'EventSource le signale
    let binbox = s.mailbox("b", "inbox");
    let v = s
        .jmap(
            "bob@test.local",
            json!([["Email/query", { "accountId": "b", "filter": { "inMailbox": binbox } }, "q"],
                   ["Email/get", { "accountId": "b", "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
                     "properties": ["subject", "from"] }, "g"]]),
        )
        .await;
    assert_eq!(pick(&v, "g")["list"][0]["subject"], "Réunion demain");
    let mut seen = String::new();
    let got = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(chunk) = es.chunk().await.unwrap() {
            seen.push_str(&String::from_utf8_lossy(&chunk));
            if seen.contains("StateChange") && seen.contains("\"b\"") {
                return true;
            }
        }
        false
    })
    .await;
    assert_eq!(got, Ok(true), "{seen}");
    // Le message envoyé est signé ? Pas de clé DKIM active ici : pas de signature, mais Bcc et brouillon absents
    let hash: String =
        s.ctx.store.read_sync(|c| Ok(c.query_row("SELECT blob FROM emails WHERE account_id = 'b'", [], |r| r.get(0))?)).unwrap();
    let delivered = String::from_utf8(s.ctx.store.blobs().get(&hash).unwrap()).unwrap();
    assert!(delivered.contains("Subject: Réunion demain") || delivered.contains("Subject: =?"), "{delivered}");
    assert!(!delivered.to_ascii_lowercase().contains("\nbcc:"));
    // Web public : politique MTA-STS du domaine local
    let p = s
        .http
        .get(format!("http://{}/.well-known/mta-sts.txt", s.run.web))
        .header("Host", "mta-sts.test.local")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(p.contains("version: STSv1") && p.contains("mx: mail.test"), "{p}");
}
