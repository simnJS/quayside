//! Bancs de perf du serveur mail (ignorés en CI).
//!
//! Dans le processus de test (serveur + clients dans le même processus, RSS client compris) :
//!   cargo test --release -p hub-mail -- --ignored banc --nocapture
//! Variables : `BANC_MESSAGES` (10 000 par défaut, remplissage de la boîte d'alice), `BANC_DIR` (garde les données
//! dans ce dossier), `BANC_FILL_ONLY=1` (remplit puis s'arrête).
//! Contre un vrai serveur (RAM mesurée de l'extérieur, `docker stats`) : `BANC_API=http://ip:8081`, `BANC_SMTP=ip:2525`,
//! `BANC_SECRET=…` (le serveur doit tourner sur un `BANC_DIR` rempli par ce banc, `MAIL_DNS=none`,
//! `MAIL_TRUSTED_NETWORKS` couvrant le client). Les vérifications DNS (SPF, DKIM…) sont coupées : on mesure le
//! serveur, pas les résolveurs.

use crate::e2e::pick;
use crate::store::account;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn rss() -> String {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("VmRSS") || l.starts_with("VmHWM"))
        .map(|l| l.split_whitespace().take(2).collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join(", ")
}

fn pct(mut v: Vec<f64>, p: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}

/// Générateur pseudo-aléatoire reproductible (xorshift)
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

const WORDS: [&str; 24] = [
    "projet",
    "facture",
    "réunion",
    "demain",
    "serveur",
    "mail",
    "équipe",
    "rapport",
    "devis",
    "client",
    "livraison",
    "merci",
    "bonjour",
    "question",
    "planning",
    "semaine",
    "budget",
    "contrat",
    "relance",
    "document",
    "accès",
    "compte",
    "envoi",
    "réponse",
];

/// Message réaliste : texte de 1 à 6 Kio, une pièce jointe de 40 Kio une fois sur dix, réponse une fois sur trois
fn message(rng: &mut Rng, i: usize) -> Vec<u8> {
    let mut words = |n: usize| (0..n).map(|_| WORDS[(rng.next() % 24) as usize]).collect::<Vec<_>>().join(" ");
    let subject = words(4);
    let body = words(150 + (i % 6) * 120);
    let reply = if i % 3 == 1 { format!("In-Reply-To: <banc-{}@ext.fr>\r\n", i - 1) } else { String::new() };
    let subject = if i % 3 == 1 { format!("Re: {}", subject) } else { subject };
    let mut m = format!(
        "From: Expéditeur {i} <exp{}@ext.fr>\r\nTo: alice@test.local\r\nSubject: {subject}\r\nMessage-ID: <banc-{i}@ext.fr>\r\n\
         {reply}Date: Tue, 27 Oct 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n",
        i % 97
    );
    if i.is_multiple_of(10) {
        let att: String = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\r\n".repeat(1100);
        m.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n\
             --b\r\nContent-Type: application/pdf; name=piece-{i}.pdf\r\nContent-Disposition: attachment; filename=piece-{i}.pdf\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{att}--b--\r\n"
        ));
    } else {
        m.push_str(&format!("Content-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"));
    }
    m.into_bytes()
}

/// Requête « liste » du webmail (comme `banc_webmail` du hub)
fn list_request(inbox: &str) -> Value {
    json!({ "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [
        ["Email/query", { "accountId": "a", "filter": { "inMailbox": inbox }, "sort": [{ "property": "receivedAt", "isAscending": false }],
          "collapseThreads": true, "limit": 50, "calculateTotal": true }, "q"],
        ["Email/get", { "accountId": "a", "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
          "properties": ["id", "threadId", "mailboxIds", "keywords", "from", "to", "subject", "receivedAt", "preview", "hasAttachment", "size"] }, "g"],
        ["Thread/get", { "accountId": "a", "#ids": { "resultOf": "g", "name": "Email/get", "path": "/list/*/threadId" } }, "t"]
    ]})
}

struct Target {
    api: String,
    smtp: SocketAddr,
    secret: String,
    http: reqwest::Client,
}

impl Target {
    async fn post(&self, body: &Value) -> (Value, usize) {
        let r = self
            .http
            .post(format!("{}/jmap/", self.api))
            .bearer_auth(&self.secret)
            .header("X-Hub-User", "alice@test.local")
            .json(body)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.status());
        let b = r.bytes().await.unwrap();
        (serde_json::from_slice(&b).unwrap(), b.len())
    }
}

/// Un client SMTP qui envoie `n` messages sur une même connexion (RSET entre chaque) ; latence par message
async fn smtp_client(addr: SocketAddr, n: usize, size: usize) -> Vec<f64> {
    let s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    let mut line = String::new();
    let mut expect = async |r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>, code: &str| loop {
        line.clear();
        r.read_line(&mut line).await.unwrap();
        assert!(line.starts_with(code), "attendu {code}, reçu {line}");
        if line.as_bytes().get(3) != Some(&b'-') {
            break;
        }
    };
    expect(&mut r, "220").await;
    w.write_all(b"EHLO banc.test\r\n").await.unwrap();
    expect(&mut r, "250").await;
    let body = format!(
        "From: Banc <banc@ext.fr>\r\nTo: bob@test.local\r\nSubject: charge\r\nDate: Tue, 27 Oct 2026 10:00:00 +0000\r\n\r\n{}\r\n",
        "x".repeat(76)
            .repeat(size / 78)
            .chars()
            .collect::<Vec<_>>()
            .chunks(76)
            .map(|c| c.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join("\r\n")
    );
    let mut lat = Vec::with_capacity(n);
    for i in 0..n {
        let t = Instant::now();
        // PIPELINING : enveloppe d'un coup
        w.write_all(b"MAIL FROM:<banc@ext.fr>\r\nRCPT TO:<bob@test.local>\r\nDATA\r\n").await.unwrap();
        expect(&mut r, "250").await;
        expect(&mut r, "250").await;
        expect(&mut r, "354").await;
        w.write_all(format!("Message-ID: <charge-{i}-{}@ext.fr>\r\n", crate::store::testing::rand_u64()).as_bytes())
            .await
            .unwrap();
        w.write_all(body.as_bytes()).await.unwrap();
        w.write_all(b".\r\n").await.unwrap();
        expect(&mut r, "250").await;
        lat.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    w.write_all(b"QUIT\r\n").await.unwrap();
    lat
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn banc_serveur_mail() {
    crate::init_crypto();
    let n: usize = std::env::var("BANC_MESSAGES").ok().and_then(|v| v.parse().ok()).unwrap_or(10_000);
    let keep = std::env::var("BANC_DIR").ok();
    let external = std::env::var("BANC_API").ok();
    let tmp = crate::store::testing::TempDir::new("banc");
    let dir = keep.as_ref().map(std::path::PathBuf::from).unwrap_or_else(|| tmp.0.clone());
    println!("BANC mémoire au départ : {}", rss());

    // --- Remplissage (stockage local) ---------------------------------------------------------------------------
    if external.is_none() || std::env::var("BANC_FILL_ONLY").is_ok() {
        std::fs::create_dir_all(&dir).unwrap();
        let fresh = !dir.join("mail.db").exists();
        let store = if fresh { account::tests_support::sample(&dir) } else { crate::store::Store::open(&dir).unwrap() };
        let have: i64 = store
            .read_sync(|c| Ok(c.query_row("SELECT count(*) FROM emails WHERE account_id = 'a'", [], |r| r.get(0))?))
            .unwrap();
        if (have as usize) < n {
            let inbox = store.read_sync(|c| Ok(account::mailbox_by_role(c, "a", "inbox")?.unwrap())).unwrap();
            let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
            let (t, mut bytes) = (Instant::now(), 0usize);
            for i in have as usize..n {
                let m = message(&mut rng, i);
                bytes += m.len();
                let kw: Vec<String> = if i.is_multiple_of(4) { vec![] } else { vec!["$seen".into()] };
                store.append_sync("a", &m, &[inbox], &kw, Some(1_700_000_000 + i as i64 * 60), false).unwrap();
            }
            let secs = t.elapsed().as_secs_f64();
            println!(
                "BANC remplissage : {} messages ({:.1} Mio) en {:.1} s = {:.0} msg/s (fsync à chaque message)",
                n - have as usize,
                bytes as f64 / 1048576.0,
                secs,
                (n - have as usize) as f64 / secs
            );
        }
        drop(store);
        let db = std::fs::metadata(dir.join("mail.db")).map(|m| m.len()).unwrap_or(0);
        println!("BANC mail.db : {:.1} Mio", db as f64 / 1048576.0);
        if std::env::var("BANC_FILL_ONLY").is_ok() {
            return;
        }
    }

    // --- Cible : serveur dans ce processus, ou serveur externe --------------------------------------------------
    let (target, ctx) = match &external {
        Some(api) => (
            Target {
                api: api.clone(),
                smtp: std::env::var("BANC_SMTP").expect("BANC_SMTP").parse().expect("BANC_SMTP ip:port"),
                secret: std::env::var("BANC_SECRET").expect("BANC_SECRET"),
                http: reqwest::Client::new(),
            },
            None,
        ),
        None => {
            let mut cfg = crate::config::Config::test(&dir);
            cfg.trusted_networks = vec!["127.0.0.0/8".into()];
            let ctx = crate::serve::context(cfg).unwrap();
            let run = crate::serve::start(ctx.clone()).await.unwrap();
            println!("BANC mémoire, serveur démarré sur {n} messages : {}", rss());
            (
                Target {
                    api: format!("http://{}", run.api),
                    smtp: run.smtp,
                    secret: ctx.cfg.api_secret.clone(),
                    http: reqwest::Client::new(),
                },
                Some(ctx),
            )
        }
    };
    let session: Value = target
        .http
        .get(format!("{}/jmap/session", target.api))
        .bearer_auth(&target.secret)
        .header("X-Hub-User", "alice@test.local")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(session["accounts"]["a"].is_object(), "{session}");
    let boxes = target
        .post(&json!({ "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Mailbox/get", { "accountId": "a" }, "m"]] }))
        .await
        .0;
    let inbox = pick(&boxes, "m")["list"].as_array().unwrap().iter().find(|m| m["role"] == "inbox").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // --- JMAP : latences séquentielles ---------------------------------------------------------------------------
    let list = list_request(&inbox);
    for _ in 0..20 {
        target.post(&list).await;
    }
    let seq = |label: &'static str, body: Value, times: usize| {
        let target = &target;
        async move {
            let (mut d, mut size) = (Vec::new(), 0);
            for _ in 0..times {
                let t = Instant::now();
                size = target.post(&body).await.1;
                d.push(t.elapsed().as_secs_f64() * 1000.0);
            }
            println!("BANC JMAP {label:<34} p50 {:>6.2} ms  p95 {:>6.2} ms  ({size} octets)", pct(d.clone(), 0.5), pct(d, 0.95));
        }
    };
    seq("liste (50 fils, total)", list.clone(), 300).await;
    let (first, _) = target.post(&list).await;
    let thread = pick(&first, "g")["list"][0]["threadId"].as_str().unwrap().to_string();
    seq(
        "conversation (corps compris)",
        json!({ "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [
            ["Thread/get", { "accountId": "a", "ids": [thread] }, "t"],
            ["Email/get", { "accountId": "a", "#ids": { "resultOf": "t", "name": "Thread/get", "path": "/list/*/emailIds" },
              "properties": ["id", "subject", "from", "textBody", "htmlBody", "attachments", "bodyValues"],
              "fetchTextBodyValues": true, "fetchHTMLBodyValues": true, "maxBodyValueBytes": 1000000 }, "g"]]}),
        200,
    )
    .await;
    seq(
        "recherche plein texte",
        json!({ "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [
            ["Email/query", { "accountId": "a", "filter": { "text": "facture budget" }, "collapseThreads": true, "limit": 50, "calculateTotal": true }, "q"]]}),
        200,
    )
    .await;
    seq(
        "non lus du dossier",
        json!({ "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [
            ["Email/query", { "accountId": "a", "filter": { "operator": "AND", "conditions": [{ "inMailbox": inbox }, { "notKeyword": "$seen" }] },
              "collapseThreads": true, "limit": 50, "calculateTotal": true }, "q"]]}),
        200,
    )
    .await;
    seq(
        "dossiers et compteurs",
        json!({ "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [["Mailbox/get", { "accountId": "a" }, "m"]] }),
        200,
    )
    .await;

    // --- JMAP : débit, 50 connexions × 100 requêtes « liste » ---------------------------------------------------
    let t = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..50 {
        let (api, secret, body) = (target.api.clone(), target.secret.clone(), list.clone());
        tasks.push(tokio::spawn(async move {
            let http = reqwest::Client::new();
            for _ in 0..100 {
                let r = http
                    .post(format!("{api}/jmap/"))
                    .bearer_auth(&secret)
                    .header("X-Hub-User", "alice@test.local")
                    .json(&body)
                    .send()
                    .await
                    .unwrap();
                assert!(r.status().is_success());
                r.bytes().await.unwrap();
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let secs = t.elapsed().as_secs_f64();
    println!("BANC JMAP débit, 50 connexions × 100 listes : {:.0} req/s ({secs:.2} s)", 5000.0 / secs);
    if ctx.is_some() {
        println!("BANC mémoire après la charge JMAP : {}", rss());
    }

    // --- SMTP entrant : 20 connexions × 50 messages de 10 Kio --------------------------------------------------
    let t = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let addr = target.smtp;
        tasks.push(tokio::spawn(async move { smtp_client(addr, 50, 10_240).await }));
    }
    let mut lat = Vec::new();
    for t in tasks {
        lat.extend(t.await.unwrap());
    }
    let secs = t.elapsed().as_secs_f64();
    println!(
        "BANC SMTP entrant, 20 connexions × 50 messages de 10 Kio : {:.0} msg/s ({secs:.2} s), par message p50 {:.2} ms p95 {:.2} ms",
        1000.0 / secs,
        pct(lat.clone(), 0.5),
        pct(lat, 0.95)
    );
    if let Some(ctx) = &ctx {
        let got: i64 = ctx
            .store
            .read_sync(|c| Ok(c.query_row("SELECT count(*) FROM emails WHERE account_id = 'b'", [], |r| r.get(0))?))
            .unwrap();
        assert!(got >= 1000, "{got} messages livrés à bob");
        println!("BANC mémoire après la charge SMTP : {}", rss());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
}
