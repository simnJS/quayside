//! Tests de la migration contre un faux Stalwart (routeur axum sur 127.0.0.1) : session, `x:Domain` / `x:Account`
//! (query paginée par ancre + get), Mailbox/get, Email/query paginé (pages plafonnées), Email/get (429 au premier
//! appel), Identity/get, téléchargements, et pour le retour arrière envoi de blob + Email/import.

use super::*;
use crate::store::account;
use crate::store::testing::TempDir;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path as P, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use std::collections::BTreeMap;

const KEY: &str = "cle-secrete-ne-pas-journaliser-42";

#[derive(Clone)]
struct FakeEmail {
    id: String,
    blob: String,
    thread: String,
    mailboxes: Vec<String>,
    keywords: Vec<String>,
    received: String,
    raw: Vec<u8>,
}

#[derive(Default)]
struct FakeState {
    domains: Vec<Value>,
    accounts: Vec<Value>,
    mailboxes: BTreeMap<String, Vec<Value>>,
    emails: BTreeMap<String, Vec<FakeEmail>>,
    identities: BTreeMap<String, Vec<Value>>,
    /// Premier Email/get : 429 (nouvel essai attendu)
    fail_get_once: bool,
    hits_429: usize,
    /// Prochaines requêtes refusées (403 : clé refusée, sans nouvel essai)
    deny_next: usize,
    /// Téléchargements en panne (500 à chaque fois)
    broken: HashSet<String>,
    uploads: BTreeMap<String, Vec<u8>>,
    imported: Vec<(String, FakeEmail)>,
    counter: u64,
    in_flight: usize,
    max_in_flight: usize,
}

type Fake = Arc<Mutex<FakeState>>;

fn msg(id: &str, subject: &str, extra: &str) -> Vec<u8> {
    format!(
        "From: Ann <ann@exemple.fr>\r\nTo: alice@example.com\r\nSubject: {subject}\r\nMessage-ID: <{id}>\r\n{extra}\
         Date: Thu, 01 Oct 2026 10:00:00 +0200\r\n\r\nCorps du message {id}\r\n"
    )
    .into_bytes()
}

fn mb(id: &str, name: &str, role: Option<&str>, parent: Option<&str>, share: &[&str]) -> Value {
    let share: serde_json::Map<String, Value> = share.iter().map(|s| (s.to_string(), json!({ "mayReadItems": true }))).collect();
    json!({ "id": id, "name": name, "role": role, "parentId": parent, "sortOrder": 0, "shareWith": if share.is_empty() { Value::Null } else { Value::Object(share) } })
}

fn em(id: &str, thread: &str, boxes: &[&str], kw: &[&str], day: u32, raw: Vec<u8>) -> FakeEmail {
    FakeEmail {
        id: id.into(),
        blob: format!("B{id}"),
        thread: thread.into(),
        mailboxes: boxes.iter().map(|s| s.to_string()).collect(),
        keywords: kw.iter().map(|s| s.to_string()).collect(),
        received: format!("2026-10-{day:02}T10:00:00Z"),
        raw,
    }
}

/// 2 domaines ; alice@example.com (g, alias, partagée avec p), bob (p, quota, membre de l), carol (q, membre de l),
/// contact@example.org (l, équipe) ; admin@example.com (b, système, ignoré)
fn sample() -> FakeState {
    let mut s = FakeState {
        domains: vec![json!({ "id": "b", "name": "example.com" }), json!({ "id": "c", "name": "example.org" })],
        accounts: vec![
            json!({ "id": "b", "@type": "User", "name": "admin", "domainId": "b", "emailAddress": "admin@example.com", "description": "System administrator" }),
            json!({ "id": "g", "@type": "User", "name": "alice", "domainId": "b", "emailAddress": "alice@example.com", "description": "Alice",
                    "aliases": { "0": { "name": "postmaster", "domainId": "b", "enabled": true, "description": null },
                                 "1": { "name": "ancien", "domainId": "b", "enabled": false } },
                    "memberGroupIds": {}, "credentials": { "0": { "@type": "Password", "secret": "$argon2id$jamais-copie" } } }),
            json!({ "id": "p", "@type": "User", "name": "bob", "domainId": "c", "emailAddress": "bob@example.org",
                    "description": "Bob", "memberGroupIds": { "l": true }, "quota": 5000 }),
            json!({ "id": "q", "@type": "User", "name": "carol", "domainId": "c", "emailAddress": "carol@example.org",
                    "description": "Alice", "memberGroupIds": ["l"] }),
            json!({ "id": "l", "@type": "Group", "name": "contact", "domainId": "c", "emailAddress": "contact@example.org",
                    "description": "Contact" }),
        ],
        ..Default::default()
    };
    s.mailboxes.insert(
        "g".into(),
        vec![
            mb("g1", "Inbox", Some("inbox"), None, &["p"]),
            mb("g2", "Sent Items", Some("sent"), None, &[]),
            mb("g3", "Junk Mail", Some("junk"), None, &[]),
            mb("g4", "Projets", None, None, &["p"]),
            mb("g5", "2026", None, Some("g4"), &[]),
            mb("g6", "Archives", None, None, &[]),
            mb("g7", "Deleted Items", Some("trash"), None, &[]),
            mb("g8", "Temp", None, None, &[]),
        ],
    );
    s.mailboxes
        .insert("p".into(), vec![mb("p1", "Inbox", Some("inbox"), None, &[]), mb("p2", "Drafts", Some("drafts"), None, &[])]);
    s.mailboxes.insert("q".into(), vec![mb("q1", "Inbox", Some("inbox"), None, &[])]);
    s.mailboxes.insert("l".into(), vec![mb("l1", "Inbox", Some("inbox"), None, &[]), mb("l2", "Clients", None, None, &[])]);
    s.emails.insert(
        "g".into(),
        vec![
            em("e1", "T1", &["g1"], &["$seen"], 1, msg("1@x", "Projet", "")),
            em("e2", "T1", &["g1", "g5"], &["$seen", "$flagged"], 2, msg("2@x", "Re: Projet", "In-Reply-To: <1@x>\r\n")),
            em("e3", "T2", &["g5"], &[], 3, msg("3@x", "Budget", "")),
            em("e4", "T1", &["g2"], &["$seen"], 4, msg("4@x", "Re: Projet", "In-Reply-To: <2@x>\r\n")),
            em("e5", "T4", &["g6"], &["$seen"], 5, msg("5@x", "Vieux", "")),
            em("e6", "T5", &["g3"], &["$junk"], 6, msg("6@x", "Promo", "")),
            // Stalwart l'a mis dans un autre fil malgré la référence et le sujet : on garde son regroupement
            em("e7", "T3", &["g1"], &[], 7, msg("7@x", "Re: Projet", "References: <1@x>\r\n")),
        ],
    );
    s.emails.insert(
        "l".into(),
        vec![
            em("le1", "T6", &["l1"], &[], 8, msg("l1@x", "Devis", "")),
            em("le2", "T7", &["l2"], &["$seen"], 9, msg("l2@x", "Client", "")),
        ],
    );
    s.emails.insert("p".into(), vec![em("pe1", "T8", &["p2"], &["$draft", "$seen"], 10, msg("p1@x", "Brouillon", ""))]);
    s.identities.insert(
        "g".into(),
        vec![
            json!({ "id": "i1", "name": "Alice", "email": "alice@example.com", "replyTo": null, "textSignature": "-- \nAlice", "htmlSignature": "" }),
            json!({ "id": "i2", "name": "Postmaster", "email": "postmaster@example.com", "replyTo": [{ "name": null, "email": "alice@example.com" }],
                    "textSignature": "", "htmlSignature": "<b>pm</b>" }),
        ],
    );
    s.identities.insert("l".into(), vec![json!({ "id": "i3", "name": "Contact", "email": "contact@example.org" })]);
    s
}

/// Requête en cours (concurrence observée) : décrémentée à la fin
struct Flight(Fake);

impl Drop for Flight {
    fn drop(&mut self) {
        self.0.lock().unwrap().in_flight -= 1;
    }
}

async fn enter(f: &Fake, headers: &HeaderMap) -> Result<Flight, StatusCode> {
    {
        let mut st = f.lock().unwrap();
        if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(&format!("Bearer {KEY}")) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if st.deny_next > 0 {
            st.deny_next -= 1;
            return Err(StatusCode::FORBIDDEN);
        }
        st.in_flight += 1;
        st.max_in_flight = st.max_in_flight.max(st.in_flight);
    }
    let g = Flight(f.clone());
    tokio::time::sleep(Duration::from_millis(2)).await;
    Ok(g)
}

fn paginate(ids: Vec<String>, args: &Value, cap: usize) -> Value {
    let len = ids.len();
    let start = match args.get("anchor").and_then(Value::as_str) {
        Some(a) => ids.iter().position(|x| x == a).map_or(len, |i| i + args["anchorOffset"].as_u64().unwrap_or(0) as usize),
        None => args["position"].as_u64().unwrap_or(0) as usize,
    }
    .min(len);
    let limit = args["limit"].as_u64().map_or(cap, |l| l as usize).min(cap);
    let page = &ids[start..(start + limit).min(len)];
    let total = if args["calculateTotal"] == json!(true) { json!(len) } else { Value::Null };
    json!({ "ids": page, "position": start, "total": total })
}

fn email_json(e: &FakeEmail) -> Value {
    let set = |v: &[String]| Value::Object(v.iter().map(|k| (k.clone(), json!(true))).collect());
    json!({ "id": e.id, "blobId": e.blob, "threadId": e.thread, "mailboxIds": set(&e.mailboxes), "keywords": set(&e.keywords),
            "receivedAt": e.received, "size": e.raw.len() })
}

impl FakeState {
    fn method(&mut self, name: &str, a: &Value) -> Result<Value, &'static str> {
        let acc = a["accountId"].as_str().unwrap_or("").to_string();
        let ids: Vec<String> = a["ids"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
        let objects = |list: &Vec<Value>| -> Value {
            json!({ "list": list.iter().filter(|o| ids.contains(&o["id"].as_str().unwrap().to_string())).collect::<Vec<_>>() })
        };
        Ok(match name {
            "x:Domain/query" => paginate(self.domains.iter().map(|d| d["id"].as_str().unwrap().to_string()).collect(), a, 2),
            "x:Account/query" => paginate(self.accounts.iter().map(|d| d["id"].as_str().unwrap().to_string()).collect(), a, 2),
            "x:Domain/get" => objects(&self.domains),
            "x:Account/get" => objects(&self.accounts),
            "Mailbox/get" => {
                let emails = self.emails.get(&acc).cloned().unwrap_or_default();
                let list: Vec<Value> = self
                    .mailboxes
                    .get(&acc)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|mut m| {
                        let id = m["id"].as_str().unwrap().to_string();
                        m["totalEmails"] = json!(emails.iter().filter(|e| e.mailboxes.contains(&id)).count());
                        m
                    })
                    .collect();
                json!({ "list": list })
            }
            "Email/query" => paginate(self.emails.get(&acc).into_iter().flatten().map(|e| e.id.clone()).collect(), a, 3),
            "Email/get" => {
                let all = self.emails.get(&acc).cloned().unwrap_or_default();
                let list: Vec<Value> = ids.iter().filter_map(|i| all.iter().find(|e| &e.id == i)).map(email_json).collect();
                let not_found: Vec<&String> = ids.iter().filter(|i| !all.iter().any(|e| &e.id == *i)).collect();
                json!({ "list": list, "notFound": not_found })
            }
            "Identity/get" => json!({ "list": self.identities.get(&acc).cloned().unwrap_or_default() }),
            "Email/import" => {
                let r = &a["emails"]["r"];
                let blob = r["blobId"].as_str().unwrap_or("");
                let Some(raw) = self.uploads.get(blob).cloned() else {
                    return Ok(json!({ "notCreated": { "r": { "type": "blobNotFound" } } }));
                };
                self.counter += 1;
                let keys = |v: &Value| v.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();
                let e = FakeEmail {
                    id: format!("n{}", self.counter),
                    blob: format!("BN{}", self.counter),
                    thread: format!("TN{}", self.counter),
                    mailboxes: keys(&r["mailboxIds"]),
                    keywords: keys(&r["keywords"]),
                    received: r["receivedAt"].as_str().unwrap_or("").into(),
                    raw,
                };
                self.emails.entry(acc.clone()).or_default().push(e.clone());
                self.imported.push((acc, e.clone()));
                json!({ "created": { "r": { "id": e.id, "blobId": e.blob, "threadId": e.thread } } })
            }
            _ => return Err("unknownMethod"),
        })
    }
}

async fn api(State(f): State<Fake>, headers: HeaderMap, body: Bytes) -> Response {
    let _g = match enter(&f, &headers).await {
        Ok(g) => g,
        Err(s) => return s.into_response(),
    };
    let req: Value = serde_json::from_slice(&body).unwrap();
    let mut st = f.lock().unwrap();
    let mut out: Vec<Value> = Vec::new();
    for call in req["methodCalls"].as_array().unwrap() {
        let (name, mut args, id) = (call[0].as_str().unwrap(), call[1].clone(), call[2].clone());
        if let Some(r) = args.get("#ids").cloned() {
            let from = out.iter().find(|x| x[2] == r["resultOf"]).expect("référence arrière");
            args["ids"] = from[1]["ids"].clone();
        }
        if name == "Email/get" && st.fail_get_once {
            st.fail_get_once = false;
            st.hits_429 += 1;
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        out.push(match st.method(name, &args) {
            Ok(v) => json!([name, v, id]),
            Err(t) => json!(["error", { "type": t }, id]),
        });
    }
    Json(json!({ "methodResponses": out, "sessionState": "s" })).into_response()
}

async fn session(State(f): State<Fake>, headers: HeaderMap) -> Response {
    let _g = match enter(&f, &headers).await {
        Ok(g) => g,
        Err(s) => return s.into_response(),
    };
    Json(json!({ "capabilities": { "urn:ietf:params:jmap:core": { "maxObjectsInGet": 2, "maxConcurrentRequests": 4 } },
                 "apiUrl": "https://mail.exemple/jmap/", "accounts": {} }))
    .into_response()
}

async fn download(State(f): State<Fake>, headers: HeaderMap, P((acc, blob, _name)): P<(String, String, String)>) -> Response {
    let _g = match enter(&f, &headers).await {
        Ok(g) => g,
        Err(s) => return s.into_response(),
    };
    let st = f.lock().unwrap();
    if st.broken.contains(&blob) {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    match st.emails.get(&acc).into_iter().flatten().find(|e| e.blob == blob) {
        Some(e) => e.raw.clone().into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn upload(State(f): State<Fake>, headers: HeaderMap, P(acc): P<String>, body: Bytes) -> Response {
    let _g = match enter(&f, &headers).await {
        Ok(g) => g,
        Err(s) => return s.into_response(),
    };
    let mut st = f.lock().unwrap();
    st.counter += 1;
    let id = format!("U{}", st.counter);
    st.uploads.insert(id.clone(), body.to_vec());
    Json(json!({ "accountId": acc, "blobId": id, "type": "message/rfc822", "size": body.len() })).into_response()
}

async fn serve(f: Fake) -> String {
    let app = axum::Router::new()
        .route("/jmap/session", axum::routing::get(session))
        .route("/jmap/", axum::routing::post(api))
        .route("/jmap/download/{acc}/{blob}/{name}", axum::routing::get(download))
        .route("/jmap/upload/{acc}/", axum::routing::post(upload))
        .with_state(f);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

fn opts(url: &str) -> Options {
    let mut o = Options::new(url);
    o.retry_base = Duration::from_millis(5);
    o.default_quota = 1000;
    o.skip = vec!["admin@example.com".into()];
    o
}

/// (id, fil, date de réception) d'un message local d'après son Message-ID
fn local(store: &Store, acc: &str, msgid: &str) -> Option<(i64, i64, i64)> {
    let (acc, j) = (acc.to_string(), json!([msgid]).to_string());
    store
        .read_sync(|c| {
            Ok(c.query_row(
                "SELECT id, thread_id, received_at FROM emails WHERE account_id = ?1 AND message_id = ?2",
                params![acc, j],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?)
        })
        .unwrap()
}

fn count(store: &Store, acc: &str) -> i64 {
    let acc = acc.to_string();
    store.read_sync(|c| Ok(c.query_row("SELECT count(*) FROM emails WHERE account_id = ?1", [acc], |r| r.get(0))?)).unwrap()
}

fn kw(store: &Store, id: i64) -> Vec<String> {
    store.read_sync(|c| email::keywords(c, id)).unwrap().into_iter().collect()
}

/// Noms des dossiers locaux d'un message
fn boxes(store: &Store, id: i64) -> Vec<String> {
    store
        .read_sync(|c| {
            let mut st = c.prepare("SELECT m.name FROM email_mailboxes em JOIN mailboxes m ON m.id = em.mailbox_id WHERE em.email_id = ?1 ORDER BY m.name")?;
            Ok(st.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
        })
        .unwrap()
}

fn no_key(log: &Log) {
    for l in log.lines() {
        assert!(!l.contains(KEY), "clé dans le journal : {l}");
    }
}

#[tokio::test]
async fn import_complet_puis_relance() {
    let fake: Fake = Arc::new(Mutex::new(sample()));
    fake.lock().unwrap().fail_get_once = true;
    let url = serve(fake.clone()).await;
    let d = TempDir::new("import");
    let store = Store::open(&d.0).unwrap();
    let log = Log::default();
    let r = run(&opts(&url), KEY, Some(&store), &log).await.unwrap();
    assert!(r.ok(), "{:#?}\n{:#?}", r, log.lines());
    assert_eq!((r.src_total(), r.local_total()), (10, 10));
    {
        let f = fake.lock().unwrap();
        assert_eq!(f.hits_429, 1, "un 429 suivi d'un nouvel essai");
        assert!(f.max_in_flight <= 3, "concurrence {}", f.max_in_flight);
    }
    no_key(&log);

    // Boîtes : mêmes identifiants, compte système ignoré, quotas
    store
        .read_sync(|c| {
            assert!(account::by_id(c, "b")?.is_none(), "admin@example.com ignoré");
            let g = account::by_id(c, "g")?.unwrap();
            assert_eq!((g.address.as_str(), g.name.as_str(), g.kind, g.quota), ("alice@example.com", "Alice", Kind::User, 1000));
            assert_eq!(account::by_id(c, "l")?.unwrap().kind, Kind::Group);
            assert_eq!(account::by_id(c, "p")?.unwrap().quota, 5000);
            assert_eq!(account::domains(c)?, vec!["example.com", "example.org"]);
            // Alias activés seulement, équipes, partages
            assert_eq!(account::aliases_of(c, "g")?, vec!["postmaster@example.com"]);
            let members: Vec<String> = account::members_of(c, "l")?.into_iter().map(|a| a.id).collect();
            assert_eq!(members, vec!["p", "q"]);
            let grantees: Vec<String> = account::grantees_of(c, "g")?.into_iter().map(|a| a.id).collect();
            assert_eq!(grantees, vec!["p"]);
            // Identités de Stalwart à la place de l'identité par défaut
            let ids: Vec<(String, String, String, Option<String>)> = c
                .prepare("SELECT name, email, text_signature, reply_to FROM identities WHERE account_id = 'g' ORDER BY id")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<_>>()?;
            assert_eq!(ids.len(), 2);
            assert_eq!(ids[0].2, "-- \nAlice");
            assert!(ids[1].3.as_deref().unwrap().contains("alice@example.com"));
            let l: Vec<String> =
                c.prepare("SELECT name FROM identities WHERE account_id = 'l'")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            assert_eq!(l, vec!["Contact"]);
            let p: i64 = c.query_row("SELECT count(*) FROM identities WHERE account_id = 'p'", [], |r| r.get(0))?;
            assert_eq!(p, 1, "identité par défaut gardée si Stalwart n'en a pas");
            // Dossiers : rôles associés aux dossiers par défaut, « Archives » simple associé par son nom français, arborescence
            let n: i64 = c.query_row("SELECT count(*) FROM mailboxes WHERE account_id = 'g'", [], |r| r.get(0))?;
            assert_eq!(n, 9, "6 par défaut + Projets, 2026, Temp");
            let parent: String = c.query_row(
                "SELECT p.name FROM mailboxes m JOIN mailboxes p ON p.id = m.parent_id WHERE m.account_id = 'g' AND m.name = '2026'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(parent, "Projets");
            Ok(())
        })
        .unwrap();

    // Messages : dossiers, mots-clés, dates, contenu, fils de Stalwart
    assert_eq!((count(&store, "g"), count(&store, "l"), count(&store, "p"), count(&store, "q")), (7, 2, 1, 0));
    let (e1, t1, at1) = local(&store, "g", "1@x").unwrap();
    let (e2, t2, _) = local(&store, "g", "2@x").unwrap();
    let (_, t3, _) = local(&store, "g", "3@x").unwrap();
    let (_, t4, _) = local(&store, "g", "4@x").unwrap();
    let (_, t7, _) = local(&store, "g", "7@x").unwrap();
    assert_eq!(at1, client::parse_date("2026-10-01T10:00:00Z").unwrap());
    assert_eq!(kw(&store, e2), vec!["$flagged", "$seen"]);
    assert_eq!(boxes(&store, e2), vec!["2026", "Inbox"]);
    assert_eq!(boxes(&store, local(&store, "g", "5@x").unwrap().0), vec!["Archive"]);
    assert_eq!(boxes(&store, local(&store, "g", "6@x").unwrap().0), vec!["Junk"]);
    assert_eq!((t1 == t2, t1 == t4, t1 == t3, t1 == t7), (true, true, false, false), "regroupement de Stalwart gardé");
    let hash: String =
        store.read_sync(|c| Ok(c.query_row("SELECT blob FROM emails WHERE id = ?1", [e1], |r| r.get(0))?)).unwrap();
    assert_eq!(store.blobs().get(&hash).unwrap(), msg("1@x", "Projet", ""));
    assert_eq!(kw(&store, local(&store, "p", "p1@x").unwrap().0), vec!["$draft", "$seen"]);
    let g = r.accounts.iter().find(|a| a.id == "g").unwrap();
    assert!(g.checks.iter().any(|c| c.path == "Projets/2026" && c.src == 2 && c.local == 2), "{:?}", g.checks);

    // Relance : rien de nouveau, aucun doublon
    let log2 = Log::default();
    let r2 = run(&opts(&url), KEY, Some(&store), &log2).await.unwrap();
    assert!(r2.ok());
    assert_eq!(r2.accounts.iter().map(|a| (a.copied, a.already)).fold((0, 0), |s, x| (s.0 + x.0, s.1 + x.1)), (0, 10));
    assert_eq!((count(&store, "g"), count(&store, "l"), count(&store, "p")), (7, 2, 1));
    let n: i64 =
        store.read_sync(|c| Ok(c.query_row("SELECT count(*) FROM mailboxes WHERE account_id = 'g'", [], |r| r.get(0))?)).unwrap();
    assert_eq!(n, 9);
    no_key(&log2);
}

#[tokio::test]
async fn sync_new_puis_miroir() {
    let fake: Fake = Arc::new(Mutex::new(sample()));
    let url = serve(fake.clone()).await;
    let d = TempDir::new("miroir");
    let store = Store::open(&d.0).unwrap();
    assert!(run(&opts(&url), KEY, Some(&store), &Log::default()).await.unwrap().ok());
    {
        let mut f = fake.lock().unwrap();
        let g = f.emails.get_mut("g").unwrap();
        g.push(em("e8", "T9", &["g1"], &[], 20, msg("8@x", "Nouveau", "")));
        g.iter_mut().find(|e| e.id == "e1").unwrap().keywords = vec!["$answered".into()];
        g.iter_mut().find(|e| e.id == "e3").unwrap().mailboxes = vec!["g4".into()];
        g.retain(|e| e.id != "e5");
        let boxes = f.mailboxes.get_mut("g").unwrap();
        for b in boxes.iter_mut() {
            b["shareWith"] = Value::Null;
        }
        boxes.iter_mut().find(|b| b["id"] == "g4").unwrap()["name"] = json!("Projets 2026");
        boxes.retain(|b| b["id"] != "g8");
        let accounts = &mut f.accounts;
        accounts.iter_mut().find(|a| a["id"] == "g").unwrap()["aliases"] = json!({});
        accounts.iter_mut().find(|a| a["id"] == "q").unwrap()["memberGroupIds"] = json!([]);
    }
    // --sync new : ajoute seulement
    let mut o = opts(&url);
    o.mode = Mode::New;
    let r = run(&o, KEY, Some(&store), &Log::default()).await.unwrap();
    assert!(r.ok());
    assert!(local(&store, "g", "8@x").is_some());
    assert!(local(&store, "g", "5@x").is_some(), "rien n'est supprimé en --sync new");
    assert_eq!(kw(&store, local(&store, "g", "1@x").unwrap().0), vec!["$seen"]);
    assert_eq!(store.read_sync(|c| account::aliases_of(c, "g")).unwrap().len(), 1);

    // --sync mirror : Stalwart fait foi
    o.mode = Mode::Mirror;
    let log = Log::default();
    let r = run(&o, KEY, Some(&store), &log).await.unwrap();
    assert!(r.ok(), "{:#?}", log.lines());
    let g = r.accounts.iter().find(|a| a.id == "g").unwrap();
    assert_eq!((g.updated, g.deleted, g.src_total, g.local_total), (2, 1, 7, 7));
    assert_eq!(kw(&store, local(&store, "g", "1@x").unwrap().0), vec!["$answered"]);
    assert_eq!(boxes(&store, local(&store, "g", "3@x").unwrap().0), vec!["Projets 2026"]);
    assert!(local(&store, "g", "5@x").is_none(), "supprimé chez Stalwart, supprimé ici");
    assert_eq!(count(&store, "g"), 7);
    store
        .read_sync(|c| {
            assert!(account::aliases_of(c, "g")?.is_empty());
            assert!(account::grantees_of(c, "g")?.is_empty());
            let members: Vec<String> = account::members_of(c, "l")?.into_iter().map(|a| a.id).collect();
            assert_eq!(members, vec!["p"]);
            let temp: i64 =
                c.query_row("SELECT count(*) FROM mailboxes WHERE account_id = 'g' AND name = 'Temp'", [], |r| r.get(0))?;
            assert_eq!(temp, 0, "dossier vide supprimé chez Stalwart");
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn essai_a_blanc_et_ligne_de_commande() {
    let fake: Fake = Arc::new(Mutex::new(sample()));
    let url = serve(fake).await;
    let d = TempDir::new("blanc");
    let data = d.0.join("data");
    let key_file = d.0.join("stalwart-cli.env");
    std::fs::write(&key_file, format!("STALWART_URL=http://stalwart:8080\nSTALWART_TOKEN={KEY}\n")).unwrap();
    let log = Log::default();
    let mut o = opts(&url);
    o.dry_run = true;
    let r = run(&o, KEY, None, &log).await.unwrap();
    assert!(r.ok());
    assert_eq!((r.src_total(), r.local_total()), (10, 0));
    assert_eq!(r.accounts.iter().map(|a| a.copied).sum::<usize>(), 10, "à copier");
    no_key(&log);
    // Par la ligne de commande : rien n'est créé
    let mut cfg = Config::test(&data);
    cfg.default_quota = 0;
    let args: Vec<String> =
        ["--from", &url, "--key-file", key_file.to_str().unwrap(), "--dry-run"].iter().map(|s| s.to_string()).collect();
    cli(cfg.clone(), args).await.unwrap();
    assert!(!data.join("mail.db").exists(), "essai à blanc : aucun fichier écrit");
    // Essai à blanc sur un stockage existant : il ne change pas
    let store = Store::open(&data).unwrap();
    let args: Vec<String> =
        ["--from", &url, "--key-file", key_file.to_str().unwrap(), "--dry-run"].iter().map(|s| s.to_string()).collect();
    cli(cfg, args).await.unwrap();
    assert!(store.read_sync(account::all).unwrap().is_empty());
}

#[tokio::test]
async fn perimetre_par_domaine() {
    let fake: Fake = Arc::new(Mutex::new(sample()));
    let url = serve(fake).await;
    let d = TempDir::new("perimetre");
    let store = Store::open(&d.0).unwrap();
    let mut o = opts(&url);
    o.domains = Some(vec!["example.org".into()]);
    let r = run(&o, KEY, Some(&store), &Log::default()).await.unwrap();
    assert!(r.ok());
    assert_eq!(r.src_total(), 3);
    store
        .read_sync(|c| {
            assert_eq!(account::domains(c)?, vec!["example.org"], "example.com reste chez Stalwart (livraison locale)");
            assert!(account::by_id(c, "g")?.is_none());
            assert_eq!(account::members_of(c, "l")?.len(), 2);
            assert!(account::grantees_of(c, "p")?.is_empty());
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn ecart_detecte() {
    let fake: Fake = Arc::new(Mutex::new(sample()));
    fake.lock().unwrap().broken.insert("Be3".into());
    let url = serve(fake).await;
    let d = TempDir::new("ecart");
    let key_file = d.0.join("cle");
    std::fs::write(&key_file, format!("{KEY}\n")).unwrap();
    let store = Store::open(&d.0.join("data")).unwrap();
    let log = Log::default();
    let r = run(&opts(&url), KEY, Some(&store), &log).await.unwrap();
    assert!(!r.ok());
    let g = r.accounts.iter().find(|a| a.id == "g").unwrap();
    assert_eq!((g.failed, g.copied), (1, 6));
    assert!(g.checks.iter().any(|c| c.path == "Projets/2026" && c.src == 2 && c.local == 1));
    assert!(log.lines().iter().any(|l| l.contains("DIFFERENCE")), "{:#?}", log.lines());
    no_key(&log);
    // Code de sortie non nul
    let args: Vec<String> = ["--from", &url, "--key-file", key_file.to_str().unwrap()].iter().map(|s| s.to_string()).collect();
    let e = cli(Config::test(&d.0.join("data")), args).await.unwrap_err();
    assert!(e.to_string().contains("differences"), "{e}");
    assert!(!format!("{e:#}").contains(KEY));
}

#[tokio::test]
async fn retour_arriere() {
    let fake: Fake = Arc::new(Mutex::new(sample()));
    let url = serve(fake.clone()).await;
    let d = TempDir::new("retour");
    let store = Store::open(&d.0).unwrap();
    assert!(run(&opts(&url), KEY, Some(&store), &Log::default()).await.unwrap().ok());
    // Après la bascule : deux messages arrivés ici (boîte de réception de g, dossier « Clients » de l), un ancien
    let now = crate::store::now();
    let (inbox, clients) = store
        .read_sync(|c| {
            let inbox = account::mailbox_by_role(c, "g", "inbox")?.unwrap();
            let clients: i64 =
                c.query_row("SELECT id FROM mailboxes WHERE account_id = 'l' AND name = 'Clients'", [], |r| r.get(0))?;
            Ok((inbox, clients))
        })
        .unwrap();
    store.append_sync("g", &msg("r1@x", "Arrivé après", ""), &[inbox], &["$seen".into()], Some(now - 60), true).unwrap();
    store.append_sync("l", &msg("r2@x", "Client après", ""), &[clients], &[], Some(now - 30), true).unwrap();
    store.append_sync("g", &msg("old@x", "Avant", ""), &[inbox], &[], Some(now - 3 * 86400), true).unwrap();
    let mut o = opts(&url);
    o.reverse_since = Some(now - 3600);
    let log = Log::default();
    let r = reverse(&o, KEY, &store, &log).await.unwrap();
    assert!(r.ok(), "{:#?}", log.lines());
    assert_eq!((r.to_push(), r.pushed()), (2, 2));
    {
        let f = fake.lock().unwrap();
        assert_eq!(f.imported.len(), 2);
        let g = f.imported.iter().find(|(a, _)| a == "g").unwrap();
        assert_eq!((g.1.mailboxes.clone(), g.1.keywords.clone()), (vec!["g1".to_string()], vec!["$seen".to_string()]));
        assert_eq!(g.1.raw, msg("r1@x", "Arrivé après", ""));
        assert_eq!(client::parse_date(&g.1.received), Some(now - 60));
        let l = f.imported.iter().find(|(a, _)| a == "l").unwrap();
        assert_eq!(l.1.mailboxes, vec!["l2".to_string()]);
    }
    no_key(&log);
    // Seconde exécution : rien à repousser ; un import ensuite ne recopie pas les messages repoussés
    let r2 = reverse(&o, KEY, &store, &Log::default()).await.unwrap();
    assert_eq!((r2.to_push(), r2.pushed()), (0, 0));
    assert_eq!(fake.lock().unwrap().imported.len(), 2);
    let mut n = opts(&url);
    n.mode = Mode::New;
    let r3 = run(&n, KEY, Some(&store), &Log::default()).await.unwrap();
    assert!(r3.ok());
    assert_eq!(r3.accounts.iter().map(|a| a.copied).sum::<usize>(), 0);
    assert_eq!(count(&store, "g"), 9);
}

#[tokio::test]
async fn boucle_every() {
    let fake: Fake = Arc::new(Mutex::new(sample()));
    // Première passe refusée (403, pas de nouvel essai) : journalisée, la boucle continue
    fake.lock().unwrap().deny_next = 1;
    let url = serve(fake).await;
    let d = TempDir::new("every");
    let store = Store::open(&d.0).unwrap();
    let mut o = opts(&url);
    o.mode = Mode::New;
    o.every = Some(1);
    let log = Log::default();
    let stop = tokio::time::sleep(Duration::from_millis(1500));
    run_every(&o, KEY, Some(&store), &log, Duration::from_millis(50), stop).await;
    let lines = log.lines();
    assert!(lines.iter().any(|l| l.contains("pass 1 failed")), "{lines:#?}");
    assert!(lines.last().unwrap().starts_with("stop requested after"), "{lines:#?}");
    assert_eq!(count(&store, "g"), 7, "les passes suivantes ont copié");
    no_key(&log);
}

#[test]
fn arguments_et_cle() {
    let a = |v: &[&str]| parse_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    let (o, k) =
        a(&["--from", "http://stalwart:8080", "--key-file", "/k", "--domains", "example.net", "--sync", "new", "--every", "60"])
            .unwrap();
    assert_eq!(
        (o.mode, o.every, o.domains.as_deref(), k.to_str()),
        (Mode::New, Some(60), Some(&["example.net".to_string()][..]), Some("/k"))
    );
    let (o, _) =
        a(&["--from", "u", "--key-file", "k", "--reverse", "--since", "2026-10-28T09:00:00Z", "--accounts", "a@x.fr"]).unwrap();
    assert_eq!(o.reverse_since, client::parse_date("2026-10-28T09:00:00Z"));
    assert!(o.skip.is_empty(), "nothing is skipped by default");
    let (o, _) = a(&["--from", "u", "--key-file", "k", "--skip", "Admin@example.com,b@example.org"]).unwrap();
    assert_eq!(o.skip, ["admin@example.com", "b@example.org"]);
    assert!(!o.in_scope("admin@example.com") && o.in_scope("a@example.com"));
    assert!(a(&["--key-file", "k"]).is_err(), "--from manquant");
    assert!(a(&["--from", "u"]).is_err(), "--key-file manquant");
    assert!(a(&["--from", "u", "--key-file", "k", "--every", "60"]).is_err(), "--every sans --sync");
    assert!(a(&["--from", "u", "--key-file", "k", "--reverse"]).is_err(), "--reverse sans --since");
    assert!(a(&["--from", "u", "--key-file", "k", "--sync", "tout"]).is_err());
    assert!(a(&["--from", "u", "--key-file", "k", "--accounts", "a@x", "--domains", "x"]).is_err());
    assert!(a(&["--from", "u", "--key-file", "k", "--concurrency", "9"]).is_err());
    assert!(a(&["--from", "u", "--key-file", "k", "--reverse", "--since", "2026-10-28T09:00:00Z", "--sync", "new"]).is_err());
    let d = TempDir::new("cle");
    let f = d.0.join("k");
    for (text, ok) in [
        ("STALWART_API_KEY=abc\n", true),
        ("# commentaire\nSTALWART_URL=http://x\nSTALWART_TOKEN=\"abc\"\n", true),
        ("abc\n", true),
        ("A=1\nB=2\n", false),
        ("", false),
    ] {
        std::fs::write(&f, text).unwrap();
        let r = read_key(&f);
        assert_eq!(r.as_deref().ok(), ok.then_some("abc"), "{text:?}");
        if let Err(e) = r {
            assert!(!e.to_string().contains("B=2"), "le contenu du fichier n'est jamais affiché");
        }
    }
    assert_eq!(human(999), "999 B");
    assert_eq!(human(3 * 1024 * 1024 + 400 * 1024), "3.4 MiB");
}
