//! Tests de bout en bout du JMAP, par le routeur axum, avec exactement les requêtes du webmail
//! (`web/src/lib/jmap.ts`, `web/src/app/mail/mail-data.ts`).
//!
//! Jeu d'essai : alice (a, boîte perso), membre de l'équipe (g) ; la boîte de bob (b) est partagée avec elle ;
//! carol (c) n'a rien à voir.

use crate::SharedCtx;
use crate::config::Config;
use crate::ids;
use crate::memory::{Allowance, OVERHEAD, TRANSFER};
use crate::store::account::{self, Kind, NewAccount};
use crate::store::testing::TempDir;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use futures_util::StreamExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const SUB: &str = "urn:ietf:params:jmap:submission";
const QUOTA: &str = "urn:ietf:params:jmap:quota";
const LIST_PROPS: [&str; 11] =
    ["id", "threadId", "mailboxIds", "keywords", "from", "to", "subject", "receivedAt", "preview", "hasAttachment", "size"];
const MAILBOX_PROPS: [&str; 10] =
    ["id", "name", "parentId", "role", "sortOrder", "totalEmails", "unreadEmails", "totalThreads", "unreadThreads", "myRights"];

struct T {
    _dir: TempDir,
    ctx: SharedCtx,
    app: Router,
    e1: String,
    e2: String,
    e3: String,
}

fn full_props() -> Vec<&'static str> {
    let mut p = LIST_PROPS.to_vec();
    p.extend([
        "cc",
        "bcc",
        "replyTo",
        "sentAt",
        "messageId",
        "inReplyTo",
        "references",
        "textBody",
        "htmlBody",
        "attachments",
        "bodyValues",
    ]);
    p
}

fn simple(id: &str, subject: &str, extra: &str, body: &str) -> Vec<u8> {
    format!(
        "From: Bob Ext <bob@ext.fr>\r\nTo: alice@test.local\r\nSubject: {subject}\r\nMessage-ID: <{id}>\r\n{extra}\
         Date: Tue, 27 Oct 2026 10:00:00 +0100\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
    )
    .into_bytes()
}

const FACTURE: &str = "From: Compta <compta@fournisseur.fr>\r\nTo: alice@test.local\r\nSubject: Facture d'octobre\r\n\
Message-ID: <3@x>\r\nDate: Tue, 27 Oct 2026 11:00:00 +0100\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\nContent-Type: multipart/alternative; boundary=a\r\n\r\n\
--a\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nVoici la facture.\r\n--a\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
<p>Voici la <b>facture</b>.</p>\r\n--a--\r\n--m\r\nContent-Type: application/pdf; name=devis.pdf\r\n\
Content-Disposition: attachment; filename=devis.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQ=\r\n--m--\r\n";

fn mailbox(t: &T, account: &str, role: &str) -> String {
    let (a, r) = (account.to_string(), role.to_string());
    ids::mailbox(t.ctx.store.read_sync(move |c| Ok(account::mailbox_by_role(c, &a, &r)?.unwrap())).unwrap())
}

fn setup() -> T {
    setup_with(Allowance::default())
}

fn setup_with(memory: Allowance) -> T {
    crate::init_crypto();
    let dir = TempDir::new("jmap");
    drop(account::tests_support::sample(&dir.0));
    let mut ctx = crate::serve::context(Config::test(&dir.0)).unwrap();
    std::sync::Arc::get_mut(&mut ctx).unwrap().memory = memory.into();
    ctx.store
        .write_sync(|tx| {
            account::create(
                tx,
                NewAccount { id: Some("c"), address: "carol@test.local", kind: Kind::User, name: "Carol", quota: 0 },
            )?;
            account::set_member(tx, "g", "a", true)?;
            account::set_share(tx, "b", "a", true)?;
            Ok(())
        })
        .unwrap();
    let inbox = ctx.store.read_sync(|c| Ok(account::mailbox_by_role(c, "a", "inbox")?.unwrap())).unwrap();
    let s = &ctx.store;
    let e1 = s.append_sync("a", &simple("1@x", "Projet", "", "Premier message"), &[inbox], &[], Some(1_000_000), true).unwrap();
    let e2 = s
        .append_sync(
            "a",
            &simple("2@x", "Re: Projet", "In-Reply-To: <1@x>\r\n", "Réponse"),
            &[inbox],
            &["$seen".into()],
            Some(2_000_000),
            true,
        )
        .unwrap();
    let e3 = s.append_sync("a", FACTURE.as_bytes(), &[inbox], &["$flagged".into()], Some(3_000_000), true).unwrap();
    let ginbox = ctx.store.read_sync(|c| Ok(account::mailbox_by_role(c, "g", "inbox")?.unwrap())).unwrap();
    s.append_sync("g", &simple("4@x", "Équipe", "", "Pour l'équipe"), &[ginbox], &[], Some(1_500_000), true).unwrap();
    assert_eq!(e1.thread_id, e2.thread_id);
    let app = super::router(ctx.clone());
    T { _dir: dir, ctx, app, e1: ids::email(e1.id), e2: ids::email(e2.id), e3: ids::email(e3.id) }
}

async fn send(t: &T, req: Request<Body>) -> (StatusCode, Value) {
    let res = t.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), 64 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn req(t: &T, method: &str, uri: &str, user: Option<&str>, body: Body) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri).header("Authorization", format!("Bearer {}", t.ctx.cfg.api_secret));
    if let Some(u) = user {
        b = b.header("X-Hub-User", u);
    }
    b.body(body).unwrap()
}

async fn jmap(t: &T, user: &str, using: &[&str], calls: Value) -> Value {
    let body = json!({ "using": using, "methodCalls": calls }).to_string();
    let (s, v) = send(t, req(t, "POST", "/jmap/", Some(user), Body::from(body))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

/// Réponse d'un appel par son identifiant (comme `pick` du frontend), sans erreur de méthode
fn pick<'a>(v: &'a Value, id: &str) -> &'a Value {
    let r = v["methodResponses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r[2] == id)
        .unwrap_or_else(|| panic!("réponse {id} absente : {v}"));
    assert_ne!(r[0], "error", "erreur de méthode : {r}");
    &r[1]
}

fn error_of<'a>(v: &'a Value, id: &str) -> &'a str {
    let r = v["methodResponses"].as_array().unwrap().iter().find(|r| r[2] == id).unwrap();
    assert_eq!(r[0], "error", "{r}");
    r[1]["type"].as_str().unwrap()
}

const ALICE: &str = "alice@test.local";

#[tokio::test]
async fn session_et_refus() {
    let t = setup();
    let (s, v) = send(&t, req(&t, "GET", "/jmap/session", Some("Alice@Test.local"), Body::empty())).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["username"], ALICE);
    assert_eq!(v["apiUrl"], "/jmap/");
    assert_eq!(v["primaryAccounts"][MAIL], "a");
    assert_eq!(v["capabilities"][CORE]["maxSizeUpload"], 50_000_000);
    let accs = v["accounts"].as_object().unwrap();
    assert_eq!(accs.len(), 3);
    assert_eq!(accs["a"]["isPersonal"], true);
    assert_eq!(accs["g"]["isPersonal"], false);
    assert_eq!(accs["g"]["name"], "equipe@test.local");
    assert!(accs["a"]["accountCapabilities"][SUB].is_object() && accs["g"]["accountCapabilities"][SUB].is_object());
    assert!(accs["b"]["accountCapabilities"].get(SUB).is_none(), "boîte partagée : pas d'envoi");
    assert!(accs["b"]["accountCapabilities"][MAIL].is_object() && accs["b"]["accountCapabilities"][QUOTA].is_object());
    assert!(v["eventSourceUrl"].as_str().unwrap().contains("{types}"));
    // Refus : sans secret, faux secret, boîte inconnue, boîte d'équipe
    let no_secret = Request::get("/jmap/session").header("X-Hub-User", ALICE).body(Body::empty()).unwrap();
    assert_eq!(send(&t, no_secret).await.0, StatusCode::UNAUTHORIZED);
    let bad = Request::get("/jmap/session")
        .header("X-Hub-User", ALICE)
        .header("Authorization", "Bearer faux")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&t, bad).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(&t, req(&t, "GET", "/jmap/session", Some("inconnu@test.local"), Body::empty())).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&t, req(&t, "GET", "/jmap/session", Some("equipe@test.local"), Body::empty())).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(send(&t, req(&t, "GET", "/jmap/session", None, Body::empty())).await.0, StatusCode::FORBIDDEN);
    let calls = json!([["Mailbox/get", { "accountId": "a" }, "m"]]).to_string();
    let r = req(&t, "POST", "/jmap/", Some("inconnu@test.local"), Body::from(calls));
    assert_eq!(send(&t, r).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn erreurs_de_requete() {
    let t = setup();
    let (s, v) = send(&t, req(&t, "POST", "/jmap/", Some(ALICE), Body::from("pas du json"))).await;
    assert_eq!((s, v["type"].as_str()), (StatusCode::BAD_REQUEST, Some("urn:ietf:params:jmap:error:notJSON")));
    let body = json!({ "using": ["urn:inconnu"], "methodCalls": [] }).to_string();
    let (s, v) = send(&t, req(&t, "POST", "/jmap/", Some(ALICE), Body::from(body))).await;
    assert_eq!((s, v["type"].as_str()), (StatusCode::BAD_REQUEST, Some("urn:ietf:params:jmap:error:unknownCapability")));
    let many: Vec<Value> = (0..40).map(|i| json!(["Core/echo", {}, i.to_string()])).collect();
    let body = json!({ "using": [CORE], "methodCalls": many }).to_string();
    let (s, v) = send(&t, req(&t, "POST", "/jmap/", Some(ALICE), Body::from(body))).await;
    assert_eq!((s, v["type"].as_str()), (StatusCode::BAD_REQUEST, Some("urn:ietf:params:jmap:error:limit")));
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([
            ["Core/echo", { "x": 1 }, "echo"],
            ["Email/inconnue", { "accountId": "a" }, "u"],
            ["Email/changes", { "accountId": "a", "sinceState": "1" }, "ch"],
            ["Email/get", { "accountId": "a", "#ids": { "resultOf": "absent", "name": "Email/query", "path": "/ids" } }, "ref"],
            // Compte de carol : invisible pour alice
            ["Mailbox/get", { "accountId": "c" }, "carol"],
            ["Email/query", { "accountId": "a", "filter": { "header": ["X-Spam", "oui"] } }, "f"],
            ["Email/query", { "accountId": "a", "sort": [{ "property": "from" }] }, "s"]
        ]),
    )
    .await;
    assert_eq!(pick(&v, "echo")["x"], 1);
    assert_eq!(error_of(&v, "u"), "unknownMethod");
    assert_eq!(error_of(&v, "ch"), "cannotCalculateChanges");
    assert_eq!(error_of(&v, "ref"), "invalidResultReference");
    assert_eq!(error_of(&v, "carol"), "accountNotFound");
    assert_eq!(error_of(&v, "f"), "unsupportedFilter");
    assert_eq!(error_of(&v, "s"), "unsupportedSort");
    assert!(v["sessionState"].is_string());
}

#[tokio::test]
async fn dossiers_et_liste_comme_le_webmail() {
    let t = setup();
    // loadAllMailboxes : un Mailbox/get par compte, une requête
    let calls: Vec<Value> = ["a", "g", "b"]
        .iter()
        .enumerate()
        .map(|(j, a)| json!(["Mailbox/get", { "accountId": a, "properties": MAILBOX_PROPS }, format!("m{j}")]))
        .collect();
    let v = jmap(&t, ALICE, &[CORE, MAIL], json!(calls)).await;
    let boxes = pick(&v, "m0")["list"].as_array().unwrap();
    assert_eq!(boxes.len(), 6);
    let inbox = boxes.iter().find(|m| m["role"] == "inbox").unwrap();
    assert_eq!((inbox["totalEmails"].as_i64(), inbox["unreadEmails"].as_i64()), (Some(3), Some(2)));
    assert_eq!((inbox["totalThreads"].as_i64(), inbox["unreadThreads"].as_i64()), (Some(2), Some(2)));
    assert_eq!(inbox["myRights"]["mayRename"], true);
    assert!(inbox.get("isSubscribed").is_none(), "seulement les propriétés demandées");
    let b = pick(&v, "m2")["list"].as_array().unwrap();
    assert_eq!(b[0]["myRights"]["mayRename"], false);
    assert_eq!(b[0]["myRights"]["maySubmit"], false);
    assert_eq!(pick(&v, "m1")["list"].as_array().unwrap().iter().find(|m| m["role"] == "inbox").unwrap()["totalEmails"], 1);
    let inbox_id = inbox["id"].as_str().unwrap().to_string();

    // loadList : liste repliée par conversation + taille des fils
    let list = |filter: Value| {
        json!([
            ["Email/query", { "accountId": "a", "filter": filter, "sort": [{ "property": "receivedAt", "isAscending": false }],
                "collapseThreads": true, "position": 0, "limit": 50, "calculateTotal": true }, "q"],
            ["Email/get", { "accountId": "a", "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" }, "properties": LIST_PROPS }, "g"],
            ["Thread/get", { "accountId": "a", "#ids": { "resultOf": "g", "name": "Email/get", "path": "/list/*/threadId" } }, "t"]
        ])
    };
    let v = jmap(&t, ALICE, &[CORE, MAIL], list(json!({ "inMailbox": inbox_id }))).await;
    let q = pick(&v, "q");
    assert_eq!(q["ids"], json!([t.e3, t.e2]), "le fil 1-2 n'apparaît qu'une fois, par son message le plus récent");
    assert_eq!(q["total"], 2);
    let emails = pick(&v, "g")["list"].as_array().unwrap();
    let e3 = emails.iter().find(|e| e["id"] == t.e3).unwrap();
    assert_eq!(e3["subject"], "Facture d'octobre");
    assert_eq!(e3["from"], json!([{ "name": "Compta", "email": "compta@fournisseur.fr" }]));
    assert_eq!(e3["hasAttachment"], true);
    assert_eq!(e3["keywords"], json!({ "$flagged": true }));
    assert_eq!(e3["mailboxIds"], json!({ inbox_id.clone(): true }));
    assert_eq!(e3["receivedAt"], "1970-02-04T17:20:00Z");
    assert!(e3.get("textBody").is_none());
    let threads = pick(&v, "t")["list"].as_array().unwrap();
    let t12 = threads.iter().find(|x| x["emailIds"].as_array().unwrap().len() == 2).unwrap();
    assert_eq!(t12["emailIds"], json!([t.e1, t.e2]), "fil du plus ancien au plus récent");
    // Filtres : non lus (le fil 1-2 est représenté par son message non lu), suivis, recherche, ET implicite
    let ids = |v: &Value| pick(v, "q")["ids"].clone();
    let unread = json!({ "operator": "AND", "conditions": [{ "inMailbox": inbox_id }, { "notKeyword": "$seen" }] });
    assert_eq!(ids(&jmap(&t, ALICE, &[CORE, MAIL], list(unread)).await), json!([t.e3, t.e1]));
    let flagged = json!({ "operator": "AND", "conditions": [{ "inMailbox": inbox_id }, { "hasKeyword": "$flagged" }] });
    assert_eq!(ids(&jmap(&t, ALICE, &[CORE, MAIL], list(flagged)).await), json!([t.e3]));
    assert_eq!(ids(&jmap(&t, ALICE, &[CORE, MAIL], list(json!({ "text": "factu" }))).await), json!([t.e3]));
    assert_eq!(ids(&jmap(&t, ALICE, &[CORE, MAIL], list(json!({ "text": "devis.pdf" }))).await), json!([t.e3]));
    assert_eq!(ids(&jmap(&t, ALICE, &[CORE, MAIL], list(json!({ "text": "reponse" }))).await), json!([t.e2]), "accents ignorés");
    assert_eq!(ids(&jmap(&t, ALICE, &[CORE, MAIL], list(json!({ "text": "\"OR NOT(" }))).await), json!([]), "entrée échappée");
    let or = json!({ "operator": "OR", "conditions": [{ "from": "compta" }, { "subject": "Projet" }] });
    assert_eq!(ids(&jmap(&t, ALICE, &[CORE, MAIL], list(or)).await), json!([t.e3, t.e2]));
    let not = json!({ "operator": "NOT", "conditions": [{ "hasAttachment": true }] });
    assert_eq!(ids(&jmap(&t, ALICE, &[CORE, MAIL], list(not)).await), json!([t.e2]));
    // Sans repli, tri croissant, pagination, position négative, ancre
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([
            ["Email/query", { "accountId": "a", "sort": [{ "property": "receivedAt", "isAscending": true }], "position": 1, "limit": 1, "calculateTotal": true }, "p"],
            ["Email/query", { "accountId": "a", "position": -1 }, "neg"],
            ["Email/query", { "accountId": "a", "anchor": t.e2, "anchorOffset": 1 }, "anc"],
            ["Email/query", { "accountId": "a", "filter": { "before": "1970-01-20T00:00:00Z" } }, "before"]
        ]),
    )
    .await;
    assert_eq!((pick(&v, "p")["ids"].clone(), pick(&v, "p")["total"].clone()), (json!([t.e2]), json!(3)));
    assert_eq!(pick(&v, "neg")["ids"], json!([t.e1]));
    assert_eq!(pick(&v, "anc")["ids"], json!([t.e1]));
    assert_eq!(pick(&v, "before")["ids"], json!([t.e1]));
}

#[tokio::test]
async fn conversation_corps_et_telechargement() {
    let t = setup();
    // loadThread : Thread/get puis Email/get de tout le fil, corps compris
    let thread = |tid: &str| {
        json!([
            ["Thread/get", { "accountId": "a", "ids": [tid] }, "t"],
            ["Email/get", { "accountId": "a", "#ids": { "resultOf": "t", "name": "Thread/get", "path": "/list/*/emailIds" },
                "properties": full_props(), "fetchTextBodyValues": true, "fetchHTMLBodyValues": true, "maxBodyValueBytes": 1_000_000 }, "g"]
        ])
    };
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/get", { "accountId": "a", "ids": [t.e3, t.e1], "properties": ["threadId"] }, "x"]]),
    )
    .await;
    let list = pick(&v, "x")["list"].as_array().unwrap().clone();
    let (t3, t1) = (list[0]["threadId"].as_str().unwrap().to_string(), list[1]["threadId"].as_str().unwrap().to_string());
    let v = jmap(&t, ALICE, &[CORE, MAIL], thread(&t1)).await;
    let emails = pick(&v, "g")["list"].as_array().unwrap();
    assert_eq!(emails.len(), 2);
    let e2 = emails.iter().find(|e| e["id"] == t.e2).unwrap();
    assert_eq!(e2["inReplyTo"], json!(["1@x"]));
    assert_eq!(e2["messageId"], json!(["2@x"]));
    let pid = e2["textBody"][0]["partId"].as_str().unwrap();
    assert_eq!(e2["bodyValues"][pid]["value"].as_str().unwrap().trim(), "Réponse");
    assert_eq!(e2["bodyValues"][pid]["isTruncated"], false);
    assert!(e2["sentAt"].as_str().unwrap().starts_with("2026-10-27T10:00:00"));
    let v = jmap(&t, ALICE, &[CORE, MAIL], thread(&t3)).await;
    let e3 = &pick(&v, "g")["list"][0];
    assert_eq!(e3["htmlBody"][0]["type"], "text/html");
    assert_eq!(e3["textBody"][0]["type"], "text/plain");
    let html_pid = e3["htmlBody"][0]["partId"].as_str().unwrap();
    assert!(e3["bodyValues"][html_pid]["value"].as_str().unwrap().contains("<b>facture</b>"));
    let att = &e3["attachments"][0];
    assert_eq!(
        (att["name"].as_str(), att["type"].as_str(), att["size"].as_u64()),
        (Some("devis.pdf"), Some("application/pdf"), Some(8))
    );
    assert_eq!(att["disposition"], "attachment");
    let blob = att["blobId"].as_str().unwrap().to_string();
    assert!(blob.contains('_'));
    // Valeur tronquée
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/get", { "accountId": "a", "ids": [t.e3], "properties": ["bodyValues", "textBody"], "fetchTextBodyValues": true, "maxBodyValueBytes": 5 }, "g"]]),
    )
    .await;
    let e = &pick(&v, "g")["list"][0];
    let pid = e["textBody"][0]["partId"].as_str().unwrap();
    assert_eq!(
        (e["bodyValues"][pid]["value"].as_str(), e["bodyValues"][pid]["isTruncated"].as_bool()),
        (Some("Voici"), Some(true))
    );
    // Téléchargement de la partie décodée ; message entier ; refus pour un autre utilisateur
    let uri = format!("/jmap/download/a/{blob}/devis.pdf?accept=application%2Fpdf");
    let res = t.app.clone().oneshot(req(&t, "GET", &uri, Some(ALICE), Body::empty())).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "application/pdf");
    assert!(res.headers()["content-disposition"].to_str().unwrap().starts_with("attachment"));
    assert_eq!(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()[..], b"%PDF-1.4");
    let whole = e3_blob(&t).await;
    let res = t
        .app
        .clone()
        .oneshot(req(&t, "GET", &format!("/jmap/download/a/{whole}/m.eml"), Some(ALICE), Body::empty()))
        .await
        .unwrap();
    assert_eq!(axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap(), FACTURE.as_bytes());
    assert_eq!(send(&t, req(&t, "GET", &uri, Some("carol@test.local"), Body::empty())).await.0, StatusCode::NOT_FOUND);
    let fake = format!("/jmap/download/a/b{}/x", "0".repeat(64));
    assert_eq!(send(&t, req(&t, "GET", &fake, Some(ALICE), Body::empty())).await.0, StatusCode::NOT_FOUND);
    // Le blob d'alice n'est pas visible depuis le compte de carol, même si carol le connaît
    assert_eq!(
        send(&t, req(&t, "GET", &uri.replace("/a/", "/c/"), Some("carol@test.local"), Body::empty())).await.0,
        StatusCode::NOT_FOUND
    );
}

async fn e3_blob(t: &T) -> String {
    let v =
        jmap(t, ALICE, &[CORE, MAIL], json!([["Email/get", { "accountId": "a", "ids": [t.e3], "properties": ["blobId"] }, "g"]]))
            .await;
    pick(&v, "g")["list"][0]["blobId"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn actions_sur_les_messages() {
    let t = setup();
    let inbox = mailbox(&t, "a", "inbox");
    let archive = mailbox(&t, "a", "archive");
    let trash = mailbox(&t, "a", "trash");
    // threadMembers puis setKeyword (lu), moveEmails (dossier précis puis tous), destroyEmails
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([
            ["Thread/get", { "accountId": "a", "ids": [ids::thread(1)] }, "t"],
            ["Email/get", { "accountId": "a", "#ids": { "resultOf": "t", "name": "Thread/get", "path": "/list/*/emailIds" }, "properties": ["id", "mailboxIds", "keywords", "threadId"] }, "g"]
        ]),
    )
    .await;
    assert_eq!(pick(&v, "g")["list"].as_array().unwrap().len(), 2);
    let set =
        |update: Value, destroy: Value| json!([["Email/set", { "accountId": "a", "update": update, "destroy": destroy }, "s"]]);
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        set(json!({ t.e1.clone(): { "keywords/$seen": true }, "e999": { "keywords/$seen": true } }), json!([])),
    )
    .await;
    let s = pick(&v, "s");
    assert!(s["updated"].get(&t.e1).is_some());
    assert_eq!(s["notUpdated"]["e999"]["type"], "notFound");
    assert_ne!(s["oldState"], s["newState"]);
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        set(
            json!({
                t.e1.clone(): { format!("mailboxIds/{inbox}"): null, format!("mailboxIds/{archive}"): true },
                t.e2.clone(): { "mailboxIds": { trash.clone(): true }, "keywords/$flagged": true },
                t.e3.clone(): { format!("mailboxIds/{inbox}"): null },
            }),
            json!([]),
        ),
    )
    .await;
    let s = pick(&v, "s");
    assert!(s["updated"].get(&t.e1).is_some() && s["updated"].get(&t.e2).is_some());
    assert_eq!(s["notUpdated"][&t.e3]["type"], "invalidProperties", "un message garde au moins un dossier");
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/get", { "accountId": "a", "ids": [t.e1, t.e2], "properties": ["mailboxIds", "keywords"] }, "g"]]),
    )
    .await;
    let l = pick(&v, "g")["list"].as_array().unwrap();
    assert_eq!(l[0]["mailboxIds"], json!({ archive.clone(): true }));
    assert_eq!(l[0]["keywords"], json!({ "$seen": true }));
    assert_eq!(l[1]["mailboxIds"], json!({ trash.clone(): true }));
    assert_eq!(l[1]["keywords"], json!({ "$seen": true, "$flagged": true }));
    // Indésirable : $junk posé (apprentissage antispam déclenché), dossier d'un autre compte refusé
    let gjunk = mailbox(&t, "g", "junk");
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        set(
            json!({ t.e3.clone(): { "keywords/$junk": true }, t.e1.clone(): { format!("mailboxIds/{gjunk}"): true } }),
            json!([]),
        ),
    )
    .await;
    assert!(pick(&v, "s")["updated"].get(&t.e3).is_some());
    assert_eq!(pick(&v, "s")["notUpdated"][&t.e1]["type"], "invalidProperties");
    let v = jmap(&t, ALICE, &[CORE, MAIL], set(json!({}), json!([t.e2, "e999"]))).await;
    assert_eq!(pick(&v, "s")["destroyed"], json!([t.e2]));
    assert_eq!(pick(&v, "s")["notDestroyed"]["e999"]["type"], "notFound");
    let v =
        jmap(&t, ALICE, &[CORE, MAIL], json!([["Email/get", { "accountId": "a", "ids": [t.e2], "properties": ["id"] }, "g"]]))
            .await;
    assert_eq!(pick(&v, "g")["notFound"], json!([t.e2]));
    // ifInState périmé
    let v =
        jmap(&t, ALICE, &[CORE, MAIL], json!([["Email/set", { "accountId": "a", "ifInState": "0", "update": {} }, "s"]])).await;
    assert_eq!(error_of(&v, "s"), "stateMismatch");
    // Boîte partagée : bob ne voit pas les comptes d'alice ; alice gère les messages de bob
    let binbox = mailbox(&t, "b", "inbox");
    let bmsg = t
        .ctx
        .store
        .append_sync("b", &simple("9@x", "Pour Bob", "", "x"), &[ids::dec('m', &binbox).unwrap()], &[], None, true)
        .unwrap();
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/set", { "accountId": "b", "update": { ids::email(bmsg.id): { "keywords/$seen": true } } }, "s"]]),
    )
    .await;
    assert!(pick(&v, "s")["updated"].get(ids::email(bmsg.id)).is_some());
    let v = jmap(&t, "bob@test.local", &[CORE, MAIL], json!([["Email/get", { "accountId": "a", "ids": [t.e1] }, "g"]])).await;
    assert_eq!(error_of(&v, "g"), "accountNotFound");
}

#[tokio::test]
async fn gestion_des_dossiers() {
    let t = setup();
    let mbset = |account: &str, args: Value| {
        let mut a = args;
        a["accountId"] = json!(account);
        json!([["Mailbox/set", a, "c"]])
    };
    // ensureMailbox : le rôle existe déjà → refusé (le webmail crée alors un dossier simple)
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        mbset("a", json!({ "create": { "n": { "name": "Archives 2", "role": "archive", "parentId": null } } })),
    )
    .await;
    assert_eq!(pick(&v, "c")["notCreated"]["n"]["properties"], json!(["role"]));
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        mbset("a", json!({ "create": { "n": { "name": "Important", "role": "important", "parentId": null } } })),
    )
    .await;
    assert!(pick(&v, "c")["created"]["n"]["id"].is_string());
    // createMailbox (parent créé dans le même appel), renameMailbox, deleteMailbox
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        mbset(
            "a",
            json!({ "create": { "p": { "name": "Projets", "parentId": null }, "k": { "name": "2026", "parentId": "#p" } } }),
        ),
    )
    .await;
    let c = pick(&v, "c");
    let (p, k) = (c["created"]["p"]["id"].as_str().unwrap().to_string(), c["created"]["k"]["id"].as_str().unwrap().to_string());
    let v =
        jmap(&t, ALICE, &[CORE, MAIL], mbset("a", json!({ "create": { "d": { "name": "Projets", "parentId": null } } }))).await;
    assert_eq!(pick(&v, "c")["notCreated"]["d"]["properties"], json!(["name"]), "nom déjà pris au même niveau");
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        mbset("a", json!({ "update": { p.clone(): { "name": "Projets pro" }, k.clone(): { "parentId": null } } })),
    )
    .await;
    assert!(pick(&v, "c")["updated"].get(&p).is_some() && pick(&v, "c")["updated"].get(&k).is_some());
    let v = jmap(&t, ALICE, &[CORE, MAIL], mbset("a", json!({ "update": { k.clone(): { "parentId": p } } }))).await;
    assert!(pick(&v, "c")["updated"].get(&k).is_some());
    let v = jmap(&t, ALICE, &[CORE, MAIL], mbset("a", json!({ "update": { p.clone(): { "parentId": k } } }))).await;
    assert_eq!(pick(&v, "c")["notUpdated"][&p]["properties"], json!(["parentId"]), "pas de cycle");
    let v = jmap(&t, ALICE, &[CORE, MAIL], mbset("a", json!({ "destroy": [p.clone()], "onDestroyRemoveEmails": false }))).await;
    assert_eq!(pick(&v, "c")["notDestroyed"][&p]["type"], "mailboxHasChild");
    let v = jmap(&t, ALICE, &[CORE, MAIL], json!([["Email/set", { "accountId": "a", "update": { t.e1.clone(): { format!("mailboxIds/{k}"): true }, t.e3.clone(): { "mailboxIds": { k.clone(): true } } } }, "s"]])).await;
    assert_eq!(pick(&v, "s")["updated"].as_object().unwrap().len(), 2);
    let v = jmap(&t, ALICE, &[CORE, MAIL], mbset("a", json!({ "destroy": [k.clone()], "onDestroyRemoveEmails": false }))).await;
    assert_eq!(pick(&v, "c")["notDestroyed"][&k]["type"], "mailboxHasEmail");
    // Avec onDestroyRemoveEmails : e3 (seulement là) disparaît, e1 reste dans la réception
    let v = jmap(&t, ALICE, &[CORE, MAIL], mbset("a", json!({ "destroy": [k.clone()], "onDestroyRemoveEmails": true }))).await;
    assert_eq!(pick(&v, "c")["destroyed"], json!([k]));
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/get", { "accountId": "a", "ids": [t.e1, t.e3], "properties": ["mailboxIds"] }, "g"]]),
    )
    .await;
    assert_eq!(pick(&v, "g")["notFound"], json!([t.e3]));
    assert_eq!(pick(&v, "g")["list"][0]["mailboxIds"].as_object().unwrap().len(), 1);
    // Dossier spécial : pas de suppression ; boîte partagée : création oui, renommage et suppression non
    let inbox = mailbox(&t, "a", "inbox");
    let v = jmap(&t, ALICE, &[CORE, MAIL], mbset("a", json!({ "destroy": [inbox.clone()] }))).await;
    assert_eq!(pick(&v, "c")["notDestroyed"][&inbox]["type"], "forbidden");
    let v = jmap(&t, ALICE, &[CORE, MAIL], mbset("b", json!({ "create": { "x": { "name": "Classement", "parentId": null } } })))
        .await;
    let bx = pick(&v, "c")["created"]["x"]["id"].as_str().unwrap().to_string();
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        mbset("b", json!({ "update": { bx.clone(): { "name": "Autre" } }, "destroy": [bx.clone()] })),
    )
    .await;
    assert_eq!(pick(&v, "c")["notUpdated"][&bx]["type"], "forbidden");
    assert_eq!(pick(&v, "c")["notDestroyed"][&bx]["type"], "forbidden");
    // Un dossier d'un autre compte n'est pas atteignable par son identifiant
    let v = jmap(&t, ALICE, &[CORE, MAIL], mbset("a", json!({ "update": { bx.clone(): { "name": "Pirate" } } }))).await;
    assert_eq!(pick(&v, "c")["notUpdated"][&bx]["type"], "notFound");
}

#[tokio::test]
async fn identites_et_quota() {
    let t = setup();
    let v = jmap(&t, ALICE, &[CORE, MAIL, SUB], json!([["Identity/get", { "accountId": "a" }, "i"], ["Identity/get", { "accountId": "g" }, "gi"], ["Identity/get", { "accountId": "b" }, "bi"]])).await;
    let ident = &pick(&v, "i")["list"][0];
    assert_eq!(
        (ident["email"].as_str(), ident["name"].as_str(), ident["mayDelete"].as_bool()),
        (Some(ALICE), Some("Alice"), Some(false))
    );
    assert_eq!(pick(&v, "gi")["list"][0]["email"], "equipe@test.local");
    assert_eq!(error_of(&v, "bi"), "accountNotSupportedByMethod");
    let id = ident["id"].as_str().unwrap().to_string();
    // saveSignature
    let v = jmap(&t, ALICE, &[CORE, MAIL, SUB], json!([["Identity/set", { "accountId": "a", "update": { id.clone(): { "textSignature": "-- \nAlice" } } }, "u"], ["Identity/get", { "accountId": "a", "ids": [id] }, "i"]])).await;
    assert!(pick(&v, "u")["updated"].get(&id).is_some());
    assert_eq!(pick(&v, "i")["list"][0]["textSignature"], "-- \nAlice");
    // Identité sur un alias : oui ; sur une adresse étrangère : non ; principale : indestructible
    t.ctx.store.write_sync(|tx| account::add_alias(tx, "a", "contact@test.local")).unwrap();
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL, SUB],
        json!([["Identity/set", { "accountId": "a", "create": { "x": { "email": "contact@test.local", "name": "Contact" }, "y": { "email": "bob@test.local" } }, "destroy": [id] }, "c"]]),
    )
    .await;
    let c = pick(&v, "c");
    assert!(c["created"]["x"]["id"].is_string());
    assert_eq!(c["notCreated"]["y"]["type"], "forbiddenFrom");
    assert_eq!(c["notDestroyed"][&id]["type"], "forbidden");
    // loadQuota : illimitée = pas de quota ; sinon octets utilisés / limite
    let q = || jmap(&t, ALICE, &[CORE, MAIL, QUOTA], json!([["Quota/get", { "accountId": "a" }, "q"]]));
    assert_eq!(pick(&q().await, "q")["list"], json!([]));
    t.ctx.store.write_sync(|tx| Ok(tx.execute("UPDATE accounts SET quota = 1000000 WHERE id = 'a'", [])?)).unwrap();
    let v = q().await;
    let quota = &pick(&v, "q")["list"][0];
    assert_eq!((quota["resourceType"].as_str(), quota["hardLimit"].as_i64()), (Some("octets"), Some(1_000_000)));
    assert!(quota["used"].as_i64().unwrap() > 500);
}

async fn upload(t: &T, user: &str, account: &str, data: &'static [u8], ctype: &str) -> (StatusCode, Value) {
    let r = Request::post(format!("/jmap/upload/{account}/"))
        .header("Authorization", format!("Bearer {}", t.ctx.cfg.api_secret))
        .header("X-Hub-User", user)
        .header("Content-Type", ctype)
        .body(Body::from(data))
        .unwrap();
    send(t, r).await
}

fn draft(from: &str, attachments: Value, drafts: &str) -> Value {
    json!({
        "mailboxIds": { drafts: true },
        "keywords": { "$draft": true, "$seen": true },
        "from": [{ "name": "Alice", "email": from }],
        "to": [{ "name": null, "email": "dest@ailleurs.fr" }],
        "bcc": [{ "name": null, "email": "cache@ailleurs.fr" }],
        "subject": "Re: Projet",
        "inReplyTo": ["1@x"],
        "references": ["1@x"],
        "bodyValues": { "b": { "value": "Bonjour,\nvoici le fichier.\n" } },
        "textBody": [{ "partId": "b", "type": "text/plain" }],
        "attachments": attachments,
    })
}

#[tokio::test]
async fn brouillons_pieces_jointes_et_envoi() {
    let t = setup();
    let drafts = mailbox(&t, "a", "drafts");
    let sent = mailbox(&t, "a", "sent");
    // Pièce envoyée par le webmail, puis brouillon (saveDraft) qui remplace un ancien brouillon
    let (s, up) = upload(&t, ALICE, "a", b"contenu du fichier", "text/plain").await;
    assert_eq!(s, StatusCode::CREATED, "{up}");
    assert_eq!((up["accountId"].as_str(), up["type"].as_str(), up["size"].as_u64()), (Some("a"), Some("text/plain"), Some(18)));
    let blob = up["blobId"].as_str().unwrap().to_string();
    assert_eq!(upload(&t, ALICE, "c", b"x", "text/plain").await.0, StatusCode::NOT_FOUND, "compte d'un autre");
    let att = json!([{ "blobId": blob, "name": "notes.txt", "type": "text/plain", "disposition": "attachment" }]);
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/set", { "accountId": "a", "create": { "d": draft(ALICE, att.clone(), &drafts) }, "destroy": [] }, "s"]]),
    )
    .await;
    let created = &pick(&v, "s")["created"]["d"];
    let first = created["id"].as_str().unwrap().to_string();
    assert!(
        created["blobId"].as_str().unwrap().starts_with('b')
            && created["threadId"].is_string()
            && created["size"].as_u64().unwrap() > 100
    );
    // Transfert : partie d'un message du compte comme pièce jointe ; le nouveau brouillon remplace le premier
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/get", { "accountId": "a", "ids": [t.e3], "properties": ["attachments"] }, "g"]]),
    )
    .await;
    let pdf = pick(&v, "g")["list"][0]["attachments"][0].clone();
    let att2 = json!([att[0].clone(), { "blobId": pdf["blobId"], "name": "devis.pdf", "type": "application/pdf", "disposition": "attachment" }]);
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/set", { "accountId": "a", "create": { "d": draft(ALICE, att2, &drafts) }, "destroy": [first] }, "s"]]),
    )
    .await;
    let s = pick(&v, "s");
    assert_eq!(s["destroyed"], json!([first]));
    let second = s["created"]["d"]["id"].as_str().unwrap().to_string();
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/get", { "accountId": "a", "ids": [second], "properties": ["from", "to", "bcc", "subject", "keywords", "mailboxIds", "attachments", "inReplyTo", "threadId", "textBody", "bodyValues"], "fetchTextBodyValues": true }, "g"]]),
    )
    .await;
    let d = &pick(&v, "g")["list"][0];
    assert_eq!(d["keywords"], json!({ "$draft": true, "$seen": true }));
    assert_eq!(d["mailboxIds"], json!({ drafts.clone(): true }));
    assert_eq!(d["bcc"], json!([{ "name": null, "email": "cache@ailleurs.fr" }]));
    assert_eq!(d["inReplyTo"], json!(["1@x"]));
    let names: Vec<&str> = d["attachments"].as_array().unwrap().iter().map(|a| a["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["notes.txt", "devis.pdf"]);
    assert_eq!(d["attachments"][1]["size"], 8);
    let pid = d["textBody"][0]["partId"].as_str().unwrap();
    assert!(d["bodyValues"][pid]["value"].as_str().unwrap().contains("voici le fichier"));
    // Réponse : rejoint le fil du message cité
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/get", { "accountId": "a", "ids": [t.e1], "properties": ["threadId"] }, "g"]]),
    )
    .await;
    assert_eq!(pick(&v, "g")["list"][0]["threadId"], d["threadId"]);
    // Pièce jointe d'un autre compte, dossier inconnu, propriété non prise en charge : refusés
    let (_, cup) = upload(&t, "carol@test.local", "c", b"secret de carol", "text/plain").await;
    let bad_att = json!([{ "blobId": cup["blobId"], "name": "x", "type": "text/plain" }]);
    let mut no_box = draft(ALICE, json!([]), &drafts);
    no_box["mailboxIds"] = json!({ "m999": true });
    let mut structure = draft(ALICE, json!([]), &drafts);
    structure["bodyStructure"] = json!({ "type": "text/plain" });
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/set", { "accountId": "a", "create": { "x": draft(ALICE, bad_att, &drafts), "y": no_box, "z": structure } }, "s"]]),
    )
    .await;
    let s = pick(&v, "s");
    assert_eq!(s["notCreated"]["x"]["type"], "blobNotFound");
    assert_eq!(s["notCreated"]["y"]["properties"], json!(["mailboxIds"]));
    assert_eq!(s["notCreated"]["z"]["type"], "invalidProperties");

    // sendDraft : création, soumission (#d), puis Brouillons → Envoyés (#s)
    let ident = pick(&jmap(&t, ALICE, &[CORE, MAIL, SUB], json!([["Identity/get", { "accountId": "a" }, "i"]])).await, "i")["list"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let send_calls = |account: &str, identity: &str, email: Value, drafts: &str, sent: &str| {
        json!([
            ["Email/set", { "accountId": account, "create": { "d": email }, "destroy": [] }, "e"],
            ["EmailSubmission/set", {
                "accountId": account,
                "create": { "s": { "identityId": identity, "emailId": "#d" } },
                "onSuccessUpdateEmail": { "#s": { format!("mailboxIds/{drafts}"): null, format!("mailboxIds/{sent}"): true, "keywords/$draft": null } }
            }, "s"],
            ["Email/set", { "accountId": account, "update": { t.e1.clone(): { "keywords/$answered": true } } }, "a"]
        ])
    };
    let v = jmap(&t, ALICE, &[CORE, MAIL, SUB], send_calls("a", &ident, draft(ALICE, json!([]), &drafts), &drafts, &sent)).await;
    assert!(pick(&v, "e")["created"]["d"]["id"].is_string());
    let sub = pick(&v, "s");
    let responses = v["methodResponses"].as_array().unwrap();
    if let Some(created) = sub["created"]["s"].as_object() {
        // File d'envoi en place : envoi accepté, réponse Email/set implicite (même identifiant d'appel)
        assert_eq!(created["undoStatus"], "final");
        let implicit = responses.iter().find(|r| r[0] == "Email/set" && r[2] == "s").expect("Email/set implicite");
        assert_eq!(implicit[1]["updated"].as_object().unwrap().len(), 1);
    } else {
        // File d'envoi pas encore branchée (stub) : refus explicite, le brouillon reste
        assert_eq!(sub["notCreated"]["s"]["type"], "forbiddenToSend", "{sub}");
    }
    assert!(pick(&v, "a")["updated"].get(&t.e1).is_some());
    // forbiddenFrom : From qui n'est pas l'adresse de l'identité ; boîte partagée (pas d'envoi) ; identité d'un autre compte
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL, SUB],
        send_calls("a", &ident, draft("autre@test.local", json!([]), &drafts), &drafts, &sent),
    )
    .await;
    assert_eq!(pick(&v, "s")["notCreated"]["s"]["type"], "forbiddenFrom");
    let (bdrafts, bsent) = (mailbox(&t, "b", "drafts"), mailbox(&t, "b", "sent"));
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL, SUB],
        send_calls("b", &ident, draft("bob@test.local", json!([]), &bdrafts), &bdrafts, &bsent),
    )
    .await;
    assert!(pick(&v, "e")["created"]["d"].is_object(), "une boîte partagée garde ses brouillons");
    assert_eq!(pick(&v, "s")["notCreated"]["s"]["type"], "forbiddenFrom");
    let (gdrafts, gsent) = (mailbox(&t, "g", "drafts"), mailbox(&t, "g", "sent"));
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL, SUB],
        send_calls("g", &ident, draft("equipe@test.local", json!([]), &gdrafts), &gdrafts, &gsent),
    )
    .await;
    assert_eq!(pick(&v, "s")["notCreated"]["s"]["properties"], json!(["identityId"]), "identité d'alice, pas de l'équipe");
    // Sans destinataire
    let mut alone = draft(ALICE, json!([]), &drafts);
    alone.as_object_mut().unwrap().remove("to");
    alone.as_object_mut().unwrap().remove("bcc");
    let v = jmap(&t, ALICE, &[CORE, MAIL, SUB], send_calls("a", &ident, alone, &drafts, &sent)).await;
    assert_eq!(pick(&v, "s")["notCreated"]["s"]["type"], "noRecipients");
}

#[tokio::test]
async fn envoi_reussi_brouillons_vers_envoyes() {
    use super::submission::fake_queue;
    let t = setup();
    fake_queue::ON.lock().unwrap().push(t.ctx.cfg.data_dir.clone());
    let (drafts, sent) = (mailbox(&t, "a", "drafts"), mailbox(&t, "a", "sent"));
    let ident = pick(&jmap(&t, ALICE, &[CORE, MAIL, SUB], json!([["Identity/get", { "accountId": "a" }, "i"]])).await, "i")["list"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    // Exactement sendDraft : Email/set (création), EmailSubmission/set (#d, #s), $answered sur le message d'origine
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL, SUB],
        json!([
            ["Email/set", { "accountId": "a", "create": { "d": draft(ALICE, json!([]), &drafts) }, "destroy": [] }, "e"],
            ["EmailSubmission/set", {
                "accountId": "a",
                "create": { "s": { "identityId": ident, "emailId": "#d" } },
                "onSuccessUpdateEmail": { "#s": { format!("mailboxIds/{drafts}"): null, format!("mailboxIds/{sent}"): true, "keywords/$draft": null } }
            }, "s"],
            ["Email/set", { "accountId": "a", "update": { t.e1.clone(): { "keywords/$answered": true } } }, "a"]
        ]),
    )
    .await;
    let email_id = pick(&v, "e")["created"]["d"]["id"].as_str().unwrap().to_string();
    let sub = pick(&v, "s");
    let sid = sub["created"]["s"]["id"].as_str().expect("envoi créé").to_string();
    assert_eq!(sub["created"]["s"]["undoStatus"], "final");
    let responses = v["methodResponses"].as_array().unwrap();
    let names: Vec<&str> = responses.iter().map(|r| r[0].as_str().unwrap()).collect();
    assert_eq!(names, vec!["Email/set", "EmailSubmission/set", "Email/set", "Email/set"]);
    assert!(responses[2][1]["updated"].get(&email_id).is_some(), "réponse Email/set implicite, même identifiant d'appel");
    assert_eq!(responses[2][2], "s");
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL, SUB],
        json!([
            ["Email/get", { "accountId": "a", "ids": [email_id, t.e1], "properties": ["mailboxIds", "keywords"] }, "g"],
            ["EmailSubmission/get", { "accountId": "a", "ids": [sid] }, "sg"]
        ]),
    )
    .await;
    let l = pick(&v, "g")["list"].as_array().unwrap();
    assert_eq!(l[0]["mailboxIds"], json!({ sent: true }), "rangé dans Envoyés");
    assert_eq!(l[0]["keywords"], json!({ "$seen": true }), "plus brouillon");
    assert_eq!(l[1]["keywords"]["$answered"], true);
    let s = &pick(&v, "sg")["list"][0];
    assert_eq!(s["emailId"], email_id);
    assert_eq!(s["envelope"]["mailFrom"]["email"], ALICE);
    // Ce qui part : enveloppe = identité → To + Cc + Bcc ; l'en-tête Bcc est retiré du message
    let captured = fake_queue::SENT.lock().unwrap().iter().filter(|x| x.0 == t.ctx.cfg.data_dir).cloned().collect::<Vec<_>>();
    assert_eq!(captured.len(), 1);
    let (_, from, rcpts, raw) = &captured[0];
    assert_eq!(from, ALICE);
    assert_eq!(rcpts, &vec!["cache@ailleurs.fr".to_string(), "dest@ailleurs.fr".to_string()]);
    let text = String::from_utf8_lossy(raw);
    assert!(!text.contains("cache@ailleurs.fr"), "{text}");
    assert!(text.contains("dest@ailleurs.fr") && text.contains("In-Reply-To: <1@x>"));
    // Boîte d'équipe : un membre envoie depuis l'adresse de l'équipe avec l'identité de l'équipe
    let (gd, gs) = (mailbox(&t, "g", "drafts"), mailbox(&t, "g", "sent"));
    let gident = pick(&jmap(&t, ALICE, &[CORE, MAIL, SUB], json!([["Identity/get", { "accountId": "g" }, "i"]])).await, "i")["list"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL, SUB],
        json!([
            ["Email/set", { "accountId": "g", "create": { "d": draft("equipe@test.local", json!([]), &gd) } }, "e"],
            ["EmailSubmission/set", { "accountId": "g", "create": { "s": { "identityId": gident, "emailId": "#d" } },
                "onSuccessUpdateEmail": { "#s": { format!("mailboxIds/{gd}"): null, format!("mailboxIds/{gs}"): true } } }, "s"]
        ]),
    )
    .await;
    assert!(pick(&v, "s")["created"]["s"]["id"].is_string(), "{v}");
    // Gros envoi (au-delà de la limite par défaut d'axum) : accepté jusqu'à 50 Mo
    let big: &'static [u8] = Box::leak(vec![b'x'; 3_000_000].into_boxed_slice());
    assert_eq!(upload(&t, ALICE, "a", big, "application/octet-stream").await.0, StatusCode::CREATED);
}

#[test]
fn bcc_retire_du_brouillon_envoye() {
    let raw = b"From: a@test.local\r\nTo: x@y.fr\r\nBcc: cache@ailleurs.fr\r\nSubject: t\r\n\r\ncorps\r\n";
    let mut out = raw.to_vec();
    crate::queue::strip_header(&mut out, "bcc");
    assert!(!String::from_utf8_lossy(&out).to_lowercase().contains("cache@"));
}

#[tokio::test]
async fn temps_reel() {
    let t = setup();
    let res = t
        .app
        .clone()
        .oneshot(req(&t, "GET", "/jmap/eventsource/?types=*&closeafter=no&ping=30", Some(ALICE), Body::empty()))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"));
    let mut stream = res.into_body().into_data_stream();
    // Écriture sur un autre compte (carol) : rien ; puis sur la boîte d'équipe d'alice : événement
    let store = t.ctx.store.clone();
    let cinbox = store.read_sync(|c| Ok(account::mailbox_by_role(c, "c", "inbox")?.unwrap())).unwrap();
    let ginbox = store.read_sync(|c| Ok(account::mailbox_by_role(c, "g", "inbox")?.unwrap())).unwrap();
    store.append_sync("c", &simple("c@x", "Pour Carol", "", "x"), &[cinbox], &[], None, true).unwrap();
    store.append_sync("g", &simple("g@x", "Nouveau", "", "x"), &[ginbox], &[], None, true).unwrap();
    let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next()).await.unwrap().unwrap().unwrap();
    let text = String::from_utf8_lossy(&chunk).to_string();
    assert!(text.starts_with("event: state"), "{text}");
    let data: Value = serde_json::from_str(text.lines().find_map(|l| l.strip_prefix("data: ")).unwrap()).unwrap();
    assert_eq!(data["@type"], "StateChange");
    let changed = data["changed"].as_object().unwrap();
    assert_eq!(changed.keys().collect::<Vec<_>>(), vec!["g"], "pas de fuite du compte de carol");
    assert!(changed["g"]["Email"].is_string() && changed["g"]["EmailDelivery"].is_string());
    // Types filtrés et closeafter=state : un seul événement, puis fin du flux
    let res = t
        .app
        .clone()
        .oneshot(req(&t, "GET", "/jmap/eventsource/?types=Mailbox&closeafter=state&ping=0", Some(ALICE), Body::empty()))
        .await
        .unwrap();
    let mut stream = res.into_body().into_data_stream();
    let inbox = mailbox(&t, "a", "inbox");
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/set", { "accountId": "a", "update": { t.e1.clone(): { "keywords/$seen": true } } }, "s"]]),
    )
    .await;
    assert!(pick(&v, "s")["updated"].get(&t.e1).is_some(), "{inbox}");
    let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next()).await.unwrap().unwrap().unwrap();
    let text = String::from_utf8_lossy(&chunk).to_string();
    let data: Value = serde_json::from_str(text.lines().find_map(|l| l.strip_prefix("data: ")).unwrap()).unwrap();
    assert_eq!(data["changed"]["a"].as_object().unwrap().keys().collect::<Vec<_>>(), vec!["Mailbox"]);
    let end = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next()).await.unwrap();
    assert!(end.is_none(), "flux fermé après le premier état");
}

#[tokio::test]
async fn langue_de_la_requete() {
    let t = setup();
    let with = |lang: Option<&str>, mut r: Request<Body>| {
        if let Some(l) = lang {
            r.headers_mut().insert("Accept-Language", l.parse().unwrap());
        }
        r
    };
    // Erreurs HTTP : texte et code
    for (uri, user, status, code, fr, en) in [
        (
            "/jmap/session",
            Some("x@test.local"),
            403,
            "no_mailbox",
            "Aucune boîte mail n'est liée à ton compte.",
            "No mailbox is linked to your account.",
        ),
        ("/jmap/session", None, 403, "missing_user", "utilisateur absent", "missing user"),
        ("/jmap/download/c/x/f", Some(ALICE), 404, "unknown_account", "compte introuvable", "account not found"),
        ("/jmap/download/a/x/f", Some(ALICE), 404, "unknown_file", "fichier introuvable", "file not found"),
    ] {
        for (lang, text) in [(None, fr), (Some("fr"), fr), (Some("en"), en)] {
            let (s, v) = send(&t, with(lang, req(&t, "GET", uri, user, Body::empty()))).await;
            assert_eq!((s.as_u16(), v), (status, json!({ "error": text, "code": code })), "{uri} {lang:?}");
        }
    }
    // Erreurs JMAP : `type` inchangé, description traduite, y compris depuis une écriture en base
    let body = json!({ "using": [CORE, MAIL], "methodCalls": [
        ["Mailbox/get", { "accountId": "a", "ids": 3 }, "g"],
        ["Mailbox/set", { "accountId": "a", "destroy": [mailbox(&t, "a", "inbox")] }, "s"],
        ["Email/set", { "accountId": "a", "create": { "m": { "subject": "x" } } }, "e"],
    ] })
    .to_string();
    for (lang, get, set, mail) in [
        (None, "ids : tableau attendu", "Un dossier spécial ne se supprime pas", "Dossiers invalides"),
        (Some("fr"), "ids : tableau attendu", "Un dossier spécial ne se supprime pas", "Dossiers invalides"),
        (Some("en"), "ids: array expected", "A special folder cannot be deleted", "Invalid folders"),
    ] {
        let (s, v) = send(&t, with(lang, req(&t, "POST", "/jmap/", Some(ALICE), Body::from(body.clone())))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["methodResponses"][0][1], json!({ "type": "invalidArguments", "description": get }));
        let refused = &pick(&v, "s")["notDestroyed"][mailbox(&t, "a", "inbox")];
        assert_eq!(*refused, json!({ "type": "forbidden", "description": set }));
        let refused = &pick(&v, "e")["notCreated"]["m"];
        assert_eq!((refused["type"].as_str(), refused["description"].as_str()), (Some("invalidProperties"), Some(mail)));
    }
}

async fn within(t: &T, weight: usize, calls: Value) -> Value {
    let login = t.ctx.store.read_sync(|c| account::login(c, ALICE)).unwrap().unwrap();
    let req = json!({ "using": [CORE, MAIL, SUB], "methodCalls": calls });
    super::request::process_within(&t.ctx, &login, req, super::budget::Budget::new(weight)).await.unwrap()
}

/// Les réponses d'une requête tiennent ensemble dans son budget, valeurs reprises par référence comprises
#[tokio::test]
async fn reponses_dans_le_budget_de_la_requete() {
    let t = setup();
    let again = |of: usize| {
        let r = json!({ "resultOf": of.to_string(), "name": "Core/echo", "path": "" });
        Value::Object((0..4).map(|i| (format!("#{i}"), r.clone())).collect())
    };
    let mut calls = vec![json!(["Core/echo", { "x": "a".repeat(1000) }, "0"])];
    calls.extend((1..5).map(|i| json!(["Core/echo", again(i - 1), i.to_string()])));
    let v = within(&t, 100_000, json!(calls)).await;
    assert_eq!(pick(&v, "0")["x"].as_str().unwrap().len(), 1000);
    assert_eq!(pick(&v, "1").as_object().unwrap().len(), 4);
    assert_eq!(error_of(&v, "3"), "requestTooLarge");
    assert_eq!(error_of(&v, "4"), "invalidResultReference");
    assert!(v.to_string().len() < 100_000);
    // Par la route, avec le budget réel
    let v = jmap(
        &t,
        ALICE,
        &[CORE],
        json!([
            ["Core/echo", { "x": "a".repeat(5_000_000) }, "0"],
            ["Core/echo", again(0), "1"],
            ["Core/echo", again(1), "2"]
        ]),
    )
    .await;
    assert_eq!(pick(&v, "1").as_object().unwrap().len(), 4);
    assert_eq!(error_of(&v, "2"), "requestTooLarge");
}

/// Un `*/set` appliqué donne toujours sa réponse ; une fois le budget vide, plus rien n'est exécuté
#[tokio::test]
async fn ecritures_et_budget() {
    let t = setup();
    let set = |id: &str, kw: &str| json!(["Email/set", { "accountId": "a", "update": { t.e1.clone(): { format!("keywords/{kw}"): true } } }, id]);
    let v = within(&t, 1, json!([set("s1", "un"), set("s2", "deux")])).await;
    assert!(pick(&v, "s1")["updated"].as_object().unwrap().contains_key(&t.e1));
    assert_eq!(error_of(&v, "s2"), "requestTooLarge");
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/get", { "accountId": "a", "ids": [t.e1], "properties": ["keywords"] }, "g"]]),
    )
    .await;
    assert_eq!(pick(&v, "g")["list"][0]["keywords"], json!({ "un": true }));
}

/// Un objet demandé plusieurs fois n'est donné qu'une fois (RFC 8620 §5.1)
#[tokio::test]
async fn objets_donnes_une_seule_fois() {
    let t = setup();
    let inbox = mailbox(&t, "a", "inbox");
    let v = jmap(&t, ALICE, &[CORE, MAIL, SUB, QUOTA], json!([
        ["Email/get", { "accountId": "a", "ids": [t.e3, t.e1, t.e3, "x", "x"], "properties": ["threadId", "bodyValues"], "fetchTextBodyValues": true }, "e"],
        ["Thread/get", { "accountId": "a", "#ids": { "resultOf": "e", "name": "Email/get", "path": "/list/*/threadId" } }, "t"],
        ["Mailbox/get", { "accountId": "a", "ids": [inbox, inbox] }, "m"],
        ["Quota/get", { "accountId": "a", "ids": ["x", "x"] }, "q"]
    ])).await;
    let e = pick(&v, "e");
    assert_eq!(e["list"].as_array().unwrap().iter().map(|x| x["id"].clone()).collect::<Vec<_>>(), [json!(t.e3), json!(t.e1)]);
    assert_eq!(e["notFound"], json!(["x"]));
    assert_eq!(pick(&v, "t")["list"].as_array().unwrap().len(), 2);
    assert_eq!(pick(&v, "m")["list"].as_array().unwrap().len(), 1);
    assert_eq!(pick(&v, "q")["notFound"], json!(["x"]));
}

/// Chaque lecture s'arrête au budget pendant qu'elle construit sa liste
#[tokio::test]
async fn lectures_dans_le_budget() {
    let t = setup();
    let inbox = ids::dec('m', &mailbox(&t, "a", "inbox")).unwrap();
    let big = |id: &str| simple(id, "Gros", "", &"a".repeat(50_000));
    let list: Vec<String> = (0..4)
        .map(|i| ids::email(t.ctx.store.append_sync("a", &big(&format!("gros{i}@x")), &[inbox], &[], None, true).unwrap().id))
        .collect();
    let get = |ids: &[String]| json!([["Email/get", { "accountId": "a", "ids": ids, "properties": full_props(), "fetchTextBodyValues": true }, "g"]]);
    let v = within(&t, 150_000, get(&list[..1])).await;
    assert_eq!(pick(&v, "g")["list"].as_array().unwrap().len(), 1);
    assert_eq!(error_of(&within(&t, 150_000, get(&list)).await, "g"), "requestTooLarge");
    assert_eq!(pick(&within(&t, super::budget::MAX_WEIGHT, get(&list)).await, "g")["list"].as_array().unwrap().len(), 4);
    // Noms de propriétés inconnus : repris pour chaque message et chaque partie, donc comptés
    let props: Vec<String> = (0..100).map(|i| format!("inconnue{i}")).collect();
    let calls =
        json!([["Email/get", { "accountId": "a", "ids": [t.e3], "properties": ["attachments"], "bodyProperties": props }, "g"]]);
    assert_eq!(error_of(&within(&t, 10_000, calls).await, "g"), "requestTooLarge");
    for m in ["Mailbox/get", "Identity/get"] {
        let calls = json!([[m, { "accountId": "a" }, "g"]]);
        assert_eq!(error_of(&within(&t, 200, calls.clone()).await, "g"), "requestTooLarge", "{m}");
        assert!(!pick(&within(&t, 100_000, calls).await, "g")["list"].as_array().unwrap().is_empty(), "{m}");
    }
}

/// `maxObjectsInSet` vaut pour tous les `*/set`, et une requête se pèse avant d'être analysée
#[tokio::test]
async fn limites_en_entree() {
    let t = setup();
    let many: Vec<String> = (0..=super::MAX_OBJECTS).map(|i| format!("x{i}")).collect();
    for m in ["Email/set", "Mailbox/set", "Identity/set", "EmailSubmission/set"] {
        let v = jmap(&t, ALICE, &[CORE, MAIL, SUB], json!([[m, { "accountId": "a", "destroy": many }, "s"]])).await;
        assert_eq!(error_of(&v, "s"), "requestTooLarge", "{m}");
    }
    let echo = |x: String| format!(r#"{{"using":["{CORE}"],"methodCalls":[["Core/echo",{{"x":{x}}},"e"]]}}"#);
    let (s, v) =
        send(&t, req(&t, "POST", "/jmap/", Some(ALICE), Body::from(echo(format!("[{}0]", "{},".repeat(120_000)))))).await;
    assert_eq!((s, v["type"].as_str()), (StatusCode::BAD_REQUEST, Some("urn:ietf:params:jmap:error:limit")));
    // Un long texte plein de ponctuation reste accepté
    let (s, v) =
        send(&t, req(&t, "POST", "/jmap/", Some(ALICE), Body::from(echo(format!("\"{}\"", "{[,".repeat(3_000_000)))))).await;
    assert_eq!(s, StatusCode::OK, "{}", v["type"]);
    assert_eq!(pick(&v, "e")["x"].as_str().unwrap().len(), 9_000_000);
}

/// La plus longue conversation que le webmail ouvre (500 messages de 100 Ko) tient dans le budget
#[tokio::test]
async fn longue_conversation_du_webmail() {
    let t = setup();
    let inbox = ids::dec('m', &mailbox(&t, "a", "inbox")).unwrap();
    let mut thread = String::new();
    for i in 0..super::MAX_OBJECTS {
        let reply = if i == 0 { String::new() } else { "In-Reply-To: <long0@x>\r\n".to_string() };
        let raw = simple(&format!("long{i}@x"), "Re: Long", &reply, &"ligne de texte\r\n".repeat(6_000));
        thread = ids::thread(t.ctx.store.append_sync("a", &raw, &[inbox], &[], None, true).unwrap().thread_id);
    }
    let v = jmap(&t, ALICE, &[CORE, MAIL], json!([
        ["Thread/get", { "accountId": "a", "ids": [thread] }, "t"],
        ["Email/get", { "accountId": "a", "#ids": { "resultOf": "t", "name": "Thread/get", "path": "/list/*/emailIds" },
            "properties": full_props(), "fetchTextBodyValues": true, "fetchHTMLBodyValues": true, "maxBodyValueBytes": 1_000_000 }, "g"]
    ])).await;
    assert_eq!(pick(&v, "g")["list"].as_array().unwrap().len(), super::MAX_OBJECTS);
}

/// Requête dont la réponse, d'environ `4 * size` octets, est construite à partir d'un petit corps
fn echo_four_times(t: &T, user: &str, size: usize) -> Request<Body> {
    let r = json!({ "resultOf": "0", "name": "Core/echo", "path": "" });
    let again: Value = Value::Object((0..4).map(|i| (format!("#{i}"), r.clone())).collect());
    let calls = json!([["Core/echo", { "x": "a".repeat(size) }, "0"], ["Core/echo", again, "1"]]);
    req(t, "POST", "/jmap/", Some(user), Body::from(json!({ "using": [CORE], "methodCalls": calls }).to_string()))
}

/// La mémoire est rendue par la tâche qui envoie la réponse : elle passe juste après
async fn all_released(t: &T) {
    while t.ctx.memory.used("a").0 > 0 {
        tokio::task::yield_now().await;
    }
}

/// Les réponses en cours d'un utilisateur tiennent ensemble dans sa part ; ses petites requêtes et les autres
/// utilisateurs passent toujours, et la place revient avec chaque réponse lue ou abandonnée
#[tokio::test]
async fn requetes_simultanees_d_un_utilisateur() {
    let t = setup_with(Allowance::impatient());
    let mut open = Vec::new();
    let refused = loop {
        let res = t.app.clone().oneshot(echo_four_times(&t, ALICE, 3_000_000)).await.unwrap();
        if res.status() != StatusCode::OK {
            break res;
        }
        open.push(res);
        assert!(t.ctx.memory.used("a").1 <= t.ctx.memory.largest() + 3_000_000);
    };
    assert!((2..10).contains(&open.len()), "{}", open.len());
    assert_eq!((refused.status(), &refused.headers()["retry-after"]), (StatusCode::TOO_MANY_REQUESTS, &"2".parse().unwrap()));
    let v: Value = serde_json::from_slice(&axum::body::to_bytes(refused.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert_eq!((&v["type"], &v["status"]), (&json!("urn:ietf:params:jmap:error:limit"), &json!(429)));
    assert!(v["error"].is_string(), "texte montré par le webmail");
    jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/query", { "accountId": "a" }, "q"], ["Mailbox/get", { "accountId": "a" }, "m"]]),
    )
    .await;
    let (s, v) = send(&t, echo_four_times(&t, "bob@test.local", 1_500_000)).await;
    assert_eq!((s, pick(&v, "1").as_object().unwrap().len()), (StatusCode::OK, 4));
    // Une réponse lue, une abandonnée
    let read = axum::body::to_bytes(open.pop().unwrap().into_body(), 64 << 20).await.unwrap();
    assert!(read.len() > 12_000_000);
    open.pop();
    while t.ctx.memory.used("a").1 > open.len() * 16_000_000 {
        tokio::task::yield_now().await;
    }
    assert_eq!(send(&t, echo_four_times(&t, ALICE, 3_000_000)).await.0, StatusCode::OK);
    drop(open);
    all_released(&t).await;
}

/// Faute de place en cours de route, la requête attend et reprend ; plusieurs qui grandissent ensemble finissent toutes
#[tokio::test]
async fn requete_reprise_quand_la_place_revient() {
    // Le délai ne doit pas compter, même sur une machine lente
    let mut memory = Allowance::default();
    memory.request_wait = std::time::Duration::from_secs(3600);
    let t = setup_with(memory);
    let other = t.ctx.memory.claim("a");
    other.take(t.ctx.memory.largest() - (12 << 20)).unwrap();
    let release = async {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        drop(other);
    };
    let one = || send(&t, echo_four_times(&t, ALICE, 4_000_000));
    let (a, b, c, d, ()) = tokio::join!(one(), one(), one(), one(), release);
    for (s, v) in [a, b, c, d] {
        assert_eq!((s, pick(&v, "1").as_object().unwrap().len()), (StatusCode::OK, 4));
    }
    all_released(&t).await;
}

/// Un corps reçu par morceaux, sans taille annoncée, attend lui aussi la place qui lui manque
#[tokio::test]
async fn corps_qui_attend_sa_place() {
    let mut memory = Allowance::default();
    memory.request_wait = std::time::Duration::from_secs(3600);
    let t = setup_with(memory);
    let other = t.ctx.memory.claim("a");
    other.take(t.ctx.memory.largest()).unwrap();
    let text = json!({ "using": [CORE], "methodCalls": [["Core/echo", { "x": "a".repeat(3_000_000) }, "1"]] }).to_string();
    let chunks: Vec<_> = text.as_bytes().chunks(100_000).map(|c| Ok::<_, std::io::Error>(c.to_vec())).collect();
    let body = Body::from_stream(futures_util::stream::iter(chunks));
    let mut waiting = Box::pin(send(&t, req(&t, "POST", "/jmap/", Some(ALICE), body)));
    // La petite voie donne de quoi commencer, pas de quoi finir
    while t.ctx.memory.used("a").1 < t.ctx.memory.largest() + 1_000_000 {
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());
        tokio::task::yield_now().await;
    }
    for _ in 0..100 {
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());
        tokio::task::yield_now().await;
    }
    drop(other);
    let (s, v) = waiting.await;
    assert_eq!((s, pick(&v, "1")["x"].as_str().map(str::len)), (StatusCode::OK, Some(3_000_000)));
}

/// Sans place : rien n'est écrit et la requête entière est à reprendre ; après une écriture, seul l'appel échoue
#[tokio::test]
async fn ecritures_sans_place() {
    let t = setup_with(Allowance::impatient());
    let inbox = ids::dec('m', &mailbox(&t, "a", "inbox")).unwrap();
    let big = simple("gros@x", "Gros", "", &"a".repeat(5_000_000));
    let big = ids::email(t.ctx.store.append_sync("a", &big, &[inbox], &[], None, true).unwrap().id);
    let data: &'static [u8] = Box::leak(vec![b'x'; 5_000_000].into_boxed_slice());
    let (_, up) = upload(&t, ALICE, "a", data, "application/pdf").await;
    let other = t.ctx.memory.claim("a");
    other.take(t.ctx.memory.largest()).unwrap();
    let post = |calls: Value| {
        let body = json!({ "using": [CORE, MAIL], "methodCalls": calls }).to_string();
        send(&t, req(&t, "POST", "/jmap/", Some(ALICE), Body::from(body)))
    };
    let count =
        || t.ctx.store.read_sync(|c| Ok(c.query_row("SELECT count(*) FROM emails", [], |r| r.get::<_, i64>(0))?)).unwrap();
    let before = count();
    let attached = json!([{ "blobId": up["blobId"], "type": "application/pdf", "name": "a.pdf" }]);
    let create =
        json!(["Email/set", { "accountId": "a", "create": { "d": draft(ALICE, attached, &mailbox(&t, "a", "drafts")) } }, "c"]);
    let get =
        json!(["Email/get", { "accountId": "a", "ids": [big], "properties": ["bodyValues"], "fetchTextBodyValues": true }, "g"]);
    let mark = json!(["Email/set", { "accountId": "a", "update": { t.e1.clone(): { "keywords/$seen": true } } }, "s"]);
    assert_eq!(post(json!([create])).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(post(json!([get, mark])).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(count(), before);
    let (s, v) = post(json!([mark, get, create])).await;
    assert_eq!(s, StatusCode::OK);
    assert!(pick(&v, "s")["updated"].as_object().unwrap().contains_key(&t.e1));
    assert_eq!(error_of(&v, "g"), "serverUnavailable");
    assert_eq!(pick(&v, "c")["notCreated"]["d"]["type"], "rateLimit");
    assert_eq!(count(), before);
    drop(other);
    let (_, v) = post(json!([create, get])).await;
    assert!(pick(&v, "c")["created"]["d"]["size"].as_u64().unwrap() > 6_000_000);
    assert_eq!(pick(&v, "g")["list"].as_array().unwrap().len(), 1);
}

/// Dix fichiers envoyés ensemble passent, sans être gardés en mémoire ni gêner le reste ; un envoi interrompu ne laisse rien
#[tokio::test]
async fn envois_simultanes() {
    let t = setup_with(Allowance::impatient());
    let tmp = || std::fs::read_dir(t.ctx.cfg.data_dir.join("blobs/tmp")).unwrap().count();
    let start = |i: u8, failed: bool| {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let end = async move {
            let _ = rx.await;
            if failed { Err(std::io::Error::other("coupé")) } else { Ok(vec![i; 100_000]) }
        };
        let chunks =
            futures_util::stream::iter((0..20).map(move |_| Ok(vec![i; 100_000]))).chain(futures_util::stream::once(end));
        let r = req(&t, "POST", "/jmap/upload/a/", Some(ALICE), Body::from_stream(chunks));
        (tx, tokio::spawn(t.app.clone().oneshot(r)))
    };
    let all: Vec<_> = (0..11).map(|i| start(i, i == 10)).collect();
    while tmp() < 11 {
        tokio::task::yield_now().await;
    }
    assert_eq!(t.ctx.memory.used("a").1, 11 * TRANSFER);
    jmap(&t, ALICE, &[CORE, MAIL], json!([["Mailbox/get", { "accountId": "a" }, "m"]])).await;
    for (i, (go, res)) in all.into_iter().enumerate() {
        go.send(()).unwrap();
        let res = res.await.unwrap().unwrap();
        let ok = res.status() == StatusCode::CREATED;
        let v: Value = serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 16).await.unwrap()).unwrap();
        assert_eq!((ok, v["size"].as_u64()), if i < 10 { (true, Some(2_100_000)) } else { (false, None) }, "{v}");
    }
    assert_eq!(tmp(), 0);
    all_released(&t).await;
}

/// Un fichier est lu au fil de l'envoi : un téléchargement que personne ne lit ne tient que ses tampons
#[tokio::test]
async fn telechargements_au_fil_de_la_lecture() {
    let t = setup_with(Allowance::impatient());
    let data: Vec<u8> = (0..5_000_000u32).map(|i| (i * 7 / 3) as u8).collect();
    let (_, up) = upload(&t, ALICE, "a", Box::leak(data.clone().into_boxed_slice()), "application/pdf").await;
    let attached = json!([{ "blobId": up["blobId"], "type": "application/pdf", "name": "a.pdf" }]);
    let v = jmap(&t, ALICE, &[CORE, MAIL], json!([
        ["Email/set", { "accountId": "a", "create": { "d": draft(ALICE, attached, &mailbox(&t, "a", "drafts")) } }, "c"],
        ["Email/get", { "accountId": "a", "#ids": { "resultOf": "c", "name": "Email/set", "path": "/created/d/id" }, "properties": ["id"] }, "x"]
    ])).await;
    let id = pick(&v, "c")["created"]["d"]["id"].clone();
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/get", { "accountId": "a", "ids": [id], "properties": ["attachments"] }, "g"]]),
    )
    .await;
    let part = pick(&v, "g")["list"][0]["attachments"][0]["blobId"].as_str().unwrap().to_string();
    all_released(&t).await;
    let get =
        |blob: &str| t.app.clone().oneshot(req(&t, "GET", &format!("/jmap/download/a/{blob}/a.pdf"), Some(ALICE), Body::empty()));
    let mut open = Vec::new();
    for _ in 0..16 {
        open.push(get(&part).await.unwrap());
    }
    assert!(open.iter().all(|r| r.status() == StatusCode::OK && r.headers()["content-length"] == "5000000"));
    assert_eq!(t.ctx.memory.used("a").1, 16 * TRANSFER);
    let read = axum::body::to_bytes(open.pop().unwrap().into_body(), 10 << 20).await.unwrap();
    assert!(read == data);
    drop(open);
    let whole = axum::body::to_bytes(get(up["blobId"].as_str().unwrap()).await.unwrap().into_body(), 10 << 20).await.unwrap();
    assert!(whole == data);
    // Seul un message a des parties
    let none = format!("{}_1", up["blobId"].as_str().unwrap());
    assert_eq!(get(&none).await.unwrap().status(), StatusCode::NOT_FOUND);
    all_released(&t).await;
}

/// Un corps qui n'arrive pas ne garde que sa place, rendue avec lui ; un corps sans taille annoncée est compté à mesure
#[tokio::test]
async fn corps_recu_dans_la_part() {
    let t = setup_with(Allowance::impatient());
    let slow = Body::from_stream(futures_util::stream::pending::<Result<Vec<u8>, std::io::Error>>());
    let mut waiting = Box::pin(t.app.clone().oneshot(req(&t, "POST", "/jmap/", Some(ALICE), slow)));
    while t.ctx.memory.used("a").1 == 0 {
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());
        tokio::task::yield_now().await;
    }
    assert_eq!(t.ctx.memory.used("a").1, OVERHEAD);
    drop(waiting);
    all_released(&t).await;
    let other = t.ctx.memory.claim("a");
    other.take(t.ctx.memory.largest()).unwrap();
    let chunks = || Body::from_stream(futures_util::stream::iter((0..50).map(|_| Ok::<_, std::io::Error>(vec![b' '; 100_000]))));
    assert_eq!(send(&t, req(&t, "POST", "/jmap/", Some(ALICE), chunks())).await.0, StatusCode::TOO_MANY_REQUESTS);
    drop(other);
    assert_eq!(send(&t, req(&t, "POST", "/jmap/", Some(ALICE), chunks())).await.0, StatusCode::BAD_REQUEST);
}

/// 50 Mo de pièces jointes, la limite annoncée : brouillon créé puis transféré, dans la part d'un utilisateur
#[tokio::test]
async fn pieces_jointes_a_la_limite() {
    let t = setup_with(Allowance::impatient());
    let drafts = mailbox(&t, "a", "drafts");
    let mut list = Vec::new();
    for b in *b"xy" {
        let data: &'static [u8] = Box::leak(vec![b; super::MAX_SIZE_UPLOAD / 2].into_boxed_slice());
        let (_, up) = upload(&t, ALICE, "a", data, "application/pdf").await;
        list.push(json!({ "blobId": up["blobId"], "type": "application/pdf", "name": "a.pdf" }));
    }
    let set =
        |list: &[Value]| json!([["Email/set", { "accountId": "a", "create": { "d": draft(ALICE, json!(list), &drafts) } }, "c"]]);
    let v = jmap(&t, ALICE, &[CORE, MAIL], set(&list)).await;
    let id = pick(&v, "c")["created"]["d"]["id"].clone();
    let v = jmap(
        &t,
        ALICE,
        &[CORE, MAIL],
        json!([["Email/get", { "accountId": "a", "ids": [id], "properties": full_props(), "fetchTextBodyValues": true }, "g"]]),
    )
    .await;
    let mut parts = pick(&v, "g")["list"][0]["attachments"].as_array().unwrap().clone();
    let v = jmap(&t, ALICE, &[CORE, MAIL], set(&parts)).await;
    assert!(pick(&v, "c")["created"]["d"]["size"].as_u64().unwrap() > 66_000_000, "{v}");
    parts.push(parts[0].clone());
    let v = jmap(&t, ALICE, &[CORE, MAIL], set(&parts)).await;
    assert_eq!(pick(&v, "c")["notCreated"]["d"]["type"], "tooLarge");
    all_released(&t).await;
}
