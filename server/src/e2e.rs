//! End to end, without network but the loopback back-channel: the hub and its built-in identity server started like
//! `hub_main` does, from variables and a data folder, and a browser that follows redirects between the two.

use crate::{app, boot, config, state::AppState};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::IntoResponse;
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const HUB: &str = "https://hub.test";
const ID: &str = "https://id.test";
const SETUP: &str = "setup-token-of-the-tests";
const PW: &str = "correct horse battery";
const PW2: &str = "another battery staple";

/// Own folder, removed at the end of the test
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("hub-e2e-{}", crate::cdn::new_id(12)));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Hub {
    app: Router,
    id: Router,
    st: AppState,
    identity: idp::web::AppState,
}

impl Hub {
    /// The variables of a fresh install, plus `extra` (which wins)
    async fn start(dir: &Path, extra: &[(&str, &str)]) -> anyhow::Result<Self> {
        // Bound before the configuration is read: the port is known, nobody else can take it
        let internal = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let listen = internal.local_addr()?.to_string();
        let vars: HashMap<String, String> = [
            ("PUBLIC_URL", HUB),
            ("IDP_ISSUER", ID),
            ("HUB_DATA_DIR", dir.to_str().unwrap()),
            ("IDP_INTERNAL_LISTEN", &listen),
            ("IDP_SETUP_TOKEN", SETUP),
        ]
        .iter()
        .chain(extra)
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let boot::Boot { mut cfg, identity } = boot::Boot::from_vars(&|n| vars.get(n).cloned())?;
        let identity = idp::build_state(identity.expect("built-in identity server")).await?;
        let router = idp::web::internal_router(identity.clone());
        tokio::spawn(async move { axum::serve(internal, router).await });
        boot::provision(&mut cfg, &identity).await?;
        let mut st = AppState::new(cfg)?;
        st.builtin = Some(identity.clone());
        Ok(Self { app: app(st.clone()), id: idp::web::public_router(identity.clone()), st, identity })
    }

    fn count(&self, sql: &str) -> i64 {
        self.identity.db.conn().query_row(sql, [], |r| r.get(0)).unwrap()
    }
}

struct Page {
    url: String,
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Page {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("{}: {}", self.url, self.body))
    }

    /// Data injected in a page of the hub
    fn hub(&self) -> Value {
        let data = self.body.split("window.__HUB__=").nth(1).unwrap_or_else(|| panic!("{}: {}", self.url, self.body));
        serde_json::from_str(data.split("</script>").next().unwrap()).unwrap()
    }

    fn next(&self) -> Option<String> {
        let to = match self.headers.get(header::LOCATION) {
            Some(l) => l.to_str().unwrap().to_string(),
            None => {
                let rest = self.body.split(r#"http-equiv="refresh" content="0;url="#).nth(1)?;
                rest.split('"').next()?.replace("&amp;", "&")
            }
        };
        Some(url::Url::parse(&self.url).unwrap().join(&to).unwrap().into())
    }
}

#[derive(Default)]
struct Browser {
    jars: HashMap<String, HashMap<String, String>>,
}

impl Browser {
    async fn send(&mut self, hub: &Hub, method: Method, url: &str, body: Option<(&str, String)>) -> Page {
        let u = url::Url::parse(url).unwrap();
        let host = u.host_str().unwrap().to_string();
        let router = match host.as_str() {
            "hub.test" => &hub.app,
            "id.test" => &hub.id,
            h => panic!("the browser left for {h}"),
        };
        let path = &u[url::Position::BeforePath..url::Position::AfterQuery];
        let origin = u.origin().ascii_serialization();
        let mut req = Request::builder().method(method).uri(path).header(header::HOST, &host).header(header::ORIGIN, origin);
        req = req.header("Sec-Fetch-Site", "same-origin").header(header::ACCEPT_LANGUAGE, "en");
        if let Some(jar) = self.jars.get(&host) {
            let all: Vec<String> = jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            req = req.header(header::COOKIE, all.join("; "));
        }
        let body = body.map(|(kind, b)| {
            req = std::mem::take(&mut req).header(header::CONTENT_TYPE, kind);
            Body::from(b)
        });
        let res = router.clone().oneshot(req.body(body.unwrap_or_default()).unwrap()).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        for c in headers.get_all(header::SET_COOKIE) {
            let c = c.to_str().unwrap();
            let (name, value) = c.split(';').next().unwrap().split_once('=').unwrap();
            let jar = self.jars.entry(host.clone()).or_default();
            if value.is_empty() || c.contains("Max-Age=0") {
                jar.remove(name);
            } else {
                jar.insert(name.into(), value.into());
            }
        }
        let bytes = axum::body::to_bytes(res.into_body(), 4 << 20).await.unwrap();
        Page { url: u.into(), status, headers, body: String::from_utf8_lossy(&bytes).into_owned() }
    }

    /// Opens an address and follows it to the page shown
    async fn open(&mut self, hub: &Hub, url: &str) -> Page {
        let page = self.send(hub, Method::GET, url, None).await;
        self.follow(hub, page).await
    }

    async fn follow(&mut self, hub: &Hub, mut page: Page) -> Page {
        for _ in 0..15 {
            let Some(next) = page.next() else { return page };
            page = self.send(hub, Method::GET, &next, None).await;
        }
        panic!("redirects without end at {}", page.url);
    }

    /// Fills in the form of a page of the identity server, hidden fields included, and follows to the page shown
    async fn submit(&mut self, hub: &Hub, page: &Page, action: &str, fields: &[(&str, &str)]) -> Page {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        let part = page.body.split("<form").find(|f| f.contains(&format!("action=\"{action}\"")));
        let part =
            part.unwrap_or_else(|| panic!("no form {action} at {}: {}", page.url, page.body)).split("</form>").next().unwrap();
        for input in part.split("<input").skip(1).filter(|i| i.contains(r#"type="hidden""#)) {
            let attr = |k: &str| input.split(&format!("{k}=\"")).nth(1).and_then(|v| v.split('"').next()).unwrap_or("");
            form.append_pair(attr("name"), &attr("value").replace("&amp;", "&"));
        }
        form.extend_pairs(fields);
        let url = format!("{ID}{action}");
        let page = self.send(hub, Method::POST, &url, Some(("application/x-www-form-urlencoded", form.finish()))).await;
        self.follow(hub, page).await
    }

    async fn sign_in(&mut self, hub: &Hub, username: &str, password: &str) -> Page {
        let page = self.open(hub, &format!("{HUB}/api/auth/login?next=/")).await;
        self.submit(hub, &page, "/login/password", &[("username", username), ("password", password)]).await
    }

    async fn setup(&mut self, hub: &Hub) -> Page {
        let page = self.open(hub, HUB).await;
        let fields = [("token", SETUP), ("username", "alice"), ("name", "Alice"), ("new", PW), ("confirm", PW)];
        self.submit(hub, &page, "/setup", &fields).await
    }

    async fn action(&mut self, hub: &Hub, name: &str, args: Value) -> Value {
        let body = json!({ "args": args }).to_string();
        let r = self.send(hub, Method::POST, &format!("{HUB}/api/action/{name}"), Some(("application/json", body))).await;
        assert_eq!(r.status, StatusCode::OK, "{name}: {}", r.body);
        r.json()
    }

    async fn data(&mut self, hub: &Hub, path: &str) -> Value {
        let r = self.send(hub, Method::GET, &format!("{HUB}/api/page?path={path}"), None).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);
        r.json()["data"].clone()
    }
}

fn user<'a>(page: &'a Value, username: &str) -> &'a Value {
    page["users"].as_array().unwrap().iter().find(|u| u["username"] == username).unwrap_or_else(|| panic!("{username}: {page}"))
}

#[tokio::test]
async fn from_an_empty_folder_to_a_second_account() {
    let dir = Folder::new();
    let hub = Hub::start(&dir.0, &[]).await.unwrap();
    // The site leads to the setup page by itself, whatever the page asked
    let mut admin = Browser::default();
    let page = admin.open(&hub, &format!("{HUB}/admin/users")).await;
    assert!(page.url.starts_with(&format!("{ID}/setup?next=")), "{}", page.url);
    // Once the account is created, the admin is signed in to the hub, on the page asked
    let fields = [("token", SETUP), ("username", "alice"), ("name", "Alice"), ("new", PW), ("confirm", PW)];
    let page = admin.submit(&hub, &page, "/setup", &fields).await;
    assert_eq!((page.url.as_str(), page.status), ("https://hub.test/admin/users", StatusCode::OK));
    let data = page.hub();
    assert_eq!((&data["page"]["me"]["name"], &data["page"]["me"]["admin"]), (&json!("Alice"), &json!(true)));
    assert_eq!((&data["site"]["discord"], &data["site"]["password"]), (&json!(false), &json!(true)));
    assert_eq!(data["site"]["accountUrl"], "https://id.test/account");
    // Setup is over: the login page is an ordinary one, without a word about Discord
    let login = Browser::default().open(&hub, HUB).await;
    assert_eq!(login.url, "https://hub.test/login");
    assert!(!login.hub().to_string().contains("Discord"));

    // Two services, and an account that has one of them
    let api = |path: &str, body: Value| {
        let url = format!("{}{path}", hub.st.cfg.idp_api_url);
        hub.st.http.post(url).bearer_auth(&hub.st.cfg.idp_api_token).json(&body).send()
    };
    for slug in ["wiki", "secret"] {
        let app = json!({ "slug": slug, "name": slug, "launch_url": format!("https://{slug}.test") });
        assert_eq!(api("/apps", app).await.unwrap().status(), 201);
    }
    hub.st.identity.invalidate();
    let made = admin.action(&hub, "userCreateAction", json!([{ "username": "Bob", "name": "Bob B.", "apps": ["wiki"] }])).await;
    assert_eq!((&made["ok"], &made["message"]), (&json!(true), &json!("Account Bob B. created")), "{made}");
    let temporary = made["temporaryPassword"].as_str().unwrap().to_string();
    let taken = admin.action(&hub, "userCreateAction", json!([{ "username": "bob" }])).await;
    assert_eq!((&taken["ok"], &taken["message"]), (&json!(false), &json!("This username is already taken")));
    let users = admin.data(&hub, "/admin/users").await;
    let bob = user(&users, "bob");
    assert_eq!(bob["access"], json!(["wiki"]));
    let expected = json!({ "password": true, "passwordChangeRequired": true, "discord": false, "discordId": null });
    assert_eq!(bob["signIn"], expected);
    assert!(!users.to_string().contains(&temporary), "shown once");

    // Bob signs in with the temporary password, chooses his own, and lands on the hub with his only service
    let mut b = Browser::default();
    let page = b.sign_in(&hub, "bob", &temporary).await;
    assert!(page.url.starts_with(&format!("{ID}/login/password/change")), "{}", page.url);
    let page = b.submit(&hub, &page, "/login/password/change", &[("new", PW2), ("confirm", PW2)]).await;
    assert_eq!(page.url, "https://hub.test/", "{}", page.body);
    let home = page.hub()["page"]["data"].clone();
    let apps: Vec<&str> = home["apps"].as_array().unwrap().iter().map(|a| a["slug"].as_str().unwrap()).collect();
    assert_eq!(apps, ["wiki"]);
    assert_eq!(b.open(&hub, &format!("{HUB}/admin/users")).await.url, "https://hub.test/", "not an admin");
    let refused = b.send(&hub, Method::POST, &format!("{HUB}/api/action/userCreateAction"), None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // His accesses and his account are managed like those of a Discord account
    let id = bob["discordId"].as_str().unwrap().to_string();
    assert!(id.starts_with("local-"));
    let grant = |app: &str| json!([null, { "discordId": id, "app": app }]);
    assert_eq!(admin.action(&hub, "grantAction", grant("secret")).await["ok"], true);
    assert_eq!(b.data(&hub, "/").await["apps"].as_array().unwrap().len(), 2);
    assert_eq!(admin.action(&hub, "revokeAction", json!([id, "secret"])).await["ok"], true);
    // Discord is off: no account is created from a Discord ID, nobody could open it
    let r = admin.action(&hub, "grantAction", json!([null, { "discordId": "123456789012345678", "app": "wiki" }])).await;
    assert_eq!((&r["ok"], &r["message"]), (&json!(false), &json!("Account not found")));

    // Password reset: a new temporary one, the former stops working
    let reset = admin.action(&hub, "userPasswordAction", json!([id])).await;
    let again = reset["temporaryPassword"].as_str().unwrap();
    assert_ne!(again, temporary);
    // His session on the hub is over too. Times are in seconds: the test puts the end one second after the sign-in
    let a_second_later = || {
        hub.identity.db.conn().execute("UPDATE session_ends SET ended_at = ended_at + 1", []).unwrap();
        hub.st.identity.invalidate();
    };
    a_second_later();
    assert_eq!(b.open(&hub, HUB).await.url, "https://hub.test/login");
    assert_eq!(admin.open(&hub, &format!("{HUB}/admin/users")).await.url, "https://hub.test/admin/users", "his only");
    let page = Browser::default().sign_in(&hub, "bob", PW2).await;
    assert!(page.url.starts_with(ID), "{}", page.url);
    let page = Browser::default().sign_in(&hub, "bob", again).await;
    assert!(page.url.contains("/login/password/change"), "{}", page.url);

    // Disabled: out at once; enabled again: he signs in again; deleted
    assert_eq!(admin.action(&hub, "userActiveAction", json!([id, false])).await["ok"], true);
    assert_eq!(b.open(&hub, HUB).await.url, "https://hub.test/login");
    assert_eq!(admin.action(&hub, "userActiveAction", json!([id, true])).await["ok"], true);
    a_second_later();
    assert_eq!(b.open(&hub, HUB).await.url, "https://hub.test/login");
    assert_eq!(admin.action(&hub, "deleteUserAction", json!([id])).await["ok"], true);
    assert_eq!(b.open(&hub, HUB).await.url, "https://hub.test/login");
}

#[tokio::test]
async fn the_last_admin_cannot_be_locked_out() {
    let dir = Folder::new();
    let hub = Hub::start(&dir.0, &[]).await.unwrap();
    let mut alice = Browser::default();
    alice.setup(&hub).await;
    let made = alice.action(&hub, "userCreateAction", json!([{ "username": "bob", "apps": ["admins"] }])).await;
    let mut bob = Browser::default();
    let page = bob.sign_in(&hub, "bob", made["temporaryPassword"].as_str().unwrap()).await;
    bob.submit(&hub, &page, "/login/password/change", &[("new", PW2), ("confirm", PW2)]).await;
    let users = alice.data(&hub, "/admin/users").await;
    let (a, b) = (user(&users, "alice")["discordId"].clone(), user(&users, "bob")["discordId"].clone());
    // Nobody removes themselves
    for (action, args) in
        [("revokeAction", json!([a, "admins"])), ("userActiveAction", json!([a, false])), ("deleteUserAction", json!([a]))]
    {
        assert_eq!(alice.action(&hub, action, args).await["ok"], false, "{action}");
    }
    // Bob's account can no longer be opened: Alice is the last admin who can sign in, and he cannot remove her
    hub.identity
        .db
        .conn()
        .execute("DELETE FROM passwords WHERE user_id = (SELECT id FROM users WHERE username = 'bob')", [])
        .unwrap();
    for (action, args) in
        [("revokeAction", json!([a, "admins"])), ("userActiveAction", json!([a, false])), ("deleteUserAction", json!([a]))]
    {
        let r = bob.action(&hub, action, args).await;
        assert!(r["ok"] == false && r["message"].as_str().unwrap().contains("last admin"), "{action}: {r}");
    }
    assert_eq!(alice.action(&hub, "deleteUserAction", json!([b])).await["ok"], true);
    assert_eq!(alice.data(&hub, "/admin/users").await["users"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_restart_keeps_the_keys_and_the_sessions() {
    let dir = Folder::new();
    let hub = Hub::start(&dir.0, &[]).await.unwrap();
    let mut b = Browser::default();
    b.setup(&hub).await;
    let secrets = std::fs::read(dir.0.join("secrets.json")).unwrap();
    let cfg = hub.st.cfg.clone();
    let keys = "SELECT count(*) FROM signing_keys";
    assert_eq!(hub.count(keys), 1);
    drop(hub);
    let hub = Hub::start(&dir.0, &[]).await.unwrap();
    assert_eq!(std::fs::read(dir.0.join("secrets.json")).unwrap(), secrets);
    let again = &hub.st.cfg;
    assert!(cfg.session_secret == again.session_secret && cfg.client_secret == again.client_secret);
    assert!(cfg.idp_api_token == again.idp_api_token && cfg.client_id == again.client_id);
    assert_eq!(hub.count(keys), 1);
    // The session opened before the restart, and a new sign-in
    assert_eq!(b.open(&hub, &format!("{HUB}/admin/users")).await.url, "https://hub.test/admin/users");
    assert_eq!(Browser::default().sign_in(&hub, "alice", PW).await.url, "https://hub.test/");
}

/// A deployment made by hand: every variable set, an identity database with its client and its API token
#[tokio::test]
async fn an_existing_deployment_is_left_as_it_is() {
    let dir = Folder::new();
    let key = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 48]);
    let db = dir.0.join("idp.db");
    let (client_secret, token) = {
        let get = |n: &str| match n {
            "IDP_SECRET_KEY" => Some(key.clone()),
            "IDP_ISSUER" => Some(ID.to_string()),
            "HUB_DATA_DIR" => Some(dir.0.to_str().unwrap().to_string()),
            _ => None,
        };
        let state = idp::build_state(idp::config::Config::from_vars(&get).unwrap().unwrap()).await.unwrap();
        idp::accounts::create_local(
            &state.db,
            "alice",
            None,
            idp::accounts::Password { hash: &idp::password::hash_blocking(PW).unwrap(), temporary: false },
        )
        .await
        .unwrap()
        .unwrap();
        idp::cli::execute(
            &["grant", "alice", "admins"].map(String::from),
            &|| Ok(state.db.clone()),
            &|| Ok(key.clone()),
            &mut std::io::empty(),
            &mut std::io::sink(),
        )
        .await
        .unwrap();
        // The client a person made through the API
        let mut out = Vec::new();
        let args = ["api-token", "create", "hub"].map(String::from);
        let open = || Ok(state.db.clone());
        idp::cli::execute(&args, &open, &|| Ok(key.clone()), &mut std::io::empty(), &mut out).await.unwrap();
        let token = String::from_utf8(out).unwrap().trim().to_string();
        let call = |method: Method, path: &str, body: Value| {
            let req = Request::builder()
                .method(method)
                .uri(format!("/api/v1{path}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let router = idp::web::internal_router(state.clone());
            async move { axum::body::to_bytes(router.oneshot(req).await.unwrap().into_body(), 1 << 20).await.unwrap() }
        };
        call(Method::POST, "/apps", json!({ "slug": "hub", "name": "Hub", "open_to_all": true })).await;
        let client = json!({ "client_id": "hub", "redirect_uris": [format!("{HUB}/api/auth/callback")] });
        let made: Value = serde_json::from_slice(&call(Method::PUT, "/apps/hub/oidc", client).await).unwrap();
        (made["oidc"]["client_secret"].as_str().unwrap().to_string(), token)
    };
    let vars = [
        ("IDP_SECRET_KEY", key.as_str()),
        ("OIDC_CLIENT_ID", "hub"),
        ("OIDC_CLIENT_SECRET", &client_secret),
        ("SESSION_SECRET", "a-session-secret-made-by-hand"),
        ("IDP_API_TOKEN", &token),
    ];
    let dump = |hub: &Hub| -> Vec<String> {
        let c = hub.identity.db.conn();
        let sql = "SELECT 'client' || client_id || hex(secret_hash) || redirect_uris FROM oidc_clients
                   UNION ALL SELECT 'token' || name || hex(hash) FROM api_tokens
                   UNION ALL SELECT 'sealed' || name FROM hub_credentials
                   UNION ALL SELECT 'key' || kid FROM signing_keys ORDER BY 1";
        let mut q = c.prepare(sql).unwrap();
        q.query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap()
    };
    let hub = Hub::start(&dir.0, &vars).await.unwrap();
    let before = dump(&hub);
    assert_eq!(before.len(), 3, "one client, one token, one key: {before:?}");
    assert!(!dir.0.join("secrets.json").exists());
    let c = &hub.st.cfg;
    assert_eq!((c.session_secret.as_str(), &c.client_secret, &c.idp_api_token), (vars[3].1, &client_secret, &token));
    assert_eq!((c.idp_internal_url.as_str(), c.idp_api_url.as_str()), ("http://auth:8081", "http://auth:8081/api/v1"));

    // API token left out: that one alone is provisioned, the client stays as it was made
    drop(hub);
    let hub = Hub::start(&dir.0, &vars[..4]).await.unwrap();
    assert_eq!(hub.st.cfg.client_secret, client_secret);
    assert_ne!(hub.st.cfg.idp_api_token, token);
    let after = dump(&hub);
    assert!(before.iter().all(|l| after.contains(l)) && after.len() == before.len() + 2, "{after:?}");
    assert_eq!(Browser::default().sign_in(&hub, "alice", PW).await.url, "https://hub.test/");
    // Its secret left out too: the hub cannot invent it
    drop(hub);
    let e = Hub::start(&dir.0, &[vars[0], vars[3]]).await.err().unwrap().to_string();
    assert!(e.contains("OIDC_CLIENT_SECRET is missing"), "{e}");
    // SESSION_SECRET left out beside this database: said, not generated
    let e = Hub::start(&dir.0, &[vars[0], vars[2]]).await.err().unwrap().to_string();
    assert!(e.contains("SESSION_SECRET is not set") && !dir.0.join("secrets.json").exists(), "{e}");
    assert!(db.exists());
}

#[tokio::test]
async fn a_client_secret_that_is_not_the_managed_one_is_refused() {
    let dir = Folder::new();
    let e = Hub::start(&dir.0, &[("IDP_SECRET_KEY", &"A".repeat(64)), ("OIDC_CLIENT_SECRET", "made-up")]).await.err().unwrap();
    assert!(e.to_string().contains("remove this variable") && !e.to_string().contains("made-up"), "{e}");
}

#[tokio::test]
async fn a_linked_discord_id_designates_its_local_account() {
    let dir = Folder::new();
    let hub = Hub::start(&dir.0, &[("DISCORD_CLIENT_ID", "1"), ("DISCORD_CLIENT_SECRET", "s")]).await.unwrap();
    let mut b = Browser::default();
    let page = b.setup(&hub).await;
    assert_eq!(page.hub()["site"]["discord"], true);
    let sql = "INSERT INTO discord_links SELECT '123456789012345678', id, 0 FROM users";
    hub.identity.db.conn().execute(sql, []).unwrap();
    hub.st.identity.invalidate();
    // Own account under its other name: still one's own
    assert_eq!(
        b.action(&hub, "deleteUserAction", json!(["123456789012345678"])).await["message"],
        "You can't delete your own account"
    );
    // Discord on: an ID never seen before gets an account, as always
    let r = b
        .action(&hub, "grantAction", json!([null, { "discordId": "222222222222222222", "app": "admins", "name": "Carol" }]))
        .await;
    assert_eq!((&r["ok"], &r["message"]), (&json!(true), &json!("Carol now has access to admins")));
    let users = b.data(&hub, "/admin/users").await;
    assert_eq!(user(&users, "alice")["signIn"]["discordId"], "123456789012345678");
    assert_eq!(users["users"].as_array().unwrap().len(), 2);
}

// --- Host agent ------------------------------------------------------------------------------------------------

/// Fake agent on a unix socket. `new`: answers in the language asked, with codes; else as before them, in French.
async fn agent(dir: &Path, new: bool) -> PathBuf {
    let answer = move |headers: HeaderMap, axum::Json(b): axum::Json<Value>| async move {
        let lang = headers.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let refuse = |code: &str, fr: &str, en: &str| {
            let body = match (new, lang.as_str()) {
                (true, "en") => json!({ "error": en, "code": code }),
                (true, _) => json!({ "error": fr, "code": code }),
                (false, _) => json!({ "error": fr }),
            };
            (StatusCode::BAD_REQUEST, axum::Json(body))
        };
        let ok = |v: Value| (StatusCode::OK, axum::Json(v));
        match b["op"].as_str().unwrap() {
            "stack_detail" if b["args"]["stack"] == "broken" => refuse("failed", "docker : panne", "docker: failure"),
            "stack_detail" => refuse("unknown_stack", "stack inconnue", "unknown stack"),
            "app_webhook" if b["args"]["name"] == "nope" => refuse("unknown_app", "inconnu", "unknown"),
            "app_webhook" if b["args"]["name"] == "off" => refuse("failed", "arrêtée", "stopped"),
            "app_webhook" => refuse("invalid_signature", "signature invalide", "invalid signature"),
            "app_webhook_install" => match (new, lang.as_str(), b["args"]["name"] == "good") {
                (true, "en", good) => {
                    ok(json!({ "webhook": if good { "installed" } else { "failed (403)" }, "webhookOk": good }))
                }
                (_, _, good) => ok(json!({ "webhook": if good { "installé" } else { "échec (403)" } })),
            },
            "env_list_edit" => refuse("invalid_id", "identifiant invalide", "invalid ID"),
            "env_lists" => ok(json!({ "lists": [] })),
            op => panic!("operation {op}"),
        }
    };
    let path = dir.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move { axum::serve(listener, Router::new().route("/", axum::routing::post(answer))).await });
    path
}

#[tokio::test]
async fn refusals_of_the_agent_in_both_languages_and_without_codes() {
    for new in [true, false] {
        let dir = Folder::new();
        let socket = agent(&dir.0, new).await;
        let vars = [("HUB_AGENT_SOCKET", socket.to_str().unwrap()), ("HUB_AGENT_TOKEN", "t")];
        let hub = Hub::start(&dir.0, &vars).await.unwrap();
        // This browser asks for English
        let mut b = Browser::default();
        b.setup(&hub).await;
        let page = |s: &str| format!("{HUB}/admin/stacks/{s}");
        assert_eq!(b.open(&hub, &page("nope")).await.status, StatusCode::NOT_FOUND, "new agent: {new}");
        let broken = b.open(&hub, &page("broken")).await;
        assert_eq!(broken.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(broken.hub()["error"], if new { "docker: failure" } else { "docker : panne" });
        assert_eq!(b.action(&hub, "appWebhookInstall", json!(["good"])).await["ok"], true, "new agent: {new}");
        assert_eq!(b.action(&hub, "appWebhookInstall", json!(["bad"])).await["ok"], false, "new agent: {new}");
        let local = "local-0123456789abcdef0123456789abcdef";
        let r = b.action(&hub, "envListAction", json!(["admins", "add", local])).await;
        assert!(r["message"].as_str().unwrap().contains("local accounts"), "{r}");
        // GitHub states no language: same answers, in the language of the installation
        for (name, status) in [("app", 401), ("nope", 404), ("off", 400)] {
            let req = Request::post(format!("/api/hooks/github/{name}")).body(Body::from("{}")).unwrap();
            assert_eq!(hub.app.clone().oneshot(req).await.unwrap().status(), status, "{name}, new agent: {new}");
        }
    }
}

/// The mail server's management API: language of the request sent, its text shown as it is
#[tokio::test]
async fn language_sent_to_the_mail_server() {
    let answer = |headers: HeaderMap| async move {
        let lang = headers.get(header::ACCEPT_LANGUAGE).unwrap().to_str().unwrap().to_string();
        (StatusCode::BAD_REQUEST, axum::Json(json!({ "error": format!("refused in {lang}"), "code": "refused" })))
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config::Config::test();
    cfg.mail_api_url = format!("http://{}", listener.local_addr().unwrap());
    cfg.mail_api_secret = "s".repeat(32);
    cfg.mail_hub_domains = vec!["*".into()];
    let cdn = Folder(cfg.cdn_dir.clone());
    tokio::spawn(async move { axum::serve(listener, Router::new().fallback(answer)).await });
    let st = AppState::new(cfg).unwrap();
    for lang in [crate::i18n::Lang::Fr, crate::i18n::Lang::En] {
        let e = crate::i18n::scope(lang, crate::mailsrv::value(&st, "mail_list", json!({}))).await.err().unwrap();
        assert_eq!(e.text.shown, format!("refused in {}", lang.code()));
        assert_eq!(e.code.as_deref(), Some("refused"));
    }
    drop(cdn);
}

// --- Access to the file space -------------------------------------------------------------------------------------

/// Fake identity server whose accounts change during a test; it can also stop answering
#[derive(Clone)]
pub struct Members {
    pub url: String,
    state: Arc<Mutex<MembersState>>,
}

#[derive(Default)]
struct MembersState {
    accounts: HashMap<String, Value>,
    down: bool,
    questions: usize,
}

/// Accounts with these ids, which have access to the files
pub async fn members(ids: &[&str]) -> Members {
    let state: Arc<Mutex<MembersState>> = Default::default();
    let s = state.clone();
    let answer = move |axum::extract::Path(id): axum::extract::Path<String>| async move {
        let mut s = s.lock().unwrap();
        s.questions += 1;
        match s.accounts.get(&id) {
            _ if s.down => StatusCode::BAD_GATEWAY.into_response(),
            Some(a) => axum::Json(a.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/api/v1", listener.local_addr().unwrap());
    let router = Router::new().route("/api/v1/users/{id}", axum::routing::get(answer));
    tokio::spawn(async move { axum::serve(listener, router).await });
    let m = Members { url, state };
    for id in ids {
        m.set(id, json!({ "groups": ["app:cdn"] }));
    }
    m
}

impl Members {
    pub fn url(&self) -> String {
        self.url.clone()
    }

    pub fn identity(&self) -> crate::identity::Identity {
        let mut cfg = config::Config::test();
        cfg.idp_api_url = self.url.clone();
        crate::identity::Identity::new(&cfg, reqwest::Client::new())
    }

    /// The account becomes this one: `fields` over an active account without any group
    pub fn set(&self, id: &str, fields: Value) {
        let mut a = json!({ "discord_id": id, "username": id, "name": id, "is_active": true, "is_admin": false, "groups": [] });
        a.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        self.state.lock().unwrap().accounts.insert(id.into(), a);
    }

    pub fn down(&self, down: bool) {
        self.state.lock().unwrap().down = down;
    }

    pub fn questions(&self) -> usize {
        self.state.lock().unwrap().questions
    }
}

async fn call(app: &Router, method: &str, uri: &str, auth: &str, body: Body) -> (StatusCode, String) {
    let mut req = Request::builder().method(method).uri(uri).header(header::ORIGIN, HUB);
    if method == "PROPFIND" {
        req = req.header("Depth", "1");
    }
    req = match auth.strip_prefix("hub_session=") {
        Some(_) => req.header(header::COOKIE, auth),
        None => req.header(header::AUTHORIZATION, format!("Bearer {auth}")),
    };
    let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), 4 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// Everything a token opens, on the API and on the network drive: `file` and `folder` are those of its account
async fn by_token(app: &Router, token: &str, file: &str, folder: &str) -> Vec<(String, StatusCode)> {
    let mut out = Vec::new();
    for (method, uri, body) in [
        ("GET", "/api/cdn/files".to_string(), ""),
        ("GET", format!("/api/cdn/files/{file}"), ""),
        ("PATCH", format!("/api/cdn/files/{file}"), r#"{"name":"b.txt"}"#),
        ("POST", "/api/cdn/upload?name=new.txt".into(), "x"),
        ("GET", "/api/cdn/folders".into(), ""),
        ("POST", "/api/cdn/folders".into(), r#"{"name":"New"}"#),
        ("GET", format!("/api/cdn/folders/{folder}"), ""),
        ("PATCH", format!("/api/cdn/folders/{folder}"), r#"{"name":"Renamed"}"#),
        ("PROPFIND", "/dav/".into(), ""),
        ("GET", "/dav/b.txt".into(), ""),
        ("PUT", "/dav/drive.txt".into(), "x"),
        ("MKCOL", "/dav/Drive".into(), ""),
        ("DELETE", "/dav/b.txt".into(), ""),
        ("DELETE", format!("/api/cdn/folders/{folder}"), ""),
        ("DELETE", format!("/api/cdn/files/{file}"), ""),
    ] {
        let (status, _) = call(app, method, &uri, token, Body::from(body)).await;
        out.push((format!("{method} {uri}"), status));
    }
    out
}

/// Files, trash and folders of an account
async fn owned(st: &AppState, owner: &str) -> [usize; 3] {
    let cdn = st.cdn();
    [
        cdn.list_files(Some(owner)).await.unwrap().len(),
        cdn.list_trash(Some(owner)).await.unwrap().len(),
        cdn.list_folders(owner).await.unwrap().len(),
    ]
}

/// Hub with a CDN and `members` as its identity server
fn hub_of(dir: &Folder, idp: &Members) -> (AppState, Router) {
    let mut cfg = config::Config::test();
    cfg.cdn_dir = dir.0.join("cdn");
    cfg.idp_api_url = idp.url.clone();
    let st = AppState::new(cfg).unwrap();
    (st.clone(), app(st))
}

/// Token, file and folder of an account
async fn with_a_file(st: &AppState, app: &Router, owner: &str) -> (String, String, String) {
    let token = st.cdn().create_token(owner, "t").await.unwrap();
    let (s, up) = call(app, "POST", "/api/cdn/upload?name=a.txt", &token, Body::from("a")).await;
    assert_eq!(s, StatusCode::OK, "{up}");
    let id = serde_json::from_str::<Value>(&up).unwrap()["id"].as_str().unwrap().to_string();
    let folder = st.cdn().create_folder(owner, "Folder", None).await.unwrap().id;
    (token, id, folder)
}

const LOCAL: &str = "local-abcdefghijkl";
const DISCORD: &str = "123456789012345678";

#[tokio::test]
async fn a_token_is_worth_the_access_of_its_account() {
    for owner in [LOCAL, DISCORD] {
        let dir = Folder::new();
        let idp = members(&[owner]).await;
        let (st, app) = hub_of(&dir, &idp);
        let (token, file, folder) = with_a_file(&st, &app, owner).await;
        for fields in [
            json!({ "groups": [] }),
            json!({ "groups": ["app:wiki"] }),
            json!({ "is_active": false, "groups": ["app:cdn"] }),
            // The answer is about another account
            json!({ "discord_id": "local-other", "groups": ["app:cdn"] }),
        ] {
            idp.set(owner, fields.clone());
            st.identity.invalidate();
            for (what, status) in by_token(&app, &token, &file, &folder).await {
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{owner} {fields}: {what}");
            }
            assert_eq!(owned(&st, owner).await, [1, 0, 1], "{owner} {fields}");
        }
        // With the access, everything answers, the token is the same
        idp.set(owner, json!({ "groups": ["admins"] }));
        st.identity.invalidate();
        for (what, status) in by_token(&app, &token, &file, &folder).await {
            // The drive already put the file in the trash
            let expected =
                if what.starts_with("DELETE /api/cdn/files") { status == 404 } else { status.is_success() || status == 207 };
            assert!(expected, "{owner}: {what} {status}");
        }
    }
}

#[tokio::test]
async fn without_the_identity_server_the_files_answer_try_again() {
    let dir = Folder::new();
    let idp = members(&[LOCAL]).await;
    let (st, app) = hub_of(&dir, &idp);
    let (token, file, folder) = with_a_file(&st, &app, LOCAL).await;
    let cookie = format!("hub_session={}", st.sealer.seal(&json!({ "discordId": LOCAL, "idp": "rust" }), 3600));
    let start = || call(&app, "POST", "/api/cdn/uploads", &cookie, Body::from(r#"{"name":"c.txt","size":1}"#));
    let upload = serde_json::from_str::<Value>(&start().await.1).unwrap()["id"].as_str().unwrap().to_string();
    idp.down(true);
    st.identity.invalidate();
    for (what, status) in by_token(&app, &token, &file, &folder).await {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
    }
    assert_eq!(start().await.0, StatusCode::SERVICE_UNAVAILABLE);
    for (method, end, body) in [("GET", "", ""), ("PUT", "/0", "x"), ("POST", "/complete", "")] {
        let (status, _) = call(&app, method, &format!("/api/cdn/uploads/{upload}{end}"), &cookie, Body::from(body)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {end}");
    }
    let remove = json!({ "args": [file] }).to_string();
    let (status, _) = call(&app, "POST", "/api/action/cdnDelete", &cookie, Body::from(remove)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    // A token nobody knows needs no identity server
    assert_eq!(call(&app, "GET", "/api/cdn/files", "cdn_unknown", Body::empty()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(owned(&st, LOCAL).await, [1, 0, 1]);
    idp.down(false);
    assert_eq!(call(&app, "GET", "/api/cdn/files", &token, Body::empty()).await.0, StatusCode::OK);
}

/// Ending the sessions of an account ends its session on the Files page; its tokens are not sessions
#[tokio::test]
async fn an_ended_session_opens_no_file() {
    let dir = Folder::new();
    let idp = members(&[LOCAL]).await;
    let (st, app) = hub_of(&dir, &idp);
    let (token, file, _) = with_a_file(&st, &app, LOCAL).await;
    let cookie = format!("hub_session={}", st.sealer.seal(&json!({ "discordId": LOCAL, "idp": "rust" }), 3600));
    let start = || call(&app, "POST", "/api/cdn/uploads", &cookie, Body::from(r#"{"name":"c.txt","size":1}"#));
    let remove = || call(&app, "POST", "/api/action/cdnDelete", &cookie, Body::from(json!({ "args": [file] }).to_string()));
    assert_eq!(start().await.0, StatusCode::OK);
    idp.set(LOCAL, json!({ "groups": ["app:cdn"], "sessions_ended_at": crate::jwe::now() + 60 }));
    st.identity.invalidate();
    assert_eq!(start().await.0, StatusCode::FORBIDDEN);
    assert_eq!(remove().await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(owned(&st, LOCAL).await, [1, 0, 1]);
    assert_eq!(call(&app, "GET", "/api/cdn/files", &token, Body::empty()).await.0, StatusCode::OK);
}

/// An upload from the Files page is several requests, each of them checked
#[tokio::test]
async fn an_upload_in_parts_needs_the_access_to_the_end() {
    let dir = Folder::new();
    let idp = members(&[LOCAL]).await;
    let (st, app) = hub_of(&dir, &idp);
    let cookie = format!("hub_session={}", st.sealer.seal(&json!({ "discordId": LOCAL, "idp": "rust" }), 3600));
    let (s, up) = call(&app, "POST", "/api/cdn/uploads", &cookie, Body::from(r#"{"name":"c.txt","size":1}"#)).await;
    assert_eq!(s, StatusCode::OK, "{up}");
    let url = format!("/api/cdn/uploads/{}", serde_json::from_str::<Value>(&up).unwrap()["id"].as_str().unwrap());
    let (part, complete) = (format!("{url}/0"), format!("{url}/complete"));
    assert_eq!(call(&app, "PUT", &part, &cookie, Body::from("x")).await.0, StatusCode::OK);
    idp.set(LOCAL, json!({ "groups": [] }));
    st.identity.invalidate();
    for (method, uri) in [("GET", &url), ("PUT", &part), ("POST", &complete)] {
        assert_eq!(call(&app, method, uri, &cookie, Body::from("x")).await.0, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    assert_eq!(owned(&st, LOCAL).await, [0, 0, 0]);
    // The parts already received wait for the access to come back
    idp.set(LOCAL, json!({ "groups": ["app:cdn"] }));
    st.identity.invalidate();
    assert_eq!(call(&app, "POST", &complete, &cookie, Body::empty()).await.0, StatusCode::OK);
    assert_eq!(owned(&st, LOCAL).await, [1, 0, 0]);
}

/// The access is checked when the content ends, not only when it starts
#[tokio::test]
async fn a_long_upload_needs_the_access_to_the_end() {
    let dir = Folder::new();
    let idp = members(&[LOCAL]).await;
    let (st, app) = hub_of(&dir, &idp);
    let token = st.cdn().create_token(LOCAL, "t").await.unwrap();
    for (down, api, drive) in [(false, 401, 403), (true, 503, 503)] {
        for (method, uri, expected) in [("POST", "/api/cdn/upload?name=a.txt", api), ("PUT", "/dav/a.txt", drive)] {
            idp.down(false);
            idp.set(LOCAL, json!({ "groups": ["app:cdn"] }));
            st.identity.invalidate();
            let (server, identity) = (idp.clone(), st.identity.clone());
            // The access changes between the two halves of the content
            let body = futures_util::stream::iter([0, 1]).map(move |i| {
                if i == 1 {
                    server.set(LOCAL, json!({ "groups": [] }));
                    server.down(down);
                    identity.invalidate();
                }
                Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"half"))
            });
            let (status, text) = call(&app, method, uri, &token, Body::from_stream(body)).await;
            assert_eq!(status.as_u16(), expected, "{method} {uri}: {text}");
            assert_eq!(owned(&st, LOCAL).await, [0, 0, 0], "{method} {uri}");
        }
    }
    let left = std::fs::read_dir(dir.0.join("cdn/tmp")).unwrap().count();
    assert_eq!(left, 0, "nothing stays of what was not published");
}

/// The tokens of an account end with its access, whichever way an admin removes it; its files stay
#[tokio::test]
async fn removing_the_access_ends_the_tokens() {
    let dir = Folder::new();
    let files = dir.0.join("cdn").to_str().unwrap().to_string();
    let hub = Hub::start(&dir.0, &[("CDN_PUBLIC_URL", "https://cdn.test"), ("CDN_DIR", &files)]).await.unwrap();
    let mut admin = Browser::default();
    admin.setup(&hub).await;
    for slug in ["cdn", "wiki"] {
        let made = json!({ "slug": slug, "name": slug, "launch_url": format!("https://{slug}.test") });
        let req = hub.st.http.post(format!("{}/apps", hub.st.cfg.idp_api_url)).bearer_auth(&hub.st.cfg.idp_api_token);
        assert_eq!(req.json(&made).send().await.unwrap().status(), 201);
    }
    hub.st.identity.invalidate();
    let made = admin.action(&hub, "userCreateAction", json!([{ "username": "bob", "apps": ["cdn", "wiki"] }])).await;
    assert_eq!(made["ok"], true, "{made}");
    let id = user(&admin.data(&hub, "/admin/users").await, "bob")["discordId"].as_str().unwrap().to_string();
    let cdn = hub.st.cdn();
    let app = &hub.app;
    let list = |token: String| async move { call(app, "GET", "/api/cdn/files", &token, Body::empty()).await.0 };

    // Another service removed: the token stays
    let mut token = cdn.create_token(&id, "t").await.unwrap();
    assert_eq!(admin.action(&hub, "revokeAction", json!([id, "wiki"])).await["ok"], true);
    let (s, up) = call(&hub.app, "POST", "/api/cdn/upload?name=a.txt", &token, Body::from("a")).await;
    assert_eq!(s, StatusCode::OK, "{up}");

    let grant = json!([null, { "discordId": id, "app": "cdn" }]);
    for (remove, args, restore, back) in [
        ("revokeAction", json!([id, "cdn"]), "grantAction", grant),
        ("userActiveAction", json!([id, false]), "userActiveAction", json!([id, true])),
    ] {
        assert_eq!(admin.action(&hub, remove, args).await["ok"], true, "{remove}");
        assert_eq!(list(token.clone()).await, StatusCode::UNAUTHORIZED, "{remove}");
        assert!(cdn.list_tokens(&id).await.unwrap().is_empty(), "{remove}");
        assert_eq!(admin.action(&hub, restore, back).await["ok"], true, "{restore}");
        assert_eq!(list(token).await, StatusCode::UNAUTHORIZED, "{restore}");
        token = cdn.create_token(&id, "t").await.unwrap();
        assert_eq!(list(token.clone()).await, StatusCode::OK, "{restore}");
    }
    assert_eq!(admin.action(&hub, "deleteUserAction", json!([id])).await["ok"], true);
    assert_eq!(list(token).await, StatusCode::UNAUTHORIZED);
    assert!(cdn.list_tokens(&id).await.unwrap().is_empty());
    assert_eq!(owned(&hub.st, &id).await, [1, 0, 0], "no file is deleted");
}
