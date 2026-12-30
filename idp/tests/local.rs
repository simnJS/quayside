//! Local accounts: password sign-in, temporary passwords, first-launch setup, Discord linking, admin API, provisioning,
//! command line. One test per refusal, not only per feature.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use idp::accounts::{self, Password};
use serde_json::{Value, json};

const PW: &str = "correct horse battery";
const PW2: &str = "staple purple monkey";
const SETUP: &str = "a-setup-token-chosen-by-the-installer";
const SESSION: &str = "__Host-idp_session";
const CB: &str = "https://hub.test/auth/callback";

/// An instance with its admin (so that setup is over) and a local account `alice`
async fn with_alice() -> (Harness, String) {
    let h = Harness::new().await;
    h.seed().await;
    let id = h.local_user("alice", PW).await;
    (h, id)
}

async fn signed_in(h: &Harness, username: &str, password: &str) -> Browser {
    let mut b = Browser::default();
    let r = h.password_login(&mut b, username, password).await;
    assert_eq!((r.status, refresh_of(&r).as_str()), (StatusCode::OK, HOME), "{}", r.body);
    assert!(has_session(h, &mut b).await);
    b
}

async fn has_session(h: &Harness, b: &mut Browser) -> bool {
    match b.get(&h.public, &format!("{ISSUER}/account")).await {
        r if r.status == StatusCode::OK => true,
        r => {
            assert_eq!(r.location(), "/login?next=%2Faccount");
            false
        }
    }
}

fn count(h: &Harness, sql: &str) -> i64 {
    h.state.db.conn().query_row(sql, [], |r| r.get(0)).unwrap()
}

/// OIDC sign-in with a password, all the way to the tokens (offline_access)
async fn tokens(h: &Harness, b: &mut Browser, secret: &str, username: &str, password: &str) -> Value {
    let q = form(&[
        ("response_type", "code"),
        ("client_id", "hub"),
        ("redirect_uri", CB),
        ("scope", "openid profile offline_access"),
        ("state", "s"),
    ]);
    let r = b.get(&h.public, &format!("{ISSUER}/authorize?{q}")).await;
    let next = query_param(&format!("{ISSUER}{}", r.location()), "next").expect("sent to the sign-in page");
    let fields = [("username", username), ("password", password), ("next", next.as_str())];
    let r = h.submit(b, &r.location(), "/login/password", &fields).await;
    let to = refresh_of(&r);
    assert!(to.starts_with(&format!("{ISSUER}/authorize?")), "{to} {}", r.body);
    let r = b.get(&h.public, &to).await;
    let code = query_param(&r.location(), "code").expect("code");
    let r = token(h, secret, &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", CB)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json()
}

async fn token(h: &Harness, secret: &str, body: &[(&str, &str)]) -> Resp {
    let auth = basic("hub", secret);
    let url = format!("{ISSUER}/token");
    Browser::default().send(&h.public, Method::POST, &url, Some(form(body)), &[("authorization", &auth)]).await
}

async fn refresh(h: &Harness, secret: &str, t: &Value) -> StatusCode {
    let rt = t["refresh_token"].as_str().unwrap();
    token(h, secret, &[("grant_type", "refresh_token"), ("refresh_token", rt)]).await.status
}

fn claims(jwt: &str) -> Value {
    serde_json::from_slice(
        &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, jwt.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap()
}

/// Sign-in on a protected host, from the issuer's session
async fn forward_login(h: &Harness, b: &mut Browser, host: &str) {
    let r = h.fa_check(b, host, "/", "GET").await;
    let r = b.get(&h.public, &r.location()).await;
    let r = b.get(&h.public, &r.location()).await;
    assert!(r.status.is_redirection(), "{}", r.body);
    assert_eq!(h.fa_check(b, host, "/", "GET").await.status, StatusCode::OK);
}

// --- Sign-in ---------------------------------------------------------------------------------

#[tokio::test]
async fn local_account_signs_in_everywhere_without_a_discord_id() {
    let (h, id) = with_alice().await;
    let (_, secret) = h.hub_client().await;
    assert!(id.starts_with("local-") && !idp::model::valid_discord_id(&id));
    let mut b = Browser::default();
    let t = tokens(&h, &mut b, &secret, "Alice", PW).await;
    let c = claims(t["id_token"].as_str().unwrap());
    assert_eq!(c["sub"], id);
    assert!(c.get("discord_id").is_none(), "no invented Discord ID: {c}");
    let auth = format!("Bearer {}", t["access_token"].as_str().unwrap());
    let r = b.send(&h.public, Method::GET, &format!("{ISSUER}/userinfo"), None, &[("authorization", &auth)]).await;
    assert_eq!((r.status, r.json()["sub"].as_str().unwrap().to_string()), (StatusCode::OK, id.clone()));

    // Protected site: header present and empty
    assert!(h.api(Method::PUT, &format!("/users/{id}/groups/app:traefik"), None).await.status.is_success());
    forward_login(&h, &mut b, "traefik.example.com").await;
    let r = h.fa_check(&mut b, "traefik.example.com", "/", "GET").await;
    assert_eq!(r.header("x-auth-discord-id").as_deref(), Some(""));
    let e = h.events("login").await;
    assert_eq!((e[0]["detail"]["method"].as_str(), e[0]["discord_id"].as_str()), (Some("password"), Some(id.as_str())), "{e:?}");
}

#[tokio::test]
async fn every_refusal_looks_and_costs_the_same() {
    let (h, _) = with_alice().await;
    let gone = h.local_user("gone", PW).await;
    assert!(h.api(Method::PATCH, &format!("/users/{gone}"), Some(json!({"is_active": false}))).await.status.is_success());
    let hash = h.state.passwords.hash(PW).await.unwrap();
    accounts::create_local(&h.state.db, "late", None, Password { hash: &hash, temporary: true }).await.unwrap().unwrap();
    h.state.db.conn().execute("UPDATE passwords SET expires_at = 1 WHERE must_change = 1", []).unwrap();
    let discord_only = format!("discord-{USER_ID}");
    let long = "x".repeat(5000);

    let mut seen: Vec<(StatusCode, String, Vec<String>)> = vec![];
    let cases = [
        ("nobody", PW, "unknown_user"),
        ("alice", "wrong password", "wrong_password"),
        ("alice", long.as_str(), "wrong_password"),
        (discord_only.as_str(), PW, "no_password"),
        ("gone", PW, "inactive"),
        ("late", PW, "temporary_password_expired"),
        ("' OR 1=1 --", PW, "unknown_user"),
        ("", "", "unknown_user"),
    ];
    for (username, password, reason) in cases {
        let mut b = Browser::default();
        let page = b.get(&h.public, &format!("{ISSUER}/login")).await;
        let csrf = csrf_of(&page);
        let runs = h.state.passwords.runs();
        let body = form(&[("csrf", &csrf), ("username", username), ("password", password)]);
        let r = b.send(&h.public, Method::POST, &format!("{ISSUER}/login/password"), Some(body), &[]).await;
        assert_eq!(h.state.passwords.runs() - runs, 1, "{reason}: exactly one Argon2 computation");
        assert!(b.cookie("id.test", SESSION).is_none(), "{reason}");
        assert!(!r.body.contains(PW), "password never sent back");
        let value = |v: &str| format!("value=\"{}\"", v.replace('\'', "&#39;"));
        let body = r.body.replace(&csrf, "CSRF").replace(&value(username), "value=\"\"");
        let cookies = r.set_cookies().iter().map(|c| c.split('=').next().unwrap().to_string()).collect();
        seen.push((r.status, body, cookies));
        assert_eq!(h.events("login_failed").await[0]["detail"]["reason"], reason);
    }
    assert_eq!(seen[0].0, StatusCode::UNAUTHORIZED);
    assert!(seen[0].1.contains("Wrong username or password."));
    for (i, s) in seen.iter().enumerate() {
        assert_eq!(s, &seen[0], "case {i} can be told apart");
    }
    // An unknown username is not written down (people type their password there)
    assert!(!h.api(Method::GET, "/events", None).await.body.contains("nobody"));
}

#[tokio::test]
async fn brute_force_on_an_account_from_many_addresses() {
    let (h, _) = with_alice().await;
    let mut owner = signed_in(&h, "alice", PW).await;
    // Unknown and existing usernames are limited alike
    for username in ["alice", "nobody"] {
        for i in 0..3 {
            let r = h.password_login(&mut Browser::at(&format!("192.0.2.{i}")), username, "wrong password").await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{username} {i}");
        }
        // Rest of the burst taken directly: 10 hashes in a debug build leave the limit time to refill
        let left = (0..100).take_while(|_| h.state.limits.account.check_sign_in(username)).count();
        assert!(left < 10, "{username}: the attempts above were counted ({left} left)");
        let runs = h.state.passwords.runs();
        let r = h.password_login(&mut Browser::at("192.0.2.200"), &username.to_uppercase(), PW).await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{username}: even with the right password");
        assert_eq!(h.state.passwords.runs(), runs, "nothing computed once limited");
    }
    // The owner, already signed in, can still change the password
    let f = [("current", PW), ("new", PW2), ("confirm", PW2)];
    let r = h.submit(&mut owner, "/account", "/account/password", &f).await;
    assert_eq!(r.location(), "/account?done=password", "{}", r.body);
}

#[tokio::test]
async fn brute_force_from_one_address() {
    let (h, _) = with_alice().await;
    let mut b = Browser::at("192.0.2.1");
    for i in 0..3 {
        assert_eq!(h.password_login(&mut b, &format!("user{i}"), "wrong password").await.status, StatusCode::UNAUTHORIZED);
    }
    let ip = Some("192.0.2.1".parse().unwrap());
    let left = (0..100).take_while(|_| h.state.limits.password.check(ip)).count();
    assert!(left < 15, "the attempts above were counted, whatever the username ({left} left)");
    assert_eq!(h.password_login(&mut b, "alice", PW).await.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(b.cookie("id.test", SESSION).is_none());
    assert_eq!(h.password_login(&mut Browser::at("192.0.2.2"), "alice", PW).await.status, StatusCode::OK, "others not affected");
}

#[tokio::test]
async fn simultaneous_sign_ins_are_bounded() {
    let (h, _) = with_alice().await;
    let runs = h.state.passwords.runs();
    let mut set = tokio::task::JoinSet::new();
    let h = std::sync::Arc::new(h);
    for i in 0..60 {
        let h = h.clone();
        set.spawn(async move {
            h.password_login(&mut Browser::at(&format!("192.0.2.{i}")), &format!("u{i}"), "wrong password").await.status
        });
    }
    let all = set.join_all().await;
    let of = |s: StatusCode| all.iter().filter(|x| **x == s).count();
    let (refused, busy) = (of(StatusCode::UNAUTHORIZED), of(StatusCode::SERVICE_UNAVAILABLE));
    assert_eq!(refused + busy, 60, "{all:?}");
    assert!(busy > 0 && refused >= idp::password::PARALLEL + idp::password::QUEUE, "{refused} {busy}");
    assert_eq!(h.state.passwords.runs() - runs, refused as u64, "a request told to retry computes nothing");
}

#[tokio::test]
async fn forms_refuse_cross_site_requests() {
    let (h, id) = with_alice().await;
    let u = idp::model::user_by_sub(&h.state.db, &id).await.unwrap().unwrap();
    let before = accounts::stored_password(&h.state.db, u.id).unwrap().unwrap().hash;
    let f = |csrf: &str| {
        form(&[("csrf", csrf), ("username", "alice"), ("password", PW), ("current", PW), ("new", PW2), ("confirm", PW2)])
    };
    let post = |b: Browser, action: &'static str, csrf: String, headers: Vec<(&'static str, &'static str)>| {
        let (h, body) = (&h, f(&csrf));
        async move {
            let mut b = b;
            b.send(&h.public, Method::POST, &format!("{ISSUER}{action}"), Some(body), &headers).await
        }
    };
    let mut owner_with_form = signed_in(&h, "alice", PW).await;
    // Same session, but a browser that never saw the form: no CSRF cookie
    let mut owner = Browser::default();
    owner.set_cookie("id.test", SESSION, &owner_with_form.cookie("id.test", SESSION).unwrap());
    let real = csrf_of(&owner_with_form.get(&h.public, &format!("{ISSUER}/account")).await);
    let mut stranger = Browser::default();
    let other = csrf_of(&stranger.get(&h.public, &format!("{ISSUER}/login")).await);
    let runs = h.state.passwords.runs();
    for action in ["/login/password", "/account/password", "/account/discord/link", "/account/discord/unlink"] {
        for (csrf, headers, why) in [
            (String::new(), vec![], "missing token"),
            (other.clone(), vec![], "token of another browser"),
            (real.clone(), vec![("sec-fetch-site", "cross-site")], "from another site"),
            (real.clone(), vec![("sec-fetch-site", "same-site")], "from a sibling subdomain"),
        ] {
            let r = post(owner_with_form.copy(), action, csrf, headers).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{action}: {why}");
            assert!(r.body.contains("This form has expired"), "{action}: {why}");
            assert!(!r.set_cookies().iter().any(|c| c.starts_with(SESSION)), "{action}: {why}");
        }
        let r = post(owner.copy(), action, real.clone(), vec![]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{action}: no cookie");
    }
    assert_eq!(h.state.passwords.runs(), runs, "refused before any password check");
    assert_eq!(accounts::stored_password(&h.state.db, u.id).unwrap().unwrap().hash, before, "password unchanged");
    // The same request with everything in order goes through
    let r = post(owner_with_form.copy(), "/account/password", real, vec![("sec-fetch-site", "same-origin")]).await;
    assert_eq!(r.location(), "/account?done=password", "{}", r.body);
}

#[tokio::test]
async fn session_id_is_new_at_each_sign_in() {
    let (h, _) = with_alice().await;
    h.local_user("mallory", PW2).await;
    // A session of the attacker planted in the victim's browser is replaced, not adopted
    let attacker = signed_in(&h, "mallory", PW2).await;
    let planted = attacker.cookie("id.test", SESSION).unwrap();
    let mut victim = Browser::default();
    victim.set_cookie("id.test", SESSION, &planted);
    assert_eq!(h.password_login(&mut victim, "alice", PW).await.status, StatusCode::OK);
    let mine = victim.cookie("id.test", SESSION).unwrap();
    assert_ne!(mine, planted);
    assert!(!has_session(&h, &mut attacker.copy()).await, "the planted session is gone, not turned into alice's");
    // Signing in again renews it again, and the old one dies
    let old = victim.copy();
    assert_eq!(h.password_login(&mut victim, "alice", PW).await.status, StatusCode::OK);
    assert_ne!(victim.cookie("id.test", SESSION).unwrap(), mine);
    assert!(has_session(&h, &mut victim).await && !has_session(&h, &mut old.copy()).await);
    // A made-up cookie is not even decrypted
    let mut b = Browser::default();
    b.set_cookie("id.test", SESSION, "chosen-by-the-attacker");
    assert!(!has_session(&h, &mut b).await);
    assert_eq!(h.password_login(&mut b, "alice", PW).await.status, StatusCode::OK);
    assert_ne!(b.cookie("id.test", SESSION).unwrap(), "chosen-by-the-attacker");
}

#[tokio::test]
async fn next_stays_on_the_issuer() {
    let (h, _) = with_alice().await;
    for next in ["https://evil.test/", "//evil.test", "/\\evil.test", "javascript:alert(1)"] {
        let mut b = Browser::default();
        let f = [("username", "alice"), ("password", PW), ("next", next)];
        let r = h.submit(&mut b, "/login", "/login/password", &f).await;
        assert_eq!((r.status, refresh_of(&r).as_str()), (StatusCode::OK, HOME), "{next}");
        h.state.db.conn().execute("DELETE FROM sessions", []).unwrap();
    }
}

// --- Passwords -------------------------------------------------------------------------------

#[tokio::test]
async fn temporary_password_must_be_changed_before_any_session() {
    let (h, _) = with_alice().await;
    let r = h.api(Method::POST, "/users", Some(json!({"username": "Bob", "name": "Bob B"}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let (v, temp) = (r.json(), r.json()["temporary_password"].as_str().unwrap().to_string());
    assert_eq!((v["username"].as_str(), v["sign_in"]["password_change_required"].as_bool()), (Some("bob"), Some(true)));

    let mut b = Browser::default();
    let r = h.password_login(&mut b, "bob", &temp).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/login/password/change?next="));
    assert!(b.cookie("id.test", SESSION).is_none() && count(&h, "SELECT count(*) FROM sessions") == 0);
    assert!(!has_session(&h, &mut b).await);
    let page = "/login/password/change";
    for (new, confirm, text) in [
        ("short", "short", "too short"),
        (PW2, PW, "The two passwords are different"),
        ("aaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaa", "too simple"),
        (temp.as_str(), temp.as_str(), "different from the current one"),
    ] {
        let r = h.submit(&mut b, page, page, &[("new", new), ("confirm", confirm)]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{new}");
        assert!(r.body.contains(text), "{new}: {}", r.body);
        assert!(b.cookie("id.test", SESSION).is_none());
    }
    // Nobody else can open the change screen
    assert_eq!(Browser::default().get(&h.public, &format!("{ISSUER}{page}")).await.location(), "/login?next=");
    let mut replay = b.copy();
    let csrf = csrf_of(&replay.get(&h.public, &format!("{ISSUER}{page}")).await);
    let r = h.submit(&mut b, page, page, &[("new", PW), ("confirm", PW)]).await;
    assert_eq!((r.status, refresh_of(&r).as_str()), (StatusCode::OK, HOME), "{}", r.body);
    assert!(has_session(&h, &mut b).await);
    // The ticket and the temporary password die with the change
    let body = form(&[("csrf", &csrf), ("new", PW2), ("confirm", PW2)]);
    let r = replay.send(&h.public, Method::POST, &format!("{ISSUER}{page}"), Some(body), &[]).await;
    assert_eq!(r.location(), "/login?next=", "{}", r.body);
    assert_eq!(h.password_login(&mut Browser::default(), "bob", &temp).await.status, StatusCode::UNAUTHORIZED);
    signed_in(&h, "bob", PW).await;
}

#[tokio::test]
async fn a_reset_kills_a_change_in_progress() {
    let (h, _) = with_alice().await;
    let r = h.api(Method::POST, "/users", Some(json!({"username": "bob", "password": PW}))).await;
    assert!(r.json().get("temporary_password").is_none(), "a chosen password is not repeated");
    let id = r.json()["id"].as_str().unwrap().to_string();
    let mut b = Browser::default();
    let page = "/login/password/change";
    assert_eq!(h.password_login(&mut b, "bob", PW).await.status, StatusCode::SEE_OTHER);
    let csrf = csrf_of(&b.get(&h.public, &format!("{ISSUER}{page}")).await);
    assert_eq!(h.api(Method::PUT, &format!("/users/{id}/password"), None).await.status, StatusCode::OK);
    let body = form(&[("csrf", &csrf), ("new", PW2), ("confirm", PW2)]);
    let r = b.send(&h.public, Method::POST, &format!("{ISSUER}{page}"), Some(body), &[]).await;
    assert_eq!(r.location(), "/login?next=");
    assert_eq!(h.password_login(&mut Browser::default(), "bob", PW2).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn changing_or_resetting_a_password_ends_everything_else() {
    let (h, id) = with_alice().await;
    let (_, secret) = h.hub_client().await;
    assert!(h.api(Method::PUT, &format!("/users/{id}/groups/app:traefik"), None).await.status.is_success());
    let host = "traefik.example.com";
    let mut other = Browser::default();
    let stolen = tokens(&h, &mut other, &secret, "alice", PW).await;
    forward_login(&h, &mut other, host).await;
    let mut b = signed_in(&h, "alice", PW).await;

    let wrong = [("current", "not my password"), ("new", PW2), ("confirm", PW2)];
    assert_eq!(h.submit(&mut b, "/account", "/account/password", &wrong).await.status, StatusCode::FORBIDDEN);
    assert_eq!(h.events("reauth_failed").await.len(), 1);
    let same = [("current", PW), ("new", PW), ("confirm", PW)];
    assert_eq!(h.submit(&mut b, "/account", "/account/password", &same).await.status, StatusCode::BAD_REQUEST);
    assert!(has_session(&h, &mut other).await, "a refusal changes nothing");

    let old = b.copy();
    let r = h.submit(&mut b, "/account", "/account/password", &[("current", PW), ("new", PW2), ("confirm", PW2)]).await;
    assert_eq!(r.location(), "/account?done=password", "{}", r.body);
    assert!(has_session(&h, &mut b).await, "the browser that changed it stays signed in");
    assert!(!has_session(&h, &mut old.copy()).await, "under a new session id");
    assert!(!has_session(&h, &mut other).await);
    assert_ne!(h.fa_check(&mut other, host, "/", "GET").await.status, StatusCode::OK, "protected sites too");
    assert_eq!(refresh(&h, &secret, &stolen).await, StatusCode::BAD_REQUEST);
    assert_eq!(h.password_login(&mut Browser::default(), "alice", PW).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.events("password_change").await.len(), 1);

    // Reset by an admin: the same, and this browser as well
    let mut c = Browser::default();
    let t = tokens(&h, &mut c, &secret, "alice", PW2).await;
    let before = idp::db::now();
    let r = h.api(Method::PUT, &format!("/users/{id}/password"), None).await;
    assert_eq!(r.json()["sign_in"]["password_change_required"], true);
    let ended = r.json()["sessions_ended_at"].as_i64().unwrap();
    assert!((before..=idp::db::now()).contains(&ended), "{ended}");
    assert!(!has_session(&h, &mut b).await && !has_session(&h, &mut c).await);
    assert_eq!(refresh(&h, &secret, &t).await, StatusCode::BAD_REQUEST);
    assert_eq!(h.password_login(&mut Browser::default(), "alice", PW2).await.status, StatusCode::UNAUTHORIZED);
    let temp = r.json()["temporary_password"].as_str().unwrap().to_string();
    assert_eq!(h.password_login(&mut Browser::default(), "alice", &temp).await.status, StatusCode::SEE_OTHER);
}

// --- First launch ----------------------------------------------------------------------------

async fn fresh(token: Option<&str>) -> Harness {
    let token = token.map(str::to_string);
    Harness::with(|c| c.setup_token = token).await
}

fn admin_form(token: &str) -> Vec<(&str, &str)> {
    vec![("token", token), ("username", "Root"), ("name", "The boss"), ("new", PW), ("confirm", PW)]
}

#[tokio::test]
async fn setup_creates_the_first_admin_once() {
    let h = fresh(Some(SETUP)).await;
    assert!(h.state.setup.printed_token().is_none(), "a chosen token is not printed");
    let mut b = Browser::default();
    let r = b.get(&h.public, &format!("{ISSUER}/login?next=%2Faccount")).await;
    assert_eq!(r.location(), "/setup?next=%2Faccount");
    let mut late = Browser::default();
    let csrf = csrf_of(&late.get(&h.public, &format!("{ISSUER}/setup")).await);

    let r = h.submit(&mut b, "/setup", "/setup", &admin_form(SETUP)).await;
    assert_eq!((r.status, refresh_of(&r).as_str()), (StatusCode::OK, HOME), "{}", r.body);
    assert!(has_session(&h, &mut b).await);
    let users = h.api(Method::GET, "/users", None).await.json();
    assert_eq!((users[0]["username"].as_str(), users[0]["is_admin"].as_bool()), (Some("root"), Some(true)), "{users}");
    assert_eq!(h.events("setup").await.len(), 1);

    // Replay with the same token: nothing there any more
    let mut body = admin_form(SETUP);
    body[1].1 = "second";
    body.push(("csrf", &csrf));
    let r = late.send(&h.public, Method::POST, &format!("{ISSUER}/setup"), Some(form(&body)), &[]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(late.get(&h.public, &format!("{ISSUER}/setup")).await.status, StatusCode::NOT_FOUND);
    assert_eq!(count(&h, "SELECT count(*) FROM users"), 1);
    signed_in(&h, "root", PW).await;
}

#[tokio::test]
async fn setup_refuses_a_stranger() {
    let h = fresh(None).await;
    let real = h.state.setup.printed_token().expect("random token to print");
    assert_eq!(real.len(), 43);
    let mut b = Browser::at("192.0.2.1");
    let shown = b.get(&h.public, &format!("{ISSUER}/setup")).await;
    assert!(!shown.body.contains(&real), "the page never gives the token");
    for token in ["", "wrong", &real[..42], &format!("{real}x")] {
        let r = h.submit(&mut b, "/setup", "/setup", &admin_form(token)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{token}");
        assert!(r.body.contains("Wrong setup token.") && !r.body.contains(&real));
    }
    // Without the token, nothing is said about the other fields either
    let r = h.submit(&mut b, "/setup", "/setup", &[("token", "wrong"), ("username", "!")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Right token without the CSRF token
    let body = Some(form(&admin_form(&real)));
    let r = b.send(&h.public, Method::POST, &format!("{ISSUER}/setup"), body, &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Guessing is limited
    let mut last = StatusCode::OK;
    for _ in 0..12 {
        last = h.submit(&mut b, "/setup", "/setup", &admin_form("wrong")).await.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!((count(&h, "SELECT count(*) FROM users"), h.events("setup_failed").await.len()), (0, 15));
    // Mistakes with the right token are explained and leave setup open
    let mut b = Browser::at("192.0.2.2");
    let mut f = admin_form(&real);
    f[1].1 = "100000000000000001";
    assert_eq!(h.submit(&mut b, "/setup", "/setup", &f).await.status, StatusCode::BAD_REQUEST);
    let mut f = admin_form(&real);
    f[4].1 = PW2;
    assert_eq!(h.submit(&mut b, "/setup", "/setup", &f).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(h.submit(&mut b, "/setup", "/setup", &admin_form(&real)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn two_setups_at_once_make_one_admin() {
    let h = std::sync::Arc::new(fresh(Some(SETUP)).await);
    let mut set = tokio::task::JoinSet::new();
    for i in 0..5 {
        let h = h.clone();
        set.spawn(async move {
            let name = format!("root{i}");
            let mut f = admin_form(SETUP);
            f[1].1 = &name;
            let mut b = Browser::at(&format!("192.0.2.{i}"));
            let csrf = csrf_of(&b.get(&h.public, &format!("{ISSUER}/setup")).await);
            f.push(("csrf", &csrf));
            tokio::task::yield_now().await;
            b.send(&h.public, Method::POST, &format!("{ISSUER}/setup"), Some(form(&f)), &[]).await.status
        });
    }
    // Checked at the database too: the transaction alone decides
    let all = set.join_all().await;
    assert_eq!(all.iter().filter(|s| **s == StatusCode::OK).count(), 1, "{all:?}");
    assert_eq!(count(&h, "SELECT count(*) FROM user_groups"), 1);
    let hash = h.state.passwords.hash(PW).await.unwrap();
    let who = accounts::FirstAdmin::Local { username: "other", name: None, hash: &hash };
    let r = accounts::create_first_admin(&h.state.db, 0, who).await.unwrap();
    assert!(matches!(r, accounts::SetupOutcome::Closed));
}

#[tokio::test]
async fn setup_token_dies_when_an_admin_appears_by_another_way() {
    let h = fresh(Some(SETUP)).await;
    let id = h.local_user("cli-admin", PW).await;
    assert_eq!(Browser::default().get(&h.public, &format!("{ISSUER}/setup")).await.status, StatusCode::OK, "not an admin yet");
    assert!(h.api(Method::PUT, &format!("/users/{id}/groups/admins"), None).await.status.is_success());
    assert_eq!(Browser::default().get(&h.public, &format!("{ISSUER}/setup")).await.status, StatusCode::NOT_FOUND);
    // The admin leaves (in the database: the API keeps the last one): the token does not come back to life, neither in
    // this process nor in the next
    h.state.db.conn().execute("DELETE FROM user_groups", []).unwrap();
    assert_eq!(Browser::default().get(&h.public, &format!("{ISSUER}/setup")).await.status, StatusCode::NOT_FOUND);
    let next = idp::setup::Setup::open(&h.state.db, Some(SETUP)).unwrap();
    assert!(!next.token_matches(SETUP), "a token left in the environment is dead for good");
    let printed = next.printed_token().expect("a new one is printed");
    assert!(next.token_matches(&printed) && next.pending(&h.state.db).is_some());
    // An admin deactivated then activated again kills it too
    let again = idp::setup::Setup::open(&h.state.db, None).unwrap();
    assert!(h.api(Method::PATCH, &format!("/users/{id}"), Some(json!({"is_active": false}))).await.status.is_success());
    assert!(h.api(Method::PUT, &format!("/users/{id}/groups/admins"), None).await.status.is_success());
    assert!(h.api(Method::PATCH, &format!("/users/{id}"), Some(json!({"is_active": true}))).await.status.is_success());
    assert!(again.pending(&h.state.db).is_none() && !again.token_matches(&printed));
}

#[tokio::test]
async fn setup_without_password_sign_in_names_a_discord_admin() {
    let h = Harness::with(|c| {
        c.setup_token = Some(SETUP.into());
        c.password_login = false;
    })
    .await;
    let mut b = Browser::default();
    let r = h.submit(&mut b, "/setup", "/setup", &[("token", SETUP), ("discord_id", "alice")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = h.submit(&mut b, "/setup", "/setup", &[("token", SETUP), ("discord_id", ADMIN_ID)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(b.cookie("id.test", SESSION).is_none(), "naming a Discord account does not sign in as it");
    assert_eq!(h.login(&mut b, ADMIN_ID).await.location(), HOME);
    assert_eq!(h.api(Method::GET, &format!("/users/{ADMIN_ID}"), None).await.json()["is_admin"], true);
}

// --- What is turned off ----------------------------------------------------------------------

#[tokio::test]
async fn discord_off() {
    let h = Harness::with(|c| c.discord = None).await;
    let id = h.local_user("alice", PW).await;
    assert!(h.api(Method::PUT, &format!("/users/{id}/groups/admins"), None).await.status.is_success());
    let mut b = Browser::default();
    let page = b.get(&h.public, &format!("{ISSUER}/login")).await;
    assert!(page.status == StatusCode::OK && !page.body.contains("Discord"), "{}", page.body);
    for path in ["/login/discord", "/callback/discord?code=x&state=y"] {
        assert_eq!(b.get(&h.public, &format!("{ISSUER}{path}")).await.status, StatusCode::NOT_FOUND, "{path}");
    }
    let mut b = signed_in(&h, "alice", PW).await;
    let page = b.get(&h.public, &format!("{ISSUER}/account")).await;
    assert!(!page.body.contains("Discord"), "{}", page.body);
    for path in ["/account/discord/link", "/account/discord/unlink"] {
        assert_eq!(h.submit(&mut b, "/account", path, &[("current", PW)]).await.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn password_off() {
    let h = Harness::with(|c| c.password_login = false).await;
    h.seed().await;
    let id = h.local_user("alice", PW).await;
    let mut b = Browser::default();
    let page = b.get(&h.public, &format!("{ISSUER}/login")).await;
    assert!(page.body.contains("Continue with Discord") && !page.body.contains("<form"), "{}", page.body);
    let body = Some(form(&[("username", "alice"), ("password", PW)]));
    for path in
        ["/login/password", "/login/password/change", "/account/password", "/account/discord/link", "/account/discord/unlink"]
    {
        let r = b.send(&h.public, Method::POST, &format!("{ISSUER}{path}"), body.clone(), &[]).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
    let r = h.api(Method::POST, "/users", Some(json!({"username": "bob"}))).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(h.api(Method::PUT, &format!("/users/{id}/password"), None).await.status, StatusCode::CONFLICT);
    let both_off = Harness::with(|_| {}).await.state.cfg.clone();
    let cfg = idp::config::Config { discord: None, password_login: false, ..both_off };
    assert!(idp::build_state(cfg).await.is_err(), "no way to sign in: refused at startup");
}

// --- Discord link ----------------------------------------------------------------------------

/// Starts a link from the account page; returns Discord's authorization URL
async fn start_link(h: &Harness, b: &mut Browser) -> String {
    let r = h.submit(b, "/account", "/account/discord/link", &[("current", PW)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    refresh_of(&r)
}

async fn link(h: &Harness, b: &mut Browser, discord_id: &str) -> Resp {
    let url = start_link(h, b).await;
    let cb = h.discord_approve(&url, discord_id, "tester");
    b.get(&h.public, &cb).await
}

const NEW_DISCORD: &str = "222222222222222222";

#[tokio::test]
async fn link_then_unlink_discord() {
    let (h, id) = with_alice().await;
    let mut b = signed_in(&h, "alice", PW).await;
    let r = link(&h, &mut b, NEW_DISCORD).await;
    assert_eq!(r.location(), "/account?done=linked", "{}", r.body);
    let v = h.api(Method::GET, &format!("/users/{id}"), None).await.json();
    assert_eq!(
        v["sign_in"],
        json!({"password": true, "password_change_required": false, "discord": true, "discord_id": NEW_DISCORD})
    );
    assert_eq!((v["discord_id"].as_str(), v["name"].as_str()), (Some(id.as_str()), Some("alice")), "same id, same name");

    // Discord opens the same account, whose sub has not changed; the real Discord ID reaches protected sites
    let mut d = Browser::default();
    assert_eq!(h.login(&mut d, NEW_DISCORD).await.location(), HOME);
    assert_eq!(h.events("login").await[0]["discord_id"], id);
    assert!(h.api(Method::PUT, &format!("/users/{NEW_DISCORD}/groups/app:traefik"), None).await.status.is_success());
    assert_eq!(count(&h, "SELECT count(*) FROM users"), 4, "no second account for the linked Discord ID");
    forward_login(&h, &mut d, "traefik.example.com").await;
    let r = h.fa_check(&mut d, "traefik.example.com", "/", "GET").await;
    assert_eq!(r.header("x-auth-discord-id").as_deref(), Some(NEW_DISCORD));

    // Unlink: wrong password refused, then every session opened through Discord ends
    let r = h.submit(&mut b, "/account", "/account/discord/unlink", &[("current", "not my password")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(has_session(&h, &mut d).await);
    let r = h.submit(&mut b, "/account", "/account/discord/unlink", &[("current", PW)]).await;
    assert_eq!(r.location(), "/account?done=unlinked", "{}", r.body);
    assert!(has_session(&h, &mut b).await && !has_session(&h, &mut d).await);
    let v = h.api(Method::GET, &format!("/users/{id}"), None).await.json();
    assert_eq!((&v["sign_in"]["discord"], &v["email"]), (&json!(false), &Value::Null), "{v}");
    assert_eq!(h.login(&mut Browser::default(), NEW_DISCORD).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn linking_never_takes_over_an_account() {
    let (h, _) = with_alice().await;
    let bob = h.local_user("bob", PW).await;
    let mut b = signed_in(&h, "bob", PW).await;
    assert_eq!(link(&h, &mut b, NEW_DISCORD).await.location(), "/account?done=linked");
    assert!(h.api(Method::PATCH, &format!("/users/{OTHER_ID}"), Some(json!({"is_active": false}))).await.status.is_success());

    // Discord account that already is an account (admin, or deactivated), or linked to someone else
    let mut a = signed_in(&h, "alice", PW).await;
    for taken in [ADMIN_ID, OTHER_ID, NEW_DISCORD] {
        let r = link(&h, &mut a, taken).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{taken}");
        assert!(r.body.contains("already has an account here"), "{}", r.body);
    }
    assert_eq!(count(&h, "SELECT count(*) FROM discord_links"), 1);
    assert_eq!(h.events("discord_link_failed").await.len(), 3);
    let v = h.api(Method::GET, &format!("/users/{NEW_DISCORD}"), None).await.json();
    assert_eq!(v["id"], bob, "still bob's");
    let mut d = Browser::default();
    h.login(&mut d, ADMIN_ID).await;
    assert_eq!(h.events("login").await[0]["discord_id"], ADMIN_ID, "the admin's Discord still opens the admin's account");
    // One Discord account at a time
    let r = h.submit(&mut b, "/account", "/account/discord/link", &[("current", PW)]).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_link_only_completes_in_the_session_that_started_it() {
    let (h, _) = with_alice().await;
    h.local_user("mallory", PW).await;
    let refused = |r: &Resp| {
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{} {}", r.location(), r.body);
        assert_eq!(count(&h, "SELECT count(*) FROM discord_links"), 0);
    };
    // Wrong current password: not even started
    let mut a = signed_in(&h, "alice", PW).await;
    let r = h.submit(&mut a, "/account", "/account/discord/link", &[("current", "not my password")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Return address of mallory's link opened in alice's browser (alice's Discord would be linked to mallory)
    let mut m = signed_in(&h, "mallory", PW).await;
    let url = start_link(&h, &mut m).await;
    let cb = h.discord_approve(&url, NEW_DISCORD, "alice");
    refused(&a.get(&h.public, &cb).await);
    // Even with mallory's state cookie planted: another session
    a.set_cookie("id.test", "__Host-idp_state", &m.cookie("id.test", "__Host-idp_state").unwrap());
    refused(&a.get(&h.public, &cb).await);
    // And consumed: mallory cannot use it either
    refused(&m.get(&h.public, &cb).await);

    // Session closed meanwhile (reset by an admin)
    let url = start_link(&h, &mut m).await;
    let cb = h.discord_approve(&url, NEW_DISCORD, "mallory");
    h.state.db.conn().execute("DELETE FROM sessions", []).unwrap();
    refused(&m.get(&h.public, &cb).await);
    // A link state is no way to sign in
    let mut m = signed_in(&h, "mallory", PW).await;
    let url = start_link(&h, &mut m).await;
    let cb = h.discord_approve(&url, ADMIN_ID, "x");
    let mut b = Browser::default();
    b.set_cookie("id.test", "__Host-idp_state", &m.cookie("id.test", "__Host-idp_state").unwrap());
    refused(&b.get(&h.public, &cb).await);
    assert!(b.cookie("id.test", SESSION).is_none());
}

#[tokio::test]
async fn last_way_to_sign_in_cannot_be_removed() {
    let (h, id) = with_alice().await;
    // Account created from Discord: nothing to unlink, with or without a password
    let mut d = Browser::default();
    h.login(&mut d, USER_ID).await;
    let page = d.get(&h.public, &format!("{ISSUER}/account")).await;
    assert!(page.status == StatusCode::OK && !page.body.contains("/account/discord/unlink"), "{}", page.body);
    let hash = h.state.passwords.hash(PW).await.unwrap();
    let u = idp::model::user_by_sub(&h.state.db, USER_ID).await.unwrap().unwrap();
    accounts::set_password(&h.state.db, u.id, Password { hash: &hash, temporary: false }, None).unwrap();
    let mut d = signed_in(&h, &format!("discord-{USER_ID}"), PW).await;
    let r = h.submit(&mut d, "/account", "/account/password", &[("current", PW), ("new", PW2), ("confirm", PW2)]).await;
    assert_eq!(r.location(), "/account?done=password");
    let csrf = "x".repeat(43);
    let body = Some(form(&[("csrf", &csrf), ("current", PW2)]));
    let r = d.send(&h.public, Method::POST, &format!("{ISSUER}/account/discord/unlink"), body, &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "CSRF first");
    let r = h.submit(&mut d, "/account", "/account/discord/unlink", &[("current", PW2)]).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert_eq!(h.login(&mut Browser::default(), USER_ID).await.location(), HOME, "Discord still signs in");

    // Local account whose password is gone or only temporary: the link is all it has
    let mut a = signed_in(&h, "alice", PW).await;
    assert_eq!(link(&h, &mut a, NEW_DISCORD).await.location(), "/account?done=linked");
    let alice = idp::model::user_by_sub(&h.state.db, &id).await.unwrap().unwrap();
    accounts::set_password(&h.state.db, alice.id, Password { hash: &hash, temporary: true }, None).unwrap();
    assert!(!accounts::unlink_discord(&h.state.db, &alice).unwrap(), "temporary password: it expires");
    h.state.db.conn().execute("DELETE FROM passwords WHERE user_id = ?", [alice.id]).unwrap();
    assert!(!accounts::unlink_discord(&h.state.db, &alice).unwrap(), "no password");
    assert_eq!(count(&h, "SELECT count(*) FROM discord_links"), 1);
    let mut d = Browser::default();
    assert_eq!(h.login(&mut d, NEW_DISCORD).await.location(), HOME);
    // Its account page has no form: request made by hand, with a valid CSRF token
    let r = h.submit(&mut d, "/login?force=1", "/account/discord/unlink", &[("current", "")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(count(&h, "SELECT count(*) FROM discord_links"), 1);
}

// --- Admin API -------------------------------------------------------------------------------

#[tokio::test]
async fn admin_api_of_local_accounts() {
    let (h, id) = with_alice().await;
    let create = |v: Value| h.api(Method::POST, "/users", Some(v));
    assert_eq!(create(json!({"username": "ALICE"})).await.status, StatusCode::CONFLICT);
    for bad in ["", "a", "100000000000000001", "discord-1", "local-1", "a b", "<x>"] {
        assert_eq!(create(json!({"username": bad})).await.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(create(json!({"username": "bob", "password": "short"})).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(create(json!({"username": "bob", "password": "bob"})).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(h.api(Method::PUT, "/users/local-0/password", None).await.status, StatusCode::NOT_FOUND);
    // `PUT /users/{id}` creates accounts from a Discord ID only
    assert_eq!(h.api(Method::PUT, "/users/local-0", Some(json!({}))).await.status, StatusCode::BAD_REQUEST);

    let users = h.api(Method::GET, "/users", None).await.json();
    let by = |k: &str| users.as_array().unwrap().iter().find(|u| u["id"] == k).unwrap().clone();
    assert_eq!(
        by(&id)["sign_in"],
        json!({"password": true, "password_change_required": false, "discord": false, "discord_id": null})
    );
    let d = by(ADMIN_ID);
    assert_eq!(
        d["sign_in"],
        json!({"password": false, "password_change_required": false, "discord": true, "discord_id": ADMIN_ID})
    );
    assert_eq!(d["discord_id"], ADMIN_ID, "historical field unchanged");

    // A password for an account created from Discord: it then has both
    let r = h.api(Method::PUT, &format!("/users/{USER_ID}/password"), None).await;
    let v = r.json();
    assert_eq!((&v["sign_in"]["password"], &v["sign_in"]["discord"]), (&json!(true), &json!(true)));
    let temp = v["temporary_password"].as_str().unwrap();
    // Neither the API nor the journal ever shows a hash or a password
    for path in ["/users".to_string(), format!("/users/{USER_ID}"), "/events".into()] {
        let r = h.api(Method::GET, &path, None).await;
        assert!(!r.body.contains("argon2") && !r.body.contains(temp) && !r.body.contains(PW), "{path}");
    }
    let ops: Vec<Value> = h.events("admin").await.iter().map(|e| e["detail"]["op"].clone()).collect();
    assert_eq!(ops[0], "password_reset");
    // Deleting the account deletes its password and link
    assert!(h.api(Method::DELETE, &format!("/users/{id}"), None).await.status.is_success());
    assert_eq!(count(&h, "SELECT count(*) FROM passwords"), 1);
}

#[tokio::test]
async fn the_last_admin_stays() {
    let h = Harness::new().await;
    h.seed().await;
    let id = h.local_user("alice", PW).await;
    let removals = |id: &str| {
        [
            (Method::DELETE, format!("/users/{id}/groups/admins"), None),
            (Method::PATCH, format!("/users/{id}"), Some(json!({"is_active": false, "name": "Changed"}))),
            (Method::DELETE, format!("/users/{id}"), None),
        ]
    };
    let refused = async |h: &Harness, id: &str| {
        let before = h.api(Method::GET, &format!("/users/{id}"), None).await.json();
        for (method, path, body) in removals(id) {
            let r = h.api(method.clone(), &path, body).await;
            assert_eq!((r.status, r.json()["code"].as_str()), (StatusCode::CONFLICT, Some("last_admin")), "{method} {path}");
        }
        assert_eq!(h.api(Method::GET, &format!("/users/{id}"), None).await.json(), before, "nothing changed");
    };
    refused(&h, ADMIN_ID).await;
    // Another admin only counts if they can sign in
    assert!(h.api(Method::PUT, &format!("/users/{id}/groups/admins"), None).await.status.is_success());
    h.api(Method::PATCH, &format!("/users/{id}"), Some(json!({"is_active": false}))).await;
    refused(&h, ADMIN_ID).await;
    h.api(Method::PATCH, &format!("/users/{id}"), Some(json!({"is_active": true}))).await;
    h.state.db.conn().execute("UPDATE passwords SET expires_at = 1", []).unwrap();
    refused(&h, ADMIN_ID).await;
    h.state.db.conn().execute("UPDATE passwords SET expires_at = NULL", []).unwrap();
    // Two admins removed at the same time: one of them stays
    let paths = [format!("/users/{ADMIN_ID}/groups/admins"), format!("/users/{id}/groups/admins")];
    let (a, b) = tokio::join!(h.api(Method::DELETE, &paths[0], None), h.api(Method::DELETE, &paths[1], None));
    let mut seen = [a.status.as_u16(), b.status.as_u16()];
    seen.sort();
    assert_eq!(seen, [200, 409]);
    assert!(accounts::has_active_admin(&h.state.db).unwrap());
    // Removing someone who is not an admin is never refused
    assert_eq!(h.api(Method::DELETE, &format!("/users/{OTHER_ID}"), None).await.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn an_admin_without_discord_sign_in_does_not_count() {
    let h = Harness::with(|c| c.discord = None).await;
    let id = h.local_user("alice", PW).await;
    for id in [&id, ADMIN_ID] {
        h.api(Method::PUT, &format!("/users/{id}"), None).await;
        assert!(h.api(Method::PUT, &format!("/users/{id}/groups/admins"), None).await.status.is_success());
    }
    assert_eq!(h.api(Method::DELETE, &format!("/users/{id}"), None).await.status, StatusCode::CONFLICT);
    assert_eq!(h.api(Method::DELETE, &format!("/users/{ADMIN_ID}"), None).await.status, StatusCode::NO_CONTENT);
}

// --- Provisioning ----------------------------------------------------------------------------

#[tokio::test]
async fn provisioning_is_idempotent_and_works() {
    let h = Harness::new().await;
    let id = h.local_user("alice", PW).await;
    h.api(Method::PUT, &format!("/users/{id}/groups/admins"), None).await;
    let ensure = |url: &'static str| idp::provision::ensure_hub(&h.state, url, "hub");
    for bad in ["http://hub.example.com", "https://hub.example.com/path", "hub"] {
        assert!(ensure(bad).await.is_err(), "{bad}");
    }
    let one = ensure("https://hub.example.com/").await.unwrap();
    let two = ensure("https://hub.example.com").await.unwrap();
    assert!(one == two, "same credentials at each start");
    let secret = one.client_secret.clone().unwrap();
    assert_eq!(h.api_as(Some(&one.api_token), Method::GET, "/users", None).await.status, StatusCode::OK);
    let app = h.api(Method::GET, "/apps/hub", None).await.json();
    assert_eq!(app["oidc"]["redirect_uris"], json!(["https://hub.example.com/api/auth/callback"]), "{app}");
    assert_eq!(app["open_to_all"], true);
    // Nothing readable in the database
    let sealed: Vec<u8> = h
        .state
        .db
        .conn()
        .query_row("SELECT group_concat(hex(sealed)) FROM hub_credentials", [], |r| r.get::<_, String>(0))
        .unwrap()
        .into();
    assert!(!String::from_utf8(sealed).unwrap().contains(&secret.bytes().map(|b| format!("{b:02X}")).collect::<String>()));

    // A real sign-in with these credentials (PKCE required)
    let mut b = signed_in(&h, "alice", PW).await;
    let verifier = "v".repeat(43);
    let challenge = idp::crypto::b64url(&idp::crypto::sha256(verifier.as_bytes()));
    let cb = "https://hub.example.com/api/auth/callback";
    let mut q = vec![("response_type", "code"), ("client_id", "hub"), ("redirect_uri", cb), ("scope", "openid"), ("state", "s")];
    let r = b.get(&h.public, &format!("{ISSUER}/authorize?{}", form(&q))).await;
    assert_eq!(query_param(&r.location(), "error").as_deref(), Some("invalid_request"), "PKCE required");
    q.extend([("code_challenge", challenge.as_str()), ("code_challenge_method", "S256")]);
    let r = b.get(&h.public, &format!("{ISSUER}/authorize?{}", form(&q))).await;
    let code = query_param(&r.location(), "code").unwrap();
    let body = [("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", cb), ("code_verifier", &verifier)];
    assert_eq!(token(&h, &secret, &body).await.status, StatusCode::OK);

    // The hub moves: its address follows. Revoked token, rotated secret: new ones, the old ones stay dead
    let moved = ensure("https://new.example.com").await.unwrap();
    assert!(moved == one);
    let app = h.api(Method::GET, "/apps/hub", None).await.json();
    assert_eq!(app["oidc"]["redirect_uris"], json!(["https://new.example.com/api/auth/callback"]));
    h.state.db.conn().execute("DELETE FROM api_tokens WHERE name = 'hub-auto'", []).unwrap();
    h.state.db.conn().execute("UPDATE oidc_clients SET secret_hash = x'00'", []).unwrap();
    let new = ensure("https://new.example.com").await.unwrap();
    assert!(new.api_token != one.api_token && new.client_secret != one.client_secret);
    assert_eq!(h.api_as(Some(&one.api_token), Method::GET, "/users", None).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn provisioning_leaves_a_hand_made_client_alone() {
    let (h, _) = with_alice().await;
    let (_, secret) = h.hub_client().await;
    let before = h.api(Method::GET, "/apps/hub", None).await.json();
    let c = idp::provision::ensure_hub(&h.state, "https://hub.test", "hub").await.unwrap();
    assert!(c.client_secret.is_none());
    assert_eq!(h.api(Method::GET, "/apps/hub", None).await.json(), before);
    tokens(&h, &mut Browser::default(), &secret, "alice", PW).await;
}

// --- Command line ----------------------------------------------------------------------------

async fn cli(h: &Harness, args: &[&str], stdin: &str) -> anyhow::Result<String> {
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let mut out = vec![];
    let key = || Ok(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &h.state.cfg.secret_key));
    idp::cli::execute(&args, &|| Ok(h.state.db.clone()), &key, &mut stdin.as_bytes(), &mut out).await?;
    Ok(String::from_utf8(out).unwrap())
}

#[tokio::test]
async fn recovery_from_the_command_line() {
    let h = fresh(Some(SETUP)).await;
    let out = cli(&h, &["user", "create", "Root", "--admin", "--password-stdin"], &format!("{PW}\n")).await.unwrap();
    assert!(out.contains("created root (local-") && !out.contains(PW), "{out}");
    assert_eq!(
        Browser::default().get(&h.public, &format!("{ISSUER}/setup")).await.status,
        StatusCode::NOT_FOUND,
        "setup is over"
    );
    let mut b = signed_in(&h, "root", PW).await;

    // Generated: shown once, temporary; the server sees it at once and the open session ends
    let out = cli(&h, &["user", "password", "root"], "").await.unwrap();
    let temp = out.lines().find_map(|l| l.strip_prefix("temporary password: ")).unwrap().to_string();
    assert!(!has_session(&h, &mut b).await);
    assert_eq!(h.password_login(&mut b, "root", &temp).await.status, StatusCode::SEE_OTHER);
    cli(&h, &["user", "password", "root", "--password-stdin"], &format!("{PW2}\r\n")).await.unwrap();
    signed_in(&h, "root", PW2).await;

    let out = cli(&h, &["user", "create", "bob"], "").await.unwrap();
    assert!(out.contains("temporary password: "));
    cli(&h, &["grant", "bob", "admins"], "").await.unwrap();
    cli(&h, &["grant", ADMIN_ID, "admins"], "").await.unwrap();
    let list = cli(&h, &["user", "list"], "").await.unwrap();
    assert_eq!(list.lines().filter(|l| l.contains("admins")).count(), 3, "{list}");

    // A password is never an argument; refusals change nothing
    for args in [
        &["user", "password", "root", "--password", "whatever-it-is"][..],
        &["user", "password", "root", "--password=whatever-it-is"],
        &["user", "password", "root", "whatever-it-is"],
        &["user", "create", "carol", "whatever-it-is"],
        &["user", "create", "123456"],
        &["user", "create", "bob"],
        &["user", "password", "nobody"],
        &["grant", "nobody", "admins"],
        &["grant", "bob", "wheel"],
    ] {
        let e = cli(&h, args, "").await.expect_err(&args.join(" "));
        assert!(!format!("{e:#}").contains("whatever-it-is"), "{e:#}");
    }
    for stdin in ["", "\n", "short\n"] {
        assert!(cli(&h, &["user", "password", "root", "--password-stdin"], stdin).await.is_err(), "{stdin:?}");
    }
    assert_eq!(cli(&h, &["user", "list"], "").await.unwrap(), list);
    assert!(cli(&h, &["rotate-keys"], "").await.unwrap().starts_with("new key: "));
    signed_in(&h, "root", PW2).await;
}

// --- Name and language -----------------------------------------------------------------------

#[tokio::test]
async fn site_name_and_language_everywhere() {
    let h = Harness::with(|c| {
        c.site_name = "Chez <Zoé>".into();
        c.default_lang = idp::i18n::Lang::Fr;
    })
    .await;
    h.seed().await;
    h.local_user("alice", PW).await;
    let mut b = signed_in(&h, "alice", PW).await;
    for path in ["/login?force=1", "/account", "/nothing-here"] {
        let r = b.get(&h.public, &format!("{ISSUER}{path}")).await;
        assert!(r.body.contains("Chez &lt;Zoé&gt;") && r.body.contains("lang=\"fr\""), "{path}: {}", r.body);
        // Neither the raw name, nor the default one left somewhere
        assert!(!r.body.contains("<Zoé>") && !r.body.contains("<title>Hub") && !r.body.contains("· Hub<"), "{path}");
    }
    let body = Some(form(&[("grant_type", "x")]));
    let r = Browser::default().send(&h.public, Method::POST, &format!("{ISSUER}/token"), body, &[]).await;
    assert!(r.header("www-authenticate").is_none_or(|v| v.contains("Chez <Zo>")));
    let auth = basic("hub", "wrong");
    let body = Some(form(&[("grant_type", "refresh_token"), ("refresh_token", "x")]));
    let r = Browser::default().send(&h.public, Method::POST, &format!("{ISSUER}/token"), body, &[("authorization", &auth)]).await;
    assert_eq!(r.header("www-authenticate").as_deref(), Some("Basic realm=\"Chez <Zo>\""), "ASCII only in a header");
    // The visitor's choice wins
    b.get(&h.public, &format!("{ISSUER}/lang?l=en&next=/account")).await;
    assert!(b.get(&h.public, &format!("{ISSUER}/account")).await.body.contains("lang=\"en\""));
}
