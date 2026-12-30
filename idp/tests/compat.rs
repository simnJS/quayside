//! Compatibilité avec l'ancien serveur (sqlx) : `data/ancien-idp.db` a été créée par son binaire
//! (`former standalone server`, 2026-10-27) avec `IDP_SECRET_KEY` = 48 octets 42 :
//! `grant 100000000000000001 admins --name Ancien`, `api-token create compat`, `rotate-keys`.

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use http_body_util::BodyExt;
use idp::config::{Config, DiscordConfig};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Value, json};
use tower::ServiceExt;

/// Clé active créée par l'ancien binaire (la première, tournée, est retirée)
const OLD_KID: &str = "eAOAZHBum847-OFd0LZRw3M4FHeFTUO9GrWrPUWzEFQ";
/// Jeton d'API créé par l'ancien binaire dans cette base de test
const OLD_TOKEN: &str = "idp_PvOzNEpa3xU32g_sLfif8DBsiY42suQBLvQnIHT02FI";

fn copy_fixture() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("idp-compat-{}", idp::crypto::random_token()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("idp.db");
    std::fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ancien-idp.db"), &path).unwrap();
    path
}

fn config(path: &std::path::Path, key: Vec<u8>) -> Config {
    let discord = |p: &str| format!("http://127.0.0.1:9/{p}");
    Config::build(
        "https://id.test",
        key,
        path.to_str().unwrap().into(),
        Some(DiscordConfig {
            client_id: "c".into(),
            client_secret: "s".into(),
            auth_url: discord("authorize"),
            token_url: discord("token"),
            api_url: discord("api"),
        }),
    )
    .unwrap()
}

fn migrations(path: &std::path::Path) -> Vec<(i64, String, Vec<u8>)> {
    let c = rusqlite::Connection::open(path).unwrap();
    c.prepare("SELECT version, description, checksum FROM _sqlx_migrations ORDER BY version")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[tokio::test]
async fn base_de_l_ancien_serveur() {
    let path = copy_fixture();
    let before = migrations(&path);
    assert_eq!(before.len(), 3);
    let state = idp::build_state(config(&path, vec![42u8; 48])).await.unwrap();

    // Mêmes clés : la clé active de l'ancien binaire signe, et sa JWK publique (celle que Stalwart a en cache) vérifie
    let jwks = state.keys.jwks();
    assert!(jwks["keys"].as_array().unwrap().iter().any(|k| k["kid"] == OLD_KID));
    let claims = json!({ "iss": "https://id.test", "sub": "100000000000000001", "exp": idp::db::now() + 60 });
    let token = state.keys.sign("JWT", &claims).unwrap();
    assert_eq!(jsonwebtoken::decode_header(&token).unwrap().kid.as_deref(), Some(OLD_KID));
    let stored: String =
        state.db.conn().query_row("SELECT public_jwk FROM signing_keys WHERE kid = ?", [OLD_KID], |r| r.get(0)).unwrap();
    let jwk: Value = serde_json::from_str(&stored).unwrap();
    let key = DecodingKey::from_rsa_components(jwk["n"].as_str().unwrap(), jwk["e"].as_str().unwrap()).unwrap();
    let mut v = Validation::new(Algorithm::RS256);
    v.set_required_spec_claims(&["exp"]);
    jsonwebtoken::decode::<Value>(&token, &key, &v).expect("jeton signé par le hub, vérifié par la clé de l'ancien serveur");

    // Le jeton d'API créé par l'ancien binaire ouvre l'API d'admin ; les comptes et groupes sont là
    let api = idp::web::internal_router(state.clone());
    let req = |token: &str| {
        Request::builder()
            .uri("/api/v1/users")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    let r = api.clone().oneshot(req(OLD_TOKEN)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let users: Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(users[0]["discord_id"], "100000000000000001");
    assert_eq!(users[0]["name"], "Ancien");
    assert_eq!(users[0]["is_admin"], true);
    assert_eq!(api.oneshot(req("idp_faux")).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    // Aucune migration rejouée ni ajoutée : l'ancien binaire peut rouvrir la base (retour arrière)
    drop(state);
    assert_eq!(migrations(&path), before);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn autre_cle_secrete_refusee() {
    // IDP_SECRET_KEY différent : clés illisibles → refus de démarrer, jamais une nouvelle clé en silence
    let path = copy_fixture();
    let err = idp::build_state(config(&path, vec![7u8; 48])).await.err().expect("refus attendu");
    assert!(format!("{err:#}").contains("IDP_SECRET_KEY"), "{err:#}");
    let n: i64 =
        rusqlite::Connection::open(&path).unwrap().query_row("SELECT count(*) FROM signing_keys", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 2, "aucune clé ajoutée");
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// A fresh install creates its database by itself; a database that existed here and is gone is never replaced.
#[tokio::test]
async fn lost_database_is_not_replaced() {
    let dir = std::env::temp_dir().join(format!("idp-compat-{}", idp::crypto::random_token()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("idp.db");
    let start = || idp::build_state(config(&path, vec![42u8; 48]));
    let kid = start().await.expect("fresh install").keys.jwks()["keys"][0]["kid"].clone();
    assert_eq!(start().await.unwrap().keys.jwks()["keys"][0]["kid"], kid, "same keys at the next start");
    for f in std::fs::read_dir(&dir).unwrap().map(|f| f.unwrap().path()) {
        if !f.to_string_lossy().ends_with(".exists") {
            std::fs::remove_file(f).unwrap();
        }
    }
    let e = format!("{:#}", start().await.err().expect("refused"));
    assert!(e.contains("one existed here") && e.contains("IDP_ALLOW_NEW_DB=1"), "{e}");
    assert!(!path.exists());
    // The production database, opened once by this version, gets the same protection
    let path = copy_fixture();
    drop(idp::build_state(config(&path, vec![42u8; 48])).await.unwrap());
    assert!(idp::db::marker_path(path.to_str().unwrap()).exists());
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

// --- Database of the version before local accounts ---------------------------------------------
//
// `data/idp-2026-12.db`: made by the code as it was just before them (2026-12), through its own HTTP interface: three
// accounts, five apps (one closed), an OIDC client, a mailbox, a signed-in user (issuer and protected host) with a refresh
// token, two signing keys (one rotated). IDP_SECRET_KEY = 48 bytes 42. Sessions and tokens extended to 2100.

mod before {
    pub const API_TOKEN: &str = "idp_LhTLNGRG6IDybb52_2BZYnGT1ieYzl_sAzzbkcfqFlw";
    pub const HUB_SECRET: &str = "cD0_jsEH8m1jrZlnU2fDuFrVmVlo2tjsiqIGtBx15CIIwUAHyt80IylOFcuSCRiUlj--tKXecz9euBFKBb7VDU";
    pub const REFRESH_TOKEN: &str = "YhK34GJ-fNWWS_a5CmDax7yJBynu6covJD6RCwcznvY";
    pub const SESSION: &str =
        "PXKPlyUNyi4x80JtnbuYMPGXHBPRFhWUCVRAoNcze3n%2FMTcBK0aVxj9wqAxd5JqHejtdG3TXt3NK5CbM3lq4epZuSMJ4xT0%3D";
    pub const FA_SESSION: &str =
        "CiT5AgQsIzEWwZWx4M+VFtiUlWxs4s23zWonmF8PvtLM2Q0GOd9I6VMZAn8WqafV+SdtH5blJ1zv5UVdTHZijGD0reVLc9s%3D";
    /// First key, rotated: still published
    pub const RETIRED_KID: &str = "zp_qwXp_JyLWuq2iEkitWvaAK7Lzur7ygcRNp-F6HPc";
}

fn copy_of(name: &str) -> std::path::PathBuf {
    let path = copy_fixture();
    std::fs::copy(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR")), &path).unwrap();
    path
}

/// Definition of every table and index, by name
fn schema(path: &std::path::Path) -> std::collections::BTreeMap<String, String> {
    let c = rusqlite::Connection::open(path).unwrap();
    let mut q = c.prepare("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL").unwrap();
    q.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap()
}

/// Every row of the tables the previous version knows, as text
fn rows(path: &std::path::Path, table: &str) -> Vec<String> {
    let c = rusqlite::Connection::open(path).unwrap();
    let mut q = c.prepare(&format!("SELECT * FROM {table} ORDER BY 1, 2")).unwrap();
    let n = q.column_count();
    q.query_map([], |r| (0..n).map(|i| r.get_ref(i).map(|v| format!("{v:?}"))).collect::<rusqlite::Result<Vec<_>>>())
        .unwrap()
        .map(|r| r.unwrap().join("|"))
        .collect()
}

#[tokio::test]
async fn previous_database_works_with_no_manual_step() {
    let path = copy_of("idp-2026-12.db");
    let (old_schema, old_migrations) = (schema(&path), migrations(&path));
    let tables =
        ["users", "groups", "user_groups", "apps", "oidc_clients", "signing_keys", "app_modes", "sessions", "fa_sessions"];
    let old_rows = tables.map(|t| rows(&path, t));

    let state = idp::build_state(config(&path, vec![42u8; 48])).await.unwrap();
    assert_eq!(tables.map(|t| rows(&path, t)), old_rows, "opening changes no existing row");
    let public = idp::web::public_router(state.clone());
    let internal = idp::web::internal_router(state.clone());
    let kids: Vec<Value> = state.keys.jwks()["keys"].as_array().unwrap().iter().map(|k| k["kid"].clone()).collect();
    assert!(kids.len() == 2 && kids.contains(&json!(before::RETIRED_KID)), "{kids:?}");

    // Setup never shows, even with a token in the environment
    let mut b = Browser::default();
    assert_eq!(b.get(&public, "https://id.test/setup").await.status, StatusCode::NOT_FOUND);
    assert_eq!(b.get(&public, "https://id.test/login").await.status, StatusCode::OK);
    let with_token = idp::setup::Setup::open(&state.db, Some("a-setup-token-in-the-environment")).unwrap();
    assert!(with_token.pending(&state.db).is_none() && !with_token.token_matches("a-setup-token-in-the-environment"));

    // Cookies set by the previous version: issuer session, protected host session
    b.set_cookie("id.test", "__Host-idp_session", before::SESSION);
    let r = b.get(&public, "https://id.test/account").await;
    assert_eq!(r.status, StatusCode::OK, "{} {}", r.location(), r.body);
    let mut check = Request::builder().uri("/fa/check");
    for (k, v) in [
        ("x-forwarded-host", "traefik.example.com"),
        ("x-forwarded-uri", "/"),
        ("x-forwarded-method", "GET"),
        ("x-forwarded-proto", "https"),
        ("cookie", &format!("__Host-idp_fa={}", before::FA_SESSION)),
    ] {
        check = check.header(k, v);
    }
    let r = call(&internal, check.body(Body::empty()).unwrap()).await;
    assert_eq!(r.status, StatusCode::OK, "{} {}", r.location(), r.body);
    assert_eq!(r.header("x-auth-discord-id").as_deref(), Some(USER_ID));

    // API token, client secret and refresh token; same `sub`
    let api = |path: &'static str| {
        let r = Request::builder().uri(path).header(header::AUTHORIZATION, format!("Bearer {}", before::API_TOKEN));
        call(&internal, r.body(Body::empty()).unwrap())
    };
    let users = api("/api/v1/users").await.json();
    let mut ids: Vec<&str> = users.as_array().unwrap().iter().map(|u| u["discord_id"].as_str().unwrap()).collect();
    ids.sort();
    assert_eq!(ids, [ADMIN_ID, USER_ID, OTHER_ID]);
    let apps = api("/api/v1/apps").await.json();
    let closed = apps.as_array().unwrap().iter().find(|a| a["slug"] == "roblox-dashboard").unwrap();
    assert_eq!((&closed["mode"], &closed["closed_message"]), (&json!("closed"), &json!("Back at 6pm")));
    let auth = basic("hub", before::HUB_SECRET);
    let body = form(&[("grant_type", "refresh_token"), ("refresh_token", before::REFRESH_TOKEN)]);
    let r = b.send(&public, Method::POST, "https://id.test/token", Some(body), &[("authorization", &auth)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let access = r.json()["access_token"].as_str().unwrap().to_string();
    let auth = format!("Bearer {access}");
    let r = b.send(&public, Method::GET, "https://id.test/userinfo", None, &[("authorization", &auth)]).await;
    assert_eq!((&r.json()["sub"], &r.json()["discord_id"]), (&json!(USER_ID), &json!(USER_ID)), "{}", r.body);

    // Everything new, used: local account, link, password on an old account, provisioning
    let hash = state.passwords.hash("correct horse battery").await.unwrap();
    let p = || idp::accounts::Password { hash: &hash, temporary: false };
    let alice = idp::accounts::create_local(&state.db, "alice", None, p()).await.unwrap().unwrap();
    let admin = idp::model::user_by_sub(&state.db, ADMIN_ID).await.unwrap().unwrap();
    idp::accounts::set_password(&state.db, admin.id, p(), None).unwrap();
    state.db.conn().execute("INSERT INTO discord_links VALUES ('222222222222222222', ?, 0)", [alice.id]).unwrap();
    idp::model::logout_everywhere(&state.db, alice.id).await.unwrap();
    let c = idp::provision::ensure_hub(&state, "https://hub.test", "hub").await.unwrap();
    assert!(c.client_secret.is_none(), "production client left alone");
    drop((state, public, internal));

    // Way back: the previous binary refuses unknown or changed migrations, and reads its own tables. Both are intact
    assert_eq!(migrations(&path), old_migrations);
    let new_schema = schema(&path);
    for (name, sql) in &old_schema {
        assert_eq!(new_schema.get(name), Some(sql), "{name}");
    }
    let added: Vec<&str> = new_schema.keys().filter(|k| !old_schema.contains_key(*k)).map(String::as_str).collect();
    assert_eq!(added, ["discord_links", "hub_credentials", "idp_meta", "link_states", "passwords", "session_ends"]);
    // The previous binary deletes accounts knowing nothing of the new tables: foreign keys clean them
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute_batch("PRAGMA foreign_keys = ON; DELETE FROM users WHERE username = 'alice';").unwrap();
    for table in ["discord_links", "session_ends"] {
        let left: i64 =
            c.query_row(&format!("SELECT count(*) FROM {table} WHERE user_id = ?"), [alice.id], |r| r.get(0)).unwrap();
        assert_eq!(left, 0, "{table}");
    }
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
