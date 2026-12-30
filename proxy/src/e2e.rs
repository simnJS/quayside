//! Tests de bout en bout : un vrai proxy (TLS, HTTP/1.1 et HTTP/2) devant de faux services et un faux serveur
//! d'identité, configuré par des conteneurs fictifs portant des labels Traefik réels.
//!
//! Couvre : routage et priorités (dont le verrou `/math` du CDN et le retour `/_id/`), redirection du port 80,
//! forward-auth (en-têtes, cookies, identité en panne = fermé), sites publics fermés, WebSocket, SSE sans tampon,
//! gros envois en flux (HTTP/1.1 et HTTP/2), cookies HTTP/2, middleware absent = fermé, service injoignable,
//! chemins nettoyés, rechargement à chaud.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use bytes::Bytes;
use http::header::HeaderValue;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::certs::{CertConfig, CertStore};
use crate::config::Config;
use crate::model::{Container, Network};
use crate::req::{Body, full};
use crate::server::{Running, start_with};

/// Noms couverts par le certificat de test
const HOSTS: [&str; 6] = ["app.test", "cdn.test", "ws.test", "sso.test", "id.test", "dash.test"];

// --- Faux services ----------------------------------------------------------------------------------------------

async fn serve<F, Fut>(f: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Body>> + Send + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else { return };
            let f = f.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let f = f.clone();
                    async move { Ok::<_, Infallible>(f(req).await) }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    addr
}

fn json_resp(v: Value) -> Response<Body> {
    let mut r = Response::new(full(v.to_string()));
    r.headers_mut().insert("content-type", HeaderValue::from_static("application/json"));
    r
}

fn headers_json(h: &HeaderMap) -> Value {
    let mut m = serde_json::Map::new();
    for k in h.keys() {
        let vals: Vec<Value> = h.get_all(k).iter().map(|v| Value::from(v.to_str().unwrap_or("?"))).collect();
        m.insert(k.as_str().to_string(), Value::Array(vals));
    }
    Value::Object(m)
}

/// Service d'écho : `/sse` (flux d'événements espacés), `/upload` (longueur + SHA-256 du corps lu en flux),
/// `/ws` (WebSocket : 101 puis écho des octets), sinon écho de la requête en JSON
async fn backend() -> SocketAddr {
    serve(|mut req: Request<Incoming>| async move {
        match req.uri().path() {
            "/sse" => {
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, crate::req::BoxError>>(4);
                tokio::spawn(async move {
                    for i in 1..=3 {
                        let _ = tx.send(Ok(Frame::data(Bytes::from(format!("data: {i}\n\n"))))).await;
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                });
                let stream = tokio_stream_from(rx);
                let mut r = Response::new(StreamBody::new(stream).boxed_unsync());
                r.headers_mut().insert("content-type", HeaderValue::from_static("text/event-stream"));
                r
            }
            "/upload" => {
                let mut body = req.into_body();
                let (mut len, mut h) = (0u64, sha2::Sha256::new());
                while let Some(f) = body.frame().await {
                    if let Ok(d) = f.unwrap().into_data() {
                        len += d.len() as u64;
                        h.update(&d);
                    }
                }
                json_resp(json!({ "len": len, "sha256": hex(&h.finalize()) }))
            }
            "/ws" => {
                let key = req.headers().get("sec-websocket-key").cloned();
                let proto = req.headers().get("x-forwarded-proto").cloned();
                let up = hyper::upgrade::on(&mut req);
                tokio::spawn(async move {
                    if let Ok(io) = up.await {
                        let mut io = TokioIo::new(io);
                        let mut buf = [0u8; 1024];
                        while let Ok(n) = io.read(&mut buf).await {
                            if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                });
                let mut accept = <sha1::Sha1 as sha1::Digest>::new();
                sha1::Digest::update(&mut accept, key.as_ref().map(|k| k.as_bytes()).unwrap_or_default());
                sha1::Digest::update(&mut accept, b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                let accept = base64::engine::general_purpose::STANDARD.encode(sha1::Digest::finalize(accept));
                let mut r = Response::new(crate::req::empty());
                *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                let h = r.headers_mut();
                h.insert("connection", HeaderValue::from_static("Upgrade"));
                h.insert("upgrade", HeaderValue::from_static("websocket"));
                h.insert("sec-websocket-accept", HeaderValue::from_str(&accept).unwrap());
                if let Some(p) = proto {
                    h.insert("x-seen-proto", p);
                }
                r
            }
            _ => json_resp(json!({
                "method": req.method().as_str(),
                "uri": req.uri().to_string(),
                "headers": headers_json(req.headers()),
            })),
        }
    })
    .await
}

fn tokio_stream_from<T: Send + 'static>(
    mut rx: tokio::sync::mpsc::Receiver<T>,
) -> impl futures_util::Stream<Item = T> + Send + 'static {
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Faux serveur d'identité : `/fa/check` (cookie `sso=ok` → 200 + identité ; `sso=admin` en mode site → 200 ;
/// sinon 302 vers la connexion en GET, 401 sinon ; mode site sans admin → 503 « fermé »), `/fa/sites`
struct FakeAuth {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<(String, HeaderMap)>>>,
    closed: Arc<Mutex<Vec<String>>>,
}

async fn fake_auth() -> FakeAuth {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let closed = Arc::new(Mutex::new(Vec::<String>::new()));
    let (s2, c2) = (seen.clone(), closed.clone());
    let addr = serve(move |req: Request<Incoming>| {
        let (seen, closed) = (s2.clone(), c2.clone());
        async move {
            let uri = req.uri().to_string();
            seen.lock().unwrap().push((uri.clone(), req.headers().clone()));
            if req.uri().path() == "/fa/sites" {
                return json_resp(json!({ "closed": *closed.lock().unwrap() }));
            }
            let cookie = req.headers().get("cookie").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
            let site = req.uri().query() == Some("site=1");
            if site {
                return if cookie.contains("sso=admin") {
                    Response::new(crate::req::empty())
                } else {
                    let mut r = crate::req::text(StatusCode::SERVICE_UNAVAILABLE, "temporarily closed");
                    r.headers_mut().insert("set-cookie", HeaderValue::from_static("state=1; Path=/"));
                    r
                };
            }
            if cookie.contains("sso=ok") {
                let mut r = Response::new(crate::req::empty());
                let h = r.headers_mut();
                h.insert("x-auth-user", HeaderValue::from_static("alice"));
                h.insert("x-auth-groups", HeaderValue::from_static("admins"));
                h.insert("x-not-listed", HeaderValue::from_static("1"));
                return r;
            }
            let g = |k: &str| req.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
            if g("x-forwarded-method") == "GET" {
                let rd = format!("{}://{}{}", g("x-forwarded-proto"), g("x-forwarded-host"), g("x-forwarded-uri"));
                let mut r = crate::req::redirect(StatusCode::FOUND, &format!("https://id.test/fa/start?rd={rd}"));
                r.headers_mut().insert("set-cookie", HeaderValue::from_static("__Host-idp_fa_state=s; Path=/; Secure"));
                return r;
            }
            crate::req::text(StatusCode::UNAUTHORIZED, "Connexion requise")
        }
    })
    .await;
    FakeAuth { addr, seen, closed }
}

// --- Proxy de test ------------------------------------------------------------------------------------------------

fn container(name: &str, labels: &[(&str, String)]) -> Container {
    let mut networks = BTreeMap::new();
    networks.insert("proxy".to_string(), Network { ip: Some("127.0.0.1".parse().unwrap()), aliases: vec![name.to_string()] });
    Container {
        id: format!("id-{name}"),
        name: name.to_string(),
        labels: labels.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        networks,
        exposed_ports: Vec::new(),
        network_mode: "proxy".into(),
        health: None,
    }
}

fn s(v: &str) -> String {
    v.to_string()
}

/// Conteneurs fictifs, labels Traefik réels
fn containers(app: SocketAddr, auth: SocketAddr) -> Vec<Container> {
    let p = app.port().to_string();
    let fa = format!("http://127.0.0.1:{}/fa/check", auth.port());
    vec![
        // Middlewares partagés, déclarés par le conteneur du proxy comme par celui de Traefik
        container(
            "proxy",
            &[
                ("traefik.enable", s("true")),
                ("traefik.http.middlewares.sso.forwardauth.address", fa),
                (
                    "traefik.http.middlewares.sso.forwardauth.authResponseHeaders",
                    s("X-Auth-User,X-Auth-Discord-Id,X-Auth-Name,X-Auth-Email,X-Auth-Groups,X-Auth-Admin"),
                ),
                ("traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-User", s("")),
                ("traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-Groups", s("")),
                ("traefik.http.routers.dash.rule", s("Host(`dash.test`)")),
                ("traefik.http.routers.dash.service", s("api@internal")),
            ],
        ),
        container(
            "app",
            &[
                ("traefik.enable", s("true")),
                ("traefik.http.routers.app.rule", s("Host(`app.test`) || Host(`ws.test`)")),
                ("traefik.http.services.app.loadbalancer.server.port", p.clone()),
            ],
        ),
        // CDN : chemins /math derrière la connexion, le reste public
        container(
            "cdn",
            &[
                ("traefik.enable", s("true")),
                ("traefik.http.routers.cdn.rule", s("Host(`cdn.test`)")),
                ("traefik.http.routers.cdn-math.rule", s("Host(`cdn.test`) && PathRegexp(`(/|%2[fF])math(/|%2[fF]|$)`)")),
                ("traefik.http.routers.cdn-math.priority", s("400")),
                ("traefik.http.routers.cdn-math.middlewares", s("sso@docker")),
                ("traefik.http.routers.cdn-math.service", s("cdn")),
                ("traefik.http.services.cdn.loadbalancer.server.port", p.clone()),
            ],
        ),
        // Hôte protégé + chemin public sans identité (comme game / game-mcp)
        container(
            "sso",
            &[
                ("traefik.enable", s("true")),
                ("traefik.http.routers.sso.rule", s("Host(`sso.test`)")),
                ("traefik.http.routers.sso.middlewares", s("sso@docker")),
                ("traefik.http.routers.sso.service", s("sso")),
                ("traefik.http.routers.sso-public.rule", s("Host(`sso.test`) && Path(`/public`)")),
                ("traefik.http.routers.sso-public.priority", s("500")),
                ("traefik.http.routers.sso-public.middlewares", s("strip-sso@docker")),
                ("traefik.http.routers.sso-public.service", s("sso")),
                // Routeur verrouillé par un middleware qui n'existe pas : doit fermer, pas tomber sur `sso`
                ("traefik.http.routers.sso-typo.rule", s("Host(`sso.test`) && PathPrefix(`/typo`)")),
                ("traefik.http.routers.sso-typo.priority", s("600")),
                ("traefik.http.routers.sso-typo.middlewares", s("ssso@docker")),
                ("traefik.http.routers.sso-typo.service", s("sso")),
                ("traefik.http.services.sso.loadbalancer.server.port", p.clone()),
            ],
        ),
        // Identité : retour du forward-auth sur tous les hôtes (priorité 1000), et id.test
        container(
            "hub",
            &[
                ("traefik.enable", s("true")),
                ("traefik.http.routers.idp.rule", s("Host(`id.test`)")),
                ("traefik.http.routers.idp.service", s("idp")),
                ("traefik.http.routers.idp-return.rule", s("PathPrefix(`/_id/`)")),
                ("traefik.http.routers.idp-return.priority", s("1000")),
                ("traefik.http.routers.idp-return.service", s("idp")),
                ("traefik.http.services.idp.loadbalancer.server.port", p),
            ],
        ),
    ]
}

/// acme.json au format de Traefik avec un certificat autosigné pour `HOSTS`
fn write_acme(path: &std::path::Path) {
    let ck = rcgen::generate_simple_self_signed(HOSTS.iter().map(|h| h.to_string()).collect::<Vec<_>>()).unwrap();
    let b64 = |s: String| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
    let doc = json!({ "cloudflare": {
        "Account": { "Email": "", "Registration": null, "PrivateKey": "", "KeyType": "" },
        "Certificates": [{
            "domain": { "main": HOSTS[0], "sans": HOSTS[1..].to_vec() },
            "certificate": b64(ck.cert.pem()),
            "key": b64(ck.signing_key.serialize_pem()),
            "Store": "default",
        }],
    }});
    std::fs::write(path, doc.to_string()).unwrap();
}

struct Env {
    proxy: Running,
    auth: FakeAuth,
    containers: watch::Sender<Option<Arc<Vec<Container>>>>,
    app: SocketAddr,
    _dir: TempDir,
}

struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn env() -> Env {
    crate::init_crypto();
    let dir = std::env::temp_dir().join(format!("hub-proxy-e2e-{}-{}", std::process::id(), rand_suffix()));
    std::fs::create_dir_all(&dir).unwrap();
    write_acme(&dir.join("acme.json"));
    let app = backend().await;
    let auth = fake_auth().await;
    let mut cfg = Config::for_tests(dir.clone());
    cfg.sites_url = format!("http://127.0.0.1:{}/fa/sites", auth.addr.port());
    cfg.site_check_url = format!("http://127.0.0.1:{}/fa/check?site=1", auth.addr.port());
    cfg.sites_every = Duration::from_millis(100);
    let certs = CertStore::open(CertConfig { acme_enabled: false, ..cfg.certs.clone() }).unwrap();
    let (tx, rx) = watch::channel(Some(Arc::new(containers(app, auth.addr))));
    let proxy = start_with(cfg, certs, rx).await.unwrap();
    Env { proxy, auth, containers: tx, app, _dir: TempDir(dir) }
}

fn rand_suffix() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(Instant::now().elapsed().as_nanos() as u64);
    h.finish()
}

// --- Client de test (TLS sans vérification : c'est le proxy qu'on teste, pas la PKI) ---------------------------------

#[derive(Debug)]
pub(crate) struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

async fn tls(addr: SocketAddr, host: &str, alpn: &[u8]) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut cfg =
        rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.unwrap()
}

/// Requête HTTP/1.1 en HTTPS sur une connexion neuve (SNI = hôte)
async fn h1(e: &Env, host: &str, req: Request<Body>) -> Response<Incoming> {
    let io = tls(e.proxy.https, host, b"http/1.1").await;
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.unwrap();
    tokio::spawn(conn.with_upgrades());
    send.send_request(req).await.unwrap()
}

async fn h2(e: &Env, host: &str, req: Request<Body>) -> Response<Incoming> {
    let io = tls(e.proxy.https, host, b"h2").await;
    let (mut send, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io)).await.unwrap();
    tokio::spawn(conn);
    send.send_request(req).await.unwrap()
}

fn get(host: &str, path: &str) -> http::request::Builder {
    Request::get(path).header("host", host)
}

async fn body_json(r: Response<Incoming>) -> Value {
    let b = r.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&b).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&b).into_owned()))
}

fn hdr<'a>(v: &'a Value, name: &str) -> Option<&'a str> {
    v["headers"][name][0].as_str()
}

// --- Tests --------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn routage_priorites_et_en_tetes() {
    let e = env().await;
    // Hôte simple : X-Forwarded-* posés par le proxy, ceux du client ignorés
    let r = h1(
        &e,
        "app.test",
        get("app.test", "/echo?x=1").header("x-forwarded-for", "6.6.6.6").header("x-real-ip", "6.6.6.6").body(full("")).unwrap(),
    )
    .await;
    assert_eq!(r.status(), 200);
    let v = body_json(r).await;
    assert_eq!(v["uri"], "/echo?x=1");
    assert_eq!(hdr(&v, "host"), Some("app.test"));
    assert_eq!(hdr(&v, "x-forwarded-for"), Some("127.0.0.1"));
    assert_eq!(hdr(&v, "x-real-ip"), Some("127.0.0.1"));
    assert_eq!(hdr(&v, "x-forwarded-proto"), Some("https"));
    assert_eq!(hdr(&v, "x-forwarded-host"), Some("app.test"));
    assert_eq!(hdr(&v, "x-forwarded-port"), Some("443"));

    // Hôte inconnu : 404 comme Traefik
    let r = h1(&e, "app.test", get("nope.test", "/").body(full("")).unwrap()).await;
    assert_eq!(r.status(), 404);
    assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), "404 page not found\n");

    // Chemin nettoyé avant le routage et transmis nettoyé
    let v = body_json(h1(&e, "app.test", get("app.test", "/a/../echo//x").body(full("")).unwrap()).await).await;
    assert_eq!(v["uri"], "/echo/x");

    // CDN : public hors /math ; /math (même encodé) derrière la connexion
    assert_eq!(h1(&e, "cdn.test", get("cdn.test", "/jeu/index.html").body(full("")).unwrap()).await.status(), 200);
    for p in ["/slots/x/math/a.json", "/a%2Fmath/x", "/%6Dath/b", "/math"] {
        let r = h1(&e, "cdn.test", get("cdn.test", p).body(full("")).unwrap()).await;
        assert_eq!(r.status(), 302, "{p} doit exiger la connexion");
        assert!(r.headers()["location"].to_str().unwrap().starts_with("https://id.test/fa/start?rd=https://cdn.test/"));
    }
    // Retour du forward-auth : /_id/ va à l'identité sur tous les hôtes (priorité 1000), même sur un hôte protégé
    let v = body_json(h1(&e, "sso.test", get("sso.test", "/_id/callback?ticket=t").body(full("")).unwrap()).await).await;
    assert_eq!(v["uri"], "/_id/callback?ticket=t");
    e.proxy.stop();
}

#[tokio::test]
async fn port_80_redirige_vers_https() {
    let e = env().await;
    let mut tcp = TcpStream::connect(e.proxy.http).await.unwrap();
    tcp.write_all(b"GET /a?b=1 HTTP/1.1\r\nHost: app.test:80\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut out = String::new();
    tcp.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 301"), "{out}");
    assert!(out.to_ascii_lowercase().contains("location: https://app.test/a?b=1\r\n"), "{out}");
    let mut tcp = TcpStream::connect(e.proxy.http).await.unwrap();
    tcp.write_all(b"POST /x HTTP/1.1\r\nHost: nope.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut out = String::new();
    tcp.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 308"), "{out}");
    e.proxy.stop();
}

#[tokio::test]
async fn forward_auth() {
    let e = env().await;
    // Anonyme en GET : la réponse de l'identité est rendue telle quelle (302 + cookie d'état)
    let r = h1(&e, "sso.test", get("sso.test", "/page?q=1").body(full("")).unwrap()).await;
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "https://id.test/fa/start?rd=https://sso.test/page?q=1");
    assert!(r.headers()["set-cookie"].to_str().unwrap().starts_with("__Host-idp_fa_state="));
    // En-têtes reçus par l'identité : posés par le proxy, jamais ceux du client
    let r = h1(
        &e,
        "sso.test",
        get("sso.test", "/a/../page")
            .header("x-forwarded-uri", "/autre")
            .header("x-forwarded-host", "evil.test")
            .header("cookie", "x=1")
            .body(full(""))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), 302);
    let (uri, h) = e.auth.seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(uri, "/fa/check");
    assert_eq!(h["x-forwarded-uri"], "/page");
    assert_eq!(h["x-forwarded-host"], "sso.test");
    assert_eq!(h["x-forwarded-method"], "GET");
    assert_eq!(h["x-forwarded-proto"], "https");
    assert_eq!(h["x-forwarded-for"], "127.0.0.1");
    assert_eq!(h["cookie"], "x=1");
    // Méthode non rejouable sans session : 401
    let r = h1(&e, "sso.test", Request::post("/api").header("host", "sso.test").body(full("x")).unwrap()).await;
    assert_eq!(r.status(), 401);
    // Connecté : identité recopiée, celle forgée par le client remplacée, en-têtes non listés ignorés
    let r = h1(
        &e,
        "sso.test",
        get("sso.test", "/page")
            .header("cookie", "sso=ok")
            .header("x-auth-user", "mallory")
            .header("x-auth-admin", "true")
            .body(full(""))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), 200);
    let v = body_json(r).await;
    assert_eq!(hdr(&v, "x-auth-user"), Some("alice"));
    assert_eq!(hdr(&v, "x-auth-groups"), Some("admins"));
    assert_eq!(hdr(&v, "x-auth-admin"), None, "en-tête d'identité forgé et absent de la réponse : retiré");
    assert_eq!(hdr(&v, "x-not-listed"), None);
    // Chemin public du même hôte : sans connexion, en-têtes d'identité du client retirés (strip-sso)
    let v =
        body_json(h1(&e, "sso.test", get("sso.test", "/public").header("x-auth-user", "mallory").body(full("")).unwrap()).await)
            .await;
    assert_eq!(v["uri"], "/public");
    assert_eq!(hdr(&v, "x-auth-user"), None);
    // Middleware introuvable : routeur fermé (503), jamais le routeur `sso` moins prioritaire
    let r = h1(&e, "sso.test", get("sso.test", "/typo/x").header("cookie", "sso=ok").body(full("")).unwrap()).await;
    assert_eq!(r.status(), 503);
    e.proxy.stop();
}

/// Le proxy et l'identité jugent la même requête : `X-Forwarded-*` toujours posés, lisibles par l'identité, avec l'hôte
/// et le chemin du routeur ; sinon 400 sans l'appeler. Route verrouillée et site fermé, HTTP/1.1 et HTTP/2.
#[tokio::test]
async fn identite_juge_la_requete_du_routeur() {
    use idp::web::forward::{clean_host, normalize_path};
    let e = env().await;
    e.auth.closed.lock().unwrap().push("app.test".into());
    tokio::time::sleep(Duration::from_millis(400)).await;
    let checks = || {
        let seen = e.auth.seen.lock().unwrap();
        seen.iter().filter(|(uri, _)| uri.starts_with("/fa/check")).map(|(_, h)| h.clone()).collect::<Vec<_>>()
    };
    for (host, cookie) in [("sso.test", "sso=ok"), ("app.test", "sso=admin")] {
        let send = async |proto: &str, asked: &str, pq: &str| {
            if proto == "h1" {
                h1(&e, host, get(asked, pq).header("cookie", cookie).body(full("")).unwrap()).await
            } else {
                let uri = format!("https://{asked}{pq}");
                h2(&e, host, Request::get(uri).header("cookie", cookie).body(full("")).unwrap()).await
            }
        };
        for proto in ["h1", "h2"] {
            for (asked, pq, sent, path) in [
                (host.to_string(), "/page?q=1", "/page?q=1", "/page"),
                (host.to_string(), "/caf%C3%A9/?q=%C3%A9", "/caf%C3%A9/?q=%C3%A9", "/café/"),
                (host.to_string(), "/café", "/caf%C3%A9", "/café"),
                (host.to_ascii_uppercase(), "/page", "/page", "/page"),
                (format!("{host}."), "/page", "/page", "/page"),
                (format!("{host}:443"), "/page", "/page", "/page"),
                (format!("{host}.:443"), "/page", "/page", "/page"),
            ] {
                let r = send(proto, &asked, pq).await;
                assert_eq!(r.status(), 200, "{proto} {asked} {pq}");
                assert_eq!(body_json(r).await["uri"], sent, "{proto} {asked} {pq}");
                let h = checks().pop().unwrap();
                let value = |k: &str| h[k].to_str().unwrap().to_string();
                assert_eq!(value("x-forwarded-uri"), sent, "{proto} {asked} {pq}");
                assert_eq!(normalize_path(&value("x-forwarded-uri")).as_deref(), Some(path), "{proto} {asked} {pq}");
                assert_eq!(clean_host(&value("x-forwarded-host")), host, "{proto} {asked} {pq}");
            }
            let before = checks().len();
            for pq in ["/page?q=é", "/page/?é", "/café?q=é"] {
                assert_eq!(send(proto, host, pq).await.status(), 400, "{proto} {host} {pq}");
            }
            assert_eq!(checks().len(), before, "{proto} {host}");
        }
    }
    // Une route publique garde sa query telle quelle
    let r = h1(&e, "cdn.test", get("cdn.test", "/x?q=é").body(full("")).unwrap()).await;
    assert_eq!((r.status().as_u16(), body_json(r).await["uri"].as_str()), (200, Some("/x?q=é")));
    e.proxy.stop();
}

#[tokio::test]
async fn identite_en_panne_ferme() {
    let e = env().await;
    // Forward-auth vers un port fermé : 503, jamais l'app
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let mut list = containers(e.app, dead);
    list.retain(|c| c.name != "hub");
    e.containers.send(Some(Arc::new(list))).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let r = h1(&e, "sso.test", get("sso.test", "/page").header("cookie", "sso=ok").body(full("")).unwrap()).await;
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    e.proxy.stop();
}

#[tokio::test]
async fn site_public_ferme() {
    let e = env().await;
    e.auth.closed.lock().unwrap().push("app.test".into());
    tokio::time::sleep(Duration::from_millis(400)).await;
    let r = h1(&e, "app.test", get("app.test", "/echo").body(full("")).unwrap()).await;
    assert_eq!(r.status(), 503, "site fermé pour un anonyme");
    assert!(r.headers().contains_key("set-cookie"), "cookie d'état de l'identité transmis");
    let r = h1(&e, "app.test", get("app.test", "/echo").header("cookie", "sso=admin").body(full("")).unwrap()).await;
    assert_eq!(r.status(), 200, "un admin passe");
    let v = body_json(r).await;
    assert_eq!(hdr(&v, "x-auth-user"), None, "aucun en-tête d'identité ajouté sur un site public");
    // Retour de l'identité jamais bloqué (sinon personne ne pourrait se connecter)
    assert_eq!(h1(&e, "app.test", get("app.test", "/_id/callback").body(full("")).unwrap()).await.status(), 200);
    // Les autres hôtes ne sont pas concernés
    assert_eq!(h1(&e, "cdn.test", get("cdn.test", "/x").body(full("")).unwrap()).await.status(), 200);
    // Réouverture
    e.auth.closed.lock().unwrap().clear();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(h1(&e, "app.test", get("app.test", "/echo").body(full("")).unwrap()).await.status(), 200);
    e.proxy.stop();
}

#[tokio::test]
async fn websocket() {
    let e = env().await;
    let req = get("ws.test", "/ws")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(full(""))
        .unwrap();
    let mut r = h1(&e, "ws.test", req).await;
    assert_eq!(r.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(r.headers()["sec-websocket-accept"], "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert_eq!(r.headers()["x-seen-proto"], "wss");
    let io = hyper::upgrade::on(&mut r).await.unwrap();
    let mut io = TokioIo::new(io);
    for msg in [&b"bonjour"[..], &[0x81, 0x02, b'o', b'k'][..]] {
        io.write_all(msg).await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        tokio::time::timeout(Duration::from_secs(5), io.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(buf, msg);
    }
    e.proxy.stop();
}

#[tokio::test]
async fn sse_sans_tampon() {
    let e = env().await;
    for proto in ["h1", "h2"] {
        let started = Instant::now();
        let req = get("app.test", "/sse").body(full("")).unwrap();
        let r = if proto == "h1" { h1(&e, "app.test", req).await } else { h2(&e, "app.test", req).await };
        assert_eq!(r.headers()["content-type"], "text/event-stream");
        let mut body = r.into_body();
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first, "data: 1\n\n");
        assert!(started.elapsed() < Duration::from_millis(350), "{proto} : premier événement reçu tout de suite");
        let mut rest = Vec::new();
        while let Some(f) = body.frame().await {
            if let Ok(d) = f.unwrap().into_data() {
                rest.extend_from_slice(&d);
            }
        }
        assert_eq!(rest, b"data: 2\n\ndata: 3\n\n");
        assert!(started.elapsed() >= Duration::from_millis(800));
    }
    e.proxy.stop();
}

#[tokio::test]
async fn gros_envois_en_flux() {
    let e = env().await;
    const MIB: usize = 1 << 20;
    let chunk = Bytes::from((0..MIB).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    let mut expected = sha2::Sha256::new();
    for _ in 0..64 {
        expected.update(&chunk);
    }
    let expected = hex(&expected.finalize());
    for proto in ["h1", "h2"] {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, crate::req::BoxError>>(2);
        let c = chunk.clone();
        tokio::spawn(async move {
            for _ in 0..64 {
                if tx.send(Ok(Frame::data(c.clone()))).await.is_err() {
                    return;
                }
            }
        });
        let body = StreamBody::new(tokio_stream_from(rx)).boxed_unsync();
        let req = Request::post("/upload").header("host", "app.test").body(body).unwrap();
        let r = if proto == "h1" { h1(&e, "app.test", req).await } else { h2(&e, "app.test", req).await };
        assert_eq!(r.status(), 200, "{proto}");
        let v = body_json(r).await;
        assert_eq!(v["len"], 64 * MIB as u64, "{proto}");
        assert_eq!(v["sha256"], expected, "{proto}");
    }
    e.proxy.stop();
}

#[tokio::test]
async fn http2_cookies_et_hote() {
    let e = env().await;
    let req = Request::get("https://app.test/echo").header("cookie", "a=1").header("cookie", "b=2").body(full("")).unwrap();
    let r = h2(&e, "app.test", req).await;
    assert_eq!(r.version(), http::Version::HTTP_2);
    let v = body_json(r).await;
    assert_eq!(hdr(&v, "host"), Some("app.test"), "Host = :authority");
    assert_eq!(v["headers"]["cookie"], json!(["a=1; b=2"]), "cookies fusionnés pour un service HTTP/1.1");
    e.proxy.stop();
}

#[tokio::test]
async fn service_injoignable_et_rechargement() {
    let e = env().await;
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let mut list = containers(e.app, e.auth.addr);
    list.push(container(
        "mort",
        &[
            ("traefik.enable", s("true")),
            ("traefik.http.routers.mort.rule", s("Host(`dash.test`) && PathPrefix(`/mort`)")),
            ("traefik.http.services.mort.loadbalancer.server.port", dead.port().to_string()),
        ],
    ));
    // Nouveau conteneur pris en compte sans redémarrage
    e.containers.send(Some(Arc::new(list))).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let r = h1(&e, "dash.test", get("dash.test", "/mort/x").body(full("")).unwrap()).await;
    assert_eq!(r.status(), 502);
    // Tableau de bord (api@internal)
    let r = h1(&e, "dash.test", get("dash.test", "/api/rawdata").body(full("")).unwrap()).await;
    assert_eq!(r.status(), 200);
    let v = body_json(r).await;
    assert!(v["routers"].as_array().unwrap().iter().any(|r| r["name"] == "mort@docker"));
    assert!(v["errors"].as_array().unwrap().iter().any(|e| e.as_str().unwrap().contains("sso-typo")));
    e.proxy.stop();
}

#[tokio::test]
async fn certificats_en_plus_sans_routeur() {
    // Aucun conteneur routé au démarrage : les noms de PROXY_EXTRA_CERTS (SMTP du serveur mail) sont quand même demandés
    crate::init_crypto();
    let dir = std::env::temp_dir().join(format!("hub-proxy-e2e-{}-{}", std::process::id(), rand_suffix()));
    std::fs::create_dir_all(&dir).unwrap();
    let _dir = TempDir(dir.clone());
    let mut cfg = Config::for_tests(dir);
    cfg.extra_certs = vec![vec!["mail.example.test".into()]];
    let certs = CertStore::open(CertConfig { acme_enabled: false, ..cfg.certs.clone() }).unwrap();
    let (_tx, rx) = watch::channel(Some(Arc::new(Vec::new())));
    let proxy = start_with(cfg, certs.clone(), rx).await.unwrap();
    assert!(certs.summary().iter().any(|c| c.wanted && c.domains == ["mail.example.test"]));
    proxy.stop();
}
