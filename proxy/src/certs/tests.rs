//! Tests des certificats, sans réseau : faux serveur ACME (RFC 8555 minimal, signatures JWS non vérifiées, certificats
//! signés par une CA de test à partir du CSR), fausse API Cloudflare et faux DoH, tous en HTTP clair sur 127.0.0.1.

use super::*;
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use std::sync::Mutex as StdMutex;

const TOKEN: &str = "test-token";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

// --- Outils -------------------------------------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let p = std::env::temp_dir().join(format!("hub-proxy-certs-{name}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// Délais de test : tout en millisecondes, mêmes attentes après échec que la production
fn fast() -> Tuning {
    Tuning {
        debounce: Duration::from_millis(20),
        order_timeout: Duration::from_secs(20),
        timing: acme::Timing {
            dns_poll: Duration::from_millis(10),
            dns_timeout: Duration::from_secs(3),
            retry: instant_acme::RetryPolicy::new()
                .initial_delay(Duration::from_millis(10))
                .backoff(1.5)
                .timeout(Duration::from_secs(5)),
        },
        ..Tuning::default()
    }
}

fn config(dir: &Path, base: &str) -> CertConfig {
    CertConfig {
        store: dir.join("acme.json"),
        import: None,
        resolver: "cloudflare".into(),
        email: "admin@example.test".into(),
        directory: format!("{base}/acme/directory"),
        challenge: Challenge::Dns01,
        cloudflare_token: TOKEN.into(),
        cloudflare_api: format!("{base}/cf"),
        doh: format!("{base}/doh"),
        acme_enabled: true,
        renew_before_days: 30,
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Pkcs8Ec,
    Pkcs8Rsa,
    Pkcs1Rsa,
    Sec1Ec,
}

fn pem(label: &str, der: &[u8]) -> String {
    let b = B64.encode(der);
    let lines: Vec<&str> = b.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// Élément DER : (étiquette, contenu, reste)
fn tlv(b: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = b[0];
    let (len, rest) = if b[1] < 0x80 {
        (b[1] as usize, &b[2..])
    } else {
        let n = (b[1] & 0x7f) as usize;
        (b[2..2 + n].iter().fold(0usize, |a, &x| (a << 8) | x as usize), &b[2 + n..])
    };
    (tag, &rest[..len], &rest[len..])
}

/// Clé privée PKCS#1 contenue dans une clé PKCS#8 RSA
fn pkcs8_to_pkcs1(der: &[u8]) -> Vec<u8> {
    let (_, seq, _) = tlv(der);
    let (_, _, r) = tlv(seq); // version
    let (_, _, r) = tlv(r); // algorithme
    let (tag, key, _) = tlv(r);
    assert_eq!(tag, 0x04);
    key.to_vec()
}

/// Certificat autosigné : (chaîne PEM, clé PEM, DER), valide encore `days` jours
fn make_cert(names: &[&str], days: i64, kind: Kind) -> (String, String, Vec<u8>) {
    let (key, key_pem) = match kind {
        Kind::Pkcs8Ec => {
            let k = rcgen::KeyPair::generate().unwrap();
            let p = k.serialize_pem();
            (k, p)
        }
        Kind::Pkcs8Rsa => {
            let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
            let p = k.serialize_pem();
            (k, p)
        }
        Kind::Pkcs1Rsa => {
            let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
            let p = pem("RSA PRIVATE KEY", &pkcs8_to_pkcs1(&k.serialize_der()));
            (k, p)
        }
        Kind::Sec1Ec => {
            use aws_lc_rs::encoding::AsDer;
            let kp = aws_lc_rs::signature::EcdsaKeyPair::generate(&aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
            let sec1 = kp.private_key().as_der().unwrap();
            let p = pem("EC PRIVATE KEY", sec1.as_ref());
            let pkcs8 = kp.to_pkcs8v1().unwrap();
            (rcgen::KeyPair::try_from(pkcs8.as_ref()).unwrap(), p)
        }
    };
    let mut params = rcgen::CertificateParams::new(strings(names)).unwrap();
    let t = time::OffsetDateTime::now_utc() + time::Duration::days(days);
    params.not_after = t;
    params.not_before = t - time::Duration::days(90);
    let c = params.self_signed(&key).unwrap();
    (c.pem(), key_pem, c.der().to_vec())
}

/// Entrée `Certificates` au format de Traefik
fn traefik_entry(names: &[&str], chain: &str, key: &str) -> Value {
    let mut d = json!({ "main": names[0] });
    if names.len() > 1 {
        d["sans"] = json!(names[1..]);
    }
    json!({ "domain": d, "certificate": B64.encode(chain), "key": B64.encode(key), "Store": "default" })
}

fn traefik_account() -> Value {
    json!({
        "Email": "admin@example.test",
        "Registration": { "body": { "status": "valid" }, "uri": "https://acme.invalid/acct/42" },
        "PrivateKey": "PAS-UNE-VRAIE-CLE",
    })
}

/// acme.json de Traefik : résolveur `cloudflare` (ces entrées) et `letsencrypt` vide (`Certificates: null`)
fn traefik_json(entries: Vec<Value>) -> Value {
    json!({
        "cloudflare": { "Account": traefik_account(), "Certificates": entries },
        "letsencrypt": { "Account": traefik_account(), "Certificates": null },
    })
}

fn read_json(p: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// Poignée de main TLS avec le résolveur ; renvoie le certificat présenté (sans SNI si `sni` vaut `None`)
async fn served(resolver: Arc<dyn rustls::server::ResolvesServerCert>, sni: Option<&str>) -> Vec<u8> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    #[derive(Debug)]
    struct Accept(Arc<rustls::crypto::CryptoProvider>);
    impl ServerCertVerifier for Accept {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
    let p = sni::provider();
    let server = rustls::ServerConfig::builder_with_provider(p.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    let mut client = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Accept(p)))
        .with_no_client_auth();
    client.enable_sni = sni.is_some();
    let (a, b) = tokio::io::duplex(1 << 16);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let srv = tokio::spawn(async move { acceptor.accept(a).await.map(|_| ()) });
    let name = ServerName::try_from(sni.unwrap_or("sans-sni.invalid").to_string()).unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(client)).connect(name, b).await.unwrap();
    srv.await.unwrap().unwrap();
    tls.get_ref().1.peer_certificates().unwrap()[0].to_vec()
}

fn default_der(store: &CertStore) -> Vec<u8> {
    store.default.cert[0].to_vec()
}

/// Certificat feuille servi pour un nom, tel qu'enregistré dans acme.json (résolveur `cloudflare`)
fn stored_leaf(store: &Path, main: &str) -> Vec<u8> {
    let v = read_json(store);
    let c = v["cloudflare"]["Certificates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["domain"]["main"] == main)
        .unwrap_or_else(|| panic!("{main} absent d'acme.json"));
    let chain = B64.decode(c["certificate"].as_str().unwrap()).unwrap();
    use rustls::pki_types::pem::PemObject;
    CertificateDer::pem_slice_iter(&chain).next().unwrap().unwrap().to_vec()
}

// --- Faux serveurs ------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Fake {
    base: String,
    // ACME
    acme_hits: usize,
    nonce: u64,
    thumbprint: Option<String>,
    orders: Vec<FOrder>,
    authzs: Vec<FAuthz>,
    /// Identifiants de chaque commande passée
    ordered: Vec<Vec<String>>,
    /// HTTP-01: port 80 of each host, as seen from the certificate authority
    port80: HashMap<String, std::net::SocketAddr>,
    /// Refuser toutes les validations
    fail_validation: bool,
    // Cloudflare
    cf_hits: usize,
    zones: Vec<(String, String)>,
    records: Vec<FRecord>,
    next_record: usize,
    created: usize,
    // DoH
    doh_hits: usize,
    /// Nombre de requêtes DoH qui ne voient encore aucun TXT (propagation lente)
    doh_hide: usize,
    /// Noms dont le TXT a été vu par DoH
    doh_seen: Vec<String>,
}

struct FOrder {
    ids: Vec<String>,
    authz: Vec<usize>,
    status: &'static str,
    cert: Option<String>,
}

struct FAuthz {
    base: String,
    wildcard: bool,
    token: String,
    status: &'static str,
    error: Option<String>,
    /// HTTP-01: body served by the host for the token
    fetched: Option<String>,
}

struct FRecord {
    id: String,
    zone: String,
    name: String,
    content: String,
}

struct Server {
    fake: StdMutex<Fake>,
    ca: rcgen::Issuer<'static, rcgen::KeyPair>,
    ca_pem: String,
}

impl Server {
    fn with<T>(&self, f: impl FnOnce(&mut Fake) -> T) -> T {
        f(&mut self.fake.lock().unwrap())
    }
    /// Requêtes reçues : (ACME, Cloudflare, DoH)
    fn hits(&self) -> (usize, usize, usize) {
        self.with(|f| (f.acme_hits, f.cf_hits, f.doh_hits))
    }
    fn ordered(&self) -> Vec<Vec<String>> {
        self.with(|f| f.ordered.clone())
    }
    fn records(&self) -> usize {
        self.with(|f| f.records.len())
    }
}

/// Démarre les faux serveurs ; `zones` : zones visibles par le jeton (une par page, pour tester la pagination)
async fn start(zones: &[&str]) -> (Arc<Server>, String) {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, "Fausse CA de test");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    let ca_pem = params.self_signed(&key).unwrap().pem();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let fake = Fake {
        base: base.clone(),
        zones: zones.iter().enumerate().map(|(i, z)| (format!("zone{i}"), z.to_string())).collect(),
        ..Fake::default()
    };
    let server = Arc::new(Server { fake: StdMutex::new(fake), ca: rcgen::Issuer::new(params, key), ca_pem });
    let s = server.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { return };
            let s = s.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let s = s.clone();
                    async move { Ok::<_, std::convert::Infallible>(s.handle(req).await) }
                });
                let _ =
                    hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(stream), svc).await;
            });
        }
    });
    (server, base)
}

type Rsp = hyper::Response<Full<Bytes>>;

fn reply(status: u16, body: Value) -> Rsp {
    hyper::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

fn query(uri: &http::Uri) -> HashMap<String, String> {
    url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes()).into_owned().collect()
}

fn b64url_json(s: &str) -> Value {
    if s.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&B64URL.decode(s).unwrap()).unwrap()
}

fn sha256_b64url(data: &[u8]) -> String {
    B64URL.encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref())
}

/// Clé publique d'un CSR, pour que rcgen signe le certificat avec la CA de test
struct CsrKey(Vec<u8>);

impl rcgen::PublicKeyData for CsrKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl Server {
    async fn handle(&self, req: hyper::Request<hyper::body::Incoming>) -> Rsp {
        let (parts, body) = req.into_parts();
        let body = body.collect().await.map(|c| c.to_bytes()).unwrap_or_default();
        let path = parts.uri.path().to_string();
        if let Some(rest) = path.strip_prefix("/acme/") {
            if let Some(id) = rest.strip_prefix("chall-http/").and_then(|i| i.parse::<usize>().ok()) {
                self.fetch_http01(id).await;
            }
            self.acme(&parts.method, rest, &body)
        } else if let Some(rest) = path.strip_prefix("/cf/") {
            self.cloudflare(&parts, rest, &body)
        } else if path == "/doh" {
            self.doh(&parts)
        } else {
            reply(404, json!({}))
        }
    }

    // --- ACME ---

    /// HTTP-01 validation: GET on port 80 of the host; an unknown token must get the usual redirect
    async fn fetch_http01(&self, id: usize) {
        let (host, token, addr) = self.with(|f| {
            let a = &f.authzs[id];
            (a.base.clone(), a.token.clone(), f.port80.get(&a.base).copied())
        });
        let Some(addr) = addr else { return };
        let http = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let get = |token: &str| {
            http.get(format!("http://{addr}/.well-known/acme-challenge/{token}")).header("host", host.clone()).send()
        };
        let unknown = get("unknown-token").await.unwrap();
        assert_eq!(unknown.status(), 301, "only the tokens of the order in progress are answered");
        let Ok(rsp) = get(&token).await else { return };
        assert_eq!(rsp.status(), 200);
        let body = rsp.text().await.unwrap();
        self.with(|f| f.authzs[id].fetched = Some(body));
    }

    fn acme(&self, method: &http::Method, path: &str, body: &[u8]) -> Rsp {
        let mut f = self.fake.lock().unwrap();
        f.acme_hits += 1;
        f.nonce += 1;
        let nonce = format!("nonce-{}", f.nonce);
        let base = format!("{}/acme", f.base);
        let with_nonce = |mut r: Rsp| {
            r.headers_mut().insert("replay-nonce", nonce.parse().unwrap());
            r
        };
        if path == "directory" {
            return reply(
                200,
                json!({
                    "newNonce": format!("{base}/nonce"),
                    "newAccount": format!("{base}/new-account"),
                    "newOrder": format!("{base}/new-order"),
                    "revokeCert": format!("{base}/revoke"),
                    "keyChange": format!("{base}/key-change"),
                }),
            );
        }
        if path == "nonce" {
            return with_nonce(reply(200, json!({})));
        }
        if method != http::Method::POST {
            return reply(405, json!({}));
        }
        // JWS : signature non vérifiée, en-tête et contenu décodés
        let jws: Value = serde_json::from_slice(body).unwrap();
        let protected = b64url_json(jws["protected"].as_str().unwrap());
        let payload = b64url_json(jws["payload"].as_str().unwrap());
        assert!(protected["nonce"].is_string(), "JWS sans nonce");
        let (kind, id) = path.split_once('/').map(|(k, i)| (k, i.parse::<usize>().unwrap_or(0))).unwrap_or((path, 0));
        let r = match kind {
            "new-account" => {
                let j = &protected["jwk"];
                let canon = format!(
                    r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
                    j["crv"].as_str().unwrap(),
                    j["kty"].as_str().unwrap(),
                    j["x"].as_str().unwrap(),
                    j["y"].as_str().unwrap()
                );
                f.thumbprint = Some(sha256_b64url(canon.as_bytes()));
                let mut r = reply(201, json!({ "status": "valid" }));
                r.headers_mut().insert("location", format!("{base}/acct/1").parse().unwrap());
                r
            }
            "new-order" => {
                let ids: Vec<String> =
                    payload["identifiers"].as_array().unwrap().iter().map(|i| i["value"].as_str().unwrap().to_string()).collect();
                f.ordered.push(ids.clone());
                let mut authz = Vec::new();
                for v in &ids {
                    let (base_name, wildcard) = match v.strip_prefix("*.") {
                        Some(b) => (b.to_string(), true),
                        None => (v.clone(), false),
                    };
                    authz.push(f.authzs.len());
                    let token = format!("jeton{}", f.authzs.len());
                    f.authzs.push(FAuthz { base: base_name, wildcard, token, status: "pending", error: None, fetched: None });
                }
                f.orders.push(FOrder { ids, authz, status: "pending", cert: None });
                let oid = f.orders.len() - 1;
                let mut r = reply(201, order_json(&f, oid));
                r.headers_mut().insert("location", format!("{base}/order/{oid}").parse().unwrap());
                r
            }
            "authz" => reply(200, authz_json(&f, id)),
            "chall" | "chall-http" => {
                let thumb = f.thumbprint.clone().expect("compte ACME créé");
                let http = kind == "chall-http";
                let a = &f.authzs[id];
                let name = format!("_acme-challenge.{}", a.base);
                let expected = sha256_b64url(format!("{}.{thumb}", a.token).as_bytes());
                let in_dns = f.records.iter().any(|r| r.name == name && r.content == expected);
                let seen = f.doh_seen.contains(&name);
                let error = if f.fail_validation {
                    Some("validation refusée (test)".to_string())
                } else if http {
                    let expected = format!("{}.{thumb}", a.token);
                    (a.fetched.as_deref() != Some(expected.as_str())).then(|| format!("{}: wrong HTTP-01 answer", a.base))
                } else if !in_dns {
                    Some(format!("TXT {name} absent ou incorrect"))
                } else if !seen {
                    Some(format!("défi prêt avant la vérification DoH de {name}"))
                } else {
                    None
                };
                let a = &mut f.authzs[id];
                a.status = if error.is_some() { "invalid" } else { "valid" };
                a.error = error;
                // État des commandes qui contiennent cette autorisation
                let statuses: Vec<&'static str> = f.authzs.iter().map(|a| a.status).collect();
                for o in f.orders.iter_mut().filter(|o| o.authz.contains(&id)) {
                    if o.authz.iter().any(|&i| statuses[i] == "invalid") {
                        o.status = "invalid";
                    } else if o.authz.iter().all(|&i| statuses[i] == "valid") {
                        o.status = "ready";
                    }
                }
                reply(200, challenge_json(&f, id, http))
            }
            "order" => reply(200, order_json(&f, id)),
            "finalize" => {
                if f.orders[id].status != "ready" {
                    return with_nonce(reply(403, json!({ "type": "urn:ietf:params:acme:error:orderNotReady" })));
                }
                let csr = B64URL.decode(payload["csr"].as_str().unwrap()).unwrap();
                match self.sign(&csr, &f.orders[id].ids) {
                    Ok(chain) => {
                        let o = &mut f.orders[id];
                        o.status = "valid";
                        o.cert = Some(chain);
                        reply(200, order_json(&f, id))
                    }
                    Err(e) => reply(400, json!({ "type": "urn:ietf:params:acme:error:badCSR", "detail": e })),
                }
            }
            "cert" => {
                let chain = f.orders[id].cert.clone().unwrap();
                hyper::Response::builder()
                    .status(200)
                    .header("content-type", "application/pem-certificate-chain")
                    .body(Full::new(Bytes::from(chain)))
                    .unwrap()
            }
            _ => reply(404, json!({ "type": "urn:ietf:params:acme:error:malformed" })),
        };
        with_nonce(r)
    }

    /// Certificat signé par la CA de test pour la clé du CSR ; noms du CSR = identifiants de la commande
    fn sign(&self, csr_der: &[u8], ids: &[String]) -> Result<String, String> {
        use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509CertificationRequest};
        let (_, csr) = X509CertificationRequest::from_der(csr_der).map_err(|e| e.to_string())?;
        let mut sans = Vec::new();
        for ext in csr.requested_extensions().into_iter().flatten() {
            if let ParsedExtension::SubjectAlternativeName(san) = ext {
                for n in &san.general_names {
                    if let GeneralName::DNSName(d) = n {
                        sans.push(d.to_string());
                    }
                }
            }
        }
        let (mut a, mut b) = (sans.clone(), ids.to_vec());
        a.sort();
        b.sort();
        if a != b {
            return Err(format!("noms du CSR {sans:?} ≠ commande {ids:?}"));
        }
        let spki = &csr.certification_request_info.subject_pki;
        if spki.algorithm.algorithm.to_id_string() != "1.2.840.10045.2.1" {
            return Err("clé ECDSA attendue".into());
        }
        let mut params = rcgen::CertificateParams::new(sans).map_err(|e| e.to_string())?;
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(1);
        params.not_after = now + time::Duration::days(90);
        let cert = params.signed_by(&CsrKey(spki.subject_public_key.as_ref().to_vec()), &self.ca).map_err(|e| e.to_string())?;
        Ok(format!("{}{}", cert.pem(), self.ca_pem))
    }

    // --- Cloudflare ---

    fn cloudflare(&self, parts: &http::request::Parts, path: &str, body: &[u8]) -> Rsp {
        let mut f = self.fake.lock().unwrap();
        f.cf_hits += 1;
        let auth = parts.headers.get("authorization").and_then(|h| h.to_str().ok()).unwrap_or("");
        if auth != format!("Bearer {TOKEN}") {
            return reply(403, json!({ "success": false, "errors": [{ "code": 10000, "message": "Authentication error" }] }));
        }
        let q = query(&parts.uri);
        let segs: Vec<&str> = path.split('/').collect();
        match (&parts.method, segs.as_slice()) {
            (&http::Method::GET, ["zones"]) => {
                // Une zone par page
                let page: usize = q.get("page").and_then(|p| p.parse().ok()).unwrap_or(1);
                let result: Vec<Value> =
                    f.zones.get(page - 1).map(|(id, name)| json!({ "id": id, "name": name })).into_iter().collect();
                reply(
                    200,
                    json!({ "success": true, "errors": [], "result": result,
                            "result_info": { "page": page, "per_page": 1, "total_pages": f.zones.len() } }),
                )
            }
            (&http::Method::POST, ["zones", zone, "dns_records"]) => {
                let r: Value = serde_json::from_slice(body).unwrap();
                let Some((_, zname)) = f.zones.iter().find(|(id, _)| id == zone).cloned() else {
                    return reply(404, json!({ "success": false, "errors": [{ "code": 7003, "message": "zone inconnue" }] }));
                };
                let name = r["name"].as_str().unwrap().to_string();
                assert_eq!(r["type"], "TXT");
                assert_eq!(r["ttl"], 120, "TTL des TXT de défi");
                assert!(name.ends_with(&format!(".{zname}")), "{name} hors de la zone {zname}");
                f.next_record += 1;
                f.created += 1;
                let id = format!("rec{}", f.next_record);
                let content = r["content"].as_str().unwrap().to_string();
                f.records.push(FRecord { id: id.clone(), zone: zone.to_string(), name: name.clone(), content: content.clone() });
                reply(
                    200,
                    json!({ "success": true, "errors": [], "result": { "id": id, "type": "TXT", "name": name, "content": content, "ttl": 120 } }),
                )
            }
            (&http::Method::GET, ["zones", zone, "dns_records"]) => {
                let result: Vec<Value> = f
                    .records
                    .iter()
                    .filter(|r| r.zone == *zone && q.get("name").is_none_or(|n| *n == r.name))
                    .map(|r| json!({ "id": r.id, "type": "TXT", "name": r.name, "content": r.content }))
                    .collect();
                reply(200, json!({ "success": true, "errors": [], "result": result }))
            }
            (&http::Method::DELETE, ["zones", zone, "dns_records", id]) => {
                let before = f.records.len();
                f.records.retain(|r| !(r.zone == *zone && r.id == *id));
                if f.records.len() == before {
                    return reply(404, json!({ "success": false, "errors": [{ "code": 81044, "message": "record inconnu" }] }));
                }
                reply(200, json!({ "success": true, "errors": [], "result": { "id": id } }))
            }
            _ => reply(404, json!({ "success": false, "errors": [{ "code": 7000, "message": "route inconnue" }] })),
        }
    }

    // --- DoH ---

    fn doh(&self, parts: &http::request::Parts) -> Rsp {
        let mut f = self.fake.lock().unwrap();
        f.doh_hits += 1;
        assert_eq!(parts.headers.get("accept").and_then(|h| h.to_str().ok()), Some("application/dns-json"));
        let q = query(&parts.uri);
        assert_eq!(q.get("type").map(String::as_str), Some("TXT"));
        let name = q.get("name").cloned().unwrap_or_default();
        if f.doh_hide > 0 {
            f.doh_hide -= 1;
            return reply(200, json!({ "Status": 3, "Answer": [] }));
        }
        let answers: Vec<Value> = f
            .records
            .iter()
            .filter(|r| r.name == name)
            .map(|r| json!({ "name": r.name, "type": 16, "TTL": 120, "data": format!("\"{}\"", r.content) }))
            .collect();
        if !answers.is_empty() && !f.doh_seen.contains(&name) {
            f.doh_seen.push(name);
        }
        reply(200, json!({ "Status": 0, "Answer": answers }))
    }
}

fn order_json(f: &Fake, id: usize) -> Value {
    let o = &f.orders[id];
    let base = format!("{}/acme", f.base);
    let mut v = json!({
        "status": o.status,
        "identifiers": o.ids.iter().map(|i| json!({ "type": "dns", "value": i })).collect::<Vec<_>>(),
        "authorizations": o.authz.iter().map(|a| format!("{base}/authz/{a}")).collect::<Vec<_>>(),
        "finalize": format!("{base}/finalize/{id}"),
    });
    if o.cert.is_some() {
        v["certificate"] = json!(format!("{base}/cert/{id}"));
    }
    v
}

fn challenge_json(f: &Fake, id: usize, http: bool) -> Value {
    let a = &f.authzs[id];
    let status = match a.status {
        "valid" => "valid",
        "invalid" => "invalid",
        _ => "pending",
    };
    let (kind, route) = if http { ("http-01", "chall-http") } else { ("dns-01", "chall") };
    let mut c = json!({ "type": kind, "url": format!("{}/acme/{route}/{id}", f.base), "token": a.token, "status": status });
    if let Some(e) = &a.error {
        c["error"] = json!({ "type": "urn:ietf:params:acme:error:unauthorized", "detail": e, "status": 403 });
    }
    c
}

fn authz_json(f: &Fake, id: usize) -> Value {
    let a = &f.authzs[id];
    // As Let's Encrypt: only DNS-01 for a wildcard
    let mut challenges = vec![challenge_json(f, id, false)];
    if !a.wildcard {
        challenges.insert(0, challenge_json(f, id, true));
    }
    json!({
        "identifier": { "type": "dns", "value": a.base },
        "status": a.status,
        "challenges": challenges,
        "wildcard": a.wildcard,
    })
}

// --- Tests --------------------------------------------------------------------------------------------------------

/// Reprise d'un acme.json de Traefik et choix par SNI : exact, le plus lointain, joker, défaut, formats de clé
#[tokio::test]
async fn reprise_traefik_et_sni() {
    let d = TempDir::new("reprise");
    let site = make_cert(&["site.example.test"], 60, Kind::Pkcs8Ec);
    let site_old = make_cert(&["site.example.test"], 10, Kind::Pkcs8Ec);
    let rsa = make_cert(&["rsa.example.test"], 60, Kind::Pkcs8Rsa);
    let pkcs1 = make_cert(&["pkcs1.example.test"], 60, Kind::Pkcs1Rsa);
    let sec1 = make_cert(&["sec1.example.test"], 60, Kind::Sec1Ec);
    let wild = make_cert(&["*.wild.example.test"], 60, Kind::Pkcs8Ec);
    let expired = make_cert(&["exact.wild.example.test"], -3, Kind::Pkcs8Ec);
    let multi = make_cert(&["multi.example.test", "www.multi.example.test"], 60, Kind::Pkcs8Ec);
    let other = make_cert(&["broken.example.test"], 60, Kind::Pkcs8Ec);
    assert!(pkcs1.1.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
    assert!(sec1.1.starts_with("-----BEGIN EC PRIVATE KEY-----"));
    let mut v = traefik_json(vec![
        traefik_entry(&["site.example.test"], &site.0, &site.1),
        traefik_entry(&["rsa.example.test"], &rsa.0, &rsa.1),
        traefik_entry(&["pkcs1.example.test"], &pkcs1.0, &pkcs1.1),
        traefik_entry(&["sec1.example.test"], &sec1.0, &sec1.1),
        traefik_entry(&["*.wild.example.test"], &wild.0, &wild.1),
        traefik_entry(&["exact.wild.example.test"], &expired.0, &expired.1),
        traefik_entry(&["multi.example.test", "www.multi.example.test"], &multi.0, &multi.1),
        // Clé d'un autre certificat : inutilisable
        traefik_entry(&["broken.example.test"], &other.0, &site.1),
    ]);
    // Ancienne version de site dans l'autre résolveur
    v["letsencrypt"]["Certificates"] = json!([traefik_entry(&["site.example.test"], &site_old.0, &site_old.1)]);
    let import = d.0.join("traefik-acme.json");
    let original = serde_json::to_vec_pretty(&v).unwrap();
    std::fs::write(&import, &original).unwrap();

    let mut cfg = config(&d.0, "http://127.0.0.1:9");
    cfg.import = Some(import.clone());
    cfg.acme_enabled = false;
    let store = CertStore::open_with(cfg.clone(), fast()).unwrap();
    // Copie telle quelle, mode 600
    assert_eq!(std::fs::read(&cfg.store).unwrap(), original);
    assert_eq!(mode(&cfg.store), 0o600);

    let r = store.resolver();
    assert_eq!(served(r.clone(), Some("site.example.test")).await, site.2, "le plus lointain des deux");
    assert_eq!(served(r.clone(), Some("SITE.Example.TEST")).await, site.2, "insensible à la casse");
    assert_eq!(served(r.clone(), Some("rsa.example.test")).await, rsa.2);
    assert_eq!(served(r.clone(), Some("pkcs1.example.test")).await, pkcs1.2, "clé PKCS#1");
    assert_eq!(served(r.clone(), Some("sec1.example.test")).await, sec1.2, "clé SEC1");
    assert_eq!(served(r.clone(), Some("www.multi.example.test")).await, multi.2);
    assert_eq!(served(r.clone(), Some("x.wild.example.test")).await, wild.2, "joker");
    assert_eq!(served(r.clone(), Some("exact.wild.example.test")).await, wild.2, "joker valide avant exact expiré");
    let default = default_der(&store);
    assert_eq!(served(r.clone(), Some("a.b.wild.example.test")).await, default, "joker d'un seul niveau");
    assert_eq!(served(r.clone(), Some("inconnu.example.test")).await, default);
    assert_eq!(served(r.clone(), Some("broken.example.test")).await, default, "clé incohérente");
    assert_eq!(served(r.clone(), None).await, default, "sans SNI");

    let summary = store.summary();
    let broken = summary.iter().find(|c| c.domains == ["broken.example.test"]).unwrap();
    assert!(broken.error.as_deref().unwrap().contains("key"), "{broken:?}");
    assert_eq!(summary.iter().filter(|c| c.resolver.as_deref() == Some("letsencrypt")).count(), 1);
    let listed = list(&cfg.store).unwrap();
    assert_eq!(listed.len(), 9);
    assert!(render(&listed).contains("www.multi.example.test"));

    // Le stockage existe : la reprise n'écrase plus rien
    std::fs::write(&import, b"{}").unwrap();
    let again = CertStore::open_with(cfg.clone(), fast()).unwrap();
    assert_eq!(again.snapshot.load().certs.len(), 9);

    // Rechargement (SIGHUP) : nouveau certificat pris en compte ; fichier corrompu → erreur, index gardé
    let fresh = make_cert(&["neuf.example.test"], 80, Kind::Pkcs8Ec);
    store::save(&cfg.store, "cloudflare", &strings(&["neuf.example.test"]), fresh.0.as_bytes(), fresh.1.as_bytes(), None)
        .unwrap();
    assert_eq!(served(r.clone(), Some("neuf.example.test")).await, default);
    store.reload().unwrap();
    assert_eq!(served(r.clone(), Some("neuf.example.test")).await, fresh.2);
    let v = read_json(&cfg.store);
    assert_eq!(v["letsencrypt"]["Account"], traefik_account(), "autres résolveurs gardés");
    assert_eq!(v["cloudflare"]["Account"], traefik_account(), "Account de Traefik gardé");
    std::fs::write(&cfg.store, b"{ pas du json").unwrap();
    assert!(store.reload().is_err());
    assert_eq!(served(r.clone(), Some("neuf.example.test")).await, fresh.2);
    // Import illisible (pas du JSON) au premier démarrage : refus de démarrer
    let d2 = TempDir::new("reprise-ko");
    let mut cfg2 = config(&d2.0, "http://127.0.0.1:9");
    std::fs::write(d2.0.join("traefik.json"), b"pas du json").unwrap();
    cfg2.import = Some(d2.0.join("traefik.json"));
    assert!(CertStore::open_with(cfg2.clone(), fast()).is_err());
    // Import absent : démarrage sans certificat
    cfg2.import = Some(d2.0.join("absent.json"));
    assert!(CertStore::open_with(cfg2, fast()).unwrap().snapshot.load().certs.is_empty());
}

/// Commande complète : TXT, DoH, validation, CSR, enregistrement au format Traefik, SNI, export par `hub mail certs`
#[tokio::test]
async fn commande_complete() {
    let (srv, base) = start(&["example.test", "other.test"]).await;
    srv.with(|f| f.doh_hide = 3); // propagation lente : quelques interrogations DoH à vide
    let d = TempDir::new("commande");
    let import = d.0.join("traefik.json");
    std::fs::write(&import, serde_json::to_vec_pretty(&traefik_json(vec![])).unwrap()).unwrap();
    let mut cfg = config(&d.0, &base);
    cfg.import = Some(import);
    let store = CertStore::open_with(cfg.clone(), fast()).unwrap();
    store.want(vec![
        strings(&["App.Example.Test", "app.example.test."]),
        strings(&["mail.example.test", "mail.other.test"]),
        strings(&["192.168.1.1", "localhost"]),
    ]);
    assert_eq!(store.summary().len(), 3, "3 noms sans certificat");
    store.check().await;

    assert_eq!(srv.ordered(), vec![strings(&["app.example.test"]), strings(&["mail.example.test", "mail.other.test"])]);
    assert_eq!(srv.records(), 0, "aucun TXT restant");
    assert_eq!(srv.with(|f| f.created), 3);
    assert!(store.summary().iter().all(|c| c.error.is_none() && c.resolver.is_some()), "{:?}", store.summary());

    // Format Traefik, autres résolveurs et Account gardés, mode 600
    let v = read_json(&cfg.store);
    assert_eq!(v["cloudflare"]["Account"], traefik_account());
    assert_eq!(v["letsencrypt"], json!({ "Account": traefik_account(), "Certificates": null }));
    let certs = v["cloudflare"]["Certificates"].as_array().unwrap();
    assert_eq!(certs.len(), 2);
    assert_eq!(certs[0]["domain"], json!({ "main": "app.example.test" }));
    assert_eq!(certs[1]["domain"], json!({ "main": "mail.example.test", "sans": ["mail.other.test"] }));
    for c in certs {
        assert_eq!(c["Store"], "default");
        let key = String::from_utf8(B64.decode(c["key"].as_str().unwrap()).unwrap()).unwrap();
        assert!(key.starts_with("-----BEGIN PRIVATE KEY-----"));
        let chain = String::from_utf8(B64.decode(c["certificate"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(chain.matches("BEGIN CERTIFICATE").count(), 2, "feuille + CA");
    }
    assert_eq!(mode(&cfg.store), 0o600);
    let account = store::account_path(&cfg.store);
    assert_eq!(mode(&account), 0o600);
    assert!(read_json(&account)[&cfg.directory]["key_pkcs8"].is_string());

    // Servi par SNI
    let r = store.resolver();
    assert_eq!(served(r.clone(), Some("app.example.test")).await, stored_leaf(&cfg.store, "app.example.test"));
    assert_eq!(served(r.clone(), Some("mail.other.test")).await, stored_leaf(&cfg.store, "mail.example.test"));

    // Lisible par le conteneur mail-certs (`hub mail certs --from traefik:/acme.json`)
    let out = d.0.join("mail-certs");
    let hosts = strings(&["mail.example.test", "mail.other.test"]);
    assert_eq!(hub_mail::tls::export_once(&cfg.store, &out, &hosts, None, false).unwrap(), 4);
    assert!(out.join("mail.other.test/fullchain.pem").exists());

    // Tout est couvert : plus aucune requête, même après redémarrage (compte repris du fichier)
    let hits = srv.hits();
    store.check().await;
    let store2 = CertStore::open_with(cfg.clone(), fast()).unwrap();
    store2.want(vec![strings(&["app.example.test"]), strings(&["mail.other.test", "mail.example.test"])]);
    store2.check().await;
    assert_eq!(srv.hits(), hits);
    // Nouveau nom : le compte enregistré est réutilisé (pas de nouveau compte)
    store2.want(vec![strings(&["app.example.test"]), strings(&["new.example.test"])]);
    store2.check().await;
    assert_eq!(srv.ordered().len(), 3);
    assert_eq!(srv.ordered()[2], strings(&["new.example.test"]));
    assert_eq!(read_json(&account).as_object().unwrap().len(), 1);
    assert_eq!(srv.records(), 0);
}

/// Renouvellement d'un certificat multi-noms : une seule commande, même ensemble (moins les noms plus voulus)
#[tokio::test]
async fn renouvellement_multi_noms() {
    let (srv, base) = start(&["example.test"]).await;
    let d = TempDir::new("renouvellement");
    let cfg = config(&d.0, &base);
    let old = make_cert(&["m.example.test", "n.example.test", "z.example.test"], 10, Kind::Pkcs8Rsa);
    let keep = make_cert(&["keep.example.test"], 60, Kind::Pkcs8Ec);
    let other = make_cert(&["m.example.test"], 5, Kind::Pkcs8Ec);
    let mut v = traefik_json(vec![
        traefik_entry(&["m.example.test", "n.example.test", "z.example.test"], &old.0, &old.1),
        traefik_entry(&["keep.example.test"], &keep.0, &keep.1),
    ]);
    v["letsencrypt"]["Certificates"] = json!([traefik_entry(&["m.example.test"], &other.0, &other.1)]);
    store::write_atomic(&cfg.store, &serde_json::to_vec(&v).unwrap(), 0o600).unwrap();
    let store = CertStore::open_with(cfg.clone(), fast()).unwrap();
    store.want(vec![strings(&["m.example.test"]), strings(&["n.example.test"]), strings(&["keep.example.test"])]);
    store.check().await;

    assert_eq!(srv.ordered(), vec![strings(&["m.example.test", "n.example.test"])], "une seule commande");
    let v = read_json(&cfg.store);
    let domains: Vec<Value> = v["cloudflare"]["Certificates"].as_array().unwrap().iter().map(|c| c["domain"].clone()).collect();
    assert_eq!(
        domains,
        vec![json!({ "main": "keep.example.test" }), json!({ "main": "m.example.test", "sans": ["n.example.test"] })],
        "ancien certificat remplacé, z abandonné"
    );
    assert_eq!(v["letsencrypt"]["Certificates"].as_array().unwrap().len(), 1, "autre résolveur intact");
    let new_leaf = stored_leaf(&cfg.store, "m.example.test");
    assert_eq!(served(store.resolver(), Some("n.example.test")).await, new_leaf);
    assert_eq!(served(store.resolver(), Some("keep.example.test")).await, keep.2);
    assert_eq!(srv.records(), 0);
    // Plus rien à renouveler
    store.check().await;
    assert_eq!(srv.ordered().len(), 1);

    // Renouvellement dont un nom est sorti des zones du jeton : commande sans lui, ancien certificat gardé (encore
    // valide pour ce nom jusqu'à son expiration)
    let partial = make_cert(&["p.example.test", "q.unknown.test"], 12, Kind::Pkcs8Ec);
    store::save(
        &cfg.store,
        "cloudflare",
        &strings(&["p.example.test", "q.unknown.test"]),
        partial.0.as_bytes(),
        partial.1.as_bytes(),
        None,
    )
    .unwrap();
    store.reload().unwrap();
    store.want(vec![
        strings(&["m.example.test"]),
        strings(&["n.example.test"]),
        strings(&["keep.example.test"]),
        strings(&["p.example.test", "q.unknown.test"]),
    ]);
    store.check().await;
    assert_eq!(srv.ordered()[1..], [strings(&["p.example.test"])]);
    let v = read_json(&cfg.store);
    let domains: Vec<Value> = v["cloudflare"]["Certificates"].as_array().unwrap().iter().map(|c| c["domain"].clone()).collect();
    assert!(domains.contains(&json!({ "main": "p.example.test", "sans": ["q.unknown.test"] })), "{domains:?}");
    assert!(domains.contains(&json!({ "main": "p.example.test" })), "{domains:?}");
    assert_eq!(served(store.resolver(), Some("q.unknown.test")).await, partial.2);
    assert_ne!(served(store.resolver(), Some("p.example.test")).await, partial.2, "le plus récent pour p");
}

/// API Cloudflare refusée : une seule lecture des zones par passage, aucune commande, erreur et attente par groupe
#[tokio::test]
async fn cloudflare_refuse() {
    let (srv, base) = start(&["example.test"]).await;
    let d = TempDir::new("cloudflare-ko");
    let mut cfg = config(&d.0, &base);
    cfg.cloudflare_token = "mauvais-jeton".into();
    let store = CertStore::open_with(cfg, fast()).unwrap();
    store.want(vec![strings(&["a.example.test"]), strings(&["b.example.test"])]);
    let t0 = now();
    store.check().await;
    assert_eq!(srv.hits(), (0, 1, 0));
    let summary = store.summary();
    assert_eq!(summary.len(), 2);
    for c in &summary {
        assert!(c.error.as_deref().unwrap().contains("Authentication error"), "{c:?}");
    }
    assert!(lock(&store.state).failures.values().all(|f| f.fails == 1 && f.next_try >= t0 + 3600));
    // En attente : plus aucune requête
    store.check().await;
    assert_eq!(srv.hits(), (0, 1, 0));
}

/// Hôte hors des zones du jeton : pas de commande, erreur gardée, réessai quotidien seulement
#[tokio::test]
async fn hors_zone() {
    let (srv, base) = start(&["example.test"]).await;
    let d = TempDir::new("hors-zone");
    let store = CertStore::open_with(config(&d.0, &base), fast()).unwrap();
    store.want(vec![strings(&["a.unknown.test"]), strings(&["b.example.test", "c.unknown.test"])]);
    let before = now();
    store.check().await;
    assert_eq!(srv.ordered(), vec![strings(&["b.example.test"])], "seul l'hôte de la zone est commandé");
    let summary = store.summary();
    for h in ["a.unknown.test", "c.unknown.test"] {
        let c = summary.iter().find(|c| c.domains == [h]).unwrap();
        assert!(c.error.as_deref().unwrap().contains("not in a zone"), "{c:?}");
        assert!(c.resolver.is_none());
        let f = lock(&store.state).set_aside[h].clone();
        assert!(f.next_try >= before + 24 * 3600 && f.next_try <= now() + 24 * 3600);
    }
    // Avant l'échéance : aucune requête, pas même la liste des zones
    let hits = srv.hits();
    store.check().await;
    assert_eq!(srv.hits(), hits);
    // Échéance passée, zone ajoutée au jeton : commandé
    srv.with(|f| f.zones.push(("zone9".into(), "unknown.test".into())));
    for f in lock(&store.state).set_aside.values_mut() {
        f.next_try = now() - 1;
    }
    store.check().await;
    assert_eq!(srv.ordered().len(), 3);
    assert!(store.summary().iter().all(|c| c.error.is_none()));
}

/// Échec de validation : TXT supprimés, attente croissante (1 h puis 2 h), pas de nouvel essai avant l'échéance
#[tokio::test]
async fn echec_nettoyage_et_attente() {
    let (srv, base) = start(&["example.test"]).await;
    srv.with(|f| f.fail_validation = true);
    let d = TempDir::new("echec");
    let cfg = config(&d.0, &base);
    let store = CertStore::open_with(cfg.clone(), fast()).unwrap();
    store.want(vec![strings(&["f.example.test", "g.example.test"])]);
    let t0 = now();
    let next = store.check().await;
    assert_eq!(srv.ordered().len(), 1);
    assert_eq!(srv.with(|f| f.created), 2);
    assert_eq!(srv.records(), 0, "TXT supprimés malgré l'échec");
    assert!(!cfg.store.exists(), "rien d'écrit");
    let key = plan::key(&strings(&["f.example.test", "g.example.test"]));
    let f = lock(&store.state).failures[&key].clone();
    assert_eq!(f.fails, 1);
    assert!(f.next_try >= t0 + 3600 && f.next_try <= now() + 3600);
    assert_eq!(next, f.next_try, "réveil à l'échéance");
    let summary = store.summary();
    assert!(summary[0].error.as_deref().unwrap().contains("validation refusée"), "{summary:?}");

    // Avant l'échéance : rien
    store.check().await;
    assert_eq!(srv.ordered().len(), 1);
    // Échéance passée : deuxième échec, attente doublée
    lock(&store.state).failures.get_mut(&key).unwrap().next_try = now() - 1;
    let t1 = now();
    store.check().await;
    assert_eq!(srv.ordered().len(), 2);
    let f = lock(&store.state).failures[&key].clone();
    assert_eq!(f.fails, 2);
    assert!(f.next_try >= t1 + 7200 && f.next_try <= now() + 7200);
    assert_eq!(srv.records(), 0);

    // TXT jamais visibles par DoH : abandon après le délai, TXT supprimés quand même
    srv.with(|f| {
        f.fail_validation = false;
        f.doh_hide = usize::MAX;
    });
    let mut tuning = fast();
    tuning.timing.dns_timeout = Duration::from_millis(100);
    let d2 = TempDir::new("echec-doh");
    let store2 = CertStore::open_with(config(&d2.0, &base), tuning).unwrap();
    store2.want(vec![strings(&["h.example.test"])]);
    store2.check().await;
    assert_eq!(srv.ordered().len(), 3);
    assert_eq!(srv.records(), 0);
    let err = store2.summary()[0].error.clone().unwrap();
    assert!(err.contains("DoH"), "{err}");
}

/// Tout est couvert : aucune requête nulle part ; commandes désactivées : rien non plus
#[tokio::test]
async fn rien_a_commander() {
    let (srv, base) = start(&["example.test"]).await;
    let d = TempDir::new("rien");
    let cfg = config(&d.0, &base);
    let a = make_cert(&["a.example.test", "b.example.test"], 45, Kind::Pkcs8Ec);
    let w = make_cert(&["*.w.example.test"], 50, Kind::Pkcs8Ec);
    let v = traefik_json(vec![
        traefik_entry(&["a.example.test", "b.example.test"], &a.0, &a.1),
        traefik_entry(&["*.w.example.test"], &w.0, &w.1),
    ]);
    store::write_atomic(&cfg.store, &serde_json::to_vec(&v).unwrap(), 0o600).unwrap();
    let before = std::fs::read(&cfg.store).unwrap();
    let store = CertStore::open_with(cfg.clone(), fast()).unwrap();
    store.want(vec![strings(&["a.example.test"]), strings(&["b.example.test", "x.w.example.test"])]);
    store.check().await;
    assert_eq!(srv.hits(), (0, 0, 0));
    assert_eq!(std::fs::read(&cfg.store).unwrap(), before);
    assert!(store.summary().iter().all(|c| c.error.is_none() && c.wanted));

    // Commandes désactivées (ou jeton vide) : la tâche ne fait rien
    for (enabled, token) in [(false, TOKEN), (true, " ")] {
        let mut cfg = cfg.clone();
        cfg.acme_enabled = enabled;
        cfg.cloudflare_token = token.to_string();
        let store = CertStore::open_with(cfg, fast()).unwrap();
        store.want(vec![strings(&["nouveau.example.test"])]);
        let task = tokio::spawn(store.clone().run());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!task.is_finished());
        task.abort();
        assert_eq!(srv.hits(), (0, 0, 0));
        let s = store.summary();
        let missing = s.iter().find(|c| c.domains == ["nouveau.example.test"]).unwrap();
        assert!(missing.error.as_deref().unwrap().contains("disabled"));
    }
}

/// Garde-fou global : au plus N commandes par heure, la suite attend qu'une place se libère
#[tokio::test]
async fn garde_fou_global() {
    let (srv, base) = start(&["example.test"]).await;
    let d = TempDir::new("garde-fou");
    let mut tuning = fast();
    tuning.max_orders_per_hour = 2;
    let store = CertStore::open_with(config(&d.0, &base), tuning).unwrap();
    store.want(vec![strings(&["a.example.test"]), strings(&["b.example.test"]), strings(&["c.example.test"])]);
    let t0 = now();
    let next = store.check().await;
    assert_eq!(srv.ordered().len(), 2);
    assert!(next >= t0 + 3600 && next <= now() + 3600, "réveil quand une place se libère");
    store.check().await;
    assert_eq!(srv.ordered().len(), 2, "toujours limité");
    lock(&store.state).recent.clear();
    store.check().await;
    assert_eq!(srv.ordered(), vec![strings(&["a.example.test"]), strings(&["b.example.test"]), strings(&["c.example.test"])]);
}

/// Tâche de fond : un `want` qui change déclenche la commande, le certificat est servi sans redémarrage
#[tokio::test]
async fn tache_de_fond() {
    let (srv, base) = start(&["example.test"]).await;
    let d = TempDir::new("tache");
    let store = CertStore::open_with(config(&d.0, &base), fast()).unwrap();
    let task = tokio::spawn(store.clone().run());
    let r = store.resolver();
    let default = default_der(&store);
    // Plusieurs changements rapprochés : regroupés
    store.want(vec![strings(&["boucle.example.test"])]);
    store.want(vec![strings(&["boucle.example.test"]), strings(&["deux.example.test"])]);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if served(r.clone(), Some("deux.example.test")).await != default
            && served(r.clone(), Some("boucle.example.test")).await != default
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "certificats non obtenus");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    task.abort();
    assert_eq!(srv.ordered().len(), 2);
    assert_eq!(srv.records(), 0);
}

// --- HTTP-01 ------------------------------------------------------------------------------------------------------

/// A real proxy (ports 80 and 443 on free local ports) whose certificates come by HTTP-01 from the fake authority,
/// and the table that says where each host leads
struct Http01 {
    srv: Arc<Server>,
    proxy: crate::server::Running,
    store: Arc<CertStore>,
    dns: Arc<StdMutex<HashMap<String, std::net::SocketAddr>>>,
    _dir: TempDir,
}

impl Http01 {
    async fn new(name: &str) -> Self {
        let (srv, base) = start(&[]).await;
        let dir = TempDir::new(name);
        let dns = Arc::new(StdMutex::new(HashMap::new()));
        let mut cfg = config(&dir.0, &base);
        cfg.challenge = Challenge::Http01;
        cfg.cloudflare_token = String::new();
        let tuning = Tuning { lookup: http01::Lookup::Table(dns.clone()), ..fast() };
        let store = CertStore::open_with(cfg, tuning).unwrap();
        let (_, containers) = tokio::sync::watch::channel(None);
        let proxy =
            crate::server::start_with(crate::config::Config::for_tests(dir.0.clone()), store.clone(), containers).await.unwrap();
        Self { srv, proxy, store, dns, _dir: dir }
    }

    /// `host` leads to `addr`, for the proxy and for the authority
    fn point(&self, host: &str, addr: std::net::SocketAddr) {
        self.dns.lock().unwrap().insert(host.into(), addr);
        self.srv.with(|f| f.port80.insert(host.into(), addr));
    }

    fn error(&self, host: &str) -> String {
        let s = self.store.summary();
        s.iter().find(|c| c.domains.contains(&host.to_string())).and_then(|c| c.error.clone()).unwrap_or_default()
    }
}

/// Full order through port 80 of the real server, without Cloudflare nor DoH; tokens gone afterwards
#[tokio::test]
async fn http01_order() {
    let t = Http01::new("http01").await;
    for h in ["app.example.com", "www.example.com", "example.org"] {
        t.point(h, t.proxy.http);
    }
    t.store.want(vec![strings(&["app.example.com", "www.example.com"]), strings(&["example.org"])]);
    t.store.check().await;
    assert_eq!(t.srv.ordered(), vec![strings(&["app.example.com", "www.example.com"]), strings(&["example.org"])]);
    let (_, cloudflare, doh) = t.srv.hits();
    assert_eq!((cloudflare, doh), (0, 0));
    assert!(t.store.summary().iter().all(|c| c.error.is_none()), "{:?}", t.store.summary());
    assert_eq!(
        served(t.store.resolver(), Some("www.example.com")).await,
        stored_leaf(&t.store.cfg.store, "app.example.com"),
        "stored in the same acme.json format"
    );
    assert!(t.store.tokens.is_empty());
    // Nothing left to order
    t.store.check().await;
    assert_eq!(t.srv.ordered().len(), 2);
    t.proxy.stop();
}

/// Wildcard: clear error, the other names of the group are ordered
#[tokio::test]
async fn http01_wildcard() {
    let t = Http01::new("http01-wildcard").await;
    t.point("example.com", t.proxy.http);
    t.store.want(vec![strings(&["example.com", "*.example.com"])]);
    t.store.check().await;
    assert_eq!(t.srv.ordered(), vec![strings(&["example.com"])]);
    let e = t.error("*.example.com");
    assert!(e.contains("HTTP-01 cannot issue wildcard certificates") && e.contains("CF_DNS_API_TOKEN"), "{e}");
}

/// Host without DNS or leading to another server: no request to the authority, checked again later, ordered once the
/// host leads here
#[tokio::test]
async fn http01_host_elsewhere() {
    let t = Http01::new("http01-elsewhere").await;
    // The fake authority itself plays the other web server (404 on this path)
    let other = t.srv.with(|f| f.base.trim_start_matches("http://").parse().unwrap());
    t.point("old.example.com", other);
    t.store.want(vec![strings(&["old.example.com"]), strings(&["nodns.example.com"])]);
    let t0 = now();
    let next = t.store.check().await;
    assert_eq!(t.srv.hits().0, 0, "nothing asked of the authority");
    assert!(t.error("old.example.com").contains("another server answers"), "{}", t.error("old.example.com"));
    assert!(t.error("nodns.example.com").contains("no DNS address"));
    assert!(next >= t0 + 15 * 60 && next <= now() + 15 * 60, "checked again after 15 minutes");
    // The DNS changes; nothing before the next check is due
    t.point("old.example.com", t.proxy.http);
    t.store.check().await;
    assert_eq!(t.srv.hits().0, 0);
    for f in lock(&t.store.state).set_aside.values_mut() {
        f.next_try = now() - 1;
    }
    t.store.check().await;
    assert_eq!(t.srv.ordered(), vec![strings(&["old.example.com"])]);
    assert_eq!(t.error("old.example.com"), "");
    assert!(t.error("nodns.example.com").contains("no DNS address"));
}

/// Failed validation: wait after the failure as with DNS-01, tokens withdrawn. A host that cannot be reached from
/// here (no loopback on the router) is still ordered.
#[tokio::test]
async fn http01_failure_and_unreachable_from_here() {
    let t = Http01::new("http01-failure").await;
    t.point("app.example.com", t.proxy.http);
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    t.dns.lock().unwrap().insert("app.example.com".into(), closed);
    t.srv.with(|f| f.fail_validation = true);
    t.store.want(vec![strings(&["app.example.com"])]);
    let t0 = now();
    let next = t.store.check().await;
    assert_eq!(t.srv.ordered().len(), 1);
    assert!(next >= t0 + 3600 && next <= now() + 3600);
    assert!(t.store.tokens.is_empty(), "tokens withdrawn despite the failure");
    t.store.check().await;
    assert_eq!(t.srv.ordered().len(), 1, "no new order before the wait is over");
    t.srv.with(|f| f.fail_validation = false);
    for f in lock(&t.store.state).failures.values_mut() {
        f.next_try = now() - 1;
    }
    t.store.check().await;
    assert_eq!(t.srv.ordered().len(), 2);
    assert_eq!(t.error("app.example.com"), "");
}
