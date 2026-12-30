//! Certificats du SMTP (STARTTLS), source interchangeable (`MAIL_TLS`) :
//! - `files:<dossier>` : `<dossier>/<hôte>/fullchain.pem` + `privkey.pem`, écrits par n'importe quel client ACME
//!   ou par `hub mail certs` (depuis l'acme.json du proxy ou de Traefik) ;
//! - `traefik:<acme.json>` : lecture directe du stockage ACME de Traefik (s'il est lisible par le processus), noms
//!   exacts seulement ; `traefik-wildcard:<acme.json>` accepte aussi un certificat joker (`*.domaine`), dont la clé
//!   vaut pour tout le domaine : à éviter dans un conteneur exposé à Internet ;
//! - `self-signed` : certificat autosigné (développement, tests).
//!
//! Un certificat par nom de `MAIL_TLS_HOSTS`, choisi par SNI (repli sur le premier sans SNI ou pour un nom
//! inconnu). Un certificat absent ou expiré est signalé dans le journal sans arrêter le serveur ; un
//! rechargement raté garde la configuration en place.

use crate::config::Config;
use anyhow::{Context, Result, anyhow, bail};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// Alerte dans le journal quand un certificat expire dans moins de 14 jours
const EXPIRY_WARNING: i64 = 14 * 86_400;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    Files(PathBuf),
    /// acme.json, joker accepté ou non
    Traefik(PathBuf, bool),
    SelfSigned,
}

impl Source {
    fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if s == "self-signed" {
            return Ok(Source::SelfSigned);
        }
        match s.split_once(':') {
            Some(("files", p)) if !p.is_empty() => Ok(Source::Files(p.into())),
            Some(("traefik", p)) if !p.is_empty() => Ok(Source::Traefik(p.into(), false)),
            Some(("traefik-wildcard", p)) if !p.is_empty() => Ok(Source::Traefik(p.into(), true)),
            _ => bail!(
                "invalid MAIL_TLS: {s} (files:<directory>, traefik:<acme.json>, traefik-wildcard:<acme.json> or self-signed)"
            ),
        }
    }
}

#[derive(Clone)]
pub struct Certs(Arc<Inner>);

struct Inner {
    source: Source,
    hosts: Vec<String>,
    current: RwLock<Option<Arc<ServerConfig>>>,
}

/// Certificat prêt pour un nom servi
struct Loaded {
    host: String,
    key: Arc<CertifiedKey>,
    not_after: Option<i64>,
}

/// Choix du certificat par SNI
#[derive(Debug)]
struct Sni {
    by_host: HashMap<String, Arc<CertifiedKey>>,
    default: Arc<CertifiedKey>,
}

impl ResolvesServerCert for Sni {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().map(|n| n.trim_end_matches('.').to_ascii_lowercase());
        Some(name.and_then(|n| self.by_host.get(&n).cloned()).unwrap_or_else(|| self.default.clone()))
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn now() -> i64 {
    crate::store::now()
}

impl Certs {
    /// Lit la source ; sans certificat utilisable, le serveur démarre quand même (SMTP sans STARTTLS, signalé)
    pub fn load(cfg: &Config) -> Result<Self> {
        crate::init_crypto();
        let certs = Self(Arc::new(Inner {
            source: Source::parse(&cfg.tls_source)?,
            hosts: cfg.tls_hosts.clone(),
            current: RwLock::new(None),
        }));
        if let Err(e) = certs.reload() {
            tracing::warn!("certificates: {e:#}");
        }
        Ok(certs)
    }

    /// Configuration rustls à jour (SNI : un certificat par nom de `MAIL_TLS_HOSTS`), `None` si aucun certificat
    pub fn server_config(&self) -> Option<Arc<ServerConfig>> {
        self.0.current.read().expect("certificats").clone()
    }

    /// Relit la source ; garde l'ancienne configuration en cas d'échec
    pub fn reload(&self) -> Result<()> {
        let loaded = collect(&self.0.source, &self.0.hosts)?;
        let names: Vec<String> = loaded.iter().map(|l| l.host.clone()).collect();
        let config = build(loaded)?;
        *self.0.current.write().expect("certificats") = Some(config);
        tracing::info!("SMTP certificates loaded: {}", names.join(", "));
        Ok(())
    }
}

/// Certificats de chaque nom servi ; erreur si aucun
fn collect(source: &Source, hosts: &[String]) -> Result<Vec<Loaded>> {
    if hosts.is_empty() {
        bail!("MAIL_TLS_HOSTS is empty");
    }
    let mut out = Vec::new();
    match source {
        Source::SelfSigned => {
            let ck = rcgen::generate_simple_self_signed(hosts.to_vec()).context("self-signed certificate")?;
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
            let key = Arc::new(CertifiedKey::from_der(vec![ck.cert.der().clone()], key, &provider())?);
            for h in hosts {
                out.push(Loaded { host: h.clone(), key: key.clone(), not_after: None });
            }
        }
        Source::Files(dir) => {
            for h in hosts {
                let d = dir.join(h);
                let r = (|| -> Result<Loaded> {
                    let chain =
                        std::fs::read(d.join("fullchain.pem")).with_context(|| format!("{}/fullchain.pem", d.display()))?;
                    let key = std::fs::read(d.join("privkey.pem")).with_context(|| format!("{}/privkey.pem", d.display()))?;
                    certified(h, &chain, &key)
                })();
                match r {
                    Ok(l) => out.push(l),
                    Err(e) => tracing::warn!("certificate for {h} not available: {e:#}"),
                }
            }
        }
        Source::Traefik(path, wildcard) => {
            let entries = acme_entries(path)?;
            for h in hosts {
                match pick(&entries, h, *wildcard) {
                    Some(e) => match certified(h, &e.chain, &e.key) {
                        Ok(l) => out.push(l),
                        Err(err) => tracing::warn!("certificate for {h} in {} unreadable: {err:#}", path.display()),
                    },
                    None => tracing::warn!("no certificate for {h} in {}", path.display()),
                }
            }
        }
    }
    if out.is_empty() {
        bail!("no usable certificate for {}", hosts.join(", "));
    }
    for l in &out {
        match l.not_after {
            Some(t) if t < now() => tracing::error!("certificate for {} has EXPIRED", l.host),
            Some(t) if t < now() + EXPIRY_WARNING => {
                tracing::warn!("certificate for {}: expires in {} day(s)", l.host, (t - now()) / 86_400)
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Chaîne PEM + clé PEM → certificat vérifié (la clé correspond au certificat)
fn certified(host: &str, chain_pem: &[u8], key_pem: &[u8]) -> Result<Loaded> {
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(chain_pem).collect::<Result<_, _>>().map_err(|e| anyhow!("PEM chain: {e:?}"))?;
    let Some(first) = chain.first() else { bail!("empty PEM chain") };
    let not_after = not_after(first.as_ref());
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| anyhow!("PEM key: {e:?}"))?;
    let key = CertifiedKey::from_der(chain, key, &provider()).map_err(|e| anyhow!("key and certificate: {e}"))?;
    Ok(Loaded { host: host.to_string(), key: Arc::new(key), not_after })
}

fn build(loaded: Vec<Loaded>) -> Result<Arc<ServerConfig>> {
    let default = loaded.first().ok_or_else(|| anyhow!("no certificate"))?.key.clone();
    let by_host = loaded.into_iter().map(|l| (l.host.to_ascii_lowercase(), l.key)).collect();
    let config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Sni { by_host, default }));
    Ok(Arc::new(config))
}

// --- Stockage ACME de Traefik -----------------------------------------------------------------------------------

/// Certificat d'un acme.json : noms couverts, chaîne et clé PEM
struct AcmeEntry {
    names: Vec<String>,
    chain: Vec<u8>,
    key: Vec<u8>,
    not_after: Option<i64>,
}

/// Tous les certificats de tous les résolveurs d'un acme.json de Traefik
fn acme_entries(path: &Path) -> Result<Vec<AcmeEntry>> {
    let text = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    parse_acme(&text).with_context(|| format!("cannot read {}", path.display()))
}

fn parse_acme(text: &[u8]) -> Result<Vec<AcmeEntry>> {
    use base64::Engine;
    let v: serde_json::Value = serde_json::from_slice(text)?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut out = Vec::new();
    for resolver in v.as_object().into_iter().flat_map(|o| o.values()) {
        for c in resolver.get("Certificates").and_then(|c| c.as_array()).into_iter().flatten() {
            let d = &c["domain"];
            let mut names: Vec<String> = d["main"].as_str().into_iter().map(str::to_string).collect();
            names.extend(d["sans"].as_array().into_iter().flatten().filter_map(|s| s.as_str().map(str::to_string)));
            let names: Vec<String> = names.into_iter().map(|n| n.trim().to_ascii_lowercase()).filter(|n| !n.is_empty()).collect();
            let (Some(cert), Some(key)) = (c["certificate"].as_str(), c["key"].as_str()) else { continue };
            let (Ok(chain), Ok(key)) = (b64.decode(cert.trim()), b64.decode(key.trim())) else { continue };
            let not_after =
                CertificateDer::pem_slice_iter(&chain).next().and_then(|r| r.ok()).and_then(|d| not_after(d.as_ref()));
            out.push(AcmeEntry { names, chain, key, not_after });
        }
    }
    Ok(out)
}

/// `name` (éventuellement `*.domaine`, un seul niveau) couvre-t-il `host` ?
fn covers(name: &str, host: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(parent) => host.split_once('.').is_some_and(|(label, rest)| !label.is_empty() && rest == parent),
        None => name == host,
    }
}

/// Meilleur certificat pour `host` : nom exact avant joker (joker seulement si `wildcard`), puis le plus tardif à
/// expirer
fn pick<'a>(entries: &'a [AcmeEntry], host: &str, wildcard: bool) -> Option<&'a AcmeEntry> {
    let host = host.to_ascii_lowercase();
    let rank = |e: &AcmeEntry| {
        let exact = e.names.contains(&host);
        (exact, e.not_after.unwrap_or(0))
    };
    entries
        .iter()
        .filter(|e| e.names.iter().any(|n| if wildcard { covers(n, &host) } else { *n == host }))
        .max_by_key(|e| rank(e))
}

// --- Date d'expiration d'un certificat X.509 (DER) -------------------------------------------------------------

/// Élément DER : (étiquette, contenu, reste)
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&len0, rest) = rest.split_first()?;
    let (len, rest) = if len0 < 0x80 {
        (len0 as usize, rest)
    } else {
        let n = (len0 & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        (rest[..n].iter().fold(0usize, |a, &x| (a << 8) | x as usize), &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// `notAfter` (secondes UTC) d'un certificat DER
fn not_after(der: &[u8]) -> Option<i64> {
    let (0x30, cert, _) = tlv(der)? else { return None };
    let (0x30, tbs, _) = tlv(cert)? else { return None };
    let mut rest = tbs;
    // version [0] facultative, numéro de série, algorithme, émetteur, puis validité
    let (tag, _, r) = tlv(rest)?;
    if tag == 0xa0 {
        rest = r;
        let (_, _, r) = tlv(rest)?;
        rest = r;
    } else {
        rest = r;
    }
    for _ in 0..2 {
        let (_, _, r) = tlv(rest)?;
        rest = r;
    }
    let (0x30, validity, _) = tlv(rest)? else { return None };
    let (_, _, r) = tlv(validity)?;
    let (tag, t, _) = tlv(r)?;
    asn1_time(tag, std::str::from_utf8(t).ok()?)
}

/// UTCTime (`AAMMJJHHMMSSZ`) ou GeneralizedTime (`AAAAMMJJHHMMSSZ`)
fn asn1_time(tag: u8, s: &str) -> Option<i64> {
    let s = s.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if s.len() == 12 => {
            let y: i32 = s[..2].parse().ok()?;
            (if y >= 50 { 1900 + y } else { 2000 + y }, &s[2..])
        }
        0x18 if s.len() == 14 => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let n = |i: usize| rest.get(i..i + 2).and_then(|x| x.parse::<u8>().ok());
    let date = time::Date::from_calendar_date(year, time::Month::try_from(n(0)?).ok()?, n(2)?).ok()?;
    let t = time::Time::from_hms(n(4)?, n(6)?, n(8)?).ok()?;
    Some(time::PrimitiveDateTime::new(date, t).assume_utc().unix_timestamp())
}

// --- Export (`hub mail certs`) ----------------------------------------------------------------------------------

/// Écrit `content` dans `path` seulement s'il change (fichier temporaire, fsync, renommage) ; renvoie `true` si écrit
fn write_if_changed(path: &Path, content: &[u8], mode: u32, owner: Option<(u32, u32)>) -> Result<bool> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if std::fs::read(path).is_ok_and(|old| old == content) {
        return Ok(false);
    }
    let dir = path.parent().ok_or_else(|| anyhow!("path without a directory"))?;
    let tmp = dir.join(format!(".{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("x")));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::chown(&tmp, Some(uid), Some(gid))?;
    }
    std::fs::rename(&tmp, path)?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(true)
}

/// Exporte les certificats de `hosts` depuis un acme.json vers `<to>/<hôte>/{fullchain,privkey}.pem` ; renvoie le
/// nombre de fichiers réécrits. Erreur si un nom n'a pas de certificat (les autres sont quand même écrits). Un
/// certificat joker n'est exporté que si `wildcard` : sa clé vaudrait pour tout le domaine.
pub fn export_once(acme: &Path, to: &Path, hosts: &[String], owner: Option<(u32, u32)>, wildcard: bool) -> Result<usize> {
    use std::os::unix::fs::PermissionsExt;
    let entries = acme_entries(acme)?;
    let mut written = 0;
    let mut missing = Vec::new();
    for h in hosts {
        let Some(e) = pick(&entries, h, wildcard) else {
            missing.push(h.clone());
            continue;
        };
        // Jamais de fichiers incohérents : la clé doit correspondre au certificat
        if let Err(err) = certified(h, &e.chain, &e.key) {
            tracing::error!("certificate for {h} ignored: {err:#}");
            missing.push(h.clone());
            continue;
        }
        let dir = to.join(h);
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750))?;
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::chown(&dir, Some(uid), Some(gid))?;
        }
        written += usize::from(write_if_changed(&dir.join("fullchain.pem"), &e.chain, 0o644, owner)?);
        written += usize::from(write_if_changed(&dir.join("privkey.pem"), &e.key, 0o600, owner)?);
    }
    if !missing.is_empty() {
        bail!("no certificate for {} in {}", missing.join(", "), acme.display());
    }
    Ok(written)
}

/// `hub mail certs --from traefik:<acme.json> --to <dossier> --hosts h1,h2 [--every <secondes>] [--owner uid:gid]
/// [--allow-wildcard]`
pub async fn export_cli(args: Vec<String>) -> Result<()> {
    let mut from = None;
    let mut to = None;
    let mut hosts = Vec::new();
    let mut every = None;
    let mut owner = None;
    let mut allow_wildcard = false;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or_else(|| anyhow!("missing value after {a}"));
        match a.as_str() {
            "--allow-wildcard" => allow_wildcard = true,
            "--from" => from = Some(val()?),
            "--to" => to = Some(PathBuf::from(val()?)),
            "--hosts" => hosts = val()?.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect(),
            "--every" => every = Some(val()?.parse::<u64>().context("--every: number of seconds")?),
            "--owner" => {
                let v = val()?;
                let (u, g) = v.split_once(':').ok_or_else(|| anyhow!("--owner uid:gid"))?;
                owner = Some((u.parse().context("uid")?, g.parse().context("gid")?));
            }
            _ => bail!("unknown option: {a}"),
        }
    }
    let from = from.ok_or_else(|| anyhow!("--from traefik:<acme.json> is required"))?;
    let (acme, wildcard) = match Source::parse(&from)? {
        Source::Traefik(p, w) => (p, w || allow_wildcard),
        _ => bail!("--from: only the traefik:<acme.json> source can be exported"),
    };
    let to = to.ok_or_else(|| anyhow!("--to <directory> is required"))?;
    if hosts.is_empty() {
        bail!("--hosts h1,h2 is required");
    }
    loop {
        match export_once(&acme, &to, &hosts, owner, wildcard) {
            Ok(0) => tracing::debug!("certificates unchanged"),
            Ok(n) => tracing::info!("certificates: {n} file(s) rewritten in {}", to.display()),
            Err(e) if every.is_some() => tracing::error!("certificate export: {e:#}"),
            Err(e) => return Err(e),
        }
        let Some(secs) = every else { return Ok(()) };
        tokio::time::sleep(std::time::Duration::from_secs(secs.max(60))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testing::TempDir;
    use base64::Engine;

    /// Certificat autosigné (PEM chaîne, PEM clé, DER) pour des noms, expirant à `not_after`
    fn cert(names: &[&str], not_after: Option<time::OffsetDateTime>) -> (String, String, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        if let Some(t) = not_after {
            params.not_after = t;
            params.not_before = t - time::Duration::days(90);
        }
        let key = rcgen::KeyPair::generate().unwrap();
        let c = params.self_signed(&key).unwrap();
        (c.pem(), key.serialize_pem(), c.der().to_vec())
    }

    fn cfg(dir: &Path, source: String, hosts: &[&str]) -> Config {
        let mut c = Config::test(dir);
        c.tls_source = source;
        c.tls_hosts = hosts.iter().map(|s| s.to_string()).collect();
        c
    }

    /// Poignée de main TLS avec SNI ; renvoie le certificat présenté par le serveur
    async fn handshake(server: Arc<ServerConfig>, sni: &str) -> Vec<u8> {
        use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
        use rustls::{DigitallySignedStruct, SignatureScheme};
        #[derive(Debug)]
        struct Accept(Arc<rustls::crypto::CryptoProvider>);
        impl ServerCertVerifier for Accept {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &rustls::pki_types::ServerName<'_>,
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
        let client = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Accept(provider())))
            .with_no_client_auth();
        let (a, b) = tokio::io::duplex(1 << 16);
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        let srv = tokio::spawn(async move { acceptor.accept(a).await.map(|_| ()) });
        let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client)).connect(name, b).await.unwrap();
        srv.await.unwrap().unwrap();
        tls.get_ref().1.peer_certificates().unwrap()[0].to_vec()
    }

    #[tokio::test]
    async fn autosigne_et_sources() {
        crate::init_crypto();
        let d = TempDir::new("tls");
        assert!(Source::parse("rien").is_err() && Source::parse("files:").is_err());
        let c = Certs::load(&cfg(&d.0, "self-signed".into(), &["mail.test"])).unwrap();
        assert!(c.server_config().is_some());
        // Source vide : le serveur démarre quand même, sans STARTTLS
        let c = Certs::load(&cfg(&d.0, format!("files:{}", d.0.join("absent").display()), &["mail.test"])).unwrap();
        assert!(c.server_config().is_none());
        assert!(c.reload().is_err());
    }

    #[tokio::test]
    async fn fichiers_et_sni() {
        crate::init_crypto();
        let d = TempDir::new("tls-files");
        let (c1, k1, der1) = cert(&["mail.a.test"], None);
        let (c2, k2, der2) = cert(&["mail.b.test"], None);
        for (h, c, k) in [("mail.a.test", &c1, &k1), ("mail.b.test", &c2, &k2)] {
            std::fs::create_dir_all(d.0.join(h)).unwrap();
            std::fs::write(d.0.join(h).join("fullchain.pem"), c).unwrap();
            std::fs::write(d.0.join(h).join("privkey.pem"), k).unwrap();
        }
        let certs = Certs::load(&cfg(&d.0, format!("files:{}", d.0.display()), &["mail.a.test", "mail.b.test"])).unwrap();
        let sc = certs.server_config().unwrap();
        assert_eq!(handshake(sc.clone(), "mail.a.test").await, der1);
        assert_eq!(handshake(sc.clone(), "MAIL.B.TEST").await, der2);
        // Nom inconnu : premier certificat
        assert_eq!(handshake(sc, "autre.test").await, der1);
        // Clé d'un autre certificat : refusée, la configuration en place reste
        std::fs::write(d.0.join("mail.b.test").join("privkey.pem"), &k1).unwrap();
        std::fs::remove_dir_all(d.0.join("mail.a.test")).unwrap();
        assert!(certs.reload().is_err());
        assert_eq!(handshake(certs.server_config().unwrap(), "mail.b.test").await, der2);
    }

    fn acme_json(entries: &[(&str, &[&str], &str, &str)]) -> Vec<u8> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut root = serde_json::Map::new();
        for (resolver, names, c, k) in entries {
            let r = root.entry(resolver.to_string()).or_insert_with(|| serde_json::json!({ "Account": {}, "Certificates": [] }));
            r["Certificates"].as_array_mut().unwrap().push(serde_json::json!({
                "domain": { "main": names[0], "sans": names[1..] },
                "certificate": b64.encode(c), "key": b64.encode(k), "Store": "default"
            }));
        }
        serde_json::to_vec_pretty(&root).unwrap()
    }

    #[tokio::test]
    async fn traefik_joker_et_export() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        crate::init_crypto();
        let d = TempDir::new("tls-acme");
        let soon = time::OffsetDateTime::now_utc() + time::Duration::days(30);
        let later = time::OffsetDateTime::now_utc() + time::Duration::days(80);
        let (cw, kw, derw) = cert(&["*.a.test", "a.test"], Some(soon));
        let (cx, kx, derx) = cert(&["mail.b.test"], Some(later));
        let (cold, kold, _) = cert(&["mail.b.test"], Some(soon));
        let acme = d.0.join("acme.json");
        std::fs::write(
            &acme,
            acme_json(&[
                ("letsencrypt", &["*.a.test", "a.test"], &cw, &kw),
                ("cloudflare", &["mail.b.test"], &cold, &kold),
                ("cloudflare", &["mail.b.test"], &cx, &kx),
            ]),
        )
        .unwrap();
        let entries = acme_entries(&acme).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(pick(&entries, "deep.mail.a.test", true).is_none() && pick(&entries, "a.test", false).is_some());
        // Joker refusé par défaut, accepté seulement sur demande
        assert!(pick(&entries, "mail.a.test", false).is_none() && pick(&entries, "mail.a.test", true).is_some());
        assert_eq!(entries[0].not_after, Some(soon.unix_timestamp()));
        let hosts2 = ["mail.a.test", "mail.b.test"];
        let exact = Certs::load(&cfg(&d.0, format!("traefik:{}", acme.display()), &hosts2)).unwrap();
        assert_eq!(handshake(exact.server_config().unwrap(), "mail.a.test").await, derx, "pas de joker : repli sur mail.b.test");
        let certs = Certs::load(&cfg(&d.0, format!("traefik-wildcard:{}", acme.display()), &hosts2)).unwrap();
        let sc = certs.server_config().unwrap();
        assert_eq!(handshake(sc.clone(), "mail.a.test").await, derw, "joker *.a.test");
        assert_eq!(handshake(sc, "mail.b.test").await, derx, "le plus tardif à expirer");

        // Export vers des fichiers, puis lecture par la source `files:`
        let out = d.0.join("certs");
        let me = (std::fs::metadata(&d.0).unwrap().uid(), std::fs::metadata(&d.0).unwrap().gid());
        let hosts = vec!["mail.a.test".to_string(), "mail.b.test".to_string()];
        // Sans --allow-wildcard : mail.a.test (joker seulement) n'est pas exporté, mail.b.test l'est
        let err = export_once(&acme, &out, &hosts, Some(me), false).unwrap_err();
        assert!(err.to_string().contains("mail.a.test"), "{err}");
        assert!(!out.join("mail.a.test/privkey.pem").exists() && out.join("mail.b.test/privkey.pem").exists());
        assert_eq!(export_once(&acme, &out, &hosts, Some(me), true).unwrap(), 2, "le joker en plus");
        let key = out.join("mail.b.test/privkey.pem");
        assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&key).unwrap(), kx);
        let mtime = std::fs::metadata(&key).unwrap().modified().unwrap();
        assert_eq!(export_once(&acme, &out, &hosts, None, true).unwrap(), 0, "rien de changé, rien de réécrit");
        assert_eq!(std::fs::metadata(&key).unwrap().modified().unwrap(), mtime);
        let files =
            Certs::load(&cfg(&d.0, format!("files:{}", out.display()), &hosts.iter().map(String::as_str).collect::<Vec<_>>()))
                .unwrap();
        assert_eq!(handshake(files.server_config().unwrap(), "mail.b.test").await, derx);
        // Nom absent : erreur, les autres sont quand même écrits
        let err = export_once(&acme, &out, &["mail.c.test".to_string(), "mail.a.test".to_string()], None, true).unwrap_err();
        assert!(err.to_string().contains("mail.c.test"));
        // Ligne de commande : joker refusé sans --allow-wildcard
        let cli = |extra: Option<&str>| {
            let mut a = vec![
                "--from".to_string(),
                format!("traefik:{}", acme.display()),
                "--to".into(),
                out.display().to_string(),
                "--hosts".into(),
                "mail.a.test".into(),
            ];
            a.extend(extra.map(str::to_string));
            export_cli(a)
        };
        assert!(cli(None).await.is_err());
        cli(Some("--allow-wildcard")).await.unwrap();
        assert!(export_cli(vec!["--from".into(), format!("files:{}", out.display())]).await.is_err());
    }

    #[test]
    fn dates_asn1() {
        assert_eq!(asn1_time(0x17, "261027100000Z"), Some(1_793_095_200));
        assert_eq!(asn1_time(0x18, "20261027100000Z"), Some(1_793_095_200));
        assert_eq!(asn1_time(0x17, "491231235959Z").map(|t| t > 2_000_000_000), Some(true));
        assert_eq!(asn1_time(0x17, "991231235959Z").map(|t| t < 1_000_000_000), Some(true));
        assert_eq!(asn1_time(0x17, "2610271000Z"), None);
        let t = time::OffsetDateTime::from_unix_timestamp(1_900_000_000).unwrap();
        let (_, _, der) = cert(&["x.test"], Some(t));
        assert_eq!(not_after(&der), Some(1_900_000_000));
        assert_eq!(not_after(b"\x30\x03\x02\x01\x00"), None);
        assert!(covers("*.a.test", "mail.a.test") && !covers("*.a.test", "a.test") && !covers("*.a.test", "x.mail.a.test"));
    }
}
