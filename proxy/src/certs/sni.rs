//! Certificats prêts pour rustls et choix par SNI : nom exact, puis joker `*.parent`, sinon certificat par défaut
//! autosigné. L'index est remplacé d'un bloc (ArcSwap) à chaque rechargement, sans couper les connexions en cours.

use anyhow::{Context, Result, anyhow, bail};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

/// Fournisseur cryptographique (aws-lc-rs), partagé
pub(crate) fn provider() -> Arc<CryptoProvider> {
    static P: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())).clone()
}

/// Certificat du stockage, utilisable ou non
#[derive(Clone)]
pub(crate) struct Cert {
    /// Résolveur d'acme.json qui le contient
    pub resolver: String,
    /// Noms (`domain.main` puis `domain.sans`), en minuscules, sans doublon
    pub names: Vec<String>,
    /// Fin de validité (secondes UTC), `None` si la chaîne est illisible
    pub not_after: Option<i64>,
    /// `None` : inutilisable (voir `problem`)
    pub key: Option<Arc<CertifiedKey>>,
    pub problem: Option<String>,
}

impl Cert {
    /// Fin de validité si le certificat est utilisable
    pub fn usable_until(&self) -> Option<i64> {
        self.key.as_ref().and(self.not_after)
    }
}

/// Chaîne PEM + clé PEM (PKCS#8, PKCS#1 ou SEC1) → certificat rustls et fin de validité ; erreur si la clé ne
/// correspond pas au certificat
pub(crate) fn certified(chain_pem: &[u8], key_pem: &[u8]) -> Result<(Arc<CertifiedKey>, i64)> {
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(chain_pem).collect::<Result<_, _>>().map_err(|e| anyhow!("PEM chain: {e:?}"))?;
    let Some(first) = chain.first() else { bail!("empty PEM chain") };
    let not_after = not_after(first.as_ref())?;
    // `from_pem_slice` reconnaît `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY` (PKCS#1) et `EC PRIVATE KEY` (SEC1)
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| anyhow!("PEM key: {e:?}"))?;
    let key = CertifiedKey::from_der(chain, key, &provider()).map_err(|e| anyhow!("key and certificate: {e}"))?;
    Ok((Arc::new(key), not_after))
}

/// `notAfter` (secondes UTC) d'un certificat DER
pub(crate) fn not_after(der: &[u8]) -> Result<i64> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| anyhow!("X.509 certificate: {e}"))?;
    Ok(cert.validity().not_after.timestamp())
}

/// Certificat par défaut, autosigné, généré au démarrage : servi sans SNI ou pour un nom inconnu
pub(crate) fn default_cert() -> Result<Arc<CertifiedKey>> {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).context("default certificate")?;
    params.distinguished_name.push(rcgen::DnType::CommonName, "Hub proxy default certificate");
    let key = rcgen::KeyPair::generate().context("key of the default certificate")?;
    let cert = params.self_signed(&key).context("default certificate")?;
    let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let ck = CertifiedKey::from_der(vec![cert.der().clone()], key_der, &provider()).context("default certificate")?;
    Ok(Arc::new(ck))
}

/// État chargé : tous les certificats du stockage et l'index SNI
pub(crate) struct Snapshot {
    pub certs: Vec<Cert>,
    /// Nom exact → indice dans `certs`
    exact: HashMap<String, usize>,
    /// Domaine parent (`example.com` pour `*.example.com`) → indice dans `certs`
    wildcard: HashMap<String, usize>,
    pub default: Arc<CertifiedKey>,
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("certs", &self.certs.len())
            .field("exact", &self.exact.len())
            .field("wildcard", &self.wildcard.len())
            .finish()
    }
}

impl Snapshot {
    /// Index : pour chaque nom, le certificat utilisable qui expire le plus tard
    pub fn build(certs: Vec<Cert>, default: Arc<CertifiedKey>) -> Self {
        let mut exact: HashMap<String, usize> = HashMap::new();
        let mut wildcard: HashMap<String, usize> = HashMap::new();
        for (i, c) in certs.iter().enumerate() {
            let Some(until) = c.usable_until() else { continue };
            for n in &c.names {
                let (map, k) = match n.strip_prefix("*.") {
                    Some(parent) => (&mut wildcard, parent),
                    None => (&mut exact, n.as_str()),
                };
                let better = map.get(k).is_none_or(|&j| certs[j].not_after.unwrap_or(i64::MIN) < until);
                if better {
                    map.insert(k.to_string(), i);
                }
            }
        }
        Self { certs, exact, wildcard, default }
    }

    /// Certificat à présenter pour `host` (SNI) : non expiré avant expiré, nom exact avant joker, sinon défaut
    pub fn pick(&self, host: &str, now: i64) -> Arc<CertifiedKey> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let exact = self.exact.get(&host).map(|&i| (i, true));
        let wild = host
            .split_once('.')
            .filter(|(label, _)| !label.is_empty())
            .and_then(|(_, parent)| self.wildcard.get(parent))
            .map(|&i| (i, false));
        [exact, wild]
            .into_iter()
            .flatten()
            .max_by_key(|&(i, is_exact)| (self.certs[i].not_after.is_some_and(|t| t > now), is_exact))
            .and_then(|(i, _)| self.certs[i].key.clone())
            .unwrap_or_else(|| self.default.clone())
    }
}

/// Résolveur SNI de rustls, branché sur l'état courant du stockage
#[derive(Debug)]
pub(crate) struct Resolver(pub Arc<arc_swap::ArcSwap<Snapshot>>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let snap = self.0.load();
        Some(match hello.server_name() {
            Some(name) => snap.pick(name, super::now()),
            None => snap.default.clone(),
        })
    }
}
