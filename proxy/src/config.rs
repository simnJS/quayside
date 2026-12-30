//! Configuration statique du proxy (variables d'environnement, lues au démarrage). La configuration dynamique
//! (routeurs, services, middlewares) vient des labels Docker et se recharge à chaud.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::certs::{CertConfig, Challenge};
use crate::labels::ProviderOptions;

#[derive(Clone, Debug)]
pub struct Config {
    /// Point d'entrée `web` : tout est redirigé vers HTTPS (comme `entrypoints.web.http.redirections` de Traefik)
    pub http_listen: SocketAddr,
    /// Point d'entrée `websecure` : TLS, HTTP/1.1 et HTTP/2
    pub https_listen: SocketAddr,
    /// Écoute locale du conteneur : `/ping` (healthcheck)
    pub admin_listen: SocketAddr,
    /// Socket de l'API Docker (lecture seule)
    pub docker_socket: PathBuf,
    pub provider: ProviderOptions,
    /// Seuls les conteneurs portant ce label (`PROXY_CONSTRAINT=nom=valeur`, comme `providers.docker.constraints` de
    /// Traefik) : bancs et essais en parallèle ; absent = tous
    pub constraint: Option<(String, String)>,
    /// Nom du conteneur du proxy (`PROXY_SELF`, `proxy`) : ses labels (`sso`, `strip-sso`…) comptent même tant que son
    /// healthcheck dit `starting` (sinon les hôtes protégés seraient fermés quelques secondes à chaque redémarrage)
    pub self_name: String,
    /// Dossier des données (acme.json, liste des sites fermés)
    pub data_dir: PathBuf,
    pub certs: CertConfig,
    /// Groupes de noms toujours couverts par un certificat, même sans routeur (`PROXY_EXTRA_CERTS`, groupes séparés
    /// par `;`, noms par `,`) : certificats du SMTP du serveur mail, lus par `hub mail certs`
    pub extra_certs: Vec<Vec<String>>,
    /// Liste des hôtes dont l'app est fermée (`GET http://auth:8081/fa/sites`) ; vide = fonction coupée
    pub sites_url: String,
    /// Contrôle d'un site fermé (`http://auth:8081/fa/check?site=1`)
    pub site_check_url: String,
    /// Intervalle de relecture des sites fermés
    pub sites_every: Duration,
    /// Délai max de connexion à un service (Traefik : 30 s)
    pub dial_timeout: Duration,
    /// Délai max d'attente des en-têtes de réponse d'un service ; `None` = aucun (Traefik : aucun)
    pub response_header_timeout: Option<Duration>,
    /// Corps de requête : coupure si rien n'arrive pendant ce temps (pas de limite totale : gros envois lents)
    pub body_idle_timeout: Duration,
    /// Connexion client sans requête en cours ni octet échangé pendant ce temps : fermée (Traefik : 180 s)
    pub idle_timeout: Duration,
    /// Délai max de la poignée de main TLS et de la lecture des en-têtes d'une requête
    pub header_timeout: Duration,
    /// Appel du forward-auth : délai max
    pub auth_timeout: Duration,
    /// `Strict-Transport-Security` ajouté à toutes les réponses HTTPS (`PROXY_HSTS`, en secondes) ; Traefik n'en
    /// ajoutait pas : coupé par défaut
    pub hsts_seconds: Option<u64>,
    /// Une ligne de journal par requête (`PROXY_ACCESS_LOG=1`)
    pub access_log: bool,
    /// Fils du runtime tokio
    pub threads: usize,
    /// Connexions client simultanées max
    pub max_connections: usize,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn var_or(name: &str, default: &str) -> String {
    var(name).unwrap_or_else(|| default.to_string())
}

fn secs(name: &str, default: u64) -> Result<Duration> {
    match var(name) {
        Some(v) => Ok(Duration::from_secs(v.parse().with_context(|| format!("{name}: number of seconds expected"))?)),
        None => Ok(Duration::from_secs(default)),
    }
}

fn addr(name: &str, default: &str) -> Result<SocketAddr> {
    var_or(name, default).parse().with_context(|| format!("{name}: ip:port address expected"))
}

/// `a.fr,b.fr;c.fr` → `[[a.fr, b.fr], [c.fr]]`
pub fn parse_groups(s: &str) -> Vec<Vec<String>> {
    s.split(';')
        .map(|g| g.split(',').map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty()).collect::<Vec<_>>())
        .filter(|g| !g.is_empty())
        .collect()
}

/// `PROXY_ACME_CHALLENGE`, by default DNS-01 when there is a Cloudflare token and HTTP-01 otherwise
fn challenge(asked: Option<&str>, cloudflare_token: bool, acme_enabled: bool) -> Result<Challenge> {
    match asked.map(str::to_ascii_lowercase).as_deref() {
        None if cloudflare_token => Ok(Challenge::Dns01),
        None | Some("http-01") => Ok(Challenge::Http01),
        Some("dns-01") if acme_enabled && !cloudflare_token => {
            bail!("PROXY_ACME_CHALLENGE=dns-01 needs CF_DNS_API_TOKEN (Cloudflare API token allowed to edit the DNS)")
        }
        Some("dns-01") => Ok(Challenge::Dns01),
        Some(other) => bail!("PROXY_ACME_CHALLENGE: http-01 or dns-01 expected, got {other:?}"),
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let data_dir = PathBuf::from(var_or("PROXY_DATA", "/data"));
        let threads = match var("PROXY_THREADS") {
            Some(v) => v.parse().context("PROXY_THREADS: number expected")?,
            None => std::thread::available_parallelism().map(|n| n.get().min(4)).unwrap_or(2),
        };
        let response_header_timeout = match secs("PROXY_RESPONSE_HEADER_TIMEOUT", 0)? {
            d if d.is_zero() => None,
            d => Some(d),
        };
        let hsts_seconds = match var("PROXY_HSTS") {
            Some(v) => Some(v.parse().context("PROXY_HSTS: number of seconds expected")?),
            None => None,
        };
        let acme_enabled = !matches!(var("PROXY_ACME").as_deref(), Some("off" | "0" | "false"));
        Ok(Self {
            http_listen: addr("PROXY_HTTP_LISTEN", "0.0.0.0:80")?,
            https_listen: addr("PROXY_HTTPS_LISTEN", "0.0.0.0:443")?,
            admin_listen: addr("PROXY_ADMIN_LISTEN", "127.0.0.1:8082")?,
            docker_socket: PathBuf::from(var_or("PROXY_DOCKER_SOCKET", "/var/run/docker.sock")),
            provider: ProviderOptions {
                default_network: var_or("PROXY_NETWORK", "proxy"),
                exposed_by_default: matches!(var("PROXY_EXPOSED_BY_DEFAULT").as_deref(), Some("1" | "true")),
            },
            self_name: var_or("PROXY_SELF", "proxy"),
            constraint: var("PROXY_CONSTRAINT").and_then(|c| c.split_once('=').map(|(k, v)| (k.to_string(), v.to_string()))),
            certs: CertConfig {
                store: data_dir.join("acme.json"),
                import: var("PROXY_ACME_IMPORT").map(PathBuf::from),
                resolver: var_or("CERT_RESOLVER", "cloudflare"),
                email: var_or("ACME_EMAIL", ""),
                directory: var_or("PROXY_ACME_DIRECTORY", "https://acme-v02.api.letsencrypt.org/directory"),
                challenge: challenge(var("PROXY_ACME_CHALLENGE").as_deref(), var("CF_DNS_API_TOKEN").is_some(), acme_enabled)?,
                cloudflare_token: var_or("CF_DNS_API_TOKEN", ""),
                cloudflare_api: var_or("PROXY_CLOUDFLARE_API", "https://api.cloudflare.com/client/v4"),
                doh: var_or("PROXY_DOH", "https://cloudflare-dns.com/dns-query"),
                acme_enabled,
                renew_before_days: var("PROXY_RENEW_BEFORE_DAYS").and_then(|v| v.parse().ok()).unwrap_or(30),
            },
            extra_certs: parse_groups(&var_or("PROXY_EXTRA_CERTS", "")),
            // Set but empty: feature off (no hub identity server)
            sites_url: std::env::var("PROXY_SITES_URL")
                .map_or_else(|_| "http://auth:8081/fa/sites".into(), |v| v.trim().to_string()),
            site_check_url: var_or("PROXY_SITE_CHECK_URL", "http://auth:8081/fa/check?site=1"),
            sites_every: secs("PROXY_SITES_EVERY", 3)?,
            dial_timeout: secs("PROXY_DIAL_TIMEOUT", 30)?,
            response_header_timeout,
            body_idle_timeout: secs("PROXY_BODY_IDLE_TIMEOUT", 300)?,
            idle_timeout: secs("PROXY_IDLE_TIMEOUT", 180)?,
            header_timeout: secs("PROXY_HEADER_TIMEOUT", 60)?,
            auth_timeout: secs("PROXY_AUTH_TIMEOUT", 10)?,
            hsts_seconds,
            access_log: matches!(var("PROXY_ACCESS_LOG").as_deref(), Some("1" | "true")),
            threads: threads.max(1),
            max_connections: var("PROXY_MAX_CONNECTIONS").and_then(|v| v.parse().ok()).unwrap_or(20_000),
            data_dir,
        })
    }

    /// Réglages de test : écoutes sur des ports libres de 127.0.0.1, pas d'ACME, pas de sites fermés
    pub fn for_tests(data_dir: PathBuf) -> Self {
        let any = "127.0.0.1:0".parse().expect("fixed address");
        Self {
            http_listen: any,
            https_listen: any,
            admin_listen: any,
            docker_socket: data_dir.join("docker.sock"),
            provider: ProviderOptions::default(),
            constraint: None,
            self_name: "proxy".into(),
            certs: CertConfig {
                store: data_dir.join("acme.json"),
                import: None,
                resolver: "cloudflare".into(),
                email: String::new(),
                directory: String::new(),
                challenge: Challenge::Http01,
                cloudflare_token: String::new(),
                cloudflare_api: String::new(),
                doh: String::new(),
                acme_enabled: false,
                renew_before_days: 30,
            },
            extra_certs: Vec::new(),
            sites_url: String::new(),
            site_check_url: String::new(),
            sites_every: Duration::from_secs(3),
            dial_timeout: Duration::from_secs(5),
            response_header_timeout: None,
            body_idle_timeout: Duration::from_secs(300),
            idle_timeout: Duration::from_secs(180),
            header_timeout: Duration::from_secs(60),
            auth_timeout: Duration::from_secs(5),
            hsts_seconds: None,
            access_log: false,
            threads: 2,
            max_connections: 1000,
            data_dir,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acme_challenge() {
        assert_eq!(challenge(None, true, true).unwrap(), Challenge::Dns01);
        assert_eq!(challenge(None, false, true).unwrap(), Challenge::Http01);
        assert_eq!(challenge(Some("HTTP-01"), true, true).unwrap(), Challenge::Http01);
        assert_eq!(challenge(Some("dns-01"), true, true).unwrap(), Challenge::Dns01);
        let e = challenge(Some("dns-01"), false, true).unwrap_err().to_string();
        assert!(e.contains("CF_DNS_API_TOKEN"), "{e}");
        assert_eq!(challenge(Some("dns-01"), false, false).unwrap(), Challenge::Dns01);
        assert!(challenge(Some("tls-alpn-01"), true, true).is_err());
    }

    #[test]
    fn groupes_de_certificats() {
        assert_eq!(
            parse_groups(" Mail.example.com, mail.example.org ;x.fr;; "),
            vec![vec!["mail.example.com".to_string(), "mail.example.org".into()], vec!["x.fr".into()]]
        );
        assert!(parse_groups("").is_empty());
    }
}
