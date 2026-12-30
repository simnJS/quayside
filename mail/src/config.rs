//! Configuration par variables d'environnement (stack `mail` : compose + `.env`).

use crate::i18n::{self, Lang};
use anyhow::{Context, Result, bail};
use std::net::SocketAddr;
use std::path::PathBuf;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Pas de `Debug` : contient le secret partagé avec le hub
#[derive(Clone)]
pub struct Config {
    /// Host name (banner, outgoing EHLO, Received:); must match the PTR record of the IP address
    pub hostname: String,
    /// Données : `mail.db` (SQLite), `blobs/` (messages), `backups/` (exports .eml avant suppression)
    pub data_dir: PathBuf,
    /// SMTP entrant (le port 25 de l'hôte est publié vers ce port du conteneur, non root)
    pub smtp_listen: SocketAddr,
    /// API interne (JMAP + gestion) : jointe par le seul hub, jamais routée par Traefik
    pub api_listen: SocketAddr,
    /// Web public (MTA-STS, santé) : routé par Traefik
    pub web_listen: SocketAddr,
    /// Secret partagé avec le hub (`Authorization: Bearer …`) ; vide = API interne refusée
    pub api_secret: String,
    /// Source des certificats du SMTP : `files:<dossier>`, `traefik:<acme.json>` ou `self-signed`
    pub tls_source: String,
    /// Noms servis en TLS (SNI) et annoncés en `mx:` dans la politique MTA-STS
    pub tls_hosts: Vec<String>,
    /// Taille maximale d'un message (octets), en réception comme en envoi
    pub max_message: usize,
    /// Destinataires au plus par message
    pub max_recipients: usize,
    /// Listes noires DNS interrogées pour l'IP du client SMTP
    pub dnsbl: Vec<String>,
    /// Résolveur : `system`, `cloudflare`, `quad9`, `google`
    pub dns: String,
    /// Mode de la politique MTA-STS publiée : `testing` ou `enforce`
    pub mta_sts_mode: String,
    /// Destinataire des postmaster@<domaine> sans alias (RFC 5321 : postmaster doit toujours être accepté)
    pub postmaster: String,
    /// Réseaux jamais bannis (CIDR)
    pub trusted_networks: Vec<String>,
    /// Quota par défaut d'une nouvelle boîte (octets, 0 = illimité)
    pub default_quota: u64,
    /// Langue des textes sans requête (avis de distribution, dossiers d'une nouvelle boîte), réglage partagé avec le hub
    pub default_lang: Lang,
}

fn list(v: &str) -> Vec<String> {
    v.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect()
}

/// `postmaster@` the domain of the host: `mail.example.com` → `postmaster@example.com`, `example.com` → itself
fn default_postmaster(hostname: &str) -> String {
    let domain = match hostname.split_once('.') {
        Some((_, parent)) if parent.contains('.') => parent,
        _ => hostname,
    };
    if domain.is_empty() { String::new() } else { format!("postmaster@{domain}") }
}

impl Config {
    /// Server: everything it cannot guess is required, and all that is missing is reported at once
    pub fn from_env() -> Result<Self> {
        Self::server(env)
    }

    /// Command line (import, DKIM, management): neither the host name nor the secret is needed
    pub fn from_env_cli() -> Result<Self> {
        Self::read(env)
    }

    fn server(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let c = Self::read(get)?;
        let mut missing = Vec::new();
        if c.hostname.is_empty() {
            missing.push("MAIL_HOSTNAME (public name of this server, the one of its MX and PTR records, e.g. mail.example.com)");
        }
        if c.api_secret.len() < 32 {
            missing.push(
                "MAIL_API_SECRET (secret shared with the hub, at least 32 characters, e.g. from `openssl rand -base64 48`)",
            );
        }
        if !missing.is_empty() {
            bail!("missing or too short variables:\n  - {}", missing.join("\n  - "));
        }
        Ok(c)
    }

    fn read(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let var = |name: &str| get(name).filter(|v| !v.trim().is_empty());
        let var_or = |name: &str, default: &str| var(name).unwrap_or_else(|| default.to_string());
        let addr = |name: &str, default: &str| -> Result<SocketAddr> {
            var_or(name, default).parse().with_context(|| format!("invalid {name} (ip:port expected)"))
        };
        let default_lang = match get(i18n::DEFAULT_VAR).unwrap_or_default().trim() {
            "" | "en" => Lang::En,
            "fr" => Lang::Fr,
            v => bail!("invalid {}: \"{v}\" (en or fr expected)", i18n::DEFAULT_VAR),
        };
        let hostname = var_or("MAIL_HOSTNAME", "").trim().trim_end_matches('.').to_ascii_lowercase();
        Ok(Self {
            data_dir: var_or("MAIL_DATA_DIR", "/data").into(),
            smtp_listen: addr("MAIL_SMTP_LISTEN", "0.0.0.0:2525")?,
            api_listen: addr("MAIL_API_LISTEN", "0.0.0.0:8081")?,
            web_listen: addr("MAIL_WEB_LISTEN", "0.0.0.0:8080")?,
            api_secret: var_or("MAIL_API_SECRET", ""),
            tls_source: var_or("MAIL_TLS", "files:/data/certs"),
            tls_hosts: list(&var_or("MAIL_TLS_HOSTS", &hostname)),
            max_message: var_or("MAIL_MAX_MESSAGE", "52428800").parse().context("invalid MAIL_MAX_MESSAGE (bytes)")?,
            max_recipients: var_or("MAIL_MAX_RECIPIENTS", "100").parse().context("invalid MAIL_MAX_RECIPIENTS")?,
            dnsbl: list(&var_or("MAIL_DNSBL", "zen.spamhaus.org,bl.spamcop.net,psbl.surriel.com")),
            dns: var_or("MAIL_DNS", "system"),
            mta_sts_mode: var_or("MAIL_MTA_STS_MODE", "testing"),
            postmaster: var("MAIL_POSTMASTER").map_or_else(|| default_postmaster(&hostname), |v| v.trim().to_ascii_lowercase()),
            trusted_networks: list(&var_or("MAIL_TRUSTED_NETWORKS", "127.0.0.0/8,::1/128")),
            default_quota: var_or("MAIL_DEFAULT_QUOTA", "5368709120").parse().context("invalid MAIL_DEFAULT_QUOTA (bytes)")?,
            default_lang,
            hostname,
        })
    }

    /// Valeurs de test : données dans `dir`, ports éphémères, certificat autosigné, DNS hors ligne
    pub fn test(dir: &std::path::Path) -> Self {
        Self {
            hostname: "mail.test".into(),
            data_dir: dir.to_path_buf(),
            smtp_listen: "127.0.0.1:0".parse().unwrap(),
            api_listen: "127.0.0.1:0".parse().unwrap(),
            web_listen: "127.0.0.1:0".parse().unwrap(),
            api_secret: "secret-de-test-secret-de-test-0123456789".into(),
            tls_source: "self-signed".into(),
            tls_hosts: vec!["mail.test".into()],
            max_message: 10 << 20,
            max_recipients: 100,
            dnsbl: vec![],
            dns: "none".into(),
            mta_sts_mode: "testing".into(),
            postmaster: "postmaster@test.local".into(),
            trusted_networks: vec![],
            default_quota: 0,
            default_lang: Lang::En,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn server(vars: &[(&str, &str)]) -> Result<Config> {
        Config::server(|n| vars.iter().find(|(k, _)| *k == n).map(|(_, v)| v.to_string()))
    }

    #[test]
    fn all_missing_variables_in_one_message() {
        let e = server(&[]).err().unwrap().to_string();
        assert!(e.contains("MAIL_HOSTNAME") && e.contains("MAIL_API_SECRET"), "{e}");
        let e = server(&[("MAIL_HOSTNAME", "mail.example.com"), ("MAIL_API_SECRET", "short")]).err().unwrap().to_string();
        assert!(!e.contains("MAIL_HOSTNAME") && e.contains("MAIL_API_SECRET"), "{e}");
        // Command line: nothing is required
        let c = Config::read(|_| None).unwrap();
        assert!(c.hostname.is_empty() && c.tls_hosts.is_empty() && c.postmaster.is_empty());
    }

    #[test]
    fn default_language() {
        let lang =
            |v: Option<&str>| Config::read(|n| v.filter(|_| n == "HUB_DEFAULT_LANG").map(str::to_string)).map(|c| c.default_lang);
        assert_eq!((lang(None).unwrap(), lang(Some("")).unwrap()), (Lang::En, Lang::En));
        assert_eq!((lang(Some("en")).unwrap(), lang(Some(" fr ")).unwrap()), (Lang::En, Lang::Fr));
        assert!(lang(Some("de")).unwrap_err().to_string().contains("HUB_DEFAULT_LANG"));
    }

    #[test]
    fn defaults_follow_the_host_name() {
        let c = server(&[("MAIL_HOSTNAME", "Mail.Example.com"), ("MAIL_API_SECRET", SECRET)]).unwrap();
        assert_eq!(c.hostname, "mail.example.com");
        assert_eq!(c.tls_hosts, ["mail.example.com"]);
        assert_eq!(c.postmaster, "postmaster@example.com");
        let c = server(&[
            ("MAIL_HOSTNAME", "mail.example.com"),
            ("MAIL_API_SECRET", SECRET),
            ("MAIL_TLS_HOSTS", "mail.example.com, mail.example.org"),
            ("MAIL_POSTMASTER", "Admin@example.org"),
        ])
        .unwrap();
        assert_eq!(c.tls_hosts, ["mail.example.com", "mail.example.org"]);
        assert_eq!(c.postmaster, "admin@example.org");
        assert_eq!(default_postmaster("example.com"), "postmaster@example.com");
    }
}
