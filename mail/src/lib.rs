//! Serveur mail du hub (remplace Stalwart) : `hub mail <commande>`, dans son propre conteneur.
//!
//! - SMTP entrant sur le port 25 (`smtp/`) : STARTTLS, SPF / DKIM / DMARC / iprev (mail-auth), refus des destinataires
//!   inconnus, jamais de relais, limites de taille et de débit, bannissement des scanners, refus des LF nus
//!   (SMTP smuggling), antispam (DNSBL + bayésien + règles), rapports DMARC et TLS-RPT.
//! - File d'envoi (`queue/`) : signature DKIM, MX, STARTTLS + MTA-STS, nouvelles tentatives, DSN.
//! - JMAP (`jmap/`) : le sous-ensemble qu'utilise le webmail du hub, sur une API interne que seul le hub joint
//!   (secret dédié + adresse de la boîte de l'utilisateur, jamais d'OIDC ici).
//! - Stockage (`store/`) : SQLite (WAL) pour les métadonnées, fichiers adressés par leur SHA-256 pour les messages.
//! - Gestion (`admin`) : boîtes, alias, boîtes d'équipe, partages, domaines, DKIM, appelée par le hub.
//! - Migration (`import`) : copie de toutes les boîtes de Stalwart par JMAP (dossiers, drapeaux, dates, fils).
//!
//! Pas de IMAP, de soumission SMTP authentifiée ni de ManageSieve : le webmail du hub est le seul client.

pub mod admin;
pub mod config;
pub mod deliver;
pub mod dkim;
pub mod i18n;
pub mod ids;
pub mod import;
pub mod jmap;
pub mod memory;
pub mod message;
pub mod push;
pub mod queue;
pub mod reports;
pub mod serve;
pub mod smtp;
pub mod spam;
pub mod store;
pub mod tls;
pub mod web;

#[cfg(test)]
mod banc;
#[cfg(test)]
mod e2e;

use std::process::ExitCode;
use std::sync::Arc;

/// Tout ce que partagent les sous-systèmes d'un serveur en marche (et les tests)
pub struct Ctx {
    pub cfg: config::Config,
    pub store: store::Store,
    /// Résolveur DNS + vérifications SPF / DKIM / DMARC / iprev (caches bornés)
    pub dns: mail_auth::MessageAuthenticator,
    /// Certificats du SMTP (SNI), rechargeables
    pub tls: tls::Certs,
    /// File d'envoi : réveil du livreur après une soumission
    pub queue: queue::Handle,
    /// État du SMTP entrant (bannissements, débits)
    pub smtp: smtp::Shared,
    /// Mémoire commune des demandes de l'API en cours
    pub memory: Arc<memory::Allowance>,
}

pub type SharedCtx = Arc<Ctx>;

/// Fournisseur cryptographique de rustls (aws-lc-rs) : plusieurs dépendances activent aussi ring, rustls refuse
/// alors de choisir seul. Idempotent, à appeler avant toute configuration TLS (tests compris).
pub fn init_crypto() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: hub mail <command>
  serve                                    server (SMTP, sending queue, internal JMAP API, public web)
  healthcheck                              checks that the internal API answers
  import --from <url> --key-file <file> [--accounts a,b | --domains d1,d2] [--skip a,b]
         [--sync new|mirror [--every <seconds>]] [--concurrency 1-4] [--dry-run]
                                           copies the mailboxes of a Stalwart server (JMAP, admin API key)
  import --reverse --since <RFC 3339 date> --from <url> --key-file <file> [--skip a,b] [--dry-run]
                                           pushes the messages received here back to Stalwart
  dkim new <domain> [--prefix hub]         new DKIM keys (RSA + Ed25519), prints the TXT records to publish
  dkim list | dkim check <domain>          DKIM keys and TXT records; enables the keys published in the DNS
  queue | queue retry|cancel <no.>         sending queue
  dns                                      DNS records expected for each domain
  domain list | domain add <domain>        domains
  account list | show <address> | create <address> [--group] [--name <name>] | delete <address>
  account alias add|remove <mailbox> <alias>
                                           mailboxes, aliases, members, shares
  certs --from traefik:<acme.json> --to <directory> --hosts h1,h2 [--every <seconds>]
        [--owner uid:gid] [--allow-wildcard]
                                           exports the SMTP certificates from an acme.json
Variables: see mail/README.md (serve needs MAIL_HOSTNAME and MAIL_API_SECRET)"
    );
    ExitCode::from(2)
}

/// Applique la langue par défaut de la configuration (`HUB_DEFAULT_LANG`)
fn with_language(cfg: config::Config) -> config::Config {
    i18n::init(cfg.default_lang);
    cfg
}

/// Point d'entrée de `hub mail …` (arguments après `mail`)
pub fn main(args: Vec<String>) -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_target(false)
        .init();
    init_crypto();
    let Some(cmd) = args.first().cloned() else { return usage() };
    let rest = args[1..].to_vec();
    // Peu de fils : le serveur attend surtout le réseau et SQLite (RAM minimale)
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let r = rt.block_on(async move {
        match cmd.as_str() {
            "serve" => serve::run(with_language(config::Config::from_env()?)).await,
            "healthcheck" => serve::healthcheck().await,
            "import" => import::cli(with_language(config::Config::from_env_cli()?), rest).await,
            "dkim" | "dns" | "domain" | "account" | "queue" => {
                admin::cli(with_language(config::Config::from_env_cli()?), &cmd, rest).await
            }
            "certs" => tls::export_cli(rest).await,
            _ => Err(anyhow::anyhow!("unknown command: {cmd}")),
        }
    });
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
