//! Configuration, read from environment variables. Nothing here is specific to one installation: what has no neutral
//! default is required, and every missing or invalid variable is reported in one message.

use crate::i18n::Lang;
use anyhow::{Result, bail};
use std::fmt::Display;
use std::path::PathBuf;
use std::str::FromStr;

/// Pas de `Debug` : la configuration contient des secrets (client OIDC, session, jetons)
#[derive(Clone)]
pub struct Config {
    pub public_url: String,
    /// Name shown in titles, header, login page, OpenGraph, user agents and WebDAV realm (`SITE_NAME`)
    pub site_name: String,
    /// Domain suggested for new stacks (`BASE_DOMAIN`, else `PUBLIC_URL`'s host without its first label); may be empty
    pub base_domain: String,
    /// Language when neither the `lang` cookie nor Accept-Language decides (`HUB_DEFAULT_LANG`)
    pub default_lang: Lang,
    /// Slug de l'app du hub chez le serveur d'identité (masquée de la liste des services)
    pub oidc_slug: String,
    pub client_id: String,
    pub client_secret: String,
    pub session_secret: String,
    /// Émetteur OIDC public (navigateur)
    pub oidc_issuer: String,
    /// Back-channel (réseau Docker, sans Cloudflare) : /token, /userinfo, /jwks
    pub idp_internal_url: String,
    pub idp_api_url: String,
    pub idp_api_token: String,
    /// The identity server runs in this process (`boot::builtin_identity`)
    pub builtin_identity: bool,
    /// Ways to sign in that are on. A separate identity server does not tell: Discord, as it always was
    pub discord_login: bool,
    pub password_login: bool,
    pub agent_socket: PathBuf,
    /// Empty = no host agent: stacks, monitoring, GitHub apps and ID lists are off
    pub agent_token: String,
    pub cdn_dir: PathBuf,
    /// Empty = no CDN: no Files page, no CDN or WebDAV route, `cdn_dir` untouched
    pub cdn_public_url: String,
    pub cdn_max_bytes: u64,
    /// Secret du miroir nginx (compteur de vues) ; vide = compteur désactivé
    pub cdn_hit_secret: String,
    /// Nettoyage périodique du CDN (expirés, corbeille, uploads abandonnés) ; coupé sur une instance de test qui
    /// partage les données d'une autre (`CDN_CLEANUP=0`)
    pub cdn_cleanup: bool,
    /// Données propres au hub (jetons du webmail, `mail.db`) ; absent ou illisible = jetons en mémoire seulement
    pub data_dir: Option<PathBuf>,
    /// Stalwart par le réseau Docker interne (JMAP, sans Traefik ni Cloudflare)
    pub mail_jmap_url: String,
    /// Client OIDC public dont Stalwart exige l'audience (`requireAudience`) ; ses redirections doivent autoriser
    /// `{PUBLIC_URL}/api/mail/callback`. Vide = webmail coupé (routes absentes, pas de lien Mail)
    pub mail_client_id: String,
    /// Serveur mail du hub (`hub mail serve`, conteneur `mail`) : API interne JMAP + gestion, ex. `http://mail:8081`.
    /// Vide = tout passe par Stalwart (chemin OIDC ci-dessus et agent)
    pub mail_api_url: String,
    /// Secret dédié partagé avec le serveur mail (`MAIL_API_SECRET` des deux côtés ; jamais SESSION_SECRET)
    pub mail_api_secret: String,
    /// Domaines dont les boîtes passent par le serveur mail du hub (`*` = tous : bascule complète, la gestion des
    /// boîtes aussi) ; les autres restent sur Stalwart
    pub mail_hub_domains: Vec<String>,
    /// Technical mailboxes left out of the admin Mail tab (`MAIL_HIDDEN_ACCOUNTS`), lowercase
    pub mail_hidden_accounts: Vec<String>,
    /// Page where users manage their filters and rules, linked from the webmail; empty = no link
    pub mail_account_url: String,
    pub port: u16,
}

/// Reads variables (an empty one counts as unset) and collects every problem instead of stopping at the first
struct Vars<F> {
    get: F,
    missing: Vec<&'static str>,
    invalid: Vec<String>,
}

impl<F: Fn(&str) -> Option<String>> Vars<F> {
    fn opt(&self, name: &str) -> Option<String> {
        (self.get)(name).filter(|v| !v.trim().is_empty())
    }

    fn or(&self, name: &str, default: &str) -> String {
        self.opt(name).unwrap_or_else(|| default.to_string())
    }

    fn required(&mut self, name: &'static str) -> String {
        self.opt(name).unwrap_or_else(|| {
            self.missing.push(name);
            String::new()
        })
    }

    fn required_unless(&mut self, optional: bool, name: &'static str) -> String {
        if optional { self.or(name, "") } else { self.required(name) }
    }

    fn parsed<T: FromStr<Err: Display>>(&mut self, name: &str, default: T) -> T {
        match self.opt(name).map(|v| v.trim().parse()) {
            None => default,
            Some(Ok(v)) => v,
            Some(Err(e)) => {
                self.invalid.push(format!("{name}: {e}"));
                default
            }
        }
    }

    /// `value` read from `name`: empty, or an absolute http(s) URL
    fn url(&mut self, name: &str, value: String) -> String {
        let ok = url::Url::parse(&value).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host());
        if !value.is_empty() && !ok {
            self.invalid.push(format!("{name}: must be an absolute URL such as https://hub.example.com"));
        }
        value
    }

    /// Comma-separated list, lowercase
    fn list(&self, name: &str) -> Vec<String> {
        self.or(name, "").split(',').map(|d| d.trim().to_ascii_lowercase()).filter(|d| !d.is_empty()).collect()
    }
}

/// `hub.example.com` → `example.com`; a bare domain or `localhost` stays as it is, an IP address gives nothing
fn base_domain_of(public_url: &str) -> String {
    let Ok(url) = url::Url::parse(public_url) else { return String::new() };
    let Some(host) = url.domain() else { return String::new() };
    match host.split_once('.') {
        Some((_, parent)) if parent.contains('.') => parent.to_string(),
        _ => host.to_string(),
    }
}

impl Config {
    /// With the built-in identity server, what `boot` generates or provisions may be left empty here
    pub fn from_vars(get: crate::boot::Get) -> Result<Self> {
        let builtin = crate::boot::builtin_identity(get);
        let trim = |s: String| s.trim().trim_end_matches('/').to_string();
        let mut v = Vars { get, missing: vec![], invalid: vec![] };
        let public_url = trim(v.required("PUBLIC_URL"));
        let public_url = v.url("PUBLIC_URL", public_url);
        let oidc_issuer = v.required("IDP_ISSUER");
        let oidc_issuer = v.url("IDP_ISSUER", oidc_issuer);
        let cdn_public_url = trim(v.or("CDN_PUBLIC_URL", ""));
        let cdn_public_url = v.url("CDN_PUBLIC_URL", cdn_public_url);
        let mail_account_url = v.or("MAIL_ACCOUNT_URL", "");
        let mail_account_url = v.url("MAIL_ACCOUNT_URL", mail_account_url);
        let mail_api_url = trim(v.or("MAIL_API_URL", ""));
        let mail_api_secret = v.or("MAIL_API_SECRET", "");
        if !mail_api_url.is_empty() && mail_api_secret.len() < 32 {
            v.invalid.push("MAIL_API_SECRET: at least 32 characters are required when MAIL_API_URL is set".into());
        }
        let slug = v.or("OIDC_SLUG", "hub");
        let client_id = if builtin { v.or("OIDC_CLIENT_ID", &slug) } else { v.required("OIDC_CLIENT_ID") };
        let client_secret = v.required_unless(builtin, "OIDC_CLIENT_SECRET");
        let session_secret = v.required_unless(builtin, "SESSION_SECRET");
        let idp_api_token = v.required_unless(builtin, "IDP_API_TOKEN");
        let cfg = Self {
            site_name: v.or("SITE_NAME", "Hub").trim().to_string(),
            base_domain: v.opt("BASE_DOMAIN").map_or_else(|| base_domain_of(&public_url), |d| d.trim().to_ascii_lowercase()),
            default_lang: v.parsed("HUB_DEFAULT_LANG", Lang::En),
            public_url,
            oidc_slug: slug,
            client_id,
            client_secret,
            session_secret,
            oidc_issuer,
            idp_internal_url: trim(v.or("IDP_INTERNAL_URL", "http://auth:8081")),
            idp_api_url: trim(v.or("IDP_API_URL", "http://auth:8081/api/v1")),
            idp_api_token,
            builtin_identity: builtin,
            discord_login: true,
            password_login: false,
            agent_socket: v.or("HUB_AGENT_SOCKET", "/run/hub-agent/agent.sock").into(),
            agent_token: v.or("HUB_AGENT_TOKEN", ""),
            cdn_dir: v.or("CDN_DIR", "/cdn").into(),
            cdn_public_url,
            cdn_max_bytes: v.parsed("CDN_MAX_BYTES", 2 << 30),
            cdn_hit_secret: v.or("CDN_HIT_SECRET", ""),
            cdn_cleanup: v.or("CDN_CLEANUP", "1") != "0",
            data_dir: Some(v.or("HUB_DATA_DIR", "/data").into()),
            mail_jmap_url: trim(v.or("MAIL_JMAP_URL", "http://stalwart:8080")),
            mail_client_id: v.or("MAIL_CLIENT_ID", ""),
            mail_api_url,
            mail_api_secret,
            mail_hub_domains: v.list("MAIL_HUB_DOMAINS"),
            mail_hidden_accounts: v.list("MAIL_HIDDEN_ACCOUNTS"),
            mail_account_url,
            port: v.parsed("PORT", 3000),
        };
        let mut problems = Vec::new();
        if !v.missing.is_empty() {
            problems.push(format!("missing required environment variables: {}", v.missing.join(", ")));
        }
        if let Some(name) = crate::boot::EXTERNAL_IDENTITY.iter().find(|n| !builtin && v.opt(n).is_some())
            && v.missing.iter().any(|m| crate::boot::EXTERNAL_IDENTITY.contains(m) || *m == "SESSION_SECRET")
        {
            problems.push(format!(
                "{name} is set without IDP_SECRET_KEY: this hub signs in through a separate identity server, whose variables \
                 are all required. To use the built-in one instead, set none of {}",
                crate::boot::EXTERNAL_IDENTITY.join(", ")
            ));
        }
        problems.extend(v.invalid);
        if !problems.is_empty() {
            bail!("invalid configuration\n  - {}", problems.join("\n  - "));
        }
        Ok(cfg)
    }

    /// Something of the hub's own OIDC client or API token has to come from the built-in identity server
    pub fn provision(&self) -> bool {
        self.builtin_identity && (self.client_secret.is_empty() || self.idp_api_token.is_empty())
    }

    /// Account page of the identity server: password, Discord link
    pub fn account_url(&self) -> String {
        format!("{}/account", self.oidc_issuer.trim_end_matches('/'))
    }

    /// Host agent module: stacks, monitoring, stack part of Services, GitHub apps, ID lists
    pub fn agent(&self) -> bool {
        !self.agent_token.is_empty()
    }

    /// CDN module: Files page, upload API, share pages, WebDAV
    pub fn cdn(&self) -> bool {
        !self.cdn_public_url.is_empty()
    }

    /// Mailbox management (admin Mail tab): the hub's mail server once it has every domain, else Stalwart through the
    /// host agent
    pub fn mail_admin(&self) -> bool {
        self.mail_full() || (self.webmail() && self.agent())
    }

    /// Active modules, as the SPA knows them (`Module` in web/src/lib/site.ts)
    pub fn modules(&self) -> Vec<&'static str> {
        [("agent", self.agent()), ("cdn", self.cdn()), ("mail", self.webmail()), ("mailAdmin", self.mail_admin())]
            .into_iter()
            .filter_map(|(name, on)| on.then_some(name))
            .collect()
    }

    /// Site name safe inside an HTTP header or a quoted string
    pub fn header_name(&self) -> String {
        let s = header_safe(&self.site_name);
        if s.is_empty() { "Hub".into() } else { s }
    }

    /// User agent of outgoing requests: `Hub (hub.example.com)`
    pub fn user_agent(&self) -> String {
        format!("{} ({})", self.header_name(), header_safe(host_of(&self.public_url)))
    }

    /// CDN host, shown on its share pages
    pub fn cdn_host(&self) -> &str {
        host_of(&self.cdn_public_url)
    }

    pub fn redirect_uri(&self) -> String {
        format!("{}/api/auth/callback", self.public_url)
    }

    /// Webmail actif : chemin Stalwart (client OIDC) ou serveur mail du hub
    pub fn webmail(&self) -> bool {
        !self.mail_client_id.is_empty() || self.mail_api()
    }

    pub fn mail_api(&self) -> bool {
        !self.mail_api_url.is_empty() && !self.mail_api_secret.is_empty()
    }

    /// Cette boîte (adresse liée au compte) passe-t-elle par le serveur mail du hub ?
    pub fn mail_on_hub(&self, mailbox: &str) -> bool {
        let domain = mailbox.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase()).unwrap_or_default();
        self.mail_api() && self.mail_hub_domains.iter().any(|d| d == "*" || (*d == domain && !domain.is_empty()))
    }

    /// Bascule complète (`MAIL_HUB_DOMAINS=*`) : la gestion des boîtes va aussi au serveur mail du hub
    pub fn mail_full(&self) -> bool {
        self.mail_api() && self.mail_hub_domains.iter().any(|d| d == "*")
    }

    /// Lien Mail pour une boîte liée : serveur du hub, ou Stalwart si son client OIDC est configuré
    pub fn webmail_for(&self, mailbox: &str) -> bool {
        self.mail_on_hub(mailbox) || !self.mail_client_id.is_empty()
    }

    pub fn authorize_url(&self) -> String {
        format!("{}/authorize", self.oidc_issuer.trim_end_matches('/'))
    }

    pub fn logout_url(&self) -> String {
        let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
        format!(
            "{}/logout?client_id={}&post_logout_redirect_uri={}",
            self.oidc_issuer.trim_end_matches('/'),
            enc(&self.client_id),
            enc(&format!("{}/login", self.public_url))
        )
    }

    /// Valeurs de test (pas d'environnement). Dossier CDN propre à chaque appel, créé par `Cdn::open_dir` : les tests
    /// tournent en parallèle, et deux migrations simultanées d'une même `cdn.db` échouent (« duplicate column name »)
    #[cfg(test)]
    pub fn test() -> Self {
        Self {
            public_url: "https://hub.test".into(),
            site_name: "Hub".into(),
            base_domain: "hub.test".into(),
            // Most tests check the French texts; the real default is tested in `default_language`
            default_lang: Lang::Fr,
            oidc_slug: "hub".into(),
            client_id: "client".into(),
            client_secret: "secret".into(),
            session_secret: "session-secret".into(),
            oidc_issuer: "https://id.test".into(),
            idp_internal_url: "http://127.0.0.1:9".into(),
            idp_api_url: "http://127.0.0.1:9/api/v1".into(),
            idp_api_token: "t".into(),
            builtin_identity: false,
            discord_login: true,
            password_login: false,
            agent_socket: "/nonexistent/agent.sock".into(),
            agent_token: "t".into(),
            cdn_dir: std::env::temp_dir().join(format!("hub-test-cdn-{}", crate::cdn::new_id(8))),
            cdn_public_url: "https://cdn.test".into(),
            cdn_max_bytes: 1 << 20,
            cdn_hit_secret: "hit".into(),
            cdn_cleanup: false,
            data_dir: None,
            mail_jmap_url: "http://127.0.0.1:9".into(),
            mail_client_id: "stalwart-webui".into(),
            mail_api_url: String::new(),
            mail_api_secret: String::new(),
            mail_hub_domains: vec![],
            mail_hidden_accounts: vec![],
            mail_account_url: String::new(),
            port: 0,
        }
    }
}

/// `https://cdn.example.com` → `cdn.example.com` (port and path kept)
pub fn host_of(url: &str) -> &str {
    url.split_once("://").map_or(url, |(_, rest)| rest)
}

/// Printable ASCII without quote or backslash
fn header_safe(s: &str) -> String {
    let s: String = s.chars().filter(|c| (c.is_ascii_graphic() || *c == ' ') && !"\"\\".contains(*c)).collect();
    s.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED: [(&str, &str); 6] = [
        ("PUBLIC_URL", "https://hub.example.com/"),
        ("IDP_ISSUER", "https://id.example.com"),
        ("OIDC_CLIENT_ID", "hub"),
        ("OIDC_CLIENT_SECRET", "secret"),
        ("SESSION_SECRET", "session"),
        ("IDP_API_TOKEN", "token"),
    ];

    fn load(extra: &[(&str, &str)]) -> Result<Config> {
        let vars: Vec<_> = extra.iter().chain(&REQUIRED).copied().collect();
        Config::from_vars(&|name| vars.iter().find(|(k, _)| *k == name).map(|(_, v)| v.to_string()))
    }

    #[test]
    fn missing_variables_in_one_message() {
        // Nothing set: the built-in identity server, which needs two addresses only
        let e = Config::from_vars(&|_| None).err().unwrap().to_string();
        assert_eq!(e, "invalid configuration\n  - missing required environment variables: PUBLIC_URL, IDP_ISSUER");
        // A separate identity server: every variable is required, as always
        let e = Config::from_vars(&|n| (n == "IDP_API_URL").then(|| "http://auth:8081/api/v1".into())).err().unwrap().to_string();
        let all = REQUIRED.map(|(k, _)| k).join(", ");
        assert!(e.starts_with(&format!("invalid configuration\n  - missing required environment variables: {all}\n")), "{e}");
        assert!(e.contains("IDP_API_URL is set without IDP_SECRET_KEY"), "{e}");
        // An empty value (`PUBLIC_URL=` in a .env) is missing too; other problems are in the same message
        let e = load(&[("PUBLIC_URL", ""), ("IDP_ISSUER", "id.example.com"), ("HUB_DEFAULT_LANG", "de"), ("PORT", "x")]);
        let e = e.err().unwrap().to_string();
        assert!(e.contains("variables: PUBLIC_URL\n") && e.contains("IDP_ISSUER: must be"), "{e}");
        assert!(e.contains("HUB_DEFAULT_LANG: ") && e.contains("PORT: "), "{e}");
        let e = load(&[("MAIL_API_URL", "http://mail:8081")]).err().unwrap().to_string();
        assert!(e.contains("MAIL_API_SECRET"), "{e}");
    }

    #[test]
    fn neutral_defaults() {
        let c = load(&[]).unwrap();
        assert_eq!((c.public_url.as_str(), c.site_name.as_str()), ("https://hub.example.com", "Hub"));
        assert_eq!((c.base_domain.as_str(), c.default_lang), ("example.com", Lang::En));
        assert_eq!((c.cdn_max_bytes, c.port), (2_147_483_648, 3000));
        assert!(c.modules().is_empty() && c.mail_hidden_accounts.is_empty() && c.mail_account_url.is_empty());
        assert_eq!(c.user_agent(), "Hub (hub.example.com)");
    }

    #[test]
    fn modules_follow_their_variables() {
        let modules = |extra: &[(&str, &str)]| load(extra).unwrap().modules();
        assert_eq!(modules(&[("HUB_AGENT_TOKEN", "t")]), ["agent"]);
        assert_eq!(modules(&[("CDN_PUBLIC_URL", "https://cdn.example.com")]), ["cdn"]);
        // Mailboxes are managed through the agent (Stalwart) or by the hub's mail server
        assert_eq!(modules(&[("MAIL_CLIENT_ID", "webmail")]), ["mail"]);
        assert_eq!(modules(&[("MAIL_CLIENT_ID", "webmail"), ("HUB_AGENT_TOKEN", "t")]), ["agent", "mail", "mailAdmin"]);
        let hub = [("MAIL_API_URL", "http://mail:8081"), ("MAIL_API_SECRET", "0123456789abcdef0123456789abcdef")];
        assert_eq!(modules(&hub), ["mail"]);
        assert_eq!(modules(&[hub[0], hub[1], ("MAIL_HUB_DOMAINS", "*")]), ["mail", "mailAdmin"]);
    }

    #[test]
    fn site_name_and_domain() {
        let c =
            load(&[("SITE_NAME", "Café \"A\""), ("BASE_DOMAIN", "Example.org"), ("MAIL_HIDDEN_ACCOUNTS", "Admin@example.com, ")]);
        let c = c.unwrap();
        assert_eq!((c.site_name.as_str(), c.header_name().as_str()), ("Café \"A\"", "Caf A"));
        assert_eq!((c.base_domain.as_str(), c.mail_hidden_accounts), ("example.org", vec!["admin@example.com".to_string()]));
        for (url, base) in [
            ("https://example.com", "example.com"),
            ("https://a.hub.example.com:8443", "hub.example.com"),
            ("http://localhost:3000", "localhost"),
            ("http://192.0.2.1", ""),
        ] {
            assert_eq!(base_domain_of(url), base, "{url}");
        }
    }
}
