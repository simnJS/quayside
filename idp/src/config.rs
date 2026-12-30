use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use url::Url;

use crate::db::NewDb;
use crate::i18n::Lang;

/// Shortest IDP_SETUP_TOKEN accepted
pub const SETUP_TOKEN_MIN: usize = 16;

/// Durées (secondes).
pub const AUTH_CODE_TTL: i64 = 60;
pub const ACCESS_TOKEN_TTL: i64 = 3600;
pub const REFRESH_TOKEN_TTL: i64 = 30 * 86400;
/// Durée de vie maximale d'une famille de jetons de rafraîchissement (au-delà : reconnexion).
pub const REFRESH_FAMILY_MAX: i64 = 90 * 86400;
pub const SESSION_TTL: i64 = 7 * 86400;
pub const FA_SESSION_TTL: i64 = 24 * 3600;
pub const FA_TICKET_TTL: i64 = 60;
/// Cookie d'état posé sur l'hôte protégé le temps de la connexion (lie le ticket au navigateur).
pub const FA_STATE_TTL: i64 = 600;
pub const LOGIN_STATE_TTL: i64 = 600;
/// Time to choose a new password after signing in with a temporary one
pub const PASSWORD_CHANGE_TTL: i64 = 600;
/// Rotation automatique de la clé de signature, et durée de publication de l'ancienne clé dans le JWKS.
pub const KEY_ROTATION_AGE: i64 = 90 * 86400;
pub const KEY_OVERLAP: i64 = 7 * 86400;
pub const EVENTS_RETENTION: i64 = 180 * 86400;

/// No `Debug`: holds secrets.
#[derive(Clone)]
pub struct Config {
    /// https://id.example.com (no trailing /): OIDC issuer and host of the sign-in pages.
    pub issuer: String,
    pub issuer_host: String,
    /// Hosts redirected to the issuer (former names).
    pub alias_hosts: Vec<String>,
    /// Where a sign-in without destination lands: IDP_HOME_URL, else PUBLIC_URL, else the account page.
    pub home_url: String,
    pub secret_key: Vec<u8>,
    /// SQLite file (`:memory:` for the tests)
    pub database_path: String,
    pub new_db: NewDb,
    pub public_listen: String,
    pub internal_listen: String,
    /// `None`: Discord sign-in off
    pub discord: Option<DiscordConfig>,
    /// Sign-in with a username and a password (IDP_PASSWORD_LOGIN)
    pub password_login: bool,
    /// IDP_SETUP_TOKEN: chosen setup token, instead of a random one printed in the logs
    pub setup_token: Option<String>,
    /// Name shown on every page and in the Basic realm (SITE_NAME)
    pub site_name: String,
    /// Language of the pages until the visitor picks one (HUB_DEFAULT_LANG)
    pub default_lang: Lang,
    /// `typ` of the JWT access tokens (RFC 9068: at+jwt).
    pub access_token_typ: String,
    /// Who to contact to get access ("access denied" pages); `None` = "an administrator"
    pub contact: Option<String>,
}

#[derive(Clone)]
pub struct DiscordConfig {
    pub client_id: String,
    pub client_secret: String,
    pub auth_url: String,
    pub token_url: String,
    pub api_url: String,
}

impl DiscordConfig {
    pub fn new(client_id: String, client_secret: String) -> Self {
        Self {
            client_id,
            client_secret,
            auth_url: "https://discord.com/oauth2/authorize".into(),
            token_url: "https://discord.com/api/oauth2/token".into(),
            api_url: "https://discord.com/api".into(),
        }
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// `IDP_DATABASE_PATH`, else `idp.db` in the hub's data (`HUB_DATA_DIR`, `/data` by default).
pub fn database_path() -> String {
    database_path_from(&env)
}

fn database_path_from(get: &dyn Fn(&str) -> Option<String>) -> String {
    let var = |n: &str| get(n).filter(|v| !v.is_empty());
    var("IDP_DATABASE_PATH").unwrap_or_else(|| {
        let dir = var("HUB_DATA_DIR").unwrap_or_else(|| "/data".into());
        format!("{}/idp.db", dir.trim_end_matches('/'))
    })
}

impl Config {
    /// `None` without `IDP_SECRET_KEY`: the hub passes the one it generated on a fresh install.
    pub fn from_env() -> Result<Option<Self>> {
        Self::from_vars(&env)
    }

    /// `from_env` with any source of variables. An empty variable counts as absent.
    pub fn from_vars(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<Self>> {
        let var = |n: &str| get(n).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let Some(secret_b64) = var("IDP_SECRET_KEY") else { return Ok(None) };
        let secret_key = STANDARD.decode(secret_b64).context("IDP_SECRET_KEY: invalid base64")?;
        let issuer = var("IDP_ISSUER").context(
            "IDP_ISSUER is required with the built-in identity server: public address of the sign-in pages (https://id.example.com)",
        )?;
        let discord = match (var("DISCORD_CLIENT_ID"), var("DISCORD_CLIENT_SECRET")) {
            (Some(id), Some(secret)) => Some(DiscordConfig::new(id, secret)),
            (None, None) => None,
            (Some(_), None) => {
                bail!("DISCORD_CLIENT_ID is set but DISCORD_CLIENT_SECRET is missing: set both, or neither to turn Discord off")
            }
            (None, Some(_)) => {
                bail!("DISCORD_CLIENT_SECRET is set but DISCORD_CLIENT_ID is missing: set both, or neither to turn Discord off")
            }
        };
        let mut c = Self::build(&issuer, secret_key, database_path_from(get), discord)?;
        c.password_login = match var("IDP_PASSWORD_LOGIN").as_deref() {
            None | Some("1") => true,
            Some("0") => false,
            Some(v) => bail!("IDP_PASSWORD_LOGIN: 0 or 1 expected, not {v:?}"),
        };
        if !c.password_login && c.discord.is_none() {
            bail!("no way to sign in: IDP_PASSWORD_LOGIN=0 needs DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET");
        }
        if let Some(lang) = var("HUB_DEFAULT_LANG") {
            c.default_lang = Lang::parse(&lang).with_context(|| format!("HUB_DEFAULT_LANG: en or fr expected, not {lang:?}"))?;
        }
        if let Some(name) = var("SITE_NAME") {
            if name.chars().count() > 60 || name.chars().any(char::is_control) {
                bail!("SITE_NAME: at most 60 characters, on one line");
            }
            c.site_name = name;
        }
        if let Some(home) = var("IDP_HOME_URL").or_else(|| var("PUBLIC_URL")) {
            if !Url::parse(&home).is_ok_and(|u| matches!(u.scheme(), "https" | "http") && u.has_host()) {
                bail!("IDP_HOME_URL / PUBLIC_URL: https URL expected, not {home:?}");
            }
            c.home_url = home;
        }
        if let Some(token) = var("IDP_SETUP_TOKEN") {
            if token.len() < SETUP_TOKEN_MIN {
                bail!("IDP_SETUP_TOKEN: at least {SETUP_TOKEN_MIN} characters (openssl rand -base64 24)");
            }
            c.setup_token = Some(token);
        }
        c.new_db = if var("IDP_ALLOW_NEW_DB").as_deref() == Some("1") {
            NewDb::Always
        } else if var("IDP_API_TOKEN").is_some_and(|t| t.starts_with("idp_")) {
            // Only an existing database issues these tokens. The marker beside the file cannot tell a volume that is not
            // mounted (it is missing too): this does.
            NewDb::Never
        } else {
            NewDb::IfFresh
        };
        if let Some(v) = var("IDP_ALIAS_HOSTS") {
            c.alias_hosts = v.split(',').map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty()).collect();
        }
        c.public_listen = var("IDP_PUBLIC_LISTEN").unwrap_or(c.public_listen);
        c.internal_listen = var("IDP_INTERNAL_LISTEN").unwrap_or(c.internal_listen);
        c.access_token_typ = var("IDP_ACCESS_TOKEN_TYP").unwrap_or(c.access_token_typ);
        c.contact = var("IDP_CONTACT");
        Ok(Some(c))
    }

    pub fn build(issuer: &str, secret_key: Vec<u8>, database_path: String, discord: Option<DiscordConfig>) -> Result<Self> {
        let issuer = issuer.trim_end_matches('/').to_string();
        let url = Url::parse(&issuer).context("IDP_ISSUER: invalid URL")?;
        if url.scheme() != "https" && url.host_str() != Some("localhost") {
            bail!("IDP_ISSUER must be https");
        }
        if url.path() != "/" || url.query().is_some() {
            bail!("IDP_ISSUER: origin only (https://host), without a path");
        }
        if secret_key.len() < 32 {
            bail!("IDP_SECRET_KEY: at least 32 bytes (openssl rand -base64 48)");
        }
        Ok(Self {
            issuer_host: url.host_str().unwrap_or_default().to_ascii_lowercase(),
            home_url: format!("{issuer}/account"),
            issuer,
            alias_hosts: vec![],
            secret_key,
            new_db: NewDb::IfFresh,
            database_path,
            public_listen: "0.0.0.0:8080".into(),
            internal_listen: "0.0.0.0:8081".into(),
            discord,
            password_login: true,
            setup_token: None,
            site_name: "Hub".into(),
            default_lang: Lang::En,
            access_token_typ: "at+jwt".into(),
            contact: None,
        })
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.issuer, path)
    }

    pub fn discord_redirect_uri(&self) -> String {
        self.url("/callback/discord")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(vars: &[(&str, &str)]) -> Result<Option<Config>> {
        let key = STANDARD.encode([42u8; 48]);
        let mut all = vec![("IDP_SECRET_KEY", key.as_str()), ("IDP_ISSUER", "https://id.example.com")];
        all.retain(|(k, _)| !vars.iter().any(|(n, _)| n == k));
        all.extend_from_slice(vars);
        Config::from_vars(&|n| all.iter().find(|(k, _)| *k == n).map(|(_, v)| v.to_string()))
    }

    fn error(vars: &[(&str, &str)]) -> String {
        format!("{:#}", load(vars).err().expect("startup refused"))
    }

    #[test]
    fn defaults_of_a_password_only_install() {
        let c = load(&[("PUBLIC_URL", "https://hub.example.com")]).unwrap().unwrap();
        assert!(c.discord.is_none() && c.password_login);
        assert_eq!((c.site_name.as_str(), c.default_lang, c.new_db), ("Hub", Lang::En, NewDb::IfFresh));
        assert_eq!(c.home_url, "https://hub.example.com");
        assert_eq!(c.database_path, "/data/idp.db");
        let c =
            load(&[("PUBLIC_URL", "https://hub.example.com"), ("IDP_HOME_URL", "https://home.example.com")]).unwrap().unwrap();
        assert_eq!(c.home_url, "https://home.example.com", "IDP_HOME_URL wins");
        assert_eq!(load(&[]).unwrap().unwrap().home_url, "https://id.example.com/account");
        let c = load(&[("SITE_NAME", " My place "), ("HUB_DEFAULT_LANG", "fr")]).unwrap().unwrap();
        assert_eq!((c.site_name.as_str(), c.default_lang), ("My place", Lang::Fr));
        assert!(load(&[("IDP_SECRET_KEY", "")]).unwrap().is_none(), "no key: identity server off");
    }

    #[test]
    fn refusals_name_the_variable() {
        assert!(error(&[("IDP_ISSUER", "")]).contains("IDP_ISSUER is required"));
        assert!(error(&[("IDP_ISSUER", "http://id.example.com")]).contains("https"));
        assert!(error(&[("DISCORD_CLIENT_ID", "1")]).contains("DISCORD_CLIENT_SECRET is missing"));
        assert!(error(&[("DISCORD_CLIENT_SECRET", "s")]).contains("DISCORD_CLIENT_ID is missing"));
        assert!(error(&[("IDP_PASSWORD_LOGIN", "0")]).contains("no way to sign in"));
        assert!(error(&[("IDP_PASSWORD_LOGIN", "no")]).contains("IDP_PASSWORD_LOGIN"));
        assert!(error(&[("HUB_DEFAULT_LANG", "de")]).contains("HUB_DEFAULT_LANG"));
        assert!(error(&[("SITE_NAME", "a\nb")]).contains("SITE_NAME"));
        assert!(error(&[("PUBLIC_URL", "hub.example.com")]).contains("PUBLIC_URL"));
        let e = error(&[("IDP_SETUP_TOKEN", "short-secret")]);
        assert!(e.contains("IDP_SETUP_TOKEN") && !e.contains("short-secret"), "{e}");
        let discord = [("DISCORD_CLIENT_ID", "1"), ("DISCORD_CLIENT_SECRET", "s"), ("IDP_PASSWORD_LOGIN", "0")];
        let c = load(&discord).unwrap().unwrap();
        assert!(c.discord.is_some() && !c.password_login);
    }

    #[test]
    fn an_issued_api_token_proves_a_database_existed() {
        assert_eq!(load(&[("IDP_API_TOKEN", "idp_abc")]).unwrap().unwrap().new_db, NewDb::Never);
        let c = load(&[("IDP_API_TOKEN", "idp_abc"), ("IDP_ALLOW_NEW_DB", "1")]).unwrap().unwrap();
        assert_eq!(c.new_db, NewDb::Always);
    }
}
