//! Configuration de l'agent : chemins, jeton, adresse publique du hub, stacks critiques, listes d'identifiants.
//! Chaque réglage vient d'une option ou d'une variable `HUB_AGENT_*` (et `HUB_DEFAULT_LANG`, commune avec
//! le serveur mail ; variable vide = absente), lue une fois au démarrage ; le tableau complet est dans agent/README.md.
//! Rien ici ne peut être changé par un appelant.

use crate::compose::STACK;
use crate::env_lists::{self, EnvList};
use crate::error::{Res, bail};
use crate::i18n::Lang;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const TOKEN_VAR: &str = "HUB_AGENT_TOKEN";

#[derive(clap::Args, Default)]
pub struct ConfigArgs {
    /// Root of the stacks repository: holds stacks/, and optionally scripts/ and deploy-allowlist [default: /opt/hub]
    #[arg(long, env = "HUB_AGENT_ROOT", value_name = "DIR")]
    pub root: Option<String>,
    /// Folder with one sub-folder per stack, inside the root [default: <root>/stacks]
    #[arg(long, env = "HUB_AGENT_STACKS_DIR", value_name = "DIR")]
    pub stacks_dir: Option<String>,
    /// Sources of the apps built from GitHub, given to the owner of the root [default: /var/cache/hub-agent/builds]
    #[arg(long, env = "HUB_AGENT_BUILDS_DIR", value_name = "DIR")]
    pub builds_dir: Option<String>,
    /// Deleted stacks are moved here, mode 700 [default: <state>/trash]
    #[arg(long, env = "HUB_AGENT_TRASH_DIR", value_name = "DIR")]
    pub trash_dir: Option<String>,
    /// Alert settings, metrics and app history [default: /var/lib/hub-agent]
    #[arg(long, env = "HUB_AGENT_STATE_DIR", value_name = "DIR")]
    pub state_dir: Option<String>,
    /// File with a HUB_AGENT_TOKEN= line, read again at each request [default: <stacks>/<hub stack>/.env]
    ///
    /// The HUB_AGENT_TOKEN environment variable, when set, is used instead (it is not an option: options show in ps).
    #[arg(long, env = "HUB_AGENT_TOKEN_FILE", value_name = "FILE")]
    pub token_file: Option<String>,
    /// Public URL of the hub, for GitHub webhooks, commit author and alert name, e.g. https://hub.example.com
    #[arg(long, env = "HUB_AGENT_PUBLIC_URL", value_name = "URL")]
    pub public_url: Option<String>,
    /// E-mail of the commit author [default: hub-agent@<host of the public URL>]
    #[arg(long, env = "HUB_AGENT_COMMIT_EMAIL", value_name = "EMAIL")]
    pub commit_email: Option<String>,
    /// Name of the hub's own stack: always critical, never restarted by the agent [default: hub]
    #[arg(long, env = "HUB_AGENT_HUB_STACK", value_name = "STACK")]
    pub hub_stack: Option<String>,
    /// Comma-separated stacks that stay read-only [default: auth,traefik,proxy,hub]
    #[arg(long, env = "HUB_AGENT_CRITICAL_STACKS", value_name = "STACKS")]
    pub critical_stacks: Option<String>,
    /// Address of the Stalwart admin mailbox, which cannot be deleted [default: every admin@ address]
    #[arg(long, env = "HUB_AGENT_STALWART_ADMIN", value_name = "ADDRESS")]
    pub stalwart_admin: Option<String>,
    /// JSON file declaring the ID lists the hub may edit in a stack's .env [default: none]
    #[arg(long, env = "HUB_AGENT_ENV_LISTS", value_name = "FILE")]
    pub env_lists: Option<String>,
    /// Language of the texts no request asked for, such as Discord alerts: en or fr [default: en]
    #[arg(long, env = crate::i18n::DEFAULT_VAR, value_name = "LANG")]
    pub default_lang: Option<String>,
}

pub struct Config {
    pub root: PathBuf,
    pub stacks: PathBuf,
    pub builds: PathBuf,
    pub trash: PathBuf,
    pub state: PathBuf,
    token: Option<String>,
    pub token_file: PathBuf,
    /// Sans « / » final
    pub public_url: Option<String>,
    /// Hôte de l'adresse publique (« hub » sans adresse) : auteur des commits, nom des alertes
    pub hub_name: String,
    pub commit_email: String,
    pub hub_stack: String,
    pub critical: Vec<String>,
    pub stalwart_admin: Option<String>,
    pub env_lists: Vec<EnvList>,
    pub default_lang: Lang,
}

fn set(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn dir(name: &str, v: Option<String>, default: impl FnOnce() -> PathBuf) -> Res<PathBuf> {
    let Some(v) = set(v) else { return Ok(default()) };
    let p = Path::new(&v);
    if !p.is_absolute() || p.components().any(|c| c == std::path::Component::ParentDir) {
        bail!("{name}: '{v}' must be an absolute path without '..'");
    }
    // Sans « / » final ni « . » : les chemins renvoyés au hub et ceux donnés à git restent propres
    Ok(p.components().collect())
}

fn stack_name(var: &str, name: &str) -> Res<String> {
    if !STACK.is_match(name) {
        bail!("{var}: '{name}' is not a stack name (lowercase letters, digits, dashes)");
    }
    Ok(name.to_string())
}

impl Config {
    /// Applique les défauts et vérifie tout : une configuration douteuse arrête l'agent au démarrage.
    pub fn new(a: ConfigArgs, token: Option<String>) -> Res<Config> {
        let root = dir("HUB_AGENT_ROOT", a.root, || "/opt/hub".into())?;
        let stacks = dir("HUB_AGENT_STACKS_DIR", a.stacks_dir, || root.join("stacks"))?;
        if !stacks.starts_with(&root) {
            bail!("HUB_AGENT_STACKS_DIR: {} must be inside HUB_AGENT_ROOT ({})", stacks.display(), root.display());
        }
        let state = dir("HUB_AGENT_STATE_DIR", a.state_dir, || "/var/lib/hub-agent".into())?;
        let builds = dir("HUB_AGENT_BUILDS_DIR", a.builds_dir, || "/var/cache/hub-agent/builds".into())?;
        let trash = dir("HUB_AGENT_TRASH_DIR", a.trash_dir, || state.join("trash"))?;
        // Ces dossiers changent de propriétaire ou de droits : jamais la racine des stacks ni un de ses parents
        for (name, p) in [("HUB_AGENT_STATE_DIR", &state), ("HUB_AGENT_BUILDS_DIR", &builds), ("HUB_AGENT_TRASH_DIR", &trash)] {
            if stacks.starts_with(p) {
                bail!("{name}: {} contains the stacks, use a folder of its own", p.display());
            }
        }

        let hub_stack = stack_name("HUB_AGENT_HUB_STACK", &set(a.hub_stack).unwrap_or_else(|| "hub".into()))?;
        let list = set(a.critical_stacks).unwrap_or_else(|| "auth,traefik,proxy,hub".into());
        let mut critical = list
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| stack_name("HUB_AGENT_CRITICAL_STACKS", s))
            .collect::<Res<Vec<_>>>()?;
        if !critical.contains(&hub_stack) {
            critical.push(hub_stack.clone());
        }

        let public_url = set(a.public_url).map(|u| u.trim_end_matches('/').to_string());
        let hub_name = match &public_url {
            None => "hub".to_string(),
            Some(u) => match reqwest::Url::parse(u) {
                Ok(p) if ["http", "https"].contains(&p.scheme()) && p.query().is_none() && p.fragment().is_none() => {
                    p.host_str().unwrap_or("hub").to_string()
                }
                _ => bail!("HUB_AGENT_PUBLIC_URL: '{u}' is not a web address (e.g. https://hub.example.com)"),
            },
        };
        let commit_email = set(a.commit_email)
            .unwrap_or_else(|| format!("hub-agent@{}", if public_url.is_some() { hub_name.as_str() } else { "localhost" }));

        let env_lists = match set(a.env_lists) {
            None => Vec::new(),
            Some(f) => env_lists::load(Path::new(&f), &critical)?,
        };
        let default_lang = match set(a.default_lang).as_deref() {
            None | Some("en") => Lang::En,
            Some("fr") => Lang::Fr,
            Some(v) => bail!("HUB_DEFAULT_LANG: '{v}' must be en or fr"),
        };
        Ok(Config {
            token_file: dir("HUB_AGENT_TOKEN_FILE", a.token_file, || stacks.join(&hub_stack).join(".env"))?,
            token: set(token),
            stalwart_admin: set(a.stalwart_admin).map(|s| s.to_lowercase()),
            root,
            stacks,
            builds,
            trash,
            state,
            public_url,
            hub_name,
            commit_email,
            hub_stack,
            critical,
            env_lists,
            default_lang,
        })
    }

    /// Jeton attendu : celui donné directement, sinon `HUB_AGENT_TOKEN=` du fichier, relu à chaque appel.
    pub fn token(&self) -> Option<String> {
        self.token.clone().or_else(|| crate::util::env_value(&self.token_file, TOKEN_VAR)).filter(|t| !t.is_empty())
    }

    pub fn is_critical(&self, stack: &str) -> bool {
        self.critical.iter().any(|s| s == stack)
    }

    /// Script facultatif du dépôt des stacks (`scripts/<nom>`), s'il existe.
    pub fn script(&self, name: &str) -> Option<String> {
        let p = self.root.join("scripts").join(name);
        p.is_file().then(|| p.to_string_lossy().into_owned())
    }
}

static CONF: OnceLock<Config> = OnceLock::new();

/// Fixe la configuration du processus (une seule fois, au démarrage).
pub fn init(c: Config) {
    let _ = CONF.set(c);
}

#[cfg(not(test))]
pub fn conf() -> &'static Config {
    CONF.get().expect("configuration set at startup")
}

/// Tests unitaires : une configuration commune, dans un dossier temporaire.
#[cfg(test)]
pub fn conf() -> &'static Config {
    CONF.get_or_init(|| {
        let base = std::env::temp_dir().join(format!("hub-agent-test-{}", std::process::id()));
        let sub = |s: &str| Some(base.join(s).to_string_lossy().into_owned());
        let args = ConfigArgs { root: sub("root"), state_dir: sub("state"), builds_dir: sub("builds"), ..Default::default() };
        Config::new(args, None).unwrap()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Option<String> {
        Some(v.into())
    }

    fn err(a: ConfigArgs) -> String {
        Config::new(a, None).err().expect("refusé").0
    }

    #[test]
    fn defauts_d_une_nouvelle_installation() {
        // Variable vide (ligne `HUB_AGENT_X=` d'un EnvironmentFile) = absente
        let c = Config::new(ConfigArgs { root: s(""), public_url: s(" "), ..Default::default() }, s("")).unwrap();
        assert_eq!(c.root, Path::new("/opt/hub"));
        assert_eq!(c.stacks, Path::new("/opt/hub/stacks"));
        assert_eq!(c.builds, Path::new("/var/cache/hub-agent/builds"));
        assert_eq!(c.trash, Path::new("/var/lib/hub-agent/trash"));
        assert_eq!(c.state, Path::new("/var/lib/hub-agent"));
        assert_eq!(c.token_file, Path::new("/opt/hub/stacks/hub/.env"));
        assert_eq!(c.critical, ["auth", "traefik", "proxy", "hub"]);
        assert_eq!((c.hub_name.as_str(), c.commit_email.as_str()), ("hub", "hub-agent@localhost"));
        assert_eq!(c.default_lang, Lang::En);
        assert_eq!(Config::new(ConfigArgs { default_lang: s("fr"), ..Default::default() }, None).unwrap().default_lang, Lang::Fr);
        assert!(c.public_url.is_none() && c.token.is_none() && c.env_lists.is_empty());
    }

    #[test]
    fn chemins_d_une_installation_existante() {
        let a = ConfigArgs {
            root: s("/srv/stacks-repo/"),
            builds_dir: s("/srv/builds"),
            trash_dir: s("/srv/trash"),
            public_url: s("https://hub.example.com/"),
            ..Default::default()
        };
        let c = Config::new(a, None).unwrap();
        assert_eq!(c.stacks.to_str(), Some("/srv/stacks-repo/stacks"));
        assert_eq!(c.token_file.to_str(), Some("/srv/stacks-repo/stacks/hub/.env"));
        assert_eq!((c.builds.to_str(), c.trash.to_str()), (Some("/srv/builds"), Some("/srv/trash")));
        assert_eq!(c.public_url.as_deref(), Some("https://hub.example.com"));
        assert_eq!((c.hub_name.as_str(), c.commit_email.as_str()), ("hub.example.com", "hub-agent@hub.example.com"));
    }

    #[test]
    fn stack_du_hub_toujours_critique() {
        let c = Config::new(ConfigArgs { hub_stack: s("portal"), critical_stacks: s("edge, dns"), ..Default::default() }, None);
        let c = c.unwrap();
        assert_eq!(c.critical, ["edge", "dns", "portal"]);
        assert!(c.is_critical("portal") && !c.is_critical("auth"));
        assert_eq!(c.token_file, Path::new("/opt/hub/stacks/portal/.env"));
    }

    #[test]
    fn configurations_refusees() {
        assert!(err(ConfigArgs { root: s("infra"), ..Default::default() }).contains("absolute path"));
        assert!(err(ConfigArgs { root: s("/srv/../etc"), ..Default::default() }).contains("absolute path"));
        assert!(err(ConfigArgs { stacks_dir: s("/srv/stacks"), ..Default::default() }).contains("must be inside"));
        assert!(err(ConfigArgs { trash_dir: s("/opt"), ..Default::default() }).contains("contains the stacks"));
        assert!(err(ConfigArgs { builds_dir: s("/opt/hub/stacks"), ..Default::default() }).contains("contains the stacks"));
        assert!(err(ConfigArgs { critical_stacks: s("auth,../x"), ..Default::default() }).contains("not a stack name"));
        assert!(err(ConfigArgs { public_url: s("hub.example.com"), ..Default::default() }).contains("not a web address"));
        assert!(err(ConfigArgs { env_lists: s("/nonexistent.json"), ..Default::default() }).contains("/nonexistent.json"));
        assert!(err(ConfigArgs { default_lang: s("de"), ..Default::default() }).contains("must be en or fr"));
    }

    #[test]
    fn jeton_direct_ou_fichier_relu() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("hub.env");
        let file = Some(f.to_string_lossy().into_owned());
        let c = Config::new(ConfigArgs { token_file: file.clone(), ..Default::default() }, None).unwrap();
        assert_eq!(c.token(), None);
        std::fs::write(&f, "A=1\nHUB_AGENT_TOKEN=un\n").unwrap();
        assert_eq!(c.token().as_deref(), Some("un"));
        std::fs::write(&f, "HUB_AGENT_TOKEN=deux\n").unwrap();
        assert_eq!(c.token().as_deref(), Some("deux"));
        std::fs::write(&f, "HUB_AGENT_TOKEN=\n").unwrap();
        assert_eq!(c.token(), None);
        assert_eq!(
            Config::new(ConfigArgs { token_file: file, ..Default::default() }, s("direct")).unwrap().token().unwrap(),
            "direct"
        );
    }
}
