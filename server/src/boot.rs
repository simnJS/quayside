//! What happens before the hub serves anything: configuration, secrets it generates itself, built-in identity server.
//!
//! **Which identity server.** The built-in one is on when `IDP_SECRET_KEY` is set (as always), and also when nothing
//! points to a separate one: none of `EXTERNAL_IDENTITY` is set. The hub used to refuse to start without
//! `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and `IDP_API_TOKEN`, so every deployment that runs today without
//! `IDP_SECRET_KEY` has them, and keeps its separate identity server.
//!
//! **Secrets.** `IDP_SECRET_KEY` and `SESSION_SECRET` left out are generated once, in `$HUB_DATA_DIR/secrets.json` (600).
//! The environment always wins. They are never generated beside an existing identity database: the file was lost then,
//! and new keys would silently make its signing keys unreadable.

use crate::config::Config;
use anyhow::{Context, Result, bail};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub type Get<'a> = &'a dyn Fn(&str) -> Option<String>;

/// One of them set (and no `IDP_SECRET_KEY`) = the hub signs in through a separate identity server
pub const EXTERNAL_IDENTITY: [&str; 5] =
    ["OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "IDP_API_TOKEN", "IDP_INTERNAL_URL", "IDP_API_URL"];

const IDP_KEY: &str = "IDP_SECRET_KEY";
const SESSION: &str = "SESSION_SECRET";

/// An empty variable counts as absent
pub fn var(get: Get, name: &str) -> Option<String> {
    get(name).filter(|v| !v.trim().is_empty())
}

pub fn builtin_identity(get: Get) -> bool {
    var(get, IDP_KEY).is_some() || EXTERNAL_IDENTITY.iter().all(|n| var(get, n).is_none())
}

pub fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// No `Debug`: holds secrets
#[derive(Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Secrets {
    #[serde(skip_serializing_if = "Option::is_none")]
    idp_secret_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_secret: Option<String>,
}

fn data_dir(get: Get) -> PathBuf {
    var(get, "HUB_DATA_DIR").unwrap_or_else(|| "/data".into()).into()
}

fn secrets_path(get: Get) -> PathBuf {
    data_dir(get).join("secrets.json")
}

fn generate() -> String {
    let mut buf = [0u8; 48];
    SystemRandom::new().fill(&mut buf).expect("system randomness");
    STANDARD.encode(buf)
}

/// `None` if there is no file. The parse error is not shown: it could quote the content.
fn read(path: &Path) -> Result<Option<Secrets>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => bail!("{} cannot be read: {e}. It holds the keys of this installation: fix its access", path.display()),
    };
    let Ok(secrets) = serde_json::from_str::<Secrets>(&text) else {
        bail!("{} is damaged. It holds the keys of this installation: restore it from a backup", path.display());
    };
    let meta = std::fs::metadata(path)?;
    if meta.mode() & 0o077 != 0 {
        tracing::warn!("{} was readable by other users: permissions set to 600", path.display());
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o600))
            .with_context(|| format!("setting the permissions of {}", path.display()))?;
    }
    Ok(Some(secrets))
}

/// Whole file or nothing, 600 from its creation. `false`: another hub, started at the same time, has just made one,
/// which is never replaced.
fn create(path: &Path, secrets: &Secrets) -> Result<bool> {
    let tmp = path.with_extension(format!("{}.tmp", crate::oidc::random_token(6)));
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(serde_json::to_string_pretty(secrets)?.as_bytes())?;
        f.sync_all()?;
        match std::fs::hard_link(&tmp, path) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists && !path.exists() => std::fs::rename(&tmp, path)?, // no hard links here
            r => r?,
        }
        // Best effort: some file systems cannot sync a folder
        let _ = path.parent().and_then(|dir| std::fs::File::open(dir).ok()).map(|d| d.sync_all());
        Ok(())
    };
    let result = write();
    let _ = std::fs::remove_file(&tmp);
    match result {
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
        r => r.map(|_| true).with_context(|| format!("writing {} (is HUB_DATA_DIR a writable volume?)", path.display())),
    }
}

/// Values of the variables in `wanted` that the environment does not give: from the file, else generated on an
/// installation that has no identity database yet.
fn secrets(get: Get, identity: &idp::config::Config) -> Result<Secrets> {
    let wanted = |name| var(get, name).is_none();
    let (key, session) = (wanted(IDP_KEY), wanted(SESSION));
    if !key && !session {
        return Ok(Secrets::default());
    }
    let path = secrets_path(get);
    let found = read(&path)?;
    let known = found.clone().unwrap_or_default();
    let missing: Vec<&str> =
        [(IDP_KEY, key && known.idp_secret_key.is_none()), (SESSION, session && known.session_secret.is_none())]
            .into_iter()
            .filter_map(|(n, m)| m.then_some(n))
            .collect();
    if missing.is_empty() {
        return Ok(known);
    }
    let missing = missing.join(" and ");
    if found.is_some() {
        bail!("{missing} is neither in the environment nor in {}: set it to the value used so far", path.display());
    }
    // IDP_ALLOW_NEW_DB=1 starts over where a database is known to be gone, never beside one that is there
    let start_over = identity.new_db == idp::db::NewDb::Always && !Path::new(&identity.database_path).exists();
    if let Some(trace) = idp::db::trace(&identity.database_path).filter(|_| !start_over) {
        bail!(
            "{missing} is not set and {} does not exist, but this installation already has an identity database ({}). \
             Restore that file from a backup, or set the variable to the value used so far: new keys are never generated \
             beside an existing database",
            path.display(),
            trace.display()
        );
    }
    let new = Secrets { idp_secret_key: key.then(generate), session_secret: session.then(generate) };
    if !create(&path, &new)? {
        return secrets(get, identity);
    }
    tracing::info!("fresh install: {missing} generated in {} (keep it with your backups)", path.display());
    Ok(new)
}

/// Everything read from the environment, checked, before anything starts
pub struct Boot {
    pub cfg: Config,
    pub identity: Option<idp::config::Config>,
}

impl Boot {
    pub fn from_vars(get: Get) -> Result<Self> {
        // Every variable is checked before a file is created
        let mut cfg = Config::from_vars(get)?;
        if !cfg.builtin_identity {
            return Ok(Self { cfg, identity: None });
        }
        // This key only lets the other variables be checked; the real one replaces it below
        let checked = |n: &str| if n == IDP_KEY { var(get, n).or_else(|| Some(STANDARD.encode([0; 48]))) } else { get(n) };
        let mut identity = idp::config::Config::from_vars(&checked)?.context("identity server configuration")?;
        let secrets = secrets(get, &identity)?;
        if var(get, IDP_KEY).is_none() {
            let key = secrets.idp_secret_key.context("identity key")?;
            identity.secret_key = STANDARD.decode(key).ok().filter(|k| k.len() >= 32).with_context(|| {
                format!("the identity key in {} is damaged: restore this file from a backup", secrets_path(get).display())
            })?;
        }
        if cfg.session_secret.is_empty() {
            cfg.session_secret = secrets.session_secret.filter(|s| !s.is_empty()).context("session secret")?;
        }
        cfg.discord_login = identity.discord.is_some();
        cfg.password_login = identity.password_login;
        if cfg.provision() {
            // Credentials made by the server in this process: talk to that one, whatever the network looks like
            let internal = loopback(&identity.internal_listen);
            if var(get, "IDP_INTERNAL_URL").is_none() {
                cfg.idp_internal_url = internal.clone();
            }
            if var(get, "IDP_API_URL").is_none() {
                cfg.idp_api_url = format!("{internal}/api/v1");
            }
        }
        Ok(Self { cfg, identity: Some(identity) })
    }
}

/// `0.0.0.0:8081` → `http://127.0.0.1:8081`; a precise address is kept
fn loopback(listen: &str) -> String {
    let addr = match listen.rsplit_once(':') {
        Some(("0.0.0.0" | "[::]" | "", port)) => format!("127.0.0.1:{port}"),
        _ => listen.to_string(),
    };
    format!("http://{addr}")
}

/// OIDC client and API token the environment does not give, from the built-in identity server. With all of them set
/// (deployments made by hand), nothing is read nor created.
pub async fn provision(cfg: &mut Config, identity: &idp::web::AppState) -> Result<()> {
    if !cfg.provision() {
        return Ok(());
    }
    let made = idp::provision::ensure_hub(identity, &cfg.public_url, &cfg.client_id).await?;
    match (made.client_secret, cfg.client_secret.is_empty()) {
        (Some(secret), true) => cfg.client_secret = secret,
        (Some(secret), false) if secret != cfg.client_secret => bail!(
            "OIDC_CLIENT_SECRET is not the secret of the OIDC client {}, which the hub manages itself: remove this variable",
            cfg.client_id
        ),
        (None, true) => bail!(
            "OIDC_CLIENT_SECRET is missing: the OIDC client {} already exists and was not created by the hub, which cannot \
             read its secret. Set it, or choose another client with OIDC_CLIENT_ID",
            cfg.client_id
        ),
        _ => {}
    }
    if cfg.idp_api_token.is_empty() {
        cfg.idp_api_token = made.api_token;
    }
    Ok(())
}

/// Identity key for the command line (`hub idp rotate-keys`): same sources as the server, nothing created
pub fn identity_key(get: Get) -> Result<String> {
    if let Some(key) = var(get, IDP_KEY) {
        return Ok(key);
    }
    let path = secrets_path(get);
    read(&path)?
        .and_then(|s| s.idp_secret_key)
        .with_context(|| format!("IDP_SECRET_KEY is missing, and {} has none", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Install {
        dir: PathBuf,
        vars: Vec<(&'static str, String)>,
    }

    impl Install {
        fn new(vars: &[(&'static str, &str)]) -> Self {
            let dir = std::env::temp_dir().join(format!("hub-boot-{}", crate::cdn::new_id(12)));
            std::fs::create_dir_all(&dir).unwrap();
            let mut all = vec![
                ("PUBLIC_URL", "https://hub.example.com".to_string()),
                ("IDP_ISSUER", "https://id.example.com".into()),
                ("HUB_DATA_DIR", dir.to_str().unwrap().into()),
            ];
            all.extend(vars.iter().map(|(k, v)| (*k, v.to_string())));
            Self { dir, vars: all }
        }
        fn boot(&self, extra: &[(&str, &str)]) -> Result<Boot> {
            let extra = |n: &str| extra.iter().find(|(k, _)| *k == n).map(|(_, v)| v.to_string());
            Boot::from_vars(&|n| extra(n).or_else(|| self.vars.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone())))
        }
        fn error(&self, extra: &[(&str, &str)]) -> String {
            format!("{:#}", self.boot(extra).err().expect("startup refused"))
        }
        fn file(&self) -> PathBuf {
            self.dir.join("secrets.json")
        }
        fn files(&self) -> Vec<String> {
            let mut l: Vec<_> =
                std::fs::read_dir(&self.dir).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
            l.sort();
            l
        }
    }

    impl Drop for Install {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().mode() & 0o777
    }

    #[test]
    fn which_identity_server() {
        let on = |vars: &[(&str, &str)]| builtin_identity(&|n| vars.iter().find(|(k, _)| *k == n).map(|(_, v)| v.to_string()));
        assert!(on(&[]) && on(&[("OIDC_CLIENT_ID", ""), ("SESSION_SECRET", "s")]));
        for name in EXTERNAL_IDENTITY {
            assert!(!on(&[(name, "x")]), "{name}");
            assert!(on(&[(name, "x"), (IDP_KEY, "k")]), "{name}: IDP_SECRET_KEY always turned it on");
        }
    }

    #[test]
    fn a_separate_identity_server_needs_all_its_variables() {
        let all = [("OIDC_CLIENT_ID", "hub"), ("OIDC_CLIENT_SECRET", "s"), ("IDP_API_TOKEN", "t"), ("SESSION_SECRET", "x")];
        let i = Install::new(&all);
        let b = i.boot(&[]).unwrap();
        assert!(b.identity.is_none() && !b.cfg.builtin_identity && !b.cfg.provision() && b.cfg.discord_login);
        assert_eq!(b.cfg.idp_api_url, "http://auth:8081/api/v1");
        for (name, _) in all {
            assert!(i.error(&[(name, "")]).contains(name), "{name}");
        }
        assert!(i.files().is_empty(), "nothing generated");
    }

    #[test]
    fn generated_once_and_private() {
        let i = Install::new(&[]);
        let a = i.boot(&[]).unwrap();
        assert_eq!((i.files(), mode(&i.file())), (vec!["secrets.json".to_string()], 0o600));
        assert_eq!(a.cfg.idp_api_url, "http://127.0.0.1:8081/api/v1");
        assert!(a.cfg.provision() && a.cfg.password_login && !a.cfg.discord_login);
        // Next starts, database there or not
        for db in [false, true] {
            if db {
                std::fs::write(i.dir.join("idp.db"), "x").unwrap();
            }
            let b = i.boot(&[]).unwrap();
            assert!(a.cfg.session_secret == b.cfg.session_secret);
            assert!(a.identity.as_ref().unwrap().secret_key == b.identity.unwrap().secret_key);
        }
        // The environment wins, the file does not move
        let text = std::fs::read(i.file()).unwrap();
        let b = i.boot(&[("SESSION_SECRET", "mine")]).unwrap();
        assert!(b.cfg.session_secret == "mine" && std::fs::read(i.file()).unwrap() == text);
        // Too open: closed again
        std::fs::set_permissions(i.file(), std::fs::Permissions::from_mode(0o644)).unwrap();
        i.boot(&[]).unwrap();
        assert_eq!(mode(&i.file()), 0o600);
        assert_eq!(identity_key(&|n| (n == "HUB_DATA_DIR").then(|| i.dir.to_str().unwrap().into())).unwrap().len(), 64);
    }

    #[test]
    fn a_lost_or_damaged_file_stops_the_hub() {
        // Database, or only a trace of it
        for trace in ["idp.db", "idp.db.exists", "idp.db-wal"] {
            let i = Install::new(&[]);
            i.boot(&[]).unwrap();
            std::fs::write(i.dir.join(trace), "x").unwrap();
            std::fs::remove_file(i.file()).unwrap();
            let e = i.error(&[]);
            assert!(e.contains("IDP_SECRET_KEY and SESSION_SECRET") && e.contains("never generated"), "{e}");
            assert!(!i.file().exists());
            // Starting over is an explicit choice, and never beside a database
            assert_eq!(i.boot(&[("IDP_ALLOW_NEW_DB", "1")]).is_ok(), trace != "idp.db", "{trace}");
        }
        let i = Install::new(&[]);
        i.boot(&[]).unwrap();
        let text = std::fs::read_to_string(i.file()).unwrap();
        for bad in ["", "{", &text[..text.len() / 2], "[]"] {
            std::fs::write(i.file(), bad).unwrap();
            let e = i.error(&[]);
            assert!(e.contains("damaged") && std::fs::read_to_string(i.file()).unwrap() == bad, "{e}");
        }
        std::fs::write(i.file(), r#"{"idp_secret_key": "c2hvcnQ=", "session_secret": "x"}"#).unwrap();
        let e = i.error(&[]);
        assert!(e.contains("damaged") && !e.contains("c2hvcnQ"), "{e}");
        // Unreadable (a folder in its place: this test may run as root, whom permissions do not stop)
        std::fs::remove_file(i.file()).unwrap();
        std::fs::create_dir(i.file()).unwrap();
        assert!(i.error(&[]).contains("cannot be read"));
    }

    #[test]
    fn a_value_that_leaves_the_environment_is_asked_for() {
        // Generated with SESSION_SECRET given: the file only holds the other one
        let i = Install::new(&[]);
        i.boot(&[("SESSION_SECRET", "mine")]).unwrap();
        assert!(!std::fs::read_to_string(i.file()).unwrap().contains("mine"));
        let e = i.error(&[]);
        assert!(e.contains("SESSION_SECRET is neither in the environment nor in"), "{e}");
    }

    #[test]
    fn nothing_is_written_before_the_configuration_is_right() {
        let i = Install::new(&[("DISCORD_CLIENT_ID", "1")]);
        assert!(i.error(&[]).contains("DISCORD_CLIENT_SECRET"));
        assert!(i.error(&[("DISCORD_CLIENT_ID", ""), ("PUBLIC_URL", "")]).contains("PUBLIC_URL"));
        assert!(i.files().is_empty());
    }
}
