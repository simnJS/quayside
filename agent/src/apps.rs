//! Apps déployées depuis GitHub. Une app = une stack `stacks/<nom>/` avec
//! `app.json` (dépôt, branche, Dockerfile, contexte ; commité) et un compose dont l'image `hub-app/<nom>:<sha12>` est
//! réécrite et commitée à chaque déploiement (l'historique git = les versions). Hors du dépôt : source clonée dans
//! `<builds>/<nom>` (compte gh du propriétaire de la racine des stacks), état dans `<état>/apps/<nom>/` (secret du
//! webhook 600, historique des builds, logs). Build `docker build` sur l'hôte ; 5 dernières images gardées.
//! Sans la commande `gh`, seules les opérations qui passent par GitHub sont refusées.

use crate::config::conf;
use crate::error::{OpError, Res, bail, err};
use crate::i18n::{lang, scope, t};
use crate::py::{Kw, head_chars, py_int, py_str, py_strip, truthy};
use crate::stacks::{DNS_SCRIPT, VOLUME, check_name, check_port, fqdn_ok};
use crate::util::{self, env_key_ok, run, run_input};
use hmac::{Hmac, KeyInit, Mac};
use indexmap::IndexMap;
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::Sha256;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const KEEP_IMAGES: usize = 5;
static REPO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$").unwrap());
static BRANCH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._/-]{1,100}$").unwrap());
static RELPATH_CHARS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._/-]{1,200}$").unwrap());
static IMAGE_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^(\s*image:\s*)hub-app/([a-z0-9-]+):(\S+)\s*$").unwrap());
static BUILD_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9-]+[a-f0-9]{4}$").unwrap());

/// Adresse du webhook d'une app sur le hub ; inconnue sans `HUB_AGENT_PUBLIC_URL`.
fn hook_url(name: &str) -> Option<String> {
    conf().public_url.as_ref().map(|u| format!("{u}/api/hooks/github/{name}"))
}

fn need_hook_url(name: &str) -> Res<String> {
    hook_url(name).ok_or_else(|| {
        err!(
            no_public_url,
            "adresse publique du hub non configurée (HUB_AGENT_PUBLIC_URL de l'agent)",
            "the hub's public address is not configured (the agent's HUB_AGENT_PUBLIC_URL)"
        )
    })
}

/// Apps depuis GitHub possibles : commande `gh` installée, et un compte sous lequel la lancer.
pub fn gh_ready() -> bool {
    util::has_command("gh") && util::owner().is_ok()
}

fn need_gh() -> Res<()> {
    if !util::has_command("gh") {
        bail!(
            gh_unavailable,
            "apps depuis GitHub indisponibles : commande gh absente du serveur",
            "apps from GitHub unavailable: the server has no gh command"
        );
    }
    Ok(())
}

fn state_path(name: &str) -> PathBuf {
    conf().state.join("apps").join(name)
}

/// Chemin relatif sûr : pas absolu, pas de `..`, caractères limités.
pub fn relpath_ok(p: &str) -> bool {
    !p.starts_with('/') && !p.contains("..") && RELPATH_CHARS.is_match(p)
}

/// Emplacement réel (liens suivis) de `rel` dans le projet cloné `root`, lui-même déjà résolu ; `None` s'il n'y est pas.
/// Tout ce que l'agent ouvre ou donne à une commande depuis un clone passe par ici : l'emplacement est dans le projet,
/// sinon refus. Un lien sans cible reçoit la même réponse qu'un lien vers l'extérieur.
fn in_project(root: &Path, rel: &Path) -> Res<Option<PathBuf>> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let path = root.join(rel);
    let by_link = || path.ancestors().take_while(|p| *p != root).any(Path::is_symlink);
    match std::fs::canonicalize(&path) {
        Ok(real) if real.starts_with(root) => Ok(Some(real)),
        Err(e) if matches!(e.kind(), NotFound | NotADirectory) && !by_link() => Ok(None),
        _ => bail!(
            outside_project,
            "{} n'est pas dans le projet cloné (lien vers l'extérieur ou sans cible)",
            "{} is not inside the cloned project (a link that leads out of it, or nowhere)",
            path.strip_prefix(root).unwrap_or(rel).display()
        ),
    }
}

/// Dockerfile et contexte à donner à `docker build` : emplacements réels, dans le projet cloné `src`.
fn build_paths(src: &Path, dockerfile: &str, context: &str) -> Res<(String, String)> {
    let root = std::fs::canonicalize(src)?;
    let rel = Path::new(dockerfile);
    let missing = || {
        err!(
            no_dockerfile,
            "pas de {dockerfile} dans le dépôt : le hub construit l'image avec docker build",
            "no {dockerfile} in the repository: the hub builds the image with docker build"
        )
    };
    let dir = in_project(&root, rel.parent().unwrap_or(Path::new("")))?.ok_or_else(missing)?;
    let file = dir.join(rel.file_name().ok_or_else(missing)?);
    in_project(&root, &file)?.filter(|f| f.is_file()).ok_or_else(missing)?;
    let Some(ctx) = in_project(&root, Path::new(context))?.filter(|c| c.is_dir()) else {
        bail!(no_context, "pas de dossier {context} dans le dépôt", "no {context} folder in the repository");
    };
    // Lus par docker à côté du Dockerfile et à la racine du contexte
    let mut own_ignore = file.clone().into_os_string();
    own_ignore.push(".dockerignore");
    in_project(&root, Path::new(&own_ignore))?;
    in_project(&root, &ctx.join(".dockerignore"))?;
    // Le nom donné au Dockerfile est gardé : docker en déduit celui de son .dockerignore
    Ok((exact(&file)?, exact(&ctx)?))
}

/// Chemin en texte, à l'identique : refusé s'il n'est pas en UTF-8, jamais approché.
fn exact(p: &Path) -> Res<String> {
    p.to_str()
        .map(str::to_string)
        .ok_or_else(|| err!(invalid_path, "chemin de Dockerfile ou de contexte invalide", "invalid Dockerfile or context path"))
}

fn stack_path(name: &str) -> PathBuf {
    conf().stacks.join(name)
}

type Build = IndexMap<String, Value>;

#[derive(Serialize)]
struct AppConfig<'a> {
    repo: &'a str,
    branch: &'a str,
    dockerfile: &'a str,
    context: &'a str,
}

#[derive(Default)]
pub struct Apps {
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    history_guard: Mutex<()>,
    repos_cache: Mutex<Option<(Instant, Vec<Value>)>>,
}

async fn gh(args: &[&str], input: Option<&[u8]>) -> Res<String> {
    need_gh()?;
    let owner = util::owner()?.name;
    let full: Vec<&str> = [&["runuser", "-u", owner.as_str(), "--", "gh"][..], args].concat();
    run_input(&full, None, input, 60).await
}

async fn as_owner(args: &[&str], timeout: u64) -> Res<String> {
    let owner = util::owner()?.name;
    let full: Vec<&str> = [&["runuser", "-u", owner.as_str(), "--"][..], args].concat();
    run(&full, None, timeout).await
}

fn config(name: &str) -> Res<Map<String, Value>> {
    let path = stack_path(name).join("app.json");
    if !path.exists() {
        bail!(not_an_app, "cette stack n'est pas une app GitHub", "this stack is not a GitHub app");
    }
    match serde_json::from_str(&std::fs::read_to_string(path)?)? {
        Value::Object(m) => Ok(m),
        _ => bail!(not_an_app, "app.json invalide", "invalid app.json"),
    }
}

fn cfg_str<'a>(cfg: &'a Map<String, Value>, k: &str, default: &'a str) -> &'a str {
    cfg.get(k).and_then(Value::as_str).unwrap_or(default)
}

fn state_dir(name: &str) -> Res<PathBuf> {
    let d = state_path(name);
    if !d.join("logs").is_dir() {
        std::fs::create_dir_all(&d)?;
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).recursive(true).create(d.join("logs"))?;
    }
    Ok(d)
}

fn history(name: &str) -> Res<Vec<Build>> {
    let path = state_dir(name)?.join("builds.json");
    if !path.exists() {
        return Ok(Vec::new());
    }
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}

fn save_history(name: &str, items: &[Build]) -> Res<()> {
    let path = state_dir(name)?.join("builds.json");
    let tmp = path.with_extension("json.tmp");
    let mut text = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(&mut text, serde_json::ser::PrettyFormatter::with_indent(b" "));
    items[..items.len().min(40)].serialize(&mut ser)?;
    std::fs::write(&tmp, text)?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

fn current_tag(name: &str) -> Res<Option<String>> {
    let text = util::read_text(&stack_path(name).join("compose.yaml"))?;
    Ok(IMAGE_LINE.captures(&text).map(|m| m[3].to_string()))
}

/// Réécrit l'image `hub-app/<nom>:<tag>` (première occurrence).
pub fn retag(text: &str, name: &str, tag: &str) -> String {
    IMAGE_LINE.replacen(text, 1, |m: &regex::Captures| format!("{}hub-app/{name}:{tag}", &m[1])).into_owned()
}

fn set_tag(name: &str, tag: &str) -> Res<()> {
    let path = stack_path(name).join("compose.yaml");
    let text = util::read_text(&path)?;
    util::write_regular(&path, &retag(&text, name, tag))?;
    Ok(())
}

/// compose.yaml d'une nouvelle app.
pub fn compose_for_app(name: &str, port: Option<i64>, domain: Option<&str>, volume: Option<&str>) -> String {
    let mut lines = vec![
        t!(
            "# {name} — app déployée depuis GitHub par le hub (voir app.json)",
            "# {name}, app deployed from GitHub by the hub (see app.json)"
        ),
        "services:".into(),
        "  app:".into(),
        format!("    image: hub-app/{name}:pending"),
        format!("    container_name: {name}"),
        "    restart: unless-stopped".into(),
        "    env_file:".into(),
        "      - .env".into(),
    ];
    if let Some(v) = volume {
        lines.extend(["    volumes:".into(), format!("      - ./data:{v}")]);
    }
    if let Some(domain) = domain {
        lines.extend([
            "    networks:".into(),
            "      - proxy".into(),
            "    labels:".into(),
            "      - traefik.enable=true".into(),
            format!("      - traefik.http.routers.{name}.rule=Host(`{domain}`)"),
            format!("      - traefik.http.services.{name}.loadbalancer.server.port={}", port.filter(|p| *p != 0).unwrap_or(3000)),
            "".into(),
            "networks:".into(),
            "  proxy:".into(),
            "    external: true".into(),
            "".into(),
            "x-dockge:".into(),
            "  urls:".into(),
            format!("    - https://{domain}"),
        ]);
    }
    lines.join("\n") + "\n"
}

fn hmac_hex(secret: &[u8], body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("HMAC");
    mac.update(body);
    mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn now_iso() -> String {
    util::utc_iso_seconds()
}

fn new_build_id() -> String {
    util::local_now("%Y%m%d-%H%M%S-") + &util::token_hex(2)
}

impl Apps {
    fn lock(&self, name: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.locks.lock().unwrap().entry(name.to_string()).or_default().clone()
    }

    fn update_build(&self, name: &str, id: &str, fields: Vec<(&str, Value)>) -> Res<()> {
        let _g = self.history_guard.lock().unwrap();
        let mut items = history(name)?;
        for b in items.iter_mut().filter(|b| b.get("id").and_then(Value::as_str) == Some(id)) {
            for (k, v) in &fields {
                b.insert(k.to_string(), v.clone());
            }
        }
        save_history(name, &items)
    }

    fn push_build(&self, name: &str, b: Build) -> Res<()> {
        let _g = self.history_guard.lock().unwrap();
        let mut items = history(name)?;
        items.insert(0, b);
        save_history(name, &items)
    }

    /// Dépôts dont le compte gh du serveur est admin (seuls autorisés : le webhook doit pouvoir être créé).
    pub async fn repos(&self) -> Res<Vec<Value>> {
        if let Some((at, data)) = self.repos_cache.lock().unwrap().as_ref()
            && !data.is_empty()
            && at.elapsed() < Duration::from_secs(300)
        {
            return Ok(data.clone());
        }
        let out = gh(
            &[
                "api",
                "user/repos",
                "--paginate",
                "-q",
                ".[] | select(.permissions.admin) | [.full_name, .private, .default_branch, .pushed_at] | @tsv",
            ],
            None,
        )
        .await?;
        let mut data: Vec<(String, Value)> = out
            .lines()
            .map(|l| {
                let mut f: Vec<&str> = l.split('\t').collect();
                f.resize(4.max(f.len()), "");
                (f[3].to_string(), json!({ "repo": f[0], "private": f[1] == "true", "branch": f[2], "pushedAt": f[3] }))
            })
            .collect();
        data.sort_by(|a, b| b.0.cmp(&a.0));
        let data: Vec<Value> = data.into_iter().map(|(_, v)| v).collect();
        *self.repos_cache.lock().unwrap() = Some((Instant::now(), data.clone()));
        Ok(data)
    }

    async fn check_repo(&self, repo: &str) -> Res<()> {
        if !REPO.is_match(repo)
            || !self.repos().await?.iter().any(|r| r["repo"].as_str().is_some_and(|x| x.to_lowercase() == repo.to_lowercase()))
        {
            bail!(
                forbidden_repo,
                "dépôt non autorisé (il faut en être admin sur GitHub)",
                "repository not allowed (you must be its admin on GitHub)"
            );
        }
        Ok(())
    }

    pub async fn branches(&self, repo: &str) -> Res<Vec<String>> {
        self.check_repo(repo).await?;
        Ok(gh(&["api", &format!("repos/{repo}/branches"), "--paginate", "-q", ".[].name"], None)
            .await?
            .lines()
            .filter(|b| !b.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// Webhook « push » signé (HMAC sha256) ; le secret ne quitte pas le serveur. Renvoie (installé, texte à montrer).
    pub async fn install_webhook(&self, name: &str) -> Res<(bool, String)> {
        let cfg = config(name)?;
        let secret_path = state_dir(name)?.join("webhook.secret");
        if !secret_path.exists() {
            std::fs::write(&secret_path, util::token_hex(32))?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600))?;
        }
        let secret = py_strip(&std::fs::read_to_string(&secret_path)?).to_string();
        let repo = cfg_str(&cfg, "repo", "");
        let result = async {
            let url = need_hook_url(name)?;
            let existing: Value = serde_json::from_str(&gh(&["api", &format!("repos/{repo}/hooks")], None).await?)?;
            for h in existing.as_array().into_iter().flatten() {
                if h.pointer("/config/url").and_then(Value::as_str) == Some(url.as_str()) {
                    gh(&["api", "-X", "DELETE", &format!("repos/{repo}/hooks/{}", h["id"])], None).await?;
                }
            }
            let body = json!({ "name": "web", "active": true, "events": ["push"],
                               "config": { "url": url, "content_type": "json", "secret": secret, "insecure_ssl": "0" } });
            gh(&["api", "-X", "POST", &format!("repos/{repo}/hooks"), "--input", "-"], Some(body.to_string().as_bytes())).await?;
            Ok::<_, OpError>(())
        }
        .await;
        Ok(match result {
            Ok(()) => (true, t!("installé", "installed")),
            Err(e) => (false, t!("échec ({e})", "failed ({e})")),
        })
    }

    /// Suppression d'une app : webhook GitHub retiré, source supprimée (re-clonable), images supprimées
    /// (reconstructibles), état (historique, logs, secret) déplacé dans `trash`.
    /// Renvoie (webhook retiré, texte à montrer).
    pub async fn remove(&self, name: &str, trash: &Path) -> Res<(bool, String)> {
        let cfg = config(name)?;
        let repo = cfg_str(&cfg, "repo", "").to_string();
        let hook = async {
            let url = need_hook_url(name)?;
            let hooks: Value = serde_json::from_str(&gh(&["api", &format!("repos/{repo}/hooks")], None).await?)?;
            for h in hooks.as_array().into_iter().flatten() {
                if h.pointer("/config/url").and_then(Value::as_str) == Some(url.as_str()) {
                    gh(&["api", "-X", "DELETE", &format!("repos/{repo}/hooks/{}", h["id"])], None).await?;
                }
            }
            Ok::<_, OpError>(())
        }
        .await;
        let hook = match hook {
            Ok(()) => (true, t!("supprimé", "deleted")),
            Err(e) => (false, t!("à supprimer à la main sur GitHub ({e})", "delete it by hand on GitHub ({e})")),
        };
        let _ = std::fs::remove_dir_all(conf().builds.join(name));
        let state = state_path(name);
        if state.exists() {
            util::move_dir(&state, &trash.join("app-state")).await?;
        }
        let out =
            util::exec(&["docker", "images", &format!("hub-app/{name}"), "-q"], None, None, Duration::from_secs(120)).await?;
        let mut ids: Vec<&str> = out.stdout.split_whitespace().collect();
        ids.sort();
        ids.dedup();
        if !ids.is_empty() {
            let _ = util::exec(&[&["docker", "rmi", "-f"][..], &ids].concat(), None, None, Duration::from_secs(300)).await;
        }
        Ok(hook)
    }

    /// Crée la stack de l'app, le webhook GitHub, puis lance le premier déploiement (en arrière-plan).
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        self: &Arc<Self>,
        name: &str,
        repo: &str,
        branch: &str,
        port: Option<i64>,
        domain: Option<&str>,
        volume: Option<&str>,
        env: Vec<util::EnvLine>,
        dockerfile: &str,
        context: &str,
    ) -> Res<Value> {
        self.check_repo(repo).await?;
        if !BRANCH.is_match(branch) {
            bail!(invalid_branch, "branche invalide", "invalid branch");
        }
        if !relpath_ok(dockerfile) || !(context == "." || relpath_ok(context)) {
            bail!(invalid_path, "chemin de Dockerfile ou de contexte invalide", "invalid Dockerfile or context path");
        }
        let d = stack_path(name);
        if d.exists() {
            bail!(stack_exists, "cette stack existe déjà", "this stack already exists");
        }
        std::fs::create_dir_all(&d)?;
        std::fs::write(d.join("compose.yaml"), compose_for_app(name, port, domain, volume))?;
        let app = serde_json::to_string_pretty(&AppConfig { repo, branch, dockerfile, context })? + "\n";
        std::fs::write(d.join("app.json"), app)?;
        util::write_env(&d.join(".env"), &env)?;
        let (uid, gid) = util::owner_ids()?;
        util::chown_tree(&d, uid, gid)?;
        if let Some(dm) = domain
            && let Some(dns) = conf().script(DNS_SCRIPT)
        {
            run(&[dns.as_str(), dm], None, 60).await?;
        }
        util::git_commit(
            &[d.join("compose.yaml"), d.join("app.json")],
            &t!("hub : nouvelle app {name} ({repo}@{branch})", "hub: new app {name} ({repo}@{branch})"),
        )
        .await?;
        let (hook_ok, hook) = self.install_webhook(name).await?;
        self.deploy(name, "création", None)?;
        Ok(json!({ "ok": true, "name": name, "webhook": hook, "webhookOk": hook_ok }))
    }

    /// Lance un build + déploiement en arrière-plan ; un seul à la fois par app (les suivants attendent).
    pub fn deploy(self: &Arc<Self>, name: &str, reason: &str, expected_sha: Option<Value>) -> Res<Value> {
        config(name)?;
        need_gh()?;
        let id = new_build_id();
        let mut b = Build::new();
        for (k, v) in [
            ("id", json!(id)),
            ("status", json!("en attente")),
            ("reason", json!(reason)),
            ("queuedAt", json!(now_iso())),
            ("sha", expected_sha.unwrap_or(Value::Null)),
            ("message", Value::Null),
            ("author", Value::Null),
            ("startedAt", Value::Null),
            ("endedAt", Value::Null),
        ] {
            b.insert(k.into(), v);
        }
        self.push_build(name, b)?;
        let (me, name2, id2) = (self.clone(), name.to_string(), id.clone());
        // Journal du build dans la langue de la requête qui le lance
        tokio::spawn(scope(lang(), async move { me.run_deploy(&name2, &id2).await }));
        Ok(json!({ "ok": true, "build": id }))
    }

    async fn run_deploy(&self, name: &str, id: &str) {
        let lock = self.lock(name);
        let _guard = lock.lock().await;
        let log_path = match state_dir(name) {
            Ok(d) => d.join("logs").join(format!("{id}.log")),
            Err(e) => {
                tracing::error!("deployment of {name}: {e}");
                return;
            }
        };
        let log = match tokio::fs::OpenOptions::new().create(true).append(true).open(&log_path).await {
            Ok(f) => tokio::sync::Mutex::new(f),
            Err(e) => {
                tracing::error!("deployment of {name}: build log: {e}");
                return;
            }
        };
        let say = |msg: String| {
            let log = &log;
            async move {
                let line = format!("[{}] {msg}\n", util::local_now("%H:%M:%S"));
                let _ = log.lock().await.write_all(line.as_bytes()).await;
            }
        };
        let result = self.deploy_steps(name, id, &log, &say).await;
        if let Err(e) = result {
            say(t!("ÉCHEC : {e}", "FAILED: {e}")).await;
            let _ = self.update_build(
                name,
                id,
                vec![("status", json!("échec")), ("endedAt", json!(now_iso())), ("error", json!(head_chars(&e.0, 500)))],
            );
        }
    }

    async fn deploy_steps<F, Fut>(&self, name: &str, id: &str, log: &tokio::sync::Mutex<tokio::fs::File>, say: &F) -> Res<()>
    where
        F: Fn(String) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        self.update_build(name, id, vec![("status", json!("en cours")), ("startedAt", json!(now_iso()))])?;
        let cfg = config(name)?;
        let d = stack_path(name);
        let previous = current_tag(name)?;
        let src = conf().builds.join(name).to_string_lossy().into_owned();
        let (repo, branch) = (cfg_str(&cfg, "repo", ""), cfg_str(&cfg, "branch", ""));
        say(t!("Clonage de {repo} (branche {branch})", "Cloning {repo} (branch {branch})")).await;
        std::fs::create_dir_all(&conf().builds)?;
        let o = util::owner()?;
        std::os::unix::fs::chown(&conf().builds, Some(o.uid), Some(o.gid))?; // le clone se fait avec le compte gh du propriétaire
        if Path::new(&src).exists() {
            std::fs::remove_dir_all(&src)?;
        }
        stream(log, &["gh", "repo", "clone", repo, &src, "--", "--depth", "1", "--branch", branch], None, Some(&o.name), 1800)
            .await?;
        let sha = py_strip(&as_owner(&["git", "-C", &src, "rev-parse", "HEAD"], 300).await?).to_string();
        let info_raw = as_owner(&["git", "-C", &src, "log", "-1", "--format=%s%x1f%an"], 300).await?;
        let info: Vec<&str> = py_strip(&info_raw).split('\x1f').collect();
        let tag = head_chars(&sha, 12).to_string();
        self.update_build(
            name,
            id,
            vec![
                ("sha", json!(sha)),
                ("message", json!(head_chars(info[0], 200))),
                ("author", info.get(1).map(|a| json!(a)).unwrap_or(Value::Null)),
            ],
        )?;
        say(t!("Commit {tag} : {}", "Commit {tag}: {}", info[0])).await;
        let df_rel = cfg_str(&cfg, "dockerfile", "Dockerfile");
        let (dockerfile, context) = build_paths(Path::new(&src), df_rel, cfg_str(&cfg, "context", "."))?;
        say(t!("Build de l'image hub-app/{name}:{tag}", "Building image hub-app/{name}:{tag}")).await;
        let image = format!("hub-app/{name}:{tag}");
        stream(log, &["docker", "build", "--pull", "-t", &image, "-f", &dockerfile, &context], None, None, 1800).await?;
        say(t!("Démarrage de la nouvelle version", "Starting the new version")).await;
        set_tag(name, &tag)?;
        let started = async {
            stream(log, &["docker", "compose", "up", "-d", "--remove-orphans"], Some(&d), None, 600).await?;
            tokio::time::sleep(Duration::from_secs(5)).await;
            let out = run(&["docker", "compose", "ps", "-a", "--format", "{{.State}}"], Some(&d), 120).await?;
            let state: Vec<&str> = out.split_whitespace().collect();
            if state.is_empty() || state.iter().any(|s| *s != "running") {
                let list = if state.is_empty() { t!("aucun", "none") } else { state.join(", ") };
                bail!(
                    start_failed,
                    "le conteneur ne tourne pas ({list}) : voir l'onglet Logs",
                    "the container is not running ({list}): see the Logs tab"
                );
            }
            Ok(())
        }
        .await;
        if let Err(e) = started {
            if let Some(prev) = previous.as_deref().filter(|p| *p != "pending") {
                say(t!("Échec : retour à la version {prev}", "Failed: going back to version {prev}")).await;
                set_tag(name, prev)?;
                let _ =
                    util::exec(&["docker", "compose", "up", "-d", "--remove-orphans"], Some(&d), None, Duration::from_secs(600))
                        .await;
            }
            return Err(e);
        }
        util::git_commit(
            &[d.join("compose.yaml")],
            &t!("hub : déploiement {name} {tag} ({})", "hub: deployment of {name} {tag} ({})", head_chars(info[0], 60)),
        )
        .await?;
        let mut keep = vec![tag.clone()];
        keep.extend(previous);
        prune(name, &keep).await?;
        say(t!("Déployé ✔", "Deployed ✔")).await;
        self.update_build(name, id, vec![("status", json!("déployé")), ("endedAt", json!(now_iso())), ("tag", json!(tag))])?;
        Ok(())
    }

    /// Remet une version précédente (image déjà construite) : pas de rebuild.
    pub async fn rollback(&self, name: &str, build_id: &Value) -> Res<Value> {
        let items = history(name)?;
        let target = items.iter().find(|b| b.get("id") == Some(build_id)).cloned();
        let Some(target) = target.filter(|t| t.get("tag").is_some_and(truthy)) else {
            bail!(unknown_version, "version introuvable", "version not found")
        };
        let tag = py_str(&target["tag"]);
        if util::exec(&["docker", "image", "inspect", &format!("hub-app/{name}:{tag}")], None, None, Duration::from_secs(60))
            .await?
            .code
            != Some(0)
        {
            bail!(
                unknown_version,
                "image de cette version supprimée : redéploie plutôt ce commit",
                "the image of this version was deleted: redeploy this commit instead"
            );
        }
        let lock = self.lock(name);
        let _guard = lock.lock().await;
        let d = stack_path(name);
        let previous = current_tag(name)?;
        set_tag(name, &tag)?;
        if let Err(e) = run(&["docker", "compose", "up", "-d", "--remove-orphans"], Some(&d), 600).await {
            if let Some(p) = &previous {
                set_tag(name, p)?;
            }
            let _ = util::exec(&["docker", "compose", "up", "-d"], Some(&d), None, Duration::from_secs(600)).await;
            return Err(e);
        }
        util::git_commit(
            &[d.join("compose.yaml")],
            &t!("hub : retour arrière {name} → {tag}", "hub: rollback of {name} → {tag}"),
        )
        .await?;
        let mut b = Build::new();
        for (k, v) in [
            ("id", json!(new_build_id())),
            ("status", json!("déployé")),
            ("reason", json!(format!("retour arrière vers {tag}"))),
            ("sha", target.get("sha").cloned().unwrap_or(Value::Null)),
            ("message", target.get("message").cloned().unwrap_or(Value::Null)),
            ("author", target.get("author").cloned().unwrap_or(Value::Null)),
            ("tag", json!(tag)),
            ("queuedAt", json!(now_iso())),
            ("startedAt", json!(now_iso())),
            ("endedAt", json!(now_iso())),
        ] {
            b.insert(k.into(), v);
        }
        self.push_build(name, b)?;
        Ok(json!({ "ok": true }))
    }

    pub fn build_log(&self, name: &str, build_id: &Value, offset: &Value) -> Res<Value> {
        let id = py_str(build_id);
        if !BUILD_ID.is_match(&id) {
            bail!(unknown_build, "build invalide", "invalid build");
        }
        let path = state_dir(name)?.join("logs").join(format!("{id}.log"));
        if !path.exists() {
            return Ok(json!({ "text": "", "offset": 0 }));
        }
        let offset = py_int(offset)?;
        if offset < 0 {
            bail!("[Errno 22] Invalid argument");
        }
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(path)?;
        f.seek(SeekFrom::Start(offset as u64))?;
        let mut data = Vec::new();
        f.take(500_000).read_to_end(&mut data)?;
        Ok(json!({ "text": String::from_utf8_lossy(&data), "offset": offset + data.len() as i64 }))
    }

    pub fn detail(&self, name: &str) -> Res<Value> {
        let cfg = config(name)?;
        let mut out = cfg;
        out.insert("builds".into(), serde_json::to_value(history(name)?)?);
        out.insert("current".into(), json!(current_tag(name)?));
        out.insert("webhookUrl".into(), json!(hook_url(name).unwrap_or_default()));
        out.insert("webhookSecret".into(), json!(state_dir(name)?.join("webhook.secret").exists()));
        Ok(Value::Object(out))
    }

    /// Push GitHub : signature HMAC obligatoire, puis déploiement si la branche suivie a bougé.
    pub fn webhook(self: &Arc<Self>, name: &str, body: &Value, signature: &Value, event: &Value) -> Res<Value> {
        let cfg = config(name).map_err(|_| err!(unknown_app, "inconnu", "unknown"))?;
        let secret_path = state_dir(name)?.join("webhook.secret");
        if !secret_path.exists() {
            bail!(invalid_signature, "signature invalide", "invalid signature");
        }
        let secret = std::fs::read_to_string(&secret_path)?;
        let body = py_str(body);
        let expected = format!("sha256={}", hmac_hex(py_strip(&secret).as_bytes(), body.as_bytes()));
        let got = if truthy(signature) { py_str(signature) } else { String::new() };
        use subtle::ConstantTimeEq;
        if !(expected.len() == got.len() && bool::from(expected.as_bytes().ct_eq(got.as_bytes()))) {
            bail!(invalid_signature, "signature invalide", "invalid signature");
        }
        if event.as_str() == Some("ping") {
            return Ok(json!({ "ok": true, "message": "pong" }));
        }
        if event.as_str() != Some("push") {
            return Ok(json!({ "ok": true, "message": t!("ignoré", "ignored") }));
        }
        let payload: Value = serde_json::from_str(&body)?;
        if payload.get("ref").and_then(Value::as_str) != Some(&format!("refs/heads/{}", cfg_str(&cfg, "branch", "")))
            || payload.get("deleted").is_some_and(truthy)
        {
            return Ok(json!({ "ok": true, "message": t!("autre branche : ignoré", "other branch: ignored") }));
        }
        let who = payload.pointer("/pusher/name").filter(|v| truthy(v)).map(py_str).unwrap_or_else(|| "?".into());
        self.deploy(name, &format!("push de {who}"), payload.get("after").cloned())
    }
}

/// Lance une commande en écrivant sa sortie (stdout + stderr) dans le journal du build, ligne par ligne.
async fn stream(
    log: &tokio::sync::Mutex<tokio::fs::File>,
    cmd: &[&str],
    cwd: Option<&Path>,
    owner: Option<&str>,
    timeout: u64,
) -> Res<()> {
    let full: Vec<&str> = match owner {
        Some(o) => [&["runuser", "-u", o, "--"][..], cmd].concat(),
        None => cmd.to_vec(),
    };
    let mut c = util::command(full[0]);
    c.args(&full[1..])
        .env("DOCKER_BUILDKIT", "1")
        .env("BUILDKIT_PROGRESS", "plain")
        .env("BUILDX_GIT_INFO", "false") // docker (root) ne lance pas git dans le projet cloné
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    let mut child = c.spawn().map_err(|e| err!(command_failed, "{} : {e}", "{}: {e}", full[0]))?;
    let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let pump = |r: Box<dyn tokio::io::AsyncRead + Unpin + Send>| async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            let _ = log.lock().await.write_all(format!("{l}\n").as_bytes()).await;
        }
    };
    let work = async {
        tokio::join!(pump(Box::new(out)), pump(Box::new(err)));
        child.wait().await
    };
    let status = match tokio::time::timeout(Duration::from_secs(timeout), work).await {
        Ok(s) => s?,
        Err(_) => bail!(timeout, "délai dépassé", "timed out"),
    };
    if !status.success() {
        let shown: Vec<&str> =
            full.iter().copied().filter(|x| !["runuser", "-u", "--"].contains(x) && Some(*x) != owner).collect();
        bail!(command_failed, "échec de « {} » (voir le log)", "“{}” failed (see the log)", head_chars(&shown.join(" "), 120));
    }
    Ok(())
}

/// Garde les 5 dernières images de l'app (retour arrière possible), supprime les plus anciennes.
async fn prune(name: &str, keep: &[String]) -> Res<()> {
    let out = run(&["docker", "images", &format!("hub-app/{name}"), "--format", "{{.Tag}}\t{{.CreatedAt}}"], None, 120).await?;
    let mut tags: Vec<(String, String)> =
        out.lines().filter_map(|l| l.split_once('\t')).map(|(t, c)| (t.to_string(), c.to_string())).collect();
    tags.sort_by(|a, b| b.1.cmp(&a.1));
    for (tag, _) in tags.into_iter().skip(KEEP_IMAGES) {
        if !keep.contains(&tag) {
            let _ = util::exec(&["docker", "rmi", &format!("hub-app/{name}:{tag}")], None, None, Duration::from_secs(120)).await;
        }
    }
    Ok(())
}

// --- Opérations ------------------------------------------------------------------------------------------------

fn app_name(v: &Value) -> Res<String> {
    let name = py_str(v);
    check_name(&name)?;
    Ok(name)
}

pub async fn gh_repos(a: &crate::Agent, args: Map<String, Value>) -> Res<Value> {
    Kw::new("op_gh_repos", args, &[])?;
    Ok(json!({ "repos": a.apps.repos().await? }))
}

pub async fn gh_branches(a: &crate::Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_gh_branches", args, &["repo"])?;
    Ok(json!({ "branches": a.apps.branches(&py_str(kw.req("repo")?)).await? }))
}

pub async fn app_create(a: &crate::Agent, args: Map<String, Value>) -> Res<Value> {
    let kw =
        Kw::new("op_app_create", args, &["name", "repo", "branch", "port", "domain", "volume", "env", "dockerfile", "context"])?;
    let name = app_name(kw.req("name")?)?;
    let (repo, branch) = (py_str(kw.req("repo")?), py_str(kw.req("branch")?));
    let domain = kw.opt("domain").filter(|v| truthy(v)).map(py_str);
    if let Some(d) = &domain
        && !fqdn_ok(d)
    {
        bail!(invalid_domain, "domaine invalide", "invalid domain");
    }
    let volume = kw.opt("volume").filter(|v| truthy(v)).map(py_str);
    if let Some(v) = &volume
        && !VOLUME.is_match(v)
    {
        bail!(invalid_path, "chemin de volume invalide", "invalid volume path");
    }
    let port = check_port(kw.opt("port"))?;
    let env: Vec<util::EnvLine> = match kw.opt("env").filter(|v| truthy(v)) {
        None => Vec::new(),
        Some(Value::Object(m)) => m.iter().filter(|(k, _)| env_key_ok(k)).map(|(k, v)| (Some(k.clone()), py_str(v))).collect(),
        Some(_) => bail!(invalid_env, "'env' doit être un objet", "'env' must be an object"),
    };
    let dockerfile =
        Some(kw.or("dockerfile", json!("Dockerfile"))).filter(truthy).map(|v| py_str(&v)).unwrap_or_else(|| "Dockerfile".into());
    let context = Some(kw.or("context", json!("."))).filter(truthy).map(|v| py_str(&v)).unwrap_or_else(|| ".".into());
    a.apps.create(&name, &repo, &branch, port, domain.as_deref(), volume.as_deref(), env, &dockerfile, &context).await
}

pub async fn app_detail(a: &crate::Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_app_detail", args, &["name"])?;
    a.apps.detail(&app_name(kw.req("name")?)?)
}

pub async fn app_deploy(a: &crate::Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_app_deploy", args, &["name"])?;
    a.apps.deploy(&app_name(kw.req("name")?)?, "manuel", None)
}

pub async fn app_rollback(a: &crate::Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_app_rollback", args, &["name", "build_id"])?;
    let name = app_name(kw.req("name")?)?;
    a.apps.rollback(&name, kw.req("build_id")?).await
}

pub async fn app_build_log(a: &crate::Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_app_build_log", args, &["name", "build_id", "offset"])?;
    let name = app_name(kw.req("name")?)?;
    a.apps.build_log(&name, kw.req("build_id")?, &kw.or("offset", json!(0)))
}

pub async fn app_webhook(a: &crate::Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_app_webhook", args, &["name", "body", "signature", "event"])?;
    let name = app_name(kw.req("name")?)?;
    a.apps.webhook(&name, kw.req("body")?, kw.req("signature")?, kw.req("event")?)
}

pub async fn app_webhook_install(a: &crate::Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_app_webhook_install", args, &["name"])?;
    let (ok, webhook) = a.apps.install_webhook(&app_name(kw.req("name")?)?).await?;
    Ok(json!({ "webhook": webhook, "webhookOk": ok }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_reecrite_au_deploiement() {
        let c = compose_for_app("demo", None, Some("demo.example.com"), None);
        assert!(c.contains("    image: hub-app/demo:pending\n"));
        assert!(c.contains("server.port=3000\n"));
        let t = retag(&c, "demo", "0123456789ab");
        assert!(t.contains("    image: hub-app/demo:0123456789ab\n    container_name: demo\n"));
        assert_eq!(IMAGE_LINE.captures(&t).unwrap()[3].to_string(), "0123456789ab");
        assert_eq!(retag("services:\n  a:\n    image: nginx\n", "demo", "x"), "services:\n  a:\n    image: nginx\n");
    }

    #[test]
    fn signature_du_webhook() {
        // Vecteur de la doc GitHub (secret « It's a Secret to Everybody », corps « Hello, World! »)
        assert_eq!(
            hmac_hex(b"It's a Secret to Everybody", b"Hello, World!"),
            "757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
        );
    }

    #[test]
    fn validations_apps() {
        assert!(
            relpath_ok("docker/Dockerfile")
                && relpath_ok("Dockerfile.prod")
                && !relpath_ok("/etc/passwd")
                && !relpath_ok("../x")
                && !relpath_ok("a/../b")
                && !relpath_ok("")
        );
        assert!(REPO.is_match("Example-org/my.app") && !REPO.is_match("example") && !REPO.is_match("a/b/c"));
        assert!(BRANCH.is_match("feature/x-1") && !BRANCH.is_match("a b") && !BRANCH.is_match(""));
        assert!(BUILD_ID.is_match("20261019-170000-a1b2") && !BUILD_ID.is_match("../x"));
    }

    #[test]
    fn app_json_comme_python() {
        let s = serde_json::to_string_pretty(&AppConfig { repo: "a/b", branch: "main", dockerfile: "Dockerfile", context: "." })
            .unwrap();
        assert_eq!(
            s,
            "{\n  \"repo\": \"a/b\",\n  \"branch\": \"main\",\n  \"dockerfile\": \"Dockerfile\",\n  \"context\": \".\"\n}"
        );
    }

    #[test]
    fn dockerfile_et_contexte_dans_le_projet() {
        use crate::i18n::{Lang, with_lang};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (src, other) = (base.join("web"), base.join("web-other"));
        for d in [src.join("app"), src.join("docker"), other.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        for f in [src.join("Dockerfile"), src.join("docker/Dockerfile.prod"), other.join("Dockerfile")] {
            std::fs::write(f, "FROM scratch\n").unwrap();
        }
        let non_utf8 = src.join(std::ffi::OsStr::from_bytes(b"d\xff"));
        std::fs::create_dir(&non_utf8).unwrap();
        for (target, link) in [
            (Path::new("app"), "current"),
            (Path::new("docker/Dockerfile.prod"), "Dockerfile.link"),
            (&other, "absolute"),
            (Path::new("../web-other"), "relative"),
            (Path::new("absolute"), "chained"),
            (&other.join("Dockerfile"), "Dockerfile.out"),
            (Path::new("nowhere"), "dangling"),
            (&other.join("nowhere"), "dangling-out"),
            (Path::new("loop"), "loop"),
            (&non_utf8, "non-utf8"),
        ] {
            symlink(target, src.join(link)).unwrap();
        }
        let at = |p: &str| src.join(p).to_str().unwrap().to_string();
        let ok = |d: &str, c: &str| build_paths(&src, d, c).unwrap();
        assert_eq!(ok("Dockerfile", "."), (at("Dockerfile"), src.to_str().unwrap().to_string()));
        assert_eq!(ok("Dockerfile", "app"), (at("Dockerfile"), at("app")));
        assert_eq!(ok("docker/Dockerfile.prod", "app/"), (at("docker/Dockerfile.prod"), at("app")));
        assert_eq!(ok("Dockerfile.link", "current"), (at("Dockerfile.link"), at("app")));

        let code = |d: &str, c: &str| build_paths(&src, d, c).unwrap_err().1;
        for p in ["absolute", "relative", "chained", "dangling", "dangling-out", "loop", "..", "../web-other"] {
            assert_eq!(code("Dockerfile", p), "outside_project", "context {p}");
            assert_eq!(code(&format!("{p}/Dockerfile"), "."), "outside_project", "Dockerfile in {p}");
        }
        assert_eq!(code("Dockerfile.out", "."), "outside_project");
        assert_eq!(code("Dockerfile", other.to_str().unwrap()), "outside_project");
        assert_eq!(code("Dockerfile", "non-utf8"), "invalid_path");
        assert_eq!(code("current/Dockerfile", "."), "no_dockerfile");
        assert_eq!((code("app/Dockerfile", "."), code("app", ".")), ("no_dockerfile", "no_dockerfile"));
        assert_eq!((code("Dockerfile", "missing"), code("Dockerfile", "Dockerfile")), ("no_context", "no_context"));

        for ignore in ["app/.dockerignore", "Dockerfile.dockerignore"] {
            symlink(other.join("Dockerfile"), src.join(ignore)).unwrap();
            assert_eq!(code("Dockerfile", "app"), "outside_project", "{ignore}");
            std::fs::remove_file(src.join(ignore)).unwrap();
        }

        let text = |l| with_lang(l, || build_paths(&src, "Dockerfile", "absolute").unwrap_err().0);
        assert_eq!(text(Lang::Fr), "absolute n'est pas dans le projet cloné (lien vers l'extérieur ou sans cible)");
        assert_eq!(text(Lang::En), "absolute is not inside the cloned project (a link that leads out of it, or nowhere)");
    }
}
