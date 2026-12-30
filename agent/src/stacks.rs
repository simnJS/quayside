//! Stacks Docker : état (+ routeurs Traefik), redémarrage, déploiement (allowlist), verrou Discord, gestionnaire
//! (détail, logs, .env, start/stop/restart/up/pull, édition validée, création, console, suppression vers la corbeille).
//! Stacks critiques (`HUB_AGENT_CRITICAL_STACKS`) : lecture seule, verrou non modifiable.

use crate::Agent;
use crate::compose::{self, all_stacks, stack_dir};
use crate::config::conf;
use crate::docker;
use crate::error::{Res, bail, err};
use crate::i18n::t;
use crate::py::{Kw, py_int, py_str, py_strip, tail_chars, truthy};
use crate::util::{self, check_regular, env_key_ok, git_commit, read_env, rel_root, run, write_env, write_regular};
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

/// Le verrou Discord n'est jamais modifiable sur l'infra critique (couper le reverse proxy — Traefik puis `proxy`, son
/// remplaçant —, le serveur d'identité ou le hub enfermerait tout le monde dehors) ; ni édition ni arrêt ni secrets
/// affichés (redémarrage seul pour traefik/proxy/auth).
fn is_critical(stack: &str) -> bool {
    conf().is_critical(stack)
}

/// Script facultatif qui crée (`<domaine>`) ou supprime (`delete <domaine>`) l'entrée DNS d'une stack.
pub const DNS_SCRIPT: &str = "cf-dns.sh";

pub static SERVICE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$").unwrap());
static SINCE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$").unwrap());
static IMAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$").unwrap());
static FQDN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$").unwrap());
pub static VOLUME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^/[A-Za-z0-9._/-]+$").unwrap());

/// Domaine valide (4 à 253 caractères, labels DNS, TLD alphabétique).
pub fn fqdn_ok(d: &str) -> bool {
    (4..=253).contains(&d.len()) && FQDN_RE.is_match(d)
}

pub fn image_ok(i: &str) -> bool {
    IMAGE.is_match(i)
}

/// Stacks déployables par `scripts/deploy.sh` (aucune sans fichier `deploy-allowlist`).
pub fn allowlist() -> Res<HashSet<String>> {
    let text = match std::fs::read_to_string(conf().root.join("deploy-allowlist")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        r => r?,
    };
    Ok(text.lines().map(py_strip).filter(|l| !l.is_empty()).map(str::to_string).collect())
}

fn arg_str(v: &Value) -> String {
    py_str(v)
}

// --- État des stacks ------------------------------------------------------------------------------------------

pub async fn stacks(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    Kw::new("op_stacks", args, &[])?;
    let deployable = allowlist()?;
    let names = all_stacks()?;
    let routers = async {
        let mut out = Vec::new();
        for chunk in names.chunks(8) {
            out.extend(futures_util::future::join_all(chunk.iter().map(|s| a.compose.safe_routers(s))).await);
        }
        out
    };
    let (ps, routers) = tokio::join!(docker::all_containers(&a.docker), routers);
    let mut ps = ps?;
    let out: Vec<Value> = names
        .iter()
        .zip(routers)
        .map(|(s, (r, p))| {
            let mut cs = ps.shift_remove(s).unwrap_or_default();
            cs.sort_by(|x, y| x.name.cmp(&y.name));
            json!({ "name": s, "containers": cs, "deployable": deployable.contains(s), "routers": r, "ports": p,
                    "ssoLocked": is_critical(s) })
        })
        .collect();
    Ok(json!({ "stacks": out }))
}

pub async fn stack_restart(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_stack_restart", args, &["stack"])?;
    let stack = arg_str(kw.req("stack")?);
    stack_dir(&stack)?;
    let c = a.compose.get(&stack).await?;
    docker::compose_action(&a.docker, &c, "restart", None, Duration::from_secs(300)).await?;
    Ok(json!({ "ok": true }))
}

pub async fn stack_deploy(_a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_stack_deploy", args, &["stack"])?;
    let stack = arg_str(kw.req("stack")?);
    stack_dir(&stack)?;
    if !allowlist()?.contains(&stack) {
        bail!(not_deployable, "stack absente de deploy-allowlist", "stack not in deploy-allowlist");
    }
    let log = run(&[&conf().root.join("scripts/deploy.sh").to_string_lossy(), &stack], None, 600).await?;
    Ok(json!({ "log": tail_chars(&log, 4000) }))
}

// --- Verrou Discord en un clic ----------------------------------------------------------------------------------

pub async fn sso_set(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_sso_set", args, &["stack", "router", "enabled", "public_paths"])?;
    let stack_v = kw.req("stack")?;
    let router_v = kw.req("router")?;
    let enabled = truthy(kw.req("enabled")?);
    let stack = arg_str(stack_v);
    if stack_v.is_string() && is_critical(&stack) {
        bail!(
            critical_stack,
            "{stack} : verrou non modifiable depuis le hub (infra critique)",
            "{stack}: sign-in cannot be changed from the hub (critical stack)"
        );
    }
    let d = stack_dir(&stack)?;
    let router = arg_str(router_v);
    if !compose::router_ok(&router) {
        bail!(unknown_router, "routeur invalide", "invalid router");
    }
    let mut paths = Vec::new();
    for p in kw.opt("public_paths").filter(|v| truthy(v)).map(|v| v.as_array().cloned().unwrap_or_default()).unwrap_or_default() {
        let Some(s) = p.as_str() else {
            bail!(invalid_path, "chemins publics invalides (ex. /api/public)", "invalid public paths (e.g. /api/public)")
        };
        let s = py_strip(s);
        if !s.is_empty() {
            paths.push(s.to_string());
        }
    }
    if !paths.iter().all(|p| compose::public_path_ok(p)) || paths.len() > 20 {
        bail!(invalid_path, "chemins publics invalides (ex. /api/public)", "invalid public paths (e.g. /api/public)");
    }
    let path = d.join("compose.yaml");
    let original = util::read_text(&path)?;
    let updated = compose::edit_sso(&original, &stack, &router, enabled, &paths)?;
    if updated == original {
        return Ok(json!({ "ok": true, "changed": false }));
    }
    write_regular(&path, &updated)?;
    let applied = async {
        run(&["docker", "compose", "config", "-q"], Some(&d), 120).await?;
        run(&["docker", "compose", "up", "-d"], Some(&d), 300).await
    }
    .await;
    if let Err(e) = applied {
        write_regular(&path, &original)?;
        run(&["docker", "compose", "up", "-d"], Some(&d), 300).await?;
        return Err(e);
    }
    let rel = rel_root(&path);
    let mut msg = if enabled {
        t!("hub : verrou Discord activé sur {stack}/{router}", "hub: Discord sign-in turned on for {stack}/{router}")
    } else {
        t!("hub : verrou Discord retiré sur {stack}/{router}", "hub: Discord sign-in turned off for {stack}/{router}")
    };
    if enabled && !paths.is_empty() {
        msg.push_str(&t!(" (chemins publics : {})", " (public paths: {})", paths.join(", ")));
    }
    util::git_commit_one(&rel, &msg).await?;
    a.compose.forget(&stack);
    Ok(json!({ "ok": true, "changed": true, "message": msg }))
}

// --- Gestionnaire de stacks ----------------------------------------------------------------------------------------

pub async fn stack_detail(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_stack_detail", args, &["stack"])?;
    let stack = arg_str(kw.req("stack")?);
    let d = stack_dir(&stack)?;
    let (routers, ports) = a.compose.safe_routers(&stack).await;
    let env: Vec<Value> = read_env(&d.join(".env"))?
        .into_iter()
        .filter_map(|(k, v)| k.map(|k| json!({ "key": k, "length": v.chars().count() })))
        .collect();
    let mut ps = docker::all_containers(&a.docker).await?;
    let mut containers = ps.shift_remove(&stack).unwrap_or_default();
    containers.sort_by(|x, y| x.name.cmp(&y.name));
    let compose_text = util::read_text(&d.join("compose.yaml"))?;
    let console = if is_critical(&stack) { None } else { compose::stack_console(&compose_text) };
    Ok(json!({
        "name": stack, "containers": containers, "routers": routers, "ports": ports,
        "urls": compose::stack_urls(&compose_text), "compose": compose_text, "env": env,
        "readOnly": is_critical(&stack), "deployable": allowlist()?.contains(&stack),
        "ssoLocked": is_critical(&stack), "console": console, "app": d.join("app.json").exists(),
    }))
}

static ANSI: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\x1b\[[0-9;]*m").unwrap());

pub async fn stack_console(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_stack_console", args, &["stack", "line"])?;
    let stack = arg_str(kw.req("stack")?);
    let d = stack_dir(&stack)?;
    let console = if is_critical(&stack) { None } else { compose::stack_console(&util::read_text(&d.join("compose.yaml"))?) };
    let Some(console) = console else { bail!(no_console, "pas de console pour cette stack", "this stack has no console") };
    let line = py_strip(&arg_str(kw.req("line")?)).to_string();
    if line.is_empty() || line.chars().count() > 1000 || line.contains('\n') || line.contains('\r') {
        bail!(
            invalid_command,
            "commande invalide (une ligne, 1000 caractères max)",
            "invalid command (one line, 1000 characters at most)"
        );
    }
    let c = a.compose.get(&stack).await?;
    let mut cmd = console.command.clone();
    cmd.push(line);
    let (ok, out) = docker::compose_exec(&a.docker, &c, &console.service, cmd, Duration::from_secs(60)).await?;
    let out = ANSI.replace_all(&out, "");
    Ok(json!({ "ok": ok, "output": tail_chars(py_strip(&out), 20000) }))
}

pub async fn stack_logs(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_stack_logs", args, &["stack", "service", "since", "tail"])?;
    let stack = arg_str(kw.req("stack")?);
    stack_dir(&stack)?;
    let since = kw.opt("since").filter(|v| truthy(v)).map(arg_str);
    let mut tail = 300;
    if let Some(s) = &since {
        if !SINCE.is_match(s) {
            bail!(invalid_date, "date invalide", "invalid date");
        }
    } else {
        tail = py_int(&kw.or("tail", json!(300)))?.clamp(1, 2000);
    }
    let service = kw.opt("service").filter(|v| truthy(v)).map(arg_str);
    if let Some(s) = &service
        && !SERVICE.is_match(s)
    {
        bail!(invalid_service, "service invalide", "invalid service");
    }
    let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S.%6fZ").to_string();
    let c = a.compose.get(&stack).await?;
    let text = tokio::time::timeout(
        Duration::from_secs(30),
        docker::compose_logs(&a.docker, &c, service.as_deref(), since.as_deref(), tail),
    )
    .await
    .map_err(|_| err!(timeout, "délai dépassé (30 s) : docker compose logs", "timed out (30 s): docker compose logs"))??;
    Ok(json!({ "text": tail_chars(&text, 400_000), "now": now }))
}

pub async fn stack_env_reveal(_a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_stack_env_reveal", args, &["stack", "key"])?;
    let stack = arg_str(kw.req("stack")?);
    let key = kw.req("key")?;
    let d = stack_dir(&stack)?;
    if is_critical(&stack) {
        bail!(
            critical_stack,
            "secrets de l'infra critique non affichables depuis le hub",
            "secrets of critical stacks cannot be shown in the hub"
        );
    }
    let value = key
        .as_str()
        .and_then(|key| read_env(&d.join(".env")).ok()?.into_iter().find(|(k, _)| k.as_deref() == Some(key)).map(|(_, v)| v));
    match value {
        Some(v) => Ok(json!({ "value": v })),
        None => bail!(unknown_variable, "variable inconnue", "unknown variable"),
    }
}

pub async fn stack_action(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_stack_action", args, &["stack", "action", "service"])?;
    let stack = arg_str(kw.req("stack")?);
    let action_v = kw.req("action")?;
    let d = stack_dir(&stack)?;
    let action = action_v.as_str().unwrap_or("");
    if !["start", "stop", "restart", "up", "pull"].contains(&action) {
        bail!(unknown_action, "action inconnue", "unknown action");
    }
    if stack == conf().hub_stack || (is_critical(&stack) && action != "restart") {
        bail!(
            critical_stack,
            "{stack} : action interdite depuis le hub (infra critique)",
            "{stack}: action not allowed from the hub (critical stack)"
        );
    }
    if action == "stop" || action == "restart" {
        a.metrics.silence(&stack); // arrêt voulu : pas d'alerte « conteneur arrêté »
    }
    let service = kw.opt("service").filter(|v| truthy(v)).map(arg_str);
    if let Some(s) = &service
        && !SERVICE.is_match(s)
    {
        bail!(invalid_service, "service invalide", "invalid service");
    }
    let svc: Vec<&str> = service.iter().map(String::as_str).collect();
    let up: Vec<&str> = [&["docker", "compose", "up", "-d", "--remove-orphans"][..], &svc].concat();
    match action {
        "up" => {
            run(&up, Some(&d), 600).await?;
        }
        "pull" => {
            run(&[&["docker", "compose", "pull"][..], &svc].concat(), Some(&d), 900).await?;
            run(&up, Some(&d), 600).await?;
        }
        _ => {
            let c = a.compose.get(&stack).await?;
            docker::compose_action(&a.docker, &c, action, service.as_deref(), Duration::from_secs(300)).await?;
        }
    }
    Ok(json!({ "ok": true }))
}

pub async fn stack_save(_a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_stack_save", args, &["stack", "compose", "env", "apply"])?;
    let stack = arg_str(kw.req("stack")?);
    let d = stack_dir(&stack)?;
    if is_critical(&stack) {
        bail!(
            critical_stack,
            "{stack} : modification interdite depuis le hub (infra critique)",
            "{stack}: cannot be edited from the hub (critical stack)"
        );
    }
    let (cpath, epath) = (d.join("compose.yaml"), d.join(".env"));
    check_regular(&cpath)?;
    check_regular(&epath)?;
    let old_compose = util::read_text(&cpath)?;
    let old_env = if epath.exists() { Some(util::read_text(&epath)?) } else { None };
    let new_compose = match kw.opt("compose") {
        None => old_compose.clone(),
        Some(c) => arg_str(c).replace("\r\n", "\n"),
    };
    let env = kw.opt("env").filter(|v| truthy(v));
    let mut lines = read_env(&epath)?;
    if let Some(env) = env {
        let Some(env) = env.as_object() else { bail!("'{}' object has no attribute 'items'", "env") };
        for (key, value) in env {
            if !env_key_ok(key) {
                bail!(invalid_env, "nom de variable invalide : {key}", "invalid variable name: {key}");
            }
            if !value.is_null() {
                let v = arg_str(value);
                if v.contains('\n') || v.contains('\r') {
                    bail!(invalid_env, "{key} : valeur sur une seule ligne", "{key}: the value must be on one line");
                }
            }
            let idx = lines.iter().position(|(k, _)| k.as_deref() == Some(key.as_str()));
            match (value.is_null(), idx) {
                (true, Some(i)) => {
                    lines.remove(i);
                }
                (true, None) => {}
                (false, None) => lines.push((Some(key.clone()), arg_str(value))),
                (false, Some(i)) => lines[i] = (Some(key.clone()), arg_str(value)),
            }
        }
    }
    // Validation sur des copies temporaires, dans le dossier de la stack (chemins relatifs identiques)
    let (tmp_c, tmp_e) = (d.join(".hub-compose.tmp.yaml"), d.join(".hub-env.tmp"));
    let checked = async {
        util::write_new(&tmp_c, &new_compose, 0o666)?;
        util::write_new(&tmp_e, &util::format_env(&lines), 0o600)?;
        let dir = d.to_string_lossy();
        let name = d.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        run(
            &[
                "docker",
                "compose",
                "--project-directory",
                &dir,
                "-p",
                &name,
                "-f",
                &tmp_c.to_string_lossy(),
                "--env-file",
                &tmp_e.to_string_lossy(),
                "config",
                "-q",
            ],
            Some(&d),
            120,
        )
        .await
    }
    .await;
    for p in [&tmp_c, &tmp_e] {
        let _ = std::fs::remove_file(p);
    }
    checked?;
    write_regular(&cpath, &new_compose)?;
    if env.is_some() {
        write_env(&epath, &lines)?;
    }
    if truthy(&kw.or("apply", json!(true)))
        && let Err(e) = run(&["docker", "compose", "up", "-d", "--remove-orphans"], Some(&d), 600).await
    {
        write_regular(&cpath, &old_compose)?;
        if env.is_some() {
            match &old_env {
                None => std::fs::remove_file(&epath)?,
                Some(text) => write_regular(&epath, text)?,
            }
        }
        let _ =
            util::exec(&["docker", "compose", "up", "-d", "--remove-orphans"], Some(&d), None, Duration::from_secs(600)).await;
        bail!(start_failed, "échec du démarrage, ancienne version remise : {e}", "start failed, previous version restored: {e}");
    }
    if new_compose != old_compose {
        git_commit(&[cpath], &t!("hub : {stack}/compose.yaml modifié", "hub: {stack}/compose.yaml edited")).await?;
    }
    Ok(json!({ "ok": true }))
}

/// compose.yaml généré pour une stack créée depuis une image (`compose_from_image()` de l'agent Python).
pub fn compose_from_image(name: &str, image: &str, port: Option<i64>, domain: Option<&str>, volume: Option<&str>) -> String {
    let mut lines = vec![
        t!("# {name} — créé depuis le hub", "# {name}, created from the hub"),
        "services:".into(),
        "  app:".into(),
        format!("    image: {image}"),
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
            format!("      - traefik.http.services.{name}.loadbalancer.server.port={}", port.filter(|p| *p != 0).unwrap_or(80)),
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

/// Nom de stack ou d'app : minuscules, chiffres, tirets, 40 caractères max.
pub fn check_name(name: &str) -> Res<()> {
    if !compose::STACK.is_match(name) || name.chars().count() > 40 {
        bail!(invalid_name, "nom invalide (minuscules, chiffres, tirets)", "invalid name (lowercase letters, digits, dashes)");
    }
    Ok(())
}

/// Port facultatif : `int(port)` entre 1 et 65535.
pub fn check_port(port: Option<&Value>) -> Res<Option<i64>> {
    match port {
        None => Ok(None),
        Some(p) => {
            let n = py_int(p)?;
            if !(0 < n && n < 65536) {
                bail!(invalid_port, "port invalide", "invalid port");
            }
            Ok(Some(n))
        }
    }
}

/// Lance `up` une fois les fichiers de la stack donnés à leur propriétaire.
async fn start_owned(d: &Path, (uid, gid): (u32, u32), up: impl Future<Output = Res<String>>) -> Res<String> {
    util::chown_tree(d, uid, gid)?;
    up.await
}

pub async fn stack_create(_a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_stack_create", args, &["name", "image", "port", "domain", "volume", "env", "compose"])?;
    let name_v = kw.req("name")?;
    let name = arg_str(name_v);
    check_name(&name)?;
    let d = conf().stacks.join(&name);
    if d.exists() {
        bail!(stack_exists, "cette stack existe déjà", "this stack already exists");
    }
    let domain = kw.opt("domain").filter(|v| truthy(v)).map(arg_str);
    if let Some(dm) = &domain
        && !fqdn_ok(dm)
    {
        bail!(invalid_domain, "domaine invalide", "invalid domain");
    }
    let compose_text = match kw.opt("compose") {
        Some(c) => arg_str(c),
        None => {
            let image = kw.opt("image").filter(|v| truthy(v)).map(arg_str).unwrap_or_default();
            if !image_ok(&image) {
                bail!(
                    invalid_image,
                    "image invalide (ex. nginx:1-alpine, ghcr.io/org/app:latest)",
                    "invalid image (e.g. nginx:1-alpine, ghcr.io/org/app:latest)"
                );
            }
            let volume = kw.opt("volume").filter(|v| truthy(v)).map(arg_str);
            if let Some(v) = &volume
                && !VOLUME.is_match(v)
            {
                bail!(invalid_path, "chemin de volume invalide", "invalid volume path");
            }
            let port = check_port(kw.opt("port"))?;
            compose_from_image(&name, &image, port, domain.as_deref(), volume.as_deref())
        }
    };
    let env: Vec<util::EnvLine> = match kw.opt("env").filter(|v| truthy(v)) {
        None => Vec::new(),
        Some(Value::Object(m)) => m.iter().filter(|(k, _)| env_key_ok(k)).map(|(k, v)| (Some(k.clone()), arg_str(v))).collect(),
        Some(_) => bail!(invalid_env, "'env' doit être un objet", "'env' must be an object"),
    };
    std::fs::create_dir(&d)?;
    let created = async {
        write_regular(&d.join("compose.yaml"), &compose_text.replace("\r\n", "\n"))?;
        write_env(&d.join(".env"), &env)?;
        run(&["docker", "compose", "config", "-q"], Some(&d), 120).await?;
        if let Some(dm) = &domain
            && let Some(dns) = conf().script(DNS_SCRIPT)
        {
            run(&[dns.as_str(), dm], None, 60).await?;
        }
        start_owned(&d, util::owner_ids()?, run(&["docker", "compose", "up", "-d"], Some(&d), 900)).await
    }
    .await;
    if let Err(e) = created {
        // Rien ne reste lancé ; le dossier est mis de côté (.<nom>.echec-<date>) pour diagnostic
        let _ = util::exec(&["docker", "compose", "down"], Some(&d), None, Duration::from_secs(600)).await;
        std::fs::rename(&d, conf().stacks.join(format!(".{name}.echec-{}", util::now_f64() as i64)))?;
        return Err(e);
    }
    // Dossiers créés par Docker au démarrage (données)
    let (uid, gid) = util::owner_ids()?;
    util::chown_tree(&d, uid, gid)?;
    let msg = t!(
        "hub : nouvelle stack {name}{}",
        "hub: new stack {name}{}",
        domain.as_ref().map(|dm| format!(" ({dm})")).unwrap_or_default()
    );
    git_commit(&[d.join("compose.yaml")], &msg).await?;
    Ok(json!({ "ok": true, "name": name_v }))
}

pub async fn stack_delete(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_stack_delete", args, &["stack"])?;
    let stack = arg_str(kw.req("stack")?);
    let d = stack_dir(&stack)?;
    if is_critical(&stack) {
        bail!(
            critical_stack,
            "{stack} : suppression interdite depuis le hub (infra critique)",
            "{stack}: cannot be deleted from the hub (critical stack)"
        );
    }
    let hosts: HashSet<String> = a.compose.safe_routers(&stack).await.0.into_iter().flat_map(|r| r.hosts).collect();
    let mut others: HashSet<String> = HashSet::new();
    for s in all_stacks()?.into_iter().filter(|s| *s != stack) {
        others.extend(a.compose.safe_routers(&s).await.0.into_iter().flat_map(|r| r.hosts));
    }
    let tracked = util::git_ls_files(&rel_root(&d)).await?;
    run(&["docker", "compose", "down", "--remove-orphans"], Some(&d), 600).await?;
    let trash = format!("{}/{}-{stack}", conf().trash.display(), util::local_now("%Y%m%d-%H%M%S"));
    std::fs::create_dir_all(&conf().trash)?;
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&trash)?;
    }
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&conf().trash, std::fs::Permissions::from_mode(0o700))?;
    }
    let (mut webhook, mut webhook_ok) = (Value::Null, Value::Null);
    if d.join("app.json").exists() {
        let (ok, text) =
            a.apps.remove(&stack, Path::new(&trash)).await.unwrap_or_else(|e| (false, t!("erreur : {e}", "error: {e}")));
        (webhook, webhook_ok) = (json!(text), json!(ok));
    }
    util::move_dir(&d, &Path::new(&trash).join("stack")).await?;
    let mut dns = Vec::new();
    let mut gone: Vec<&String> = hosts.difference(&others).collect();
    gone.sort();
    if let Some(script) = conf().script(DNS_SCRIPT) {
        for h in gone {
            if run(&[script.as_str(), "delete", h], None, 60).await.is_ok() {
                dns.push(h.clone());
            }
        }
    }
    if !tracked.is_empty() {
        util::git_rm_commit(
            &tracked,
            &t!(
                "hub : stack {stack} supprimée (données gardées dans {trash})",
                "hub: stack {stack} deleted (data kept in {trash})"
            ),
        )
        .await?;
    }
    a.compose.forget(&stack);
    Ok(json!({ "ok": true, "trash": trash, "dns": dns, "webhook": webhook, "webhookOk": webhook_ok }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{Lang, with_lang};

    #[test]
    fn compose_genere_depuis_une_image() {
        let demo =
            || compose_from_image("demo", "nginx:1-alpine", Some(8080), Some("demo.example.com"), Some("/usr/share/nginx/html"));
        let c = with_lang(Lang::Fr, demo);
        assert_eq!(
            c,
            "# demo — créé depuis le hub\nservices:\n  app:\n    image: nginx:1-alpine\n    container_name: demo\n    restart: unless-stopped\n    env_file:\n      - .env\n    volumes:\n      - ./data:/usr/share/nginx/html\n    networks:\n      - proxy\n    labels:\n      - traefik.enable=true\n      - traefik.http.routers.demo.rule=Host(`demo.example.com`)\n      - traefik.http.services.demo.loadbalancer.server.port=8080\n\nnetworks:\n  proxy:\n    external: true\n\nx-dockge:\n  urls:\n    - https://demo.example.com\n"
        );
        // Seul le commentaire change avec la langue
        assert_eq!(demo(), c.replace("# demo — créé depuis le hub", "# demo, created from the hub"));
        let bare = with_lang(Lang::Fr, || compose_from_image("x", "redis:7", None, None, None));
        assert_eq!(
            bare,
            "# x — créé depuis le hub\nservices:\n  app:\n    image: redis:7\n    container_name: x\n    restart: unless-stopped\n    env_file:\n      - .env\n"
        );
        assert!(compose_from_image("x", "a", Some(0), Some("a.example.com"), None).contains("server.port=80\n"));
    }

    #[test]
    fn validations_identiques() {
        assert!(
            fqdn_ok("hub.example.com")
                && fqdn_ok("a-b.c.io")
                && !fqdn_ok("a.b")
                && !fqdn_ok("-a.fr")
                && !fqdn_ok("a.fr\n")
                && !fqdn_ok("A.fr")
        );
        assert!(
            image_ok("nginx:1-alpine")
                && image_ok("ghcr.io/org/app:latest")
                && !image_ok("Nginx")
                && !image_ok("a b")
                && !image_ok("x;rm")
        );
        assert!(SERVICE.is_match("db_1.x") && !SERVICE.is_match("-x") && !SERVICE.is_match("a b"));
        assert!(
            SINCE.is_match("2026-10-19T17:00:00.123456Z")
                && SINCE.is_match("2026-10-19T17:00:00Z")
                && !SINCE.is_match("2026-10-19 17:00:00")
        );
        assert!(VOLUME.is_match("/data") && !VOLUME.is_match("data") && !VOLUME.is_match("/a b"));
        assert!(check_name("mon-app").is_ok() && check_name(&"a".repeat(41)).is_err() && check_name("Mon").is_err());
        assert_eq!(check_port(Some(&json!("8080"))).unwrap(), Some(8080));
        assert!(check_port(Some(&json!(0))).is_err() && check_port(Some(&json!(70000))).is_err());
    }

    /// Agent sans serveur Docker : pour les opérations qui s'arrêtent avant de l'appeler.
    fn agent() -> Agent {
        let docker = bollard::Docker::connect_with_http("http://127.0.0.1:1", 1, bollard::API_DEFAULT_VERSION).unwrap();
        Agent {
            docker: std::sync::Arc::new(docker::Dock::new(docker.clone())),
            compose: compose::Cache::default(),
            mail: crate::mail::Mail::new(crate::stalwart::Stalwart::new(docker)),
            metrics: std::sync::Arc::new(crate::metrics::Metrics::new(conf().state.join("stacks-test.db"), false, false)),
            apps: Default::default(),
        }
    }

    fn args(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[tokio::test]
    async fn fichiers_donnes_avant_le_demarrage() {
        use std::os::unix::fs::MetadataExt;
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("compose.yaml");
        std::fs::write(&f, "").unwrap();
        let m = std::fs::metadata(&f).unwrap();
        // Un autre compte : sans être root le système refuse, et rien ne doit alors démarrer
        let seen = std::cell::Cell::new(None);
        let up = async {
            seen.set(Some(std::fs::metadata(&f)?.uid()));
            Ok(String::new())
        };
        match start_owned(t.path(), (m.uid() + 1, m.gid()), up).await {
            Ok(_) => assert_eq!(seen.get(), Some(m.uid() + 1)),
            Err(_) => assert_eq!(seen.get(), None),
        }
        start_owned(t.path(), (m.uid(), m.gid()), async { Ok(String::new()) }).await.unwrap();
    }

    /// L'édition n'écrit que dans les fichiers ordinaires de la stack.
    #[tokio::test]
    async fn edition_des_seuls_fichiers_de_la_stack() {
        use std::os::unix::fs::symlink;
        const COMPOSE: &str =
            "services:\n  app:\n    image: x\n    labels:\n      - traefik.http.routers.web.rule=Host(`a.example.com`)\n";
        let (a, t) = (agent(), tempfile::tempdir().unwrap());
        let target = t.path().join("target");
        let new = |name: &str| {
            let d = conf().stacks.join(name);
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        };
        let unchanged = |text: &str| assert_eq!(std::fs::read_to_string(&target).unwrap(), text);

        std::fs::write(&target, COMPOSE).unwrap();
        let d = new("linked-compose");
        symlink(&target, d.join("compose.yaml")).unwrap();
        let e = sso_set(&a, args(json!({ "stack": "linked-compose", "router": "web", "enabled": true }))).await.unwrap_err();
        assert_eq!(e.1, "invalid_path", "{e}");
        let e = stack_save(&a, args(json!({ "stack": "linked-compose", "compose": "services: [" }))).await.unwrap_err();
        assert_eq!(e.1, "invalid_path", "{e}");
        unchanged(COMPOSE);

        std::fs::write(&target, "A=1\n").unwrap();
        let d = new("linked-env");
        std::fs::write(d.join("compose.yaml"), COMPOSE).unwrap();
        symlink(&target, d.join(".env")).unwrap();
        let e = stack_save(&a, args(json!({ "stack": "linked-env", "env": { "A": "2" } }))).await.unwrap_err();
        assert_eq!(e.1, "invalid_path", "{e}");
        unchanged("A=1\n");

        // Copies de validation : toujours des fichiers neufs, retirés ensuite (compose invalide : rien n'est appliqué)
        let d = new("linked-copies");
        std::fs::write(d.join("compose.yaml"), COMPOSE).unwrap();
        for n in [".hub-compose.tmp.yaml", ".hub-env.tmp"] {
            symlink(&target, d.join(n)).unwrap();
        }
        let edit = json!({ "stack": "linked-copies", "compose": "services: [", "env": { "A": "2" } });
        assert!(stack_save(&a, args(edit)).await.is_err());
        unchanged("A=1\n");
        assert_eq!(std::fs::read_to_string(d.join("compose.yaml")).unwrap(), COMPOSE);
        assert!(std::fs::symlink_metadata(d.join(".hub-env.tmp")).is_err());
        for n in ["linked-compose", "linked-env", "linked-copies"] {
            std::fs::remove_dir_all(conf().stacks.join(n)).unwrap();
        }
    }
}
