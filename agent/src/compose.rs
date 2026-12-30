//! Lecture des stacks : `docker compose config --format json` (labels résolus, .env interpolé) mis en cache tant que
//! compose.yaml et .env ne changent pas ; routeurs Traefik et ports publiés ; dépendances entre services (ordre de
//! start/stop/restart) ; édition du compose.yaml par le verrou Discord ; liens `x-dockge` et console `x-hub`.

use crate::config::conf;
use crate::error::{Res, bail, err};
use crate::util::run;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

pub static STACK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9-]*$").unwrap());
static ROUTER_LABEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^traefik\.http\.routers\.([A-Za-z0-9_-]+)\.(rule|middlewares|priority|service)$").unwrap());
static HOST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"Host\(`([^`]+)`\)").unwrap());
static PATH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"Path(?:Prefix)?\(`([^`]+)`\)").unwrap());

/// Dossier d'une stack existante (nom validé, compose.yaml présent), sinon « stack inconnue ».
pub fn stack_dir(stack: &str) -> Res<PathBuf> {
    if !STACK.is_match(stack) {
        bail!(unknown_stack, "stack inconnue", "unknown stack");
    }
    let d = conf().stacks.join(stack);
    if !d.join("compose.yaml").is_file() {
        bail!(unknown_stack, "stack inconnue", "unknown stack");
    }
    Ok(d)
}

/// Stacks gérées : dossiers de stacks/ (y compris cachés, comme os.listdir) qui ont un compose.yaml.
pub fn all_stacks() -> Res<Vec<String>> {
    let mut out: Vec<String> = std::fs::read_dir(&conf().stacks)?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| conf().stacks.join(n).join("compose.yaml").is_file())
        .collect();
    out.sort();
    Ok(out)
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Router {
    pub name: String,
    pub container: String,
    pub rule: String,
    pub hosts: Vec<String>,
    pub paths: Vec<String>,
    pub middlewares: Vec<String>,
    pub priority: Option<i64>,
    pub service: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Port {
    pub container: String,
    pub port: i64,
    pub published: String,
    pub protocol: String,
}

/// Dépendance d'un service (`depends_on` normalisé par `docker compose config`).
#[derive(Debug, Clone, PartialEq)]
pub struct Dep {
    pub service: String,
    pub condition: String,
    pub required: bool,
    pub restart: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Compose {
    /// Nom du projet compose (étiquette `com.docker.compose.project` des conteneurs)
    pub project: String,
    pub routers: Vec<Router>,
    pub ports: Vec<Port>,
    /// Services dans l'ordre du fichier normalisé, avec leurs dépendances
    pub services: Vec<(String, Vec<Dep>)>,
}

fn value_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => crate::py::py_str(other),
    }
}

/// Routeurs Traefik et ports publiés à partir de la config normalisée (`_routers_of()` de l'agent Python).
pub fn parse_config(cfg: &Value) -> Res<Compose> {
    struct Raw {
        name: String,
        container: String,
        services: Vec<String>,
        fields: HashMap<String, String>,
    }
    let mut routers: Vec<Raw> = Vec::new();
    let mut ports = Vec::new();
    let mut services_deps = Vec::new();
    let empty = serde_json::Map::new();
    let services = cfg.get("services").and_then(Value::as_object).unwrap_or(&empty);
    for (svc_name, svc) in services {
        let labels = svc.get("labels").and_then(Value::as_object).unwrap_or(&empty);
        let mut svcs: Vec<String> = labels
            .keys()
            .filter(|k| k.starts_with("traefik.http.services."))
            .map(|k| k.split('.').nth(3).unwrap_or("").to_string())
            .collect();
        svcs.sort();
        svcs.dedup();
        for (k, v) in labels {
            if let Some(m) = ROUTER_LABEL.captures(k) {
                let name = &m[1];
                let idx = match routers.iter().position(|r| r.name == name) {
                    Some(i) => i,
                    None => {
                        routers.push(Raw {
                            name: name.to_string(),
                            container: svc_name.clone(),
                            services: svcs.clone(),
                            fields: HashMap::new(),
                        });
                        routers.len() - 1
                    }
                };
                routers[idx].fields.insert(m[2].to_string(), value_str(v));
            }
        }
        for p in svc.get("ports").and_then(Value::as_array).into_iter().flatten() {
            let target = p.get("target").ok_or_else(|| err!(invalid_compose, "port sans target", "port without a target"))?;
            ports.push(Port {
                container: svc_name.clone(),
                port: crate::py::py_int(target)?,
                published: p.get("published").map(value_str).unwrap_or_default(),
                protocol: p.get("protocol").map(value_str).unwrap_or_else(|| "tcp".into()),
            });
        }
        let mut deps = Vec::new();
        for (dep, c) in svc.get("depends_on").and_then(Value::as_object).unwrap_or(&empty) {
            deps.push(Dep {
                service: dep.clone(),
                condition: c.get("condition").and_then(Value::as_str).unwrap_or("service_started").to_string(),
                required: c.get("required").and_then(Value::as_bool).unwrap_or(true),
                restart: c.get("restart").and_then(Value::as_bool).unwrap_or(false),
            });
        }
        // network_mode: service:<x> et volumes_from impliquent aussi un ordre de démarrage
        if let Some(x) = svc.get("network_mode").and_then(Value::as_str).and_then(|m| m.strip_prefix("service:"))
            && !deps.iter().any(|d| d.service == x)
        {
            deps.push(Dep { service: x.to_string(), condition: "service_started".into(), required: true, restart: false });
        }
        services_deps.push((svc_name.clone(), deps));
    }
    let mut out: Vec<Router> = routers
        .into_iter()
        .map(|r| {
            let rule = r.fields.get("rule").cloned().unwrap_or_default();
            let mw = r.fields.get("middlewares").cloned().unwrap_or_default();
            let prio = r.fields.get("priority").cloned().unwrap_or_default();
            let service = r
                .fields
                .get("service")
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| if r.services.len() == 1 { Some(r.services[0].clone()) } else { None });
            Router {
                hosts: HOST.captures_iter(&rule).map(|c| c[1].to_string()).collect(),
                paths: PATH.captures_iter(&rule).map(|c| c[1].to_string()).collect(),
                middlewares: mw.split(',').filter(|m| !m.is_empty()).map(str::to_string).collect(),
                priority: if !prio.is_empty() && prio.chars().all(|c| c.is_ascii_digit()) { prio.parse().ok() } else { None },
                name: r.name,
                container: r.container,
                rule,
                service,
            }
        })
        .collect();
    out.sort_by(|a, b| (!a.paths.is_empty(), &a.name).cmp(&(!b.paths.is_empty(), &b.name)));
    let project = cfg.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    Ok(Compose { project, routers: out, ports, services: services_deps })
}

type Sig = (i128, i128);

fn mtime_ns(p: &Path) -> i128 {
    std::fs::metadata(p).map(|m| m.mtime() as i128 * 1_000_000_000 + m.mtime_nsec() as i128).unwrap_or(0)
}

/// Cache des configs normalisées : `docker compose config` est lent (~0,1 s), relancé seulement si compose.yaml ou
/// .env changent. Les échecs ne sont pas mis en cache (comme l'agent Python).
#[derive(Default)]
pub struct Cache {
    entries: Mutex<HashMap<String, (Sig, Arc<Compose>)>>,
}

impl Cache {
    pub async fn get(&self, stack: &str) -> Res<Arc<Compose>> {
        let d = stack_dir(stack)?;
        let sig = (mtime_ns(&d.join("compose.yaml")), mtime_ns(&d.join(".env")));
        if let Some((s, c)) = self.entries.lock().unwrap().get(stack)
            && *s == sig
        {
            return Ok(c.clone());
        }
        let out = run(&["docker", "compose", "config", "--format", "json"], Some(&d), 120).await?;
        let cfg: Value = serde_json::from_str(&out)?;
        let mut parsed = parse_config(&cfg)?;
        if parsed.project.is_empty() {
            parsed.project = stack.to_string();
        }
        let parsed = Arc::new(parsed);
        self.entries.lock().unwrap().insert(stack.to_string(), (sig, parsed.clone()));
        Ok(parsed)
    }

    /// `safe_routers()` : routeurs et ports, vides si la config est illisible.
    pub async fn safe_routers(&self, stack: &str) -> (Vec<Router>, Vec<Port>) {
        match self.get(stack).await {
            Ok(c) => (c.routers.clone(), c.ports.clone()),
            Err(_) => (Vec::new(), Vec::new()),
        }
    }

    pub fn forget(&self, stack: &str) {
        self.entries.lock().unwrap().remove(stack);
    }
}

// --- Verrou Discord en un clic (édition du compose.yaml) ------------------------------------------------------

static PUBLIC_PATH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^/[A-Za-z0-9._~/-]*$").unwrap());
static ROUTER_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]+$").unwrap());
static SERVICE_LABEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*- traefik\.http\.services\.([A-Za-z0-9_-]+)\.").unwrap());
pub const HUB_MARK: &str = "# hub : chemins publics";
pub const SSO_MW: &str = "sso@docker";
pub const STRIP_MW: &str = "strip-sso@docker";

pub fn router_ok(router: &str) -> bool {
    ROUTER_NAME.is_match(router)
}

pub fn public_path_ok(p: &str) -> bool {
    PUBLIC_PATH.is_match(p)
}

/// Ligne `- traefik.http.routers.<router>.<key>=<valeur>` : (index, indentation, valeur).
fn label_line(lines: &[String], router: &str, key: &str) -> Option<(usize, String, String)> {
    let pat = Regex::new(&format!(r"^(\s*)- traefik\.http\.routers\.{}\.{}=(.*)$", regex::escape(router), key)).unwrap();
    lines.iter().enumerate().find_map(|(i, l)| pat.captures(l).map(|m| (i, m[1].to_string(), m[2].to_string())))
}

/// Nouveau contenu du compose.yaml (`op_sso_set()` de l'agent Python, sans l'écriture ni l'application).
pub fn edit_sso(original: &str, stack: &str, router: &str, enabled: bool, paths: &[String]) -> Res<String> {
    let mut lines: Vec<String> = original.split('\n').map(str::to_string).collect();
    if label_line(&lines, router, "rule").is_none() {
        bail!(
            unknown_router,
            "routeur {router} introuvable dans le compose.yaml de {stack} (labels en liste attendus)",
            "router {router} not found in the compose.yaml of {stack} (labels must be a list)"
        );
    }
    // Nettoyage du routeur public géré par le hub (recréé ci-dessous si besoin)
    let public = format!("{router}-public");
    let pub_pat = Regex::new(&format!(r"^\s*- traefik\.http\.routers\.{}\.", regex::escape(&public))).unwrap();
    lines.retain(|l| !crate::py::py_strip(l).starts_with(HUB_MARK) && !pub_pat.is_match(l));
    let (i_rule, indent, rule) = label_line(&lines, router, "rule").expect("rule present");
    let mw_found = label_line(&lines, router, "middlewares");
    let mut mws: Vec<String> =
        mw_found.as_ref().map(|m| m.2.split(',').filter(|x| !x.is_empty()).map(str::to_string).collect()).unwrap_or_default();
    if enabled {
        let mut v = vec![SSO_MW.to_string()];
        v.extend(mws.into_iter().filter(|m| m != SSO_MW && m != "admin-auth@docker"));
        mws = v;
    } else {
        mws.retain(|m| m != SSO_MW);
    }
    let mw_line = format!("{indent}- traefik.http.routers.{router}.middlewares={}", mws.join(","));
    match mw_found {
        Some((i, _, _)) if !mws.is_empty() => lines[i] = mw_line,
        Some((i, _, _)) => {
            lines.remove(i);
        }
        None if !mws.is_empty() => lines.insert(i_rule + 1, mw_line),
        None => {}
    }
    if enabled && !paths.is_empty() {
        let svc = match label_line(&lines, router, "service").map(|s| s.2).filter(|s| !s.is_empty()) {
            Some(s) => s,
            None => {
                let mut svcs: Vec<String> =
                    lines.iter().filter_map(|l| SERVICE_LABEL.captures(l).map(|m| m[1].to_string())).collect();
                svcs.sort();
                svcs.dedup();
                if svcs.len() != 1 {
                    bail!(
                        ambiguous_service,
                        "service Traefik ambigu : ajouter traefik.http.routers.<r>.service au compose",
                        "ambiguous Traefik service: add traefik.http.routers.<r>.service to the compose file"
                    );
                }
                svcs.remove(0)
            }
        };
        let matcher = paths.iter().map(|p| format!("PathPrefix(`{p}`)")).collect::<Vec<_>>().join(" || ");
        let block = vec![
            format!("{indent}{HUB_MARK} (sans connexion Discord)"),
            format!("{indent}- traefik.http.routers.{public}.rule=({rule}) && ({matcher})"),
            format!("{indent}- traefik.http.routers.{public}.priority=500"),
            format!("{indent}- traefik.http.routers.{public}.middlewares={STRIP_MW}"),
            format!("{indent}- traefik.http.routers.{public}.service={svc}"),
        ];
        let own = Regex::new(&format!(r"^\s*- traefik\.http\.routers\.{}\.", regex::escape(router))).unwrap();
        let i_last = lines.iter().enumerate().filter(|(_, l)| own.is_match(l)).map(|(i, _)| i).max().expect("rule present");
        lines.splice(i_last + 1..i_last + 1, block);
    }
    Ok(lines.join("\n"))
}

// --- compose.yaml brut : liens et console ------------------------------------------------------------------------

use yaml_rust2::{Yaml, YamlLoader};

fn yaml_doc(text: &str) -> Option<Yaml> {
    let docs = YamlLoader::load_from_str(text).ok()?;
    Some(docs.into_iter().next().unwrap_or(Yaml::Null))
}

fn yget<'a>(y: &'a Yaml, key: &str) -> Option<&'a Yaml> {
    let h = y.as_hash()?;
    if let Some(v) = h.get(&Yaml::String(key.to_string())) {
        return Some(v);
    }
    // Clé de fusion YAML (`<<: *ancre`), gérée par PyYAML
    match h.get(&Yaml::String("<<".into()))? {
        Yaml::Array(list) => list.iter().find_map(|m| yget(m, key)),
        m => yget(m, key),
    }
}

/// Vérité Python d'un nœud YAML.
fn ytruthy(y: &Yaml) -> bool {
    match y {
        Yaml::Null | Yaml::BadValue => false,
        Yaml::Boolean(b) => *b,
        Yaml::Integer(i) => *i != 0,
        Yaml::Real(r) => r.parse::<f64>().map(|f| f != 0.0).unwrap_or(true),
        Yaml::String(s) => !s.is_empty(),
        Yaml::Array(a) => !a.is_empty(),
        Yaml::Hash(h) => !h.is_empty(),
        _ => true,
    }
}

/// `str()` Python d'un scalaire YAML.
fn ystr(y: &Yaml) -> String {
    match y {
        Yaml::String(s) | Yaml::Real(s) => s.clone(),
        Yaml::Integer(i) => i.to_string(),
        Yaml::Boolean(true) => "True".into(),
        Yaml::Boolean(false) => "False".into(),
        Yaml::Null => "None".into(),
        other => format!("{other:?}"),
    }
}

/// Liens `x-dockge: urls: [...]` (chaînes seulement) ; compose illisible → aucun lien.
pub fn stack_urls(text: &str) -> Vec<String> {
    let Some(doc) = yaml_doc(text) else { return Vec::new() };
    if !matches!(doc, Yaml::Hash(_) | Yaml::Null) {
        return Vec::new();
    }
    let xd = yget(&doc, "x-dockge").filter(|y| ytruthy(y));
    let Some(xd) = xd else { return Vec::new() };
    if !matches!(xd, Yaml::Hash(_)) {
        return Vec::new();
    }
    match yget(xd, "urls").filter(|y| ytruthy(y)) {
        Some(Yaml::Array(a)) => a.iter().filter_map(|u| u.as_str().map(str::to_string)).collect(),
        Some(Yaml::String(s)) => s.chars().map(String::from).collect(),
        Some(Yaml::Hash(h)) => h.keys().filter_map(|u| u.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Console {
    pub service: String,
    pub command: Vec<String>,
}

/// Console de la stack : `x-hub: {console: {service, command: [...]}}`, sinon détection d'itzg/minecraft-server
/// (`rcon-cli`). Seule cette commande est exécutée, avec la ligne tapée en argument : pas de shell.
pub fn stack_console(text: &str) -> Option<Console> {
    let doc = yaml_doc(text)?;
    if !matches!(doc, Yaml::Hash(_) | Yaml::Null) {
        return None;
    }
    if let Some(xh) = yget(&doc, "x-hub").filter(|y| ytruthy(y)) {
        if !matches!(xh, Yaml::Hash(_)) {
            return None;
        }
        if let Some(declared @ Yaml::Hash(_)) = yget(xh, "console")
            && let Some(service) = yget(declared, "service").filter(|y| ytruthy(y))
            && let Some(Yaml::Array(cmd)) = yget(declared, "command")
        {
            return Some(Console { service: ystr(service), command: cmd.iter().map(ystr).collect() });
        }
    }
    let services = yget(&doc, "services").filter(|y| ytruthy(y))?;
    for (name, svc) in services.as_hash()? {
        let image = match svc {
            Yaml::Hash(_) => yget(svc, "image").map(ystr).unwrap_or_default(),
            _ => String::new(),
        };
        if image.starts_with("itzg/minecraft-server") {
            return Some(Console { service: ystr(name), command: vec!["rcon-cli".into()] });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg() -> Value {
        json!({
            "name": "demo",
            "services": {
                "app": {
                    "labels": {
                        "traefik.enable": "true",
                        "traefik.http.routers.demo.rule": "Host(`demo.example.com`) || Host(`www.demo.example.com`)",
                        "traefik.http.routers.demo.middlewares": "sso@docker,strip,",
                        "traefik.http.routers.demo-api.rule": "Host(`demo.example.com`) && PathPrefix(`/api`) || Path(`/health`)",
                        "traefik.http.routers.demo-api.priority": "500",
                        "traefik.http.routers.demo-api.service": "demo",
                        "traefik.http.routers.zz.rule": "HostRegexp(`^x$`)",
                        "traefik.http.routers.zz.priority": "abc",
                        "traefik.http.services.demo.loadbalancer.server.port": "3000"
                    },
                    "ports": [{"mode": "ingress", "target": 25565, "published": "25565", "protocol": "tcp"},
                              {"target": 7777, "published": "7777", "protocol": "udp"},
                              {"target": 80}],
                    "depends_on": {"db": {"condition": "service_healthy", "required": true, "restart": true}}
                },
                "db": {"labels": {"traefik.http.routers.db.rule": "Host(`a`)",
                                  "traefik.http.services.a.loadbalancer.server.port": "1",
                                  "traefik.http.services.b.loadbalancer.server.port": "2"}}
            }
        })
    }

    #[test]
    fn routeurs_depuis_les_labels() {
        let c = parse_config(&cfg()).unwrap();
        assert_eq!(c.project, "demo");
        let names: Vec<_> = c.routers.iter().map(|r| r.name.as_str()).collect();
        // Sans chemin d'abord, puis par nom
        assert_eq!(names, vec!["db", "demo", "zz", "demo-api"]);
        let demo = &c.routers[1];
        assert_eq!(demo.hosts, vec!["demo.example.com", "www.demo.example.com"]);
        assert_eq!(demo.middlewares, vec!["sso@docker", "strip"]);
        assert_eq!(demo.priority, None);
        assert_eq!(demo.service.as_deref(), Some("demo"));
        assert_eq!(demo.container, "app");
        let api = &c.routers[3];
        assert_eq!(api.paths, vec!["/api", "/health"]);
        assert_eq!(api.priority, Some(500));
        let zz = &c.routers[2];
        assert!(zz.hosts.is_empty(), "HostRegexp n'est pas un Host");
        assert_eq!(zz.priority, None);
        // Deux services Traefik sur le conteneur : pas de service implicite
        assert_eq!(c.routers[0].service, None);
        assert_eq!(c.ports.len(), 3);
        assert_eq!(c.ports[1], Port { container: "app".into(), port: 7777, published: "7777".into(), protocol: "udp".into() });
        assert_eq!(c.ports[2].published, "");
        assert_eq!(c.ports[2].protocol, "tcp");
        assert_eq!(
            c.services[0].1[0],
            Dep { service: "db".into(), condition: "service_healthy".into(), required: true, restart: true }
        );
    }

    #[test]
    fn json_des_routeurs_identique_au_python() {
        let c = parse_config(&cfg()).unwrap();
        let v = serde_json::to_value(&c.routers[3]).unwrap();
        assert_eq!(
            v,
            json!({"name": "demo-api", "container": "app", "rule": "Host(`demo.example.com`) && PathPrefix(`/api`) || Path(`/health`)",
                   "hosts": ["demo.example.com"], "paths": ["/api", "/health"], "middlewares": [], "priority": 500, "service": "demo"})
        );
        assert_eq!(
            serde_json::to_value(&c.ports[0]).unwrap(),
            json!({"container": "app", "port": 25565, "published": "25565", "protocol": "tcp"})
        );
    }

    const COMPOSE: &str = "services:\n  app:\n    image: x\n    labels:\n      - traefik.enable=true\n      - traefik.http.routers.web.rule=Host(`app.example.com`)\n      - traefik.http.routers.web.middlewares=admin-auth@docker,gzip\n      - traefik.http.services.web.loadbalancer.server.port=80\n";

    #[test]
    fn verrou_active_remplace_admin_auth() {
        let out = edit_sso(COMPOSE, "demo", "web", true, &[]).unwrap();
        assert!(out.contains("      - traefik.http.routers.web.middlewares=sso@docker,gzip\n"));
        assert!(!out.contains("admin-auth"));
        // Idempotent
        assert_eq!(edit_sso(&out, "demo", "web", true, &[]).unwrap(), out);
    }

    #[test]
    fn verrou_avec_chemins_publics_puis_retire() {
        let paths = vec!["/api/public".to_string(), "/health".to_string()];
        let on = edit_sso(COMPOSE, "demo", "web", true, &paths).unwrap();
        let expected = "      - traefik.http.routers.web.middlewares=sso@docker,gzip\n      # hub : chemins publics (sans connexion Discord)\n      - traefik.http.routers.web-public.rule=(Host(`app.example.com`)) && (PathPrefix(`/api/public`) || PathPrefix(`/health`))\n      - traefik.http.routers.web-public.priority=500\n      - traefik.http.routers.web-public.middlewares=strip-sso@docker\n      - traefik.http.routers.web-public.service=web\n      - traefik.http.services.web";
        assert!(on.contains(expected), "{on}");
        // Réactivation sans chemins : le bloc public disparaît
        let again = edit_sso(&on, "demo", "web", true, &[]).unwrap();
        assert!(!again.contains("web-public") && !again.contains(HUB_MARK));
        // Retrait : plus de sso, middleware restant gardé
        let off = edit_sso(&on, "demo", "web", false, &[]).unwrap();
        assert!(off.contains("- traefik.http.routers.web.middlewares=gzip\n"));
        assert!(!off.contains("web-public"));
    }

    #[test]
    fn verrou_insere_et_retire_la_ligne_middlewares() {
        let base = "services:\n  app:\n    labels:\n      - traefik.http.routers.r.rule=Host(`x`)\n      - traefik.http.services.s.loadbalancer.server.port=1\n";
        let on = edit_sso(base, "demo", "r", true, &[]).unwrap();
        assert_eq!(
            on,
            "services:\n  app:\n    labels:\n      - traefik.http.routers.r.rule=Host(`x`)\n      - traefik.http.routers.r.middlewares=sso@docker\n      - traefik.http.services.s.loadbalancer.server.port=1\n"
        );
        assert_eq!(edit_sso(&on, "demo", "r", false, &[]).unwrap(), base);
        assert!(edit_sso(base, "demo", "autre", true, &[]).unwrap_err().0.contains("router autre not found"));
        let two = "    labels:\n      - traefik.http.routers.r.rule=Host(`x`)\n      - traefik.http.services.a.x=1\n      - traefik.http.services.b.x=1\n";
        assert!(edit_sso(two, "demo", "r", true, &["/p".into()]).unwrap_err().0.starts_with("ambiguous Traefik service"));
    }

    /// Cas de référence de `sso_set` (tests/fixtures/sso_set.json), rejoués au caractère près ;
    /// `SSO_FIXTURES=<fichier>` ajoute des cas locaux (compose.yaml réels).
    #[test]
    fn cas_de_reference_sso_set() {
        let mut sets = vec![include_str!("../tests/fixtures/sso_set.json").to_string()];
        if let Ok(p) = std::env::var("SSO_FIXTURES") {
            sets.push(std::fs::read_to_string(p).unwrap());
        }
        let mut n = 0;
        for text in sets {
            let cases: Vec<Value> = serde_json::from_str(&text).unwrap();
            for c in cases {
                let input = crate::util::universal_newlines(c["input"].as_str().unwrap());
                let paths: Vec<String> = c["paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| crate::py::py_strip(p.as_str().unwrap()).to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
                let s = |k: &str| c[k].as_str().unwrap();
                let enabled = c["enabled"].as_bool().unwrap();
                let edit = || edit_sso(&input, s("stack"), s("router"), enabled, &paths);
                let got = crate::i18n::with_lang(crate::i18n::Lang::Fr, edit);
                match (c.get("output").and_then(Value::as_str), got) {
                    // Le fichier n'est pas réécrit quand rien ne change (il garde ses fins de ligne d'origine)
                    (Some(exp), Ok(out)) => {
                        assert!(out == exp || (out == input && exp == c["input"].as_str().unwrap()), "cas {c}\nobtenu :\n{out}")
                    }
                    (None, Err(e)) => assert_eq!(e.0, c["error"].as_str().unwrap(), "cas {c}"),
                    (exp, got) => panic!("cas {c} : attendu {exp:?}, obtenu {got:?}"),
                }
                n += 1;
            }
        }
        assert!(n > 100, "{n} cas seulement");
    }

    #[test]
    fn validations() {
        assert!(STACK.is_match("mon-app2") && !STACK.is_match("-x") && !STACK.is_match("Abc") && !STACK.is_match("a_b"));
        assert!(router_ok("web_1-x") && !router_ok("a.b") && !router_ok(""));
        assert!(public_path_ok("/api/v1.2_~x") && !public_path_ok("api") && !public_path_ok("/a b") && !public_path_ok("/a`)"));
    }

    #[test]
    fn liens_et_console() {
        let y = "services:\n  mc:\n    image: itzg/minecraft-server:java21\nx-dockge:\n  urls:\n    - https://app.example.com\n    - 3\n";
        assert_eq!(stack_urls(y), vec!["https://app.example.com"]);
        assert_eq!(stack_console(y), Some(Console { service: "mc".into(), command: vec!["rcon-cli".into()] }));
        let y2 = "services:\n  s:\n    image: x\nx-hub:\n  console:\n    service: s\n    command: [cli, 1, true]\n";
        assert_eq!(
            stack_console(y2),
            Some(Console { service: "s".into(), command: vec!["cli".into(), "1".into(), "True".into()] })
        );
        assert_eq!(stack_urls(y2), Vec::<String>::new());
        assert_eq!(stack_urls(": : :\n\t- ["), Vec::<String>::new());
        assert_eq!(stack_console("x-hub: 3\n"), None);
        let anchors = "x-base: &b\n  image: itzg/minecraft-server\nservices:\n  srv:\n    <<: *b\n";
        assert_eq!(stack_console(anchors).unwrap().service, "srv");
    }
}
