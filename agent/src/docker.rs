//! Docker par son API (bollard) : conteneurs groupés par projet compose, start/stop/restart dans l'ordre des
//! dépendances (comme `docker compose start|stop|restart`), logs au format de `docker compose logs --timestamps`,
//! exec pour la console. `docker compose config/up/down/pull` restent en CLI (pas d'API).

use crate::compose::{Compose, Dep};
use crate::error::{OpError, Res, bail, err};
use bollard::Docker;
use bollard::container::LogOutput;
use bollard::exec::{CreateExecOptions, StartExecResults};
use bollard::models::ContainerSummary;
use bollard::query_parameters::{
    EventsOptions, InspectContainerOptions, ListContainersOptions, LogsOptions, RestartContainerOptions, StartContainerOptions,
    StopContainerOptions,
};
use futures_util::StreamExt;
use indexmap::IndexMap;
use regex::Regex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

pub const PROJECT: &str = "com.docker.compose.project";
pub const SERVICE: &str = "com.docker.compose.service";
const ONEOFF: &str = "com.docker.compose.oneoff";
const NUMBER: &str = "com.docker.compose.container-number";

static HEALTH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\((healthy|unhealthy|health: starting)\)").unwrap());

/// Conteneur tel que renvoyé au hub (mêmes champs que `docker ps` dans l'agent Python).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Ctr {
    pub name: String,
    pub service: String,
    pub state: String,
    pub status: String,
    pub health: String,
    pub image: String,
    #[serde(skip)]
    pub id: String,
}

/// Conteneurs par projet compose, dans l'ordre de `docker ps` (projets dans l'ordre de première apparition).
pub type Projects = IndexMap<String, Vec<Ctr>>;

pub fn connect() -> Res<Docker> {
    Ok(Docker::connect_with_unix_defaults()?)
}

pub async fn list(docker: &Docker, all: bool) -> Res<Vec<ContainerSummary>> {
    Ok(docker.list_containers(Some(ListContainersOptions { all, ..Default::default() })).await?)
}

/// Événements qui changent la liste (`docker ps`) ; pas les `exec_*` des healthchecks (toutes les 30 s).
const EVENTS: [&str; 13] = [
    "create",
    "start",
    "restart",
    "stop",
    "die",
    "kill",
    "pause",
    "unpause",
    "destroy",
    "rename",
    "update",
    "oom",
    "health_status",
];
/// Rafraîchissement périodique (filet de sécurité) ; au-delà de MAX_AGE, relecture directe.
const REFRESH: Duration = Duration::from_secs(10);
const MAX_AGE: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Snapshot {
    list: Arc<Vec<ContainerSummary>>,
    at: Option<Instant>,
    dirty: bool,
    generation: u64,
}

/// État d'un conteneur (inspect, 1,5 ms) gardé jusqu'à son prochain événement : le texte « Up 5 minutes » est
/// recalculé à chaque lecture, comme dockerd le fait pour `docker ps`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StateInfo {
    pub running: bool,
    pub paused: bool,
    pub restarting: bool,
    pub dead: bool,
    pub removing: bool,
    pub started: Option<chrono::DateTime<chrono::Utc>>,
    pub finished: Option<chrono::DateTime<chrono::Utc>>,
    pub exit_code: i64,
    pub health: Option<String>,
}

/// `units.HumanDuration` (go-units) utilisé par dockerd.
pub fn human_duration(d: f64) -> String {
    let seconds = d as i64;
    let minutes = (d / 60.0) as i64;
    let hours = (d / 3600.0 + 0.5) as i64;
    if seconds < 1 {
        "Less than a second".into()
    } else if seconds == 1 {
        "1 second".into()
    } else if seconds < 60 {
        format!("{seconds} seconds")
    } else if minutes == 1 {
        "About a minute".into()
    } else if minutes < 60 {
        format!("{minutes} minutes")
    } else if hours == 1 {
        "About an hour".into()
    } else if hours < 48 {
        format!("{hours} hours")
    } else if hours < 24 * 7 * 2 {
        format!("{} days", hours / 24)
    } else if hours < 24 * 30 * 2 {
        format!("{} weeks", hours / 24 / 7)
    } else if hours < 24 * 365 * 2 {
        format!("{} months", hours / 24 / 30)
    } else {
        format!("{} years", (d / 3600.0) as i64 / 24 / 365)
    }
}

/// `State.String()` de dockerd (colonne STATUS de `docker ps`).
pub fn status_text(s: &StateInfo, now: chrono::DateTime<chrono::Utc>) -> String {
    let since = |t: Option<chrono::DateTime<chrono::Utc>>| {
        human_duration(t.map(|t| (now - t).num_nanoseconds().unwrap_or(i64::MAX) as f64 / 1e9).unwrap_or(f64::MAX))
    };
    if s.running {
        let out = format!("Up {}", since(s.started));
        if s.paused {
            return out + " (Paused)";
        }
        if s.restarting {
            return format!("Restarting ({}) {} ago", s.exit_code, since(s.finished));
        }
        if let Some(h) = &s.health {
            return format!("{out} ({})", if h == "starting" { "health: starting" } else { h.as_str() });
        }
        return out;
    }
    if s.removing {
        return "Removal In Progress".into();
    }
    if s.dead {
        return "Dead".into();
    }
    if s.started.is_none() {
        return "Created".into();
    }
    if s.finished.is_none() {
        return String::new();
    }
    format!("Exited ({}) {} ago", s.exit_code, since(s.finished))
}

fn parse_time(t: Option<&str>) -> Option<chrono::DateTime<chrono::Utc>> {
    let t = chrono::DateTime::parse_from_rfc3339(t?).ok()?.with_timezone(&chrono::Utc);
    // Date zéro de Go (0001-01-01) : jamais démarré / jamais arrêté
    (t.timestamp() > 0).then_some(t)
}

/// Docker + liste des conteneurs en cache : lister coûte ~160 ms à dockerd (snapshotter containerd), alors la liste
/// est tenue à jour par le flux d'événements Docker et relue toutes les 10 s ; le statut (« Up 5 minutes ») est
/// recalculé à chaque lecture depuis l'état de chaque conteneur. Après un événement ou une action de l'agent, la
/// lecture suivante est fraîche (relue de façon synchrone).
pub struct Dock {
    pub api: Docker,
    snap: Mutex<Snapshot>,
    states: Mutex<HashMap<String, StateInfo>>,
}

impl Dock {
    pub fn new(api: Docker) -> Self {
        Dock { api, snap: Mutex::default(), states: Mutex::default() }
    }

    /// Tous les conteneurs (`docker ps -a`), statuts recalculés à l'instant.
    pub async fn containers(&self) -> Res<Arc<Vec<ContainerSummary>>> {
        let cached = {
            let s = self.snap.lock().unwrap();
            (!s.dirty && s.at.is_some_and(|t| t.elapsed() < MAX_AGE)).then(|| s.list.clone())
        };
        let list = match cached {
            Some(l) => l,
            None => self.refresh().await?,
        };
        self.fill_states(&list).await;
        let now = chrono::Utc::now();
        let states = self.states.lock().unwrap();
        Ok(Arc::new(
            list.iter()
                .map(|c| {
                    let mut c = c.clone();
                    if let Some(st) = c.id.as_ref().and_then(|id| states.get(id)) {
                        c.status = Some(status_text(st, now));
                    }
                    c
                })
                .collect(),
        ))
    }

    /// Inspecte les conteneurs dont l'état n'est pas en cache (en parallèle).
    async fn fill_states(&self, list: &[ContainerSummary]) {
        let missing: Vec<String> = {
            let states = self.states.lock().unwrap();
            list.iter().filter_map(|c| c.id.clone()).filter(|id| !states.contains_key(id)).collect()
        };
        let found = futures_util::future::join_all(missing.iter().map(|id| async move {
            let st = self.api.inspect_container(id, None::<InspectContainerOptions>).await.ok()?.state?;
            Some((
                id.clone(),
                StateInfo {
                    running: st.running.unwrap_or(false),
                    paused: st.paused.unwrap_or(false),
                    restarting: st.restarting.unwrap_or(false),
                    dead: st.dead.unwrap_or(false),
                    removing: st.status.map(|s| s.to_string()).as_deref() == Some("removing"),
                    started: parse_time(st.started_at.as_deref()),
                    finished: parse_time(st.finished_at.as_deref()),
                    exit_code: st.exit_code.unwrap_or(0),
                    health: st.health.and_then(|h| h.status).map(|h| h.to_string()).filter(|h| !h.is_empty() && h != "none"),
                },
            ))
        }))
        .await;
        let mut states = self.states.lock().unwrap();
        states.extend(found.into_iter().flatten());
    }

    async fn refresh(&self) -> Res<Arc<Vec<ContainerSummary>>> {
        let generation = self.snap.lock().unwrap().generation;
        let fresh = Arc::new(list(&self.api, true).await?);
        let mut s = self.snap.lock().unwrap();
        // Un événement arrivé pendant la lecture garde la liste « à relire »
        if s.generation == generation {
            s.dirty = false;
        }
        s.list = fresh.clone();
        s.at = Some(Instant::now());
        Ok(fresh)
    }

    /// La prochaine lecture sera fraîche (après une action de l'agent ou un événement Docker).
    pub fn invalidate(&self) {
        let mut s = self.snap.lock().unwrap();
        s.dirty = true;
        s.generation += 1;
        self.states.lock().unwrap().clear();
    }

    /// Événement d'un conteneur : sa liste et son état sont à relire.
    fn invalidate_one(&self, id: Option<&str>) {
        let mut s = self.snap.lock().unwrap();
        s.dirty = true;
        s.generation += 1;
        match id {
            Some(id) => {
                self.states.lock().unwrap().remove(id);
            }
            None => self.states.lock().unwrap().clear(),
        }
    }

    /// Suivi des événements Docker et rafraîchissement périodique.
    pub fn start(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                let filters = HashMap::from([
                    ("type".to_string(), vec!["container".to_string()]),
                    ("event".to_string(), EVENTS.iter().map(|e| e.to_string()).collect()),
                ]);
                let mut events = me.api.events(Some(EventsOptions { filters: Some(filters), ..Default::default() }));
                me.invalidate();
                while let Some(ev) = events.next().await {
                    let Ok(ev) = ev else { break };
                    me.invalidate_one(ev.actor.as_ref().and_then(|a| a.id.as_deref()));
                    // Relecture groupée : une rafale d'événements (up -d d'une stack) ne coûte qu'une liste
                    let me2 = me.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        if me2.snap.lock().unwrap().dirty {
                            let _ = me2.refresh().await;
                        }
                    });
                }
                tracing::warn!("docker: event stream interrupted, reconnecting");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                // Filet de sécurité si un événement manquait : liste et états relus, statuts prêts pour la lecture
                me.states.lock().unwrap().clear();
                match me.refresh().await {
                    Ok(list) => me.fill_states(&list).await,
                    Err(e) => tracing::warn!("docker: cannot list containers: {e}"),
                }
                tokio::time::sleep(REFRESH).await;
            }
        });
    }
}

fn label<'a>(c: &'a ContainerSummary, key: &str) -> Option<&'a str> {
    c.labels.as_ref().and_then(|l| l.get(key)).map(String::as_str)
}

/// Nom affiché par `docker ps --no-trunc` (noms sans « / », joints par des virgules).
pub fn ctr_name(c: &ContainerSummary) -> String {
    c.names.iter().flatten().map(|n| n.strip_prefix('/').unwrap_or(n)).collect::<Vec<_>>().join(",")
}

pub fn health_of(status: &str) -> String {
    HEALTH.captures(status).map(|m| m[1].replace("health: ", "")).unwrap_or_default()
}

pub fn to_ctr(c: &ContainerSummary) -> Ctr {
    let status = c.status.clone().unwrap_or_default();
    Ctr {
        name: ctr_name(c),
        service: label(c, SERVICE).unwrap_or("").to_string(),
        state: c.state.as_ref().map(|s| s.to_string()).unwrap_or_default(),
        health: health_of(&status),
        status,
        image: c.image.clone().unwrap_or_default(),
        id: c.id.clone().unwrap_or_default(),
    }
}

/// Regroupe une liste de conteneurs par projet compose (`all_containers()` de l'agent Python).
pub fn group(list: &[ContainerSummary]) -> Projects {
    let mut out = Projects::new();
    for c in list {
        if let Some(p) = label(c, PROJECT) {
            out.entry(p.to_string()).or_default().push(to_ctr(c));
        }
    }
    out
}

/// Conteneurs groupés par projet compose, pour toutes les stacks.
pub async fn all_containers(d: &Dock) -> Res<Projects> {
    Ok(group(&d.containers().await?))
}

/// Conteneurs d'un projet (hors `docker compose run`), arrêtés compris.
async fn project_containers(d: &Dock, project: &str) -> Res<Vec<ContainerSummary>> {
    Ok(d.containers()
        .await?
        .iter()
        .filter(|c| label(c, PROJECT) == Some(project) && label(c, ONEOFF) != Some("True"))
        .cloned()
        .collect())
}

fn of_service<'a>(cs: &'a [ContainerSummary], service: &str) -> Vec<&'a ContainerSummary> {
    cs.iter().filter(|c| label(c, SERVICE) == Some(service)).collect()
}

fn state_of(c: &ContainerSummary) -> String {
    c.state.as_ref().map(|s| s.to_string()).unwrap_or_default()
}

// --- Ordre des dépendances ---------------------------------------------------------------------------------------

/// Niveaux de démarrage : chaque service après ses dépendances (les services d'un même niveau en parallèle).
pub fn dependency_levels(services: &[(String, Vec<Dep>)]) -> Res<Vec<Vec<String>>> {
    let known: HashSet<&str> = services.iter().map(|(s, _)| s.as_str()).collect();
    let deps: HashMap<&str, Vec<&str>> = services
        .iter()
        .map(|(s, d)| (s.as_str(), d.iter().map(|x| x.service.as_str()).filter(|x| known.contains(x)).collect()))
        .collect();
    let mut depth: HashMap<&str, usize> = HashMap::new();
    fn visit<'a>(
        s: &'a str,
        deps: &HashMap<&'a str, Vec<&'a str>>,
        depth: &mut HashMap<&'a str, usize>,
        stack: &mut Vec<&'a str>,
    ) -> Res<usize> {
        if let Some(d) = depth.get(s) {
            return Ok(*d);
        }
        if stack.contains(&s) {
            bail!(dependency_failed, "dépendances en boucle autour du service {s}", "circular dependency around service {s}");
        }
        stack.push(s);
        let mut d = 0;
        for x in deps.get(s).into_iter().flatten() {
            d = d.max(visit(x, deps, depth, stack)? + 1);
        }
        stack.pop();
        depth.insert(s, d);
        Ok(d)
    }
    for (s, _) in services {
        visit(s, &deps, &mut depth, &mut Vec::new())?;
    }
    let max = depth.values().copied().max().unwrap_or(0);
    let mut levels = vec![Vec::new(); if services.is_empty() { 0 } else { max + 1 }];
    for (s, _) in services {
        levels[depth[s.as_str()]].push(s.clone());
    }
    Ok(levels)
}

/// Services sélectionnés + leurs dépendances (start) ou + les services qui en dépendent (restart).
fn closure(services: &[(String, Vec<Dep>)], start: &str, dependents: bool) -> HashSet<String> {
    let mut out = HashSet::from([start.to_string()]);
    loop {
        let before = out.len();
        for (s, deps) in services {
            for d in deps {
                if dependents && out.contains(&d.service) {
                    out.insert(s.clone());
                } else if !dependents && out.contains(s) {
                    out.insert(d.service.clone());
                }
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

/// Attend qu'une dépendance remplisse sa condition (`service_healthy`, `service_completed_successfully`).
async fn wait_dependency(d: &Dock, project: &str, dep: &Dep, deadline: Instant) -> Res<()> {
    if dep.condition == "service_started" {
        return Ok(());
    }
    loop {
        let cs = project_containers(d, project).await?;
        let mine = of_service(&cs, &dep.service);
        if mine.is_empty() {
            if dep.required {
                bail!(dependency_failed, "dépendance {} : aucun conteneur", "dependency {}: no container", dep.service);
            }
            return Ok(());
        }
        let mut ready = true;
        for c in mine {
            let id = c.id.as_deref().unwrap_or_default();
            let st = d.api.inspect_container(id, None::<InspectContainerOptions>).await?.state.unwrap_or_default();
            let name = ctr_name(c);
            match dep.condition.as_str() {
                "service_healthy" => match st.health.as_ref().and_then(|h| h.status.as_ref()).map(|s| s.to_string()) {
                    Some(s) if s == "healthy" => {}
                    Some(s) if s == "unhealthy" => bail!("dependency failed to start: container {name} is unhealthy"),
                    None => bail!("container {name} has no healthcheck configured"),
                    _ => ready = false,
                },
                "service_completed_successfully" => {
                    let status = st.status.map(|s| s.to_string()).unwrap_or_default();
                    if status == "exited" || status == "dead" {
                        let code = st.exit_code.unwrap_or(0);
                        if code != 0 {
                            bail!("service \"{}\" didn't complete successfully: exit {code}", dep.service);
                        }
                    } else {
                        ready = false;
                    }
                }
                _ => {}
            }
        }
        if ready {
            return Ok(());
        }
        if Instant::now() > deadline {
            bail!(timeout, "délai dépassé en attendant la dépendance {}", "timed out waiting for dependency {}", dep.service);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// `docker compose start|stop|restart [service]` par l'API Docker.
pub async fn compose_action(d: &Dock, compose: &Compose, action: &str, service: Option<&str>, timeout: Duration) -> Res<()> {
    let deadline = Instant::now() + timeout;
    let names: Vec<&str> = compose.services.iter().map(|(s, _)| s.as_str()).collect();
    if let Some(s) = service
        && !names.contains(&s)
    {
        bail!("no such service: {s}");
    }
    let project = compose.project.as_str();
    // restart : seules les dépendances `restart: true` imposent un ordre (comme compose)
    let graph: Vec<(String, Vec<Dep>)> = if action == "restart" {
        compose.services.iter().map(|(s, d)| (s.clone(), d.iter().filter(|x| x.restart).cloned().collect())).collect()
    } else {
        compose.services.clone()
    };
    let selected: HashSet<String> = match (action, service) {
        (_, None) => names.iter().map(|s| s.to_string()).collect(),
        ("start", Some(s)) => closure(&graph, s, false),
        ("restart", Some(s)) => closure(&graph, s, true),
        (_, Some(s)) => HashSet::from([s.to_string()]),
    };
    let mut levels = dependency_levels(&graph)?;
    if action == "stop" {
        levels.reverse();
    }
    let containers = project_containers(d, project).await?;
    d.invalidate();
    let docker = &d.api;
    for level in levels {
        let mut tasks = Vec::new();
        for svc in level.into_iter().filter(|s| selected.contains(s)) {
            let deps: Vec<Dep> = graph.iter().find(|(s, _)| *s == svc).map(|(_, d)| d.clone()).unwrap_or_default();
            let mine: Vec<ContainerSummary> = of_service(&containers, &svc).into_iter().cloned().collect();
            let dk = d;
            tasks.push(async move {
                if action != "stop" {
                    for x in &deps {
                        wait_dependency(dk, project, x, deadline).await?;
                    }
                }
                if action == "start" && mine.is_empty() {
                    bail!("service \"{svc}\" has no container to start");
                }
                let jobs = mine.iter().map(|c| async move {
                    let id = c.id.as_deref().unwrap_or_default();
                    let state = state_of(c);
                    match action {
                        "start" if state == "running" => Ok(()),
                        "start" => docker.start_container(id, None::<StartContainerOptions>).await,
                        "stop" if !matches!(state.as_str(), "running" | "restarting" | "paused") => Ok(()),
                        "stop" => docker.stop_container(id, None::<StopContainerOptions>).await,
                        _ => docker.restart_container(id, None::<RestartContainerOptions>).await,
                    }
                });
                for r in futures_util::future::join_all(jobs).await {
                    r?;
                }
                Ok::<(), OpError>(())
            });
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let results = tokio::time::timeout(remaining, futures_util::future::join_all(tasks)).await.map_err(|_| {
            err!(
                timeout,
                "délai dépassé ({} s) : docker compose {action}",
                "timed out ({} s): docker compose {action}",
                timeout.as_secs()
            )
        })?;
        d.invalidate();
        for r in results {
            r?;
        }
    }
    Ok(())
}

// --- Logs ------------------------------------------------------------------------------------------------------

fn parse_ts(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&chrono::Utc))
}

/// Lignes de logs d'un conteneur : `<horodatage RFC 3339> <message>`.
async fn container_lines(docker: &Docker, id: &str, since: Option<chrono::DateTime<chrono::Utc>>, tail: i64) -> Res<Vec<String>> {
    let opts = LogsOptions {
        stdout: true,
        stderr: true,
        timestamps: true,
        since: since.map(|s| s.timestamp() as i32).unwrap_or(0),
        tail: if since.is_some() { "all".into() } else { tail.to_string() },
        ..Default::default()
    };
    let mut stream = docker.logs(id, Some(opts));
    let mut buf: Vec<u8> = Vec::new();
    while let Some(item) = stream.next().await {
        match item? {
            LogOutput::StdOut { message } | LogOutput::StdErr { message } | LogOutput::Console { message } => {
                buf.extend_from_slice(&message)
            }
            LogOutput::StdIn { .. } => {}
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    if lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    // L'API ne prend que des secondes entières : filtre fin sur l'horodatage (`--since` de compose est à la ns)
    if let Some(since) = since {
        lines.retain(|l| l.split(' ').next().and_then(parse_ts).is_none_or(|t| t >= since));
    }
    Ok(lines)
}

/// Format de `docker compose logs --no-color --timestamps` : `<conteneur><espaces> | <horodatage> <message>`,
/// noms alignés sur le plus long + 1. Les lignes des conteneurs sont fusionnées par horodatage.
pub fn format_logs(per_container: Vec<(String, Vec<String>)>) -> String {
    let width = per_container.iter().map(|(n, _)| n.chars().count()).max().unwrap_or(0) + 1;
    let mut all: Vec<(String, usize, &str, &str)> = Vec::new();
    for (name, lines) in &per_container {
        for (i, l) in lines.iter().enumerate() {
            let ts = l.split(' ').next().unwrap_or("");
            all.push((ts.to_string(), i, name.as_str(), l.as_str()));
        }
    }
    // Tri stable par horodatage (même précision partout : comparaison des dates, pas des chaînes)
    all.sort_by(|a, b| match (parse_ts(&a.0), parse_ts(&b.0)) {
        (Some(x), Some(y)) => x.cmp(&y),
        _ => std::cmp::Ordering::Equal,
    });
    let mut out = String::new();
    for (_, _, name, line) in all {
        out.push_str(&format!("{name:<width$} | {line}\n"));
    }
    out
}

/// `docker compose logs --no-color --timestamps (--since <date> | --tail <n>) [service]`.
pub async fn compose_logs(d: &Dock, compose: &Compose, service: Option<&str>, since: Option<&str>, tail: i64) -> Res<String> {
    if let Some(s) = service
        && !compose.services.iter().any(|(n, _)| n == s)
    {
        bail!("no such service: {s}");
    }
    let since = match since {
        Some(s) => Some(parse_ts(s).ok_or_else(|| err!(invalid_date, "date invalide", "invalid date"))?),
        None => None,
    };
    let mut cs = project_containers(d, &compose.project).await?;
    let docker = &d.api;
    if let Some(s) = service {
        cs.retain(|c| label(c, SERVICE) == Some(s));
    }
    cs.sort_by_key(ctr_name);
    let jobs = cs.iter().map(|c| async move {
        let lines = container_lines(docker, c.id.as_deref().unwrap_or_default(), since, tail).await?;
        Ok::<_, OpError>((ctr_name(c), lines))
    });
    let mut per = Vec::new();
    for r in futures_util::future::join_all(jobs).await {
        per.push(r?);
    }
    Ok(format_logs(per))
}

// --- Console (exec) --------------------------------------------------------------------------------------------

/// `docker compose exec -T <service> <commande…> "<ligne>"` : (succès, stdout puis stderr).
pub async fn compose_exec(
    d: &Dock,
    compose: &Compose,
    service: &str,
    cmd: Vec<String>,
    timeout: Duration,
) -> Res<(bool, String)> {
    let cs = project_containers(d, &compose.project).await?;
    let docker = &d.api;
    let mut running: Vec<&ContainerSummary> = of_service(&cs, service).into_iter().filter(|c| state_of(c) == "running").collect();
    running.sort_by_key(|c| label(c, NUMBER).and_then(|n| n.parse::<i64>().ok()).unwrap_or(i64::MAX));
    let Some(target) = running.first() else {
        return Ok((false, format!("service \"{service}\" is not running")));
    };
    let id = target.id.clone().unwrap_or_default();
    let work = async {
        let exec = docker
            .create_exec(
                &id,
                CreateExecOptions {
                    cmd: Some(cmd),
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    tty: Some(false),
                    ..Default::default()
                },
            )
            .await?;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        if let StartExecResults::Attached { mut output, .. } = docker.start_exec(&exec.id, None).await? {
            while let Some(item) = output.next().await {
                match item? {
                    LogOutput::StdErr { message } => err.extend_from_slice(&message),
                    LogOutput::StdOut { message } | LogOutput::Console { message } => out.extend_from_slice(&message),
                    LogOutput::StdIn { .. } => {}
                }
            }
        }
        let code = docker.inspect_exec(&exec.id).await?.exit_code.unwrap_or(-1);
        out.extend_from_slice(&err);
        Ok::<_, OpError>((code == 0, String::from_utf8_lossy(&out).into_owned()))
    };
    tokio::time::timeout(timeout, work).await.map_err(|_| {
        err!(
            timeout,
            "délai dépassé ({} s) : docker compose exec {service}",
            "timed out ({} s): docker compose exec {service}",
            timeout.as_secs()
        )
    })?
}

/// 404 de Docker : pas de conteneur de ce nom.
fn is_missing(e: &bollard::errors::Error) -> bool {
    matches!(e, bollard::errors::Error::DockerResponseServerError { status_code: 404, .. })
}

/// Conteneur présent (en marche ou non). Un Docker injoignable compte comme présent : l'appel suivant dira pourquoi.
pub async fn container_exists(docker: &Docker, name: &str) -> bool {
    !docker.inspect_container(name, None::<InspectContainerOptions>).await.is_err_and(|e| is_missing(&e))
}

/// IP d'un conteneur sur un réseau (Stalwart sur `proxy`), sinon la première IP trouvée.
pub async fn container_ip(docker: &Docker, name: &str, network: &str) -> Res<String> {
    let info = match docker.inspect_container(name, None::<InspectContainerOptions>).await {
        Err(e) if is_missing(&e) => {
            bail!(unknown_container, "pas de conteneur « {name} » sur ce serveur", "no container named “{name}” on this server")
        }
        r => r?,
    };
    let nets = info.network_settings.and_then(|n| n.networks).unwrap_or_default();
    let ip = nets
        .get(network)
        .and_then(|n| n.ip_address.clone())
        .filter(|i| !i.is_empty())
        .or_else(|| nets.values().filter_map(|n| n.ip_address.clone()).find(|i| !i.is_empty()));
    ip.ok_or_else(|| err!(unknown_container, "conteneur {name} sans adresse IP", "container {name} has no IP address"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dep(s: &str) -> Dep {
        Dep { service: s.into(), condition: "service_started".into(), required: true, restart: false }
    }

    #[test]
    fn niveaux_de_dependances() {
        let svcs = vec![
            ("app".to_string(), vec![dep("db"), dep("cache")]),
            ("cache".to_string(), vec![]),
            ("db".to_string(), vec![]),
            ("worker".to_string(), vec![dep("app")]),
        ];
        let levels = dependency_levels(&svcs).unwrap();
        assert_eq!(
            levels,
            vec![vec!["cache".to_string(), "db".to_string()], vec!["app".to_string()], vec!["worker".to_string()]]
        );
        assert_eq!(closure(&svcs, "app", false), HashSet::from(["app".into(), "db".into(), "cache".into()]));
        assert_eq!(closure(&svcs, "db", true), HashSet::from(["db".into(), "app".into(), "worker".into()]));
        let cycle = vec![("a".to_string(), vec![dep("b")]), ("b".to_string(), vec![dep("a")])];
        assert!(dependency_levels(&cycle).is_err());
    }

    #[test]
    fn statut_comme_dockerd() {
        use chrono::TimeZone;
        let now = chrono::Utc.with_ymd_and_hms(2026, 10, 19, 12, 0, 0).unwrap();
        let ago = |s: i64| Some(now - chrono::Duration::seconds(s));
        let up = |s: i64, health: Option<&str>| StateInfo {
            running: true,
            started: ago(s),
            health: health.map(str::to_string),
            ..Default::default()
        };
        assert_eq!(status_text(&up(0, None), now), "Up Less than a second");
        assert_eq!(status_text(&up(1, None), now), "Up 1 second");
        assert_eq!(status_text(&up(59, Some("healthy")), now), "Up 59 seconds (healthy)");
        assert_eq!(status_text(&up(119, Some("starting")), now), "Up About a minute (health: starting)");
        assert_eq!(status_text(&up(3599, None), now), "Up 59 minutes");
        assert_eq!(status_text(&up(5399, None), now), "Up About an hour");
        assert_eq!(status_text(&up(5400, None), now), "Up 2 hours");
        assert_eq!(status_text(&up(4 * 86400, Some("unhealthy")), now), "Up 4 days (unhealthy)");
        assert_eq!(status_text(&up(20 * 86400, None), now), "Up 2 weeks");
        assert_eq!(status_text(&up(90 * 86400, None), now), "Up 3 months");
        assert_eq!(status_text(&up(800 * 86400, None), now), "Up 2 years");
        let exited = StateInfo { started: ago(500), finished: ago(3 * 86400), exit_code: 137, ..Default::default() };
        assert_eq!(status_text(&exited, now), "Exited (137) 3 days ago");
        assert_eq!(status_text(&StateInfo::default(), now), "Created");
        assert_eq!(
            status_text(&StateInfo { running: true, paused: true, started: ago(30), ..Default::default() }, now),
            "Up 30 seconds (Paused)"
        );
        let restarting =
            StateInfo { running: true, restarting: true, started: ago(9), finished: ago(5), exit_code: 1, ..Default::default() };
        assert_eq!(status_text(&restarting, now), "Restarting (1) 5 seconds ago");
        assert_eq!(parse_time(Some("0001-01-01T00:00:00Z")), None);
    }

    #[test]
    fn sante_depuis_le_statut() {
        assert_eq!(health_of("Up 2 hours (healthy)"), "healthy");
        assert_eq!(health_of("Up 5 seconds (health: starting)"), "starting");
        assert_eq!(health_of("Up 1 minute (unhealthy)"), "unhealthy");
        assert_eq!(health_of("Exited (0) 3 days ago"), "");
    }

    #[test]
    fn format_des_logs_comme_compose() {
        let out = format_logs(vec![
            ("umami".into(), vec!["2026-10-19T15:55:51.279271875Z Ready".into()]),
            ("umami-db".into(), vec!["2026-10-18T00:01:26.12Z checkpoint".into(), "2026-10-19T16:00:00Z  indent".into()]),
        ]);
        assert_eq!(
            out,
            "umami-db  | 2026-10-18T00:01:26.12Z checkpoint\numami     | 2026-10-19T15:55:51.279271875Z Ready\numami-db  | 2026-10-19T16:00:00Z  indent\n"
        );
        assert_eq!(format_logs(vec![("cdn".into(), vec![])]), "");
    }
}
