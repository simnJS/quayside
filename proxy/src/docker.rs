//! Client minimal de l'API Docker, en lecture seule, par le socket unix : liste des conteneurs, inspection, flux
//! d'événements. Les conteneurs sont suivis en direct (aucun redémarrage du proxy pour une nouvelle stack).
//!
//! - HTTP/1.1 sur le socket unix (hyper), uniquement des `GET`.
//! - « En cours d'exécution » = état `running` : un conteneur en pause ou en redémarrage n'est pas listé (il ne
//!   répondrait pas ; Traefik, lui, gardait les conteneurs en pause).
//! - Chemins sans version (`/containers/json` et non `/v1.43/containers/json`) : le démon répond dans sa version
//!   courante. Docker 29 refuse les versions d'API trop anciennes, ce qui a cassé Traefik quand il en imposait une.
//! - Suivi : abonnement au flux `/events` (conteneurs et réseaux), puis relecture complète regroupée à chaque événement
//!   utile ; la liste n'est republiée que si elle a réellement changé. Reconnexion avec attente croissante et
//!   resynchronisation complète après chaque reconnexion, plus une resynchronisation de sécurité périodique.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use bytes::Bytes;
use http::header::HOST;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior, sleep, sleep_until, timeout};
use tracing::{debug, info, trace, warn};

use crate::model::{Container, Network};

/// Délai maximal d'une requête courte (connexion, en-têtes et corps complet). Le flux d'événements n'est borné que
/// jusqu'à ses en-têtes.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Taille maximale d'une ligne du flux d'événements (un événement fait quelques Kio)
const MAX_EVENT_LINE: usize = 1 << 20;
/// Intervalle minimal entre deux avertissements pendant une panne prolongée de Docker
const OUTAGE_WARN_EVERY: Duration = Duration::from_secs(300);

#[derive(Clone, Debug)]
pub struct Docker {
    pub socket: PathBuf,
}

type Sender = http1::SendRequest<Empty<Bytes>>;

impl Docker {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self { socket: socket.into() }
    }

    /// Conteneurs en cours d'exécution, inspectés (labels, réseaux, ports exposés, santé), triés par nom. Un conteneur
    /// qui disparaît ou s'arrête entre la liste et son inspection est omis.
    pub async fn running(&self) -> anyhow::Result<Vec<Container>> {
        // Une seule connexion (keep-alive) pour la liste et toutes les inspections
        let mut sender = self.connect().await?;
        let list: Vec<Summary> =
            get_json(&mut sender, &list_path()).await?.context("container list: 404 (unexpected Docker API)")?;
        let mut containers = Vec::with_capacity(list.len());
        for summary in list {
            // Un identifiant Docker est hexadécimal : rien d'autre n'entre dans un chemin de requête
            if summary.id.is_empty() || !summary.id.bytes().all(|b| b.is_ascii_hexdigit()) {
                warn!("Docker container ignored: unexpected id {:?}", summary.id);
                continue;
            }
            match get_json::<Inspect>(&mut sender, &format!("/containers/{}/json", summary.id)).await? {
                Some(inspect) => {
                    if let Some(container) = inspect.into_container() {
                        containers.push(container);
                    } else {
                        debug!("container {} stopped before it was inspected: skipped", short(&summary.id));
                    }
                }
                None => debug!("container {} gone before it was inspected: skipped", short(&summary.id)),
            }
        }
        containers.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(containers)
    }

    /// Connexion HTTP/1.1 au socket, bornée par `REQUEST_TIMEOUT`
    async fn connect(&self) -> anyhow::Result<Sender> {
        let connect = async {
            let stream = UnixStream::connect(&self.socket)
                .await
                .with_context(|| format!("connecting to the Docker socket {}", self.socket.display()))?;
            let (sender, conn) = http1::handshake(TokioIo::new(stream)).await.context("opening the HTTP connection to Docker")?;
            // La connexion vit tant qu'une requête ou un corps de réponse (flux d'événements) l'utilise
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    debug!("Docker connection ended: {e}");
                }
            });
            anyhow::Ok(sender)
        };
        timeout(REQUEST_TIMEOUT, connect)
            .await
            .map_err(|_| anyhow!("Docker socket {}: no connection within {REQUEST_TIMEOUT:?}", self.socket.display()))?
    }

    /// Ouvre le flux d'événements (conteneurs et réseaux). Une fois les en-têtes reçus, Docker est abonné : tout
    /// changement ultérieur arrive dans le flux.
    async fn events(&self) -> anyhow::Result<Events> {
        let mut sender = self.connect().await?;
        let path = format!("/events?filters={}", encode(r#"{"type":["container","network"]}"#));
        let resp = timeout(REQUEST_TIMEOUT, send(&mut sender, &path))
            .await
            .map_err(|_| anyhow!("GET /events: no answer from Docker within {REQUEST_TIMEOUT:?}"))??;
        let status = resp.status();
        if !status.is_success() {
            let body = timeout(REQUEST_TIMEOUT, resp.into_body().collect()).await.ok().and_then(Result::ok);
            bail!("GET /events: {status}{}", body.map(|b| docker_message(&b.to_bytes())).unwrap_or_default());
        }
        Ok(Events { body: resp.into_body(), buf: Vec::new() })
    }
}

/// `/containers/json` limité aux conteneurs en cours d'exécution (ni en pause, ni en redémarrage)
fn list_path() -> String {
    format!("/containers/json?filters={}", encode(r#"{"status":["running"]}"#))
}

fn encode(query: &str) -> String {
    utf8_percent_encode(query, NON_ALPHANUMERIC).to_string()
}

async fn send(sender: &mut Sender, path: &str) -> anyhow::Result<Response<Incoming>> {
    sender.ready().await.context("Docker connection closed")?;
    let req = Request::get(path).header(HOST, "docker").body(Empty::new())?;
    sender.send_request(req).await.with_context(|| format!("GET {path}"))
}

/// Requête courte, réponse JSON lue en entière et bornée par `REQUEST_TIMEOUT` ; `None` si Docker répond 404
async fn get_json<T: DeserializeOwned>(sender: &mut Sender, path: &str) -> anyhow::Result<Option<T>> {
    let request = async {
        let resp = send(sender, path).await?;
        let status = resp.status();
        let body = resp.into_body().collect().await.with_context(|| format!("GET {path}: reading the response"))?;
        let body = body.to_bytes();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            bail!("GET {path}: {status}{}", docker_message(&body));
        }
        let value = serde_json::from_slice(&body).with_context(|| format!("GET {path}: unexpected JSON response"))?;
        Ok(Some(value))
    };
    timeout(REQUEST_TIMEOUT, request)
        .await
        .map_err(|_| anyhow!("GET {path}: no answer from Docker within {REQUEST_TIMEOUT:?}"))?
}

/// Message d'erreur de Docker (`{"message": "..."}`), préfixé de ` : `, ou rien
fn docker_message(body: &[u8]) -> String {
    #[derive(Deserialize)]
    struct Message {
        message: String,
    }
    match serde_json::from_slice::<Message>(body) {
        Ok(m) => format!(": {}", m.message),
        Err(_) => String::new(),
    }
}

/// Début d'un identifiant de conteneur, pour les journaux
fn short(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

// --- Réponses de l'API (seulement les champs lus ; tout champ peut être absent ou `null`) ---

/// Élément de `GET /containers/json`
#[derive(Deserialize)]
struct Summary {
    #[serde(rename = "Id")]
    id: String,
}

/// `GET /containers/{id}/json`
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Inspect {
    id: String,
    #[serde(default)]
    name: String,
    state: Option<InspectState>,
    config: Option<InspectConfig>,
    host_config: Option<InspectHostConfig>,
    network_settings: Option<InspectNetworkSettings>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectState {
    /// `running`, `paused`, `restarting`, `exited`…
    status: Option<String>,
    health: Option<InspectHealth>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectHealth {
    status: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectConfig {
    labels: Option<BTreeMap<String, String>>,
    /// Objet `{"80/tcp": {}}` (forme actuelle) ; une liste `["80/tcp"]` est aussi acceptée
    exposed_ports: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectHostConfig {
    network_mode: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectNetworkSettings {
    networks: Option<BTreeMap<String, InspectEndpoint>>,
}

#[derive(Deserialize)]
struct InspectEndpoint {
    #[serde(rename = "IPAddress")]
    ip_address: Option<String>,
    #[serde(rename = "GlobalIPv6Address")]
    global_ipv6_address: Option<String>,
    #[serde(rename = "Aliases")]
    aliases: Option<Vec<String>>,
    /// Noms résolus par le DNS de Docker sur ce réseau (API ≥ 1.44)
    #[serde(rename = "DNSNames")]
    dns_names: Option<Vec<String>>,
}

impl Inspect {
    /// `None` si le conteneur n'est plus en cours d'exécution (arrêté ou mis en pause depuis la liste)
    fn into_container(self) -> Option<Container> {
        let state = self.state?;
        if state.status.as_deref() != Some("running") {
            return None;
        }
        let health = state.health.and_then(|h| h.status).filter(|s| !s.is_empty() && s != "none");
        let (labels, exposed_ports) = match self.config {
            Some(config) => (config.labels.unwrap_or_default(), exposed_tcp_ports(config.exposed_ports.as_ref())),
            None => Default::default(),
        };
        let networks = self
            .network_settings
            .and_then(|n| n.networks)
            .unwrap_or_default()
            .into_iter()
            .map(|(name, endpoint)| (name, endpoint.into_network()))
            .collect();
        Some(Container {
            id: self.id,
            name: self.name.strip_prefix('/').unwrap_or(&self.name).to_string(),
            labels,
            networks,
            exposed_ports,
            network_mode: self.host_config.and_then(|h| h.network_mode).unwrap_or_default(),
            health,
        })
    }
}

impl InspectEndpoint {
    fn into_network(self) -> Network {
        // IPv4 du réseau, sinon IPv6 (réseau IPv6 seul) ; vide pour `none`, `host` ou un réseau partagé
        let ip = [self.ip_address, self.global_ipv6_address]
            .into_iter()
            .flatten()
            .find(|s| !s.is_empty())
            .and_then(|s| s.parse::<IpAddr>().ok());
        // Alias et noms DNS fusionnés, triés et sans doublon (Docker répète souvent le nom du service)
        let mut aliases: Vec<String> =
            self.aliases.into_iter().chain(self.dns_names).flatten().filter(|a| !a.is_empty()).collect();
        aliases.sort();
        aliases.dedup();
        Network { ip, aliases }
    }
}

/// Ports TCP de `Config.ExposedPorts` (`80/tcp`, `443/udp`, `8080`), triés et sans doublon
fn exposed_tcp_ports(value: Option<&serde_json::Value>) -> Vec<u16> {
    let keys: Vec<&str> = match value {
        Some(serde_json::Value::Object(map)) => map.keys().map(String::as_str).collect(),
        Some(serde_json::Value::Array(list)) => list.iter().filter_map(serde_json::Value::as_str).collect(),
        _ => Vec::new(),
    };
    let mut ports: Vec<u16> = keys
        .into_iter()
        .filter_map(|key| {
            let (port, proto) = key.split_once('/').unwrap_or((key, "tcp"));
            if proto.eq_ignore_ascii_case("tcp") { port.parse().ok() } else { None }
        })
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

// --- Flux d'événements ---

/// Événement de `GET /events` (une ligne JSON)
#[derive(Debug, Deserialize)]
struct Event {
    #[serde(rename = "Type", default)]
    kind: String,
    /// `start`, `die`, `health_status: healthy`, `exec_start: sh -c …`, `connect`…
    #[serde(rename = "Action", default)]
    action: String,
}

impl Event {
    /// Vrai si l'événement peut changer la liste des conteneurs en cours d'exécution ou leur inspection
    fn useful(&self) -> bool {
        let action = self.action.split(':').next().unwrap_or_default().trim();
        match self.kind.as_str() {
            "container" => matches!(
                action,
                "start"
                    | "restart"
                    | "die"
                    | "stop"
                    | "kill"
                    | "oom"
                    | "destroy"
                    | "rename"
                    | "update"
                    | "pause"
                    | "unpause"
                    | "health_status"
            ),
            "network" => matches!(action, "connect" | "disconnect"),
            _ => false,
        }
    }
}

/// Corps du flux d'événements (JSON par lignes, réponse chunked sans fin)
struct Events {
    body: Incoming,
    /// Données reçues pas encore découpées en lignes
    buf: Vec<u8>,
}

impl Events {
    /// Prochain événement ; `None` quand Docker ferme le flux. Annulable sans perte (`select!`) : les données reçues
    /// sont gardées dans `buf` avant tout point d'attente.
    async fn next(&mut self) -> anyhow::Result<Option<Event>> {
        loop {
            while let Some(end) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=end).collect();
                let line = line.trim_ascii();
                if line.is_empty() {
                    continue;
                }
                match serde_json::from_slice::<Event>(line) {
                    Ok(event) => return Ok(Some(event)),
                    Err(e) => {
                        // Forme inconnue : on relit tout par prudence
                        debug!("unreadable Docker event ({e}): full reread");
                        return Ok(Some(Event { kind: "container".into(), action: "update".into() }));
                    }
                }
            }
            match self.body.frame().await {
                None => return Ok(None),
                Some(Err(e)) => return Err(anyhow!(e).context("reading the event stream")),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        self.buf.extend_from_slice(&data);
                        // `buf` ne contenait qu'un début de ligne : trop long et toujours sans fin de ligne = flux
                        // anormal
                        if self.buf.len() > MAX_EVENT_LINE && !self.buf.contains(&b'\n') {
                            bail!("event stream line too long (over {MAX_EVENT_LINE} bytes)");
                        }
                    }
                }
            }
        }
    }
}

// --- Suivi en direct ---

type Published = Option<Arc<Vec<Container>>>;

/// Délais du suivi (réduits dans les tests)
#[derive(Clone, Copy, Debug)]
struct Timings {
    /// Attente après un événement utile, pour absorber une rafale (`docker compose up` d'une stack entière)
    debounce: Duration,
    /// Attente avant de se reconnecter, doublée à chaque échec jusqu'à `backoff_max`
    backoff_min: Duration,
    backoff_max: Duration,
    /// Durée au-delà de laquelle un flux est jugé stable : sa perte repart de `backoff_min`
    stable: Duration,
    /// Resynchronisation de sécurité, même sans événement
    resync: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            debounce: Duration::from_millis(200),
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(30),
            stable: Duration::from_secs(30),
            resync: Duration::from_secs(300),
        }
    }
}

/// Suivi en direct : la liste complète des conteneurs en cours d'exécution, republiée à chaque changement (événements
/// Docker regroupés), avec reconnexion et resynchronisation complète si le flux d'événements coupe. `None` tant que
/// la première liste n'est pas connue. Lance une tâche tokio (à appeler dans un runtime), qui s'arrête quand tous les
/// récepteurs sont abandonnés.
pub fn watch(docker: Docker) -> watch::Receiver<Option<Arc<Vec<Container>>>> {
    watch_with(docker, Timings::default())
}

fn watch_with(docker: Docker, timings: Timings) -> watch::Receiver<Published> {
    let (tx, rx) = watch::channel(None);
    tokio::spawn(follow(docker, tx, timings));
    rx
}

/// Panne en cours (Docker injoignable ou flux perdu), pour des journaux sans inondation
struct Outage {
    since: Instant,
    attempts: u32,
    last_warn: Instant,
}

async fn follow(docker: Docker, tx: watch::Sender<Published>, t: Timings) {
    let mut backoff = t.backoff_min;
    let mut outage: Option<Outage> = None;
    loop {
        // Abonnement au flux AVANT la relecture complète : rien de ce qui change entre les deux n'est perdu
        let connect = async {
            let events = docker.events().await?;
            let list = docker.running().await?;
            anyhow::Ok((events, list))
        };
        let connected = tokio::select! {
            r = connect => r,
            () = tx.closed() => return,
        };
        let events = match connected {
            Ok((events, list)) => {
                if let Some(o) = outage.take() {
                    info!(
                        "Docker event stream restored after {:.1} s ({} failed reconnection(s)), full resynchronisation done",
                        o.since.elapsed().as_secs_f64(),
                        o.attempts
                    );
                }
                publish(&tx, list);
                events
            }
            Err(e) => {
                let now = Instant::now();
                match &mut outage {
                    None => {
                        warn!("Docker unreachable: {e:#}; next attempt in {backoff:?}");
                        outage = Some(Outage { since: now, attempts: 1, last_warn: now });
                    }
                    Some(o) => {
                        o.attempts += 1;
                        if now - o.last_warn >= OUTAGE_WARN_EVERY {
                            warn!(
                                "Docker still unreachable after {} s ({} attempts): {e:#}",
                                o.since.elapsed().as_secs(),
                                o.attempts
                            );
                            o.last_warn = now;
                        } else {
                            debug!("Docker unreachable (attempt {}): {e:#}; next attempt in {backoff:?}", o.attempts);
                        }
                    }
                }
                if !pause(&tx, backoff).await {
                    return;
                }
                backoff = (backoff * 2).min(t.backoff_max);
                continue;
            }
        };

        let connected_at = Instant::now();
        let lost = match stream(&docker, &tx, events, &t).await {
            Some(e) => e,
            None => return,
        };
        // Flux resté ouvert longtemps : coupure isolée (redémarrage de Docker…), on repart de l'attente minimale
        if connected_at.elapsed() >= t.stable {
            backoff = t.backoff_min;
        }
        warn!("Docker event stream lost: {lost:#}; reconnecting in {backoff:?}");
        let now = Instant::now();
        outage = Some(Outage { since: now, attempts: 0, last_warn: now });
        if !pause(&tx, backoff).await {
            return;
        }
        backoff = (backoff * 2).min(t.backoff_max);
    }
}

/// Attente interrompue si plus personne n'écoute ; faux dans ce cas
async fn pause(tx: &watch::Sender<Published>, duration: Duration) -> bool {
    tokio::select! {
        () = sleep(duration) => true,
        () = tx.closed() => false,
    }
}

/// Lit le flux jusqu'à sa perte (renvoyée) ; `None` si plus personne n'écoute
async fn stream(docker: &Docker, tx: &watch::Sender<Published>, mut events: Events, t: &Timings) -> Option<anyhow::Error> {
    let mut resync = tokio::time::interval_at(Instant::now() + t.resync, t.resync);
    resync.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Échéance de la relecture regroupée, fixée au premier événement d'une rafale
    let mut deadline: Option<Instant> = None;
    loop {
        let refresh_reason = tokio::select! {
            () = tx.closed() => return None,
            event = events.next() => {
                match event {
                    Ok(Some(event)) => {
                        if event.useful() {
                            trace!("Docker event: {} {}", event.kind, event.action);
                            deadline.get_or_insert_with(|| Instant::now() + t.debounce);
                        }
                        continue;
                    }
                    Ok(None) => return Some(anyhow!("closed by Docker")),
                    Err(e) => return Some(e),
                }
            }
            () = sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => "events",
            _ = resync.tick() => "periodic resynchronisation",
        };
        deadline = None;
        let started = Instant::now();
        match docker.running().await {
            Ok(list) => {
                debug!("Docker containers read again ({refresh_reason}): {} in {} ms", list.len(), started.elapsed().as_millis());
                publish(tx, list);
                // Relecture faite : la prochaine de sécurité attend une période entière
                resync.reset();
            }
            // Docker ne répond plus correctement : reconnexion complète (avec attente et resynchronisation)
            Err(e) => return Some(e.context("reading the containers again")),
        }
    }
}

/// Publie la liste si elle diffère de la précédente (aucune republication identique)
fn publish(tx: &watch::Sender<Published>, list: Vec<Container>) {
    let mut summary = String::new();
    let changed = tx.send_if_modified(|current| {
        if current.as_deref().is_some_and(|old| *old == list) {
            return false;
        }
        summary = match current.as_deref() {
            None => format!("{} running", list.len()),
            Some(old) => changes(old, &list),
        };
        *current = Some(Arc::new(list));
        true
    });
    if changed {
        info!("Docker containers: {summary}");
    }
}

/// Résumé des différences pour les journaux : `27 en cours d'exécution ; démarrés : web ; arrêtés : … ; modifiés : …`
fn changes(old: &[Container], new: &[Container]) -> String {
    let old_by_id: BTreeMap<&str, &Container> = old.iter().map(|c| (c.id.as_str(), c)).collect();
    let new_by_id: BTreeMap<&str, &Container> = new.iter().map(|c| (c.id.as_str(), c)).collect();
    let started: Vec<&str> = new.iter().filter(|c| !old_by_id.contains_key(c.id.as_str())).map(|c| c.name.as_str()).collect();
    let stopped: Vec<&str> = old.iter().filter(|c| !new_by_id.contains_key(c.id.as_str())).map(|c| c.name.as_str()).collect();
    let modified: Vec<&str> =
        new.iter().filter(|c| old_by_id.get(c.id.as_str()).is_some_and(|o| *o != *c)).map(|c| c.name.as_str()).collect();
    let mut out = format!("{} running", new.len());
    for (label, names) in [("started", started), ("stopped", stopped), ("changed", modified)] {
        if !names.is_empty() {
            out.push_str(&format!("; {label}: {}", names.join(", ")));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::convert::Infallible;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use bytes::Bytes;
    use http::{Method, Request, Response, StatusCode};
    use http_body_util::combinators::UnsyncBoxBody;
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::body::{Frame, Incoming};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use serde_json::{Value, json};
    use tokio::net::UnixListener;
    use tokio::sync::{mpsc, watch};
    use tokio::time::{Instant, sleep, timeout};

    use super::{Docker, Published, Timings, watch_with};
    use crate::model::{Container, Network};

    // --- Fixtures : réponses réelles de Docker 29.9 (API 1.56), réduites aux champs utiles et anonymisées ---

    const HUB_ID: &str = "fb7b85215ce7135693d15349e6fa8f0196138954285cde3fab31d5179f4a8d29";
    const CDN_ID: &str = "68f0dd80648b1dd42ebd625540074fb2ca58bd0fd9e7b0258082b2300f83d9ac";
    const UMAMI_ID: &str = "6c39a7cbc094ae7a023b7faea49bfe141bae78bf81fef016d6c882c442dd87a2";
    const MAIL_CERTS_ID: &str = "bb8ec028f5f77a53a0ea88b9d6ba03c24c8dc3626b75db49c235f07023674069";
    const PAUSED_ID: &str = "c7415010d4debd8ff1553b80b611247b2a226543b3dd8d8c2c5950cd8b744888";
    const GHOST_ID: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

    /// Conteneur avec healthcheck (sain), alias répétés par Compose et noms DNS
    const INSPECT_HUB: &str = r#"{"Id":"fb7b85215ce7135693d15349e6fa8f0196138954285cde3fab31d5179f4a8d29","Created":"2026-10-27T23:56:26.123456789Z","Path":"/hub","Args":[],"State":{"Status":"running","Running":true,"Paused":false,"Restarting":false,"OOMKilled":false,"Dead":false,"Pid":3869561,"ExitCode":0,"Error":"","StartedAt":"2026-10-27T23:56:26.429213291Z","FinishedAt":"0001-01-01T00:00:00Z","Health":{"Status":"healthy","FailingStreak":0,"Log":[{"Start":"2026-10-28T00:08:04.924740641Z","End":"2026-10-28T00:08:05.026341501Z","ExitCode":0,"Output":""}]}},"Image":"sha256:b8853af3baa69188d319e4880b3c61f830e54d9ca84e0cc5bcbd86b720ad6498","ResolvConfPath":"/var/lib/docker/containers/fb7b85215ce7135693d15349e6fa8f0196138954285cde3fab31d5179f4a8d29/resolv.conf","HostnamePath":"/var/lib/docker/containers/fb7b85215ce7135693d15349e6fa8f0196138954285cde3fab31d5179f4a8d29/hostname","HostsPath":"/var/lib/docker/containers/fb7b85215ce7135693d15349e6fa8f0196138954285cde3fab31d5179f4a8d29/hosts","LogPath":"/var/lib/docker/containers/fb7b85215ce7135693d15349e6fa8f0196138954285cde3fab31d5179f4a8d29/fb7b85215ce7135693d15349e6fa8f0196138954285cde3fab31d5179f4a8d29-json.log","Name":"/hub","RestartCount":0,"Driver":"overlayfs","Platform":"linux","MountLabel":"","ProcessLabel":"","AppArmorProfile":"docker-default","ExecIDs":null,"HostConfig":{"Binds":["/var/run/docker.sock:/var/run/docker.sock:ro"],"NetworkMode":"proxy","PortBindings":{"8081/tcp":[{"HostIp":"127.0.0.1","HostPort":"9091"}]},"RestartPolicy":{"Name":"unless-stopped","MaximumRetryCount":0},"AutoRemove":false,"LogConfig":{"Type":"json-file","Config":{}}},"Storage":{"RootFS":{"Snapshot":{"Name":"overlayfs"}}},"Mounts":[],"Config":{"Hostname":"fb7b85215ce7","Domainname":"","User":"1001:1001","AttachStdin":false,"AttachStdout":true,"AttachStderr":true,"ExposedPorts":{"3000/tcp":{},"8080/tcp":{},"8081/tcp":{}},"Tty":false,"OpenStdin":false,"StdinOnce":false,"Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"Cmd":null,"Healthcheck":{"Test":["CMD","/hub","healthcheck"],"Interval":30000000000,"Timeout":5000000000,"StartPeriod":10000000000,"Retries":3},"Image":"ghcr.io/simnjs/quayside:latest","Volumes":null,"WorkingDir":"/home/nonroot","Entrypoint":["/hub"],"Labels":{"com.docker.compose.project":"hub","com.docker.compose.service":"hub","com.docker.compose.version":"5.6.0","traefik.docker.network":"proxy","traefik.enable":"true","traefik.http.routers.hub.rule":"Host(`hub.example.com`)","traefik.http.routers.hub.service":"hub","traefik.http.services.hub.loadbalancer.server.port":"3000"}},"NetworkSettings":{"SandboxID":"1d3ff30070a728c0d141a3f2cdaf2b6cecb66efaa21eff124ae9041fdb46e1c6","SandboxKey":"/var/run/docker/netns/1d3ff30070a7","Ports":{"3000/tcp":null,"8080/tcp":null,"8081/tcp":[{"HostIp":"127.0.0.1","HostPort":"9091"}]},"Networks":{"proxy":{"IPAMConfig":{},"Links":null,"Aliases":["hub","hub","auth"],"DriverOpts":null,"GwPriority":0,"NetworkID":"1747f65313e884eb3ca254896659f28dfdafb3f9d80e1b5a84e826eb007599f1","EndpointID":"d5972c9b2f8645f8eb271a500ffe934b8fdad8b3f153b159f3246c4875740fbc","Gateway":"172.18.0.1","IPAddress":"172.18.0.3","MacAddress":"b6:90:17:15:8f:0a","IPPrefixLen":16,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":["hub","auth","fb7b85215ce7"]}}},"ImageManifestDescriptor":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:a3021c89ba99b92fb9ffa1e0d13604578b6a22395ef57188f7e380e4f99a5429","size":869,"platform":{"architecture":"amd64","os":"linux"}}}"#;

    /// Conteneur sans healthcheck, `Health` absent
    const INSPECT_CDN: &str = r#"{"Id":"68f0dd80648b1dd42ebd625540074fb2ca58bd0fd9e7b0258082b2300f83d9ac","Created":"2026-10-27T02:37:16.504538407Z","Path":"/docker-entrypoint.sh","Args":["nginx","-g","daemon off;"],"State":{"Status":"running","Running":true,"Paused":false,"Restarting":false,"OOMKilled":false,"Dead":false,"Pid":2013383,"ExitCode":0,"Error":"","StartedAt":"2026-10-27T02:37:17.151402433Z","FinishedAt":"0001-01-01T00:00:00Z"},"Image":"sha256:f42c0be0e82733e6ae0ba527d320c6dedd72eedf761c86c0caa20592f7a04dba","ResolvConfPath":"/var/lib/docker/containers/68f0dd80648b1dd42ebd625540074fb2ca58bd0fd9e7b0258082b2300f83d9ac/resolv.conf","HostnamePath":"/var/lib/docker/containers/68f0dd80648b1dd42ebd625540074fb2ca58bd0fd9e7b0258082b2300f83d9ac/hostname","HostsPath":"/var/lib/docker/containers/68f0dd80648b1dd42ebd625540074fb2ca58bd0fd9e7b0258082b2300f83d9ac/hosts","LogPath":"/var/lib/docker/containers/68f0dd80648b1dd42ebd625540074fb2ca58bd0fd9e7b0258082b2300f83d9ac/68f0dd80648b1dd42ebd625540074fb2ca58bd0fd9e7b0258082b2300f83d9ac-json.log","Name":"/cdn","RestartCount":0,"Driver":"overlayfs","Platform":"linux","MountLabel":"","ProcessLabel":"","AppArmorProfile":"docker-default","ExecIDs":null,"HostConfig":{"Binds":["/opt/stacks/cdn/data/www:/usr/share/nginx/html:ro"],"NetworkMode":"proxy","PortBindings":{},"RestartPolicy":{"Name":"unless-stopped","MaximumRetryCount":0},"AutoRemove":false,"LogConfig":{"Type":"json-file","Config":{}}},"Storage":{"RootFS":{"Snapshot":{"Name":"overlayfs"}}},"Mounts":[{"Type":"bind","Source":"/opt/stacks/cdn/data/www","Destination":"/usr/share/nginx/html","Mode":"ro","RW":false,"Propagation":"rprivate"}],"Config":{"Hostname":"68f0dd80648b","Domainname":"","User":"","AttachStdin":false,"AttachStdout":true,"AttachStderr":true,"ExposedPorts":{"80/tcp":{}},"Tty":false,"OpenStdin":false,"StdinOnce":false,"Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"Cmd":["nginx","-g","daemon off;"],"Image":"nginx:1-alpine","Volumes":null,"WorkingDir":"/","Entrypoint":["/docker-entrypoint.sh"],"Labels":{"com.docker.compose.project":"cdn","com.docker.compose.service":"nginx","maintainer":"NGINX Docker Maintainers <docker-maint@nginx.com>","traefik.enable":"true","traefik.http.routers.cdn-math.middlewares":"sso@docker","traefik.http.routers.cdn-math.priority":"400","traefik.http.routers.cdn-math.rule":"Host(`cdn.example.org`) && PathRegexp(`(/|%2[fF])math(/|%2[fF]|$)`)","traefik.http.routers.cdn-math.service":"cdn","traefik.http.routers.cdn.rule":"Host(`cdn.example.org`)","traefik.http.services.cdn.loadbalancer.server.port":"80"},"StopSignal":"SIGQUIT"},"NetworkSettings":{"SandboxID":"23ab7ed5ed3dd2b9916b4c017cdb96e9a2391c62e45795cbac12b2434d558157","SandboxKey":"/var/run/docker/netns/23ab7ed5ed3d","Ports":{"80/tcp":null},"Networks":{"proxy":{"IPAMConfig":null,"Links":null,"Aliases":["cdn","nginx"],"DriverOpts":null,"GwPriority":0,"NetworkID":"1747f65313e884eb3ca254896659f28dfdafb3f9d80e1b5a84e826eb007599f1","EndpointID":"09359bae41ddf9137215e86a68a60c971f3c13d6651df024187e1ae669b24685","Gateway":"172.18.0.1","IPAddress":"172.18.0.5","MacAddress":"26:e6:2d:1e:a2:eb","IPPrefixLen":16,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":["cdn","nginx","68f0dd80648b"]}}}}"#;

    /// Deux réseaux (dont un IPv6 seul), un port UDP, ancienne forme sans `DNSNames`, healthcheck en démarrage
    const INSPECT_UMAMI: &str = r#"{"Id":"6c39a7cbc094ae7a023b7faea49bfe141bae78bf81fef016d6c882c442dd87a2","Created":"2026-10-20T10:00:00.000000000Z","Path":"docker-entrypoint.sh","Args":["yarn","start-docker"],"State":{"Status":"running","Running":true,"Paused":false,"Restarting":false,"OOMKilled":false,"Dead":false,"Pid":1234,"ExitCode":0,"Error":"","StartedAt":"2026-10-20T10:00:01.000000000Z","FinishedAt":"0001-01-01T00:00:00Z","Health":{"Status":"starting","FailingStreak":0,"Log":[]}},"Image":"sha256:acfff564e0273879282b0d110312b3386e416fe3ba53176e071e17555ab83b8b","Name":"/umami","RestartCount":0,"Driver":"overlayfs","Platform":"linux","HostConfig":{"NetworkMode":"umami_internal","PortBindings":{},"RestartPolicy":{"Name":"unless-stopped","MaximumRetryCount":0}},"Mounts":[],"Config":{"Hostname":"6c39a7cbc094","Domainname":"","User":"","ExposedPorts":{"3000/tcp":{},"3000/udp":{},"9000/tcp":{}},"Tty":false,"Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"Cmd":["yarn","start-docker"],"Image":"ghcr.io/umami-software/umami:postgresql-latest","Volumes":null,"WorkingDir":"/app","Entrypoint":["docker-entrypoint.sh"],"Labels":{"com.docker.compose.project":"umami","com.docker.compose.service":"app","traefik.docker.network":"proxy","traefik.enable":"true","traefik.http.routers.umami.rule":"Host(`umami.example.com`)"}},"NetworkSettings":{"SandboxID":"fa2aae764ad9d9fdda373968a98fb8b70bb096c32ee966d84388badf97572add","SandboxKey":"/var/run/docker/netns/fa2aae764ad9","Ports":{"3000/tcp":null},"Networks":{"proxy":{"IPAMConfig":null,"Links":null,"Aliases":["umami","app"],"DriverOpts":null,"GwPriority":0,"NetworkID":"1747f65313e884eb3ca254896659f28dfdafb3f9d80e1b5a84e826eb007599f1","EndpointID":"4aef9980e8efe5c0f7be86d956a261067705890af0b7d78b600c796e4a07d630","Gateway":"172.18.0.1","IPAddress":"172.18.0.4","MacAddress":"02:42:ac:12:00:04","IPPrefixLen":16,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0},"umami_internal":{"IPAMConfig":null,"Links":null,"Aliases":["umami","app"],"DriverOpts":null,"GwPriority":0,"NetworkID":"06ec4c221115c315b56190004248ab9b3d15876a6de5594fdfe21673c1516ba8","EndpointID":"5776a1fb784d03da6284dbe32aae287c0a11146638806b841cbf51d75502ccc6","Gateway":"","IPAddress":"","MacAddress":"02:42:ac:14:00:03","IPPrefixLen":0,"IPv6Gateway":"fd00:20::1","GlobalIPv6Address":"fd00:20::3","GlobalIPv6PrefixLen":64}}}}"#;

    /// `network_mode: none` : réseau `none` sans adresse, `Aliases`/`DNSNames` à `null`, healthcheck désactivé
    const INSPECT_MAIL_CERTS: &str = r#"{"Id":"bb8ec028f5f77a53a0ea88b9d6ba03c24c8dc3626b75db49c235f07023674069","Created":"2026-10-27T18:43:45.123456789Z","Path":"/hub","Args":["mail","certs"],"State":{"Status":"running","Running":true,"Paused":false,"Restarting":false,"OOMKilled":false,"Dead":false,"Pid":3444440,"ExitCode":0,"Error":"","StartedAt":"2026-10-27T18:43:45.430527278Z","FinishedAt":"0001-01-01T00:00:00Z"},"Image":"sha256:41df3f2d388b54d22afe0a7add29d1b88d8b8e828455d7ea083b7b9fcfc07bb6","Name":"/mail-certs","RestartCount":0,"Driver":"overlayfs","Platform":"linux","HostConfig":{"Binds":["/opt/stacks/mail/data/certs:/certs:rw"],"NetworkMode":"none","PortBindings":{},"RestartPolicy":{"Name":"unless-stopped","MaximumRetryCount":0}},"Mounts":[],"Config":{"Hostname":"bb8ec028f5f7","Domainname":"","User":"0:0","ExposedPorts":{"3000/tcp":{},"8080/tcp":{},"8081/tcp":{}},"Tty":false,"Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"Cmd":["mail","certs"],"Healthcheck":{"Test":["NONE"]},"Image":"ghcr.io/simnjs/quayside:1fb2095ffedc3d5cd6e77b06fe2ebd13cf471429","Volumes":null,"WorkingDir":"/home/nonroot","Entrypoint":["/hub"],"Labels":{"com.docker.compose.project":"mail","com.docker.compose.service":"mail-certs"}},"NetworkSettings":{"SandboxID":"e9d72beffca7f26c9fd046aed1d62fc493f3fdb553feec6d3328183df6d6a64e","SandboxKey":"/var/run/docker/netns/e9d72beffca7","Ports":{},"Networks":{"none":{"IPAMConfig":null,"Links":null,"Aliases":null,"DriverOpts":null,"GwPriority":0,"NetworkID":"9ea7422e0d1177e7708e3719f3b0196d5ba417d2598dd9b55e03596084124c02","EndpointID":"abffa88ba243a64f351dc85298023730a276d8c614b9ef3793fc8386fd03ed3c","Gateway":"","IPAddress":"","MacAddress":"","IPPrefixLen":0,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":null}}}}"#;

    /// Conteneur passé en pause entre la liste et son inspection (Docker ne le liste pas avec `status=running`)
    const INSPECT_PAUSED: &str = r#"{"Id":"c7415010d4debd8ff1553b80b611247b2a226543b3dd8d8c2c5950cd8b744888","Name":"/en-pause","State":{"Status":"paused","Running":true,"Paused":true,"Restarting":false,"OOMKilled":false,"Dead":false,"Pid":4242,"ExitCode":0,"Error":"","StartedAt":"2026-10-27T10:00:00.000000000Z","FinishedAt":"0001-01-01T00:00:00Z"},"HostConfig":{"NetworkMode":"proxy"},"Config":{"ExposedPorts":{"80/tcp":{}},"Labels":{"traefik.enable":"true"}},"NetworkSettings":{"Networks":{"proxy":{"Aliases":["en-pause"],"IPAddress":"172.18.0.30","GlobalIPv6Address":"","DNSNames":["en-pause"]}}}}"#;

    /// Événements réels (`Actor.Attributes` réduits)
    const EVENT_START: &str = r#"{"status":"start","id":"6c39a7cbc094","from":"umami","Type":"container","Action":"start","Actor":{"ID":"6c39a7cbc094ae7a023b7faea49bfe141bae78bf81fef016d6c882c442dd87a2","Attributes":{"com.docker.compose.project":"umami","image":"ghcr.io/umami-software/umami:postgresql-latest","name":"umami"}},"scope":"local","time":1793146081,"timeNano":1793146081562618117}"#;
    const EVENT_HEALTHY: &str = r#"{"Type":"container","Action":"health_status: healthy","Actor":{"ID":"fb7b85215ce7135693d15349e6fa8f0196138954285cde3fab31d5179f4a8d29","Attributes":{"com.docker.compose.project":"hub","image":"ghcr.io/simnjs/quayside:latest","name":"hub"}},"scope":"local","time":1793146090,"timeNano":1793146090000000000}"#;
    const EVENT_EXEC: &str = r#"{"Type":"container","Action":"exec_start: /hub mail dkim check example.com","Actor":{"ID":"fae0ff67dd6b7848e7e729c5399b8310707b695dfae5b2a4044d633128166017","Attributes":{"com.docker.compose.project":"mail","execID":"6b0f2e","name":"mail"}},"scope":"local","time":1793146024,"timeNano":1793146024918926020}"#;
    const EVENT_CONNECT: &str = r#"{"Type":"network","Action":"connect","Actor":{"ID":"9e164dd535a3c4a397e33772d48de9ee4f11bc9f30ec0af0b1f25df2d7ee1f94","Attributes":{"container":"cc19ff5acfad6923b7935c8cc20ad6aa9f17b8876319612421d3d7b65b410e7c","name":"bridge","type":"bridge"}},"scope":"local","time":1793146081,"timeNano":1793146081533966956}"#;

    fn inspect(json: &str) -> Value {
        serde_json::from_str(json).unwrap()
    }

    /// Délais courts pour les tests ; pas de resynchronisation périodique (elle fausserait les comptes de relectures)
    const T: Timings = Timings {
        debounce: Duration::from_millis(50),
        backoff_min: Duration::from_millis(20),
        backoff_max: Duration::from_millis(200),
        stable: Duration::from_millis(500),
        resync: Duration::from_secs(3600),
    };

    // --- Faux démon Docker : serveur hyper sur un socket unix temporaire ---

    type Body = UnsyncBoxBody<Bytes, Infallible>;

    #[derive(Default)]
    struct State {
        /// Conteneurs en cours d'exécution, dans l'ordre de la liste : (id, inspection)
        containers: Vec<(String, Value)>,
        /// Identifiants listés mais introuvables à l'inspection (404)
        ghosts: Vec<String>,
        /// Panne : toute requête reçoit une 500
        down: bool,
        /// Flux d'événements ouverts
        streams: Vec<mpsc::UnboundedSender<Bytes>>,
        event_connections: usize,
        lists: usize,
        /// Toutes les requêtes reçues : (méthode, chemin et requête)
        requests: Vec<(Method, String)>,
    }

    struct FakeDocker {
        socket: PathBuf,
        state: Arc<Mutex<State>>,
    }

    impl Drop for FakeDocker {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.socket);
        }
    }

    impl FakeDocker {
        fn start(containers: &[&str]) -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let socket = std::env::temp_dir().join(format!(
                "hub-proxy-docker-{}-{}.sock",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_file(&socket);
            let listener = UnixListener::bind(&socket).unwrap();
            let state = Arc::new(Mutex::new(State::default()));
            for json in containers {
                let value = inspect(json);
                state.lock().unwrap().containers.push((value["Id"].as_str().unwrap().to_string(), value));
            }
            let shared = state.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else { return };
                    let state = shared.clone();
                    tokio::spawn(async move {
                        let service = service_fn(move |req| {
                            let state = state.clone();
                            async move { Ok::<_, Infallible>(respond(&state, req)) }
                        });
                        let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
                    });
                }
            });
            Self { socket, state }
        }

        fn docker(&self) -> Docker {
            Docker::new(&self.socket)
        }

        fn state(&self) -> std::sync::MutexGuard<'_, State> {
            self.state.lock().unwrap()
        }

        fn add(&self, json: &str) {
            let value = inspect(json);
            self.state().containers.push((value["Id"].as_str().unwrap().to_string(), value));
        }

        /// Données brutes envoyées sur tous les flux ouverts
        fn send_raw(&self, data: &[u8]) {
            self.state().streams.retain(|s| s.send(Bytes::copy_from_slice(data)).is_ok());
        }

        fn send_event(&self, event: &str) {
            self.send_raw(format!("{event}\n").as_bytes());
        }

        /// Ferme proprement tous les flux d'événements (fin du corps chunked), comme un démon qui s'arrête
        fn cut(&self) {
            self.state().streams.clear();
        }

        fn lists(&self) -> usize {
            self.state().lists
        }

        fn event_connections(&self) -> usize {
            self.state().event_connections
        }

        /// Toutes les requêtes reçues sont des GET sans version d'API dans le chemin
        fn assert_read_only(&self) {
            let state = self.state();
            assert!(!state.requests.is_empty());
            for (method, path) in &state.requests {
                assert_eq!(*method, Method::GET, "{path}");
                assert!(!path.starts_with("/v1"), "chemin versionné : {path}");
            }
        }
    }

    fn json_response(status: StatusCode, body: &Value) -> Response<Body> {
        Response::builder()
            .status(status)
            .header("Api-Version", "1.56")
            .header("Content-Type", "application/json")
            .header("Server", "Docker/29.9.1 (linux)")
            .body(Full::new(Bytes::from(format!("{body}\n"))).boxed_unsync())
            .unwrap()
    }

    /// Élément de `/containers/json` tiré de l'inspection (forme de Docker 29)
    fn summary(inspect: &Value) -> Value {
        json!({
            "Id": inspect["Id"],
            "Names": [inspect["Name"]],
            "Image": inspect["Config"]["Image"],
            "ImageID": inspect["Image"],
            "Command": "/entrypoint",
            "Created": 1793146080,
            "Ports": [],
            "Labels": inspect["Config"]["Labels"],
            "State": "running",
            "Status": "Up 2 hours",
            "HostConfig": {"NetworkMode": inspect["HostConfig"]["NetworkMode"]},
            "Health": {"Status": inspect["State"]["Health"]["Status"].as_str().unwrap_or("none"), "FailingStreak": 0},
            "NetworkSettings": {"Networks": inspect["NetworkSettings"]["Networks"]},
            "Mounts": [],
        })
    }

    fn respond(state: &Mutex<State>, req: Request<Incoming>) -> Response<Body> {
        let mut state = state.lock().unwrap();
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or_default().to_string();
        state.requests.push((req.method().clone(), req.uri().to_string()));
        if state.down {
            return json_response(StatusCode::INTERNAL_SERVER_ERROR, &json!({"message": "daemon is restarting"}));
        }
        let segments: Vec<&str> = path.split('/').collect();
        match segments.as_slice() {
            ["", "containers", "json"] => {
                assert!(query.contains("filters="), "liste sans filtre : {query}");
                state.lists += 1;
                let mut list: Vec<Value> = state.containers.iter().map(|(_, i)| summary(i)).collect();
                // Les fantômes sont listés en tête (comme les plus récents chez Docker)
                for id in &state.ghosts {
                    list.insert(0, json!({"Id": id, "Names": ["/fantome"], "State": "running", "Status": "Up 1 second"}));
                }
                json_response(StatusCode::OK, &Value::Array(list))
            }
            ["", "containers", id, "json"] => match state.containers.iter().find(|(i, _)| i == id) {
                Some((_, inspect)) => json_response(StatusCode::OK, inspect),
                None => json_response(StatusCode::NOT_FOUND, &json!({"message": format!("No such container: {id}")})),
            },
            ["", "events"] => {
                let (tx, rx) = mpsc::unbounded_channel::<Bytes>();
                state.streams.push(tx);
                state.event_connections += 1;
                let frames = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|data| (Ok::<_, Infallible>(Frame::data(data)), rx))
                });
                Response::builder()
                    .header("Api-Version", "1.56")
                    .header("Content-Type", "application/json")
                    .body(BodyExt::boxed_unsync(StreamBody::new(frames)))
                    .unwrap()
            }
            _ => json_response(StatusCode::NOT_FOUND, &json!({"message": "page not found"})),
        }
    }

    // --- Aides ---

    fn names(list: &[Container]) -> Vec<&str> {
        list.iter().map(|c| c.name.as_str()).collect()
    }

    /// Attend une nouvelle publication (5 s au plus)
    async fn next(rx: &mut watch::Receiver<Published>) -> Arc<Vec<Container>> {
        timeout(Duration::from_secs(5), rx.changed()).await.expect("aucune publication").unwrap();
        rx.borrow_and_update().clone().expect("liste publiée")
    }

    /// Attend qu'une condition sur le faux démon devienne vraie (5 s au plus)
    async fn until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !cond() {
            assert!(Instant::now() < deadline, "délai dépassé : {what}");
            sleep(Duration::from_millis(5)).await;
        }
    }

    // --- Tests ---

    #[tokio::test]
    async fn conversion_des_inspections() {
        let fake = FakeDocker::start(&[INSPECT_UMAMI, INSPECT_HUB, INSPECT_MAIL_CERTS, INSPECT_CDN]);
        let list = fake.docker().running().await.unwrap();
        // Triés par nom
        assert_eq!(names(&list), ["cdn", "hub", "mail-certs", "umami"]);

        let hub = &list[1];
        assert_eq!(
            *hub,
            Container {
                id: HUB_ID.into(),
                name: "hub".into(),
                labels: BTreeMap::from(
                    [
                        ("com.docker.compose.project", "hub"),
                        ("com.docker.compose.service", "hub"),
                        ("com.docker.compose.version", "5.6.0"),
                        ("traefik.docker.network", "proxy"),
                        ("traefik.enable", "true"),
                        ("traefik.http.routers.hub.rule", "Host(`hub.example.com`)"),
                        ("traefik.http.routers.hub.service", "hub"),
                        ("traefik.http.services.hub.loadbalancer.server.port", "3000"),
                    ]
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                ),
                networks: BTreeMap::from([(
                    "proxy".to_string(),
                    Network {
                        ip: Some("172.18.0.3".parse().unwrap()),
                        // Alias répétés par Compose et noms DNS fusionnés, triés, sans doublon
                        aliases: vec!["auth".into(), "fb7b85215ce7".into(), "hub".into()],
                    }
                )]),
                exposed_ports: vec![3000, 8080, 8081],
                network_mode: "proxy".into(),
                health: Some("healthy".into()),
            }
        );

        let cdn = &list[0];
        assert_eq!(cdn.id, CDN_ID);
        assert_eq!(cdn.health, None);
        assert_eq!(cdn.exposed_ports, [80]);
        assert_eq!(cdn.labels["traefik.http.routers.cdn-math.middlewares"], "sso@docker");
        assert_eq!(cdn.networks["proxy"].aliases, ["68f0dd80648b", "cdn", "nginx"]);

        let mail_certs = &list[2];
        assert_eq!(mail_certs.id, MAIL_CERTS_ID);
        assert_eq!(mail_certs.network_mode, "none");
        assert_eq!(mail_certs.health, None);
        assert_eq!(mail_certs.networks, BTreeMap::from([("none".to_string(), Network::default())]));

        let umami = &list[3];
        assert_eq!(umami.id, UMAMI_ID);
        assert_eq!(umami.network_mode, "umami_internal");
        assert_eq!(umami.health.as_deref(), Some("starting"));
        // Le port UDP est ignoré
        assert_eq!(umami.exposed_ports, [3000, 9000]);
        assert_eq!(
            umami.networks,
            BTreeMap::from([
                (
                    "proxy".to_string(),
                    Network { ip: Some("172.18.0.4".parse().unwrap()), aliases: vec!["app".into(), "umami".into()] }
                ),
                (
                    "umami_internal".to_string(),
                    Network { ip: Some("fd00:20::3".parse().unwrap()), aliases: vec!["app".into(), "umami".into()] }
                ),
            ])
        );
        fake.assert_read_only();
    }

    #[tokio::test]
    async fn conteneur_disparu_ou_en_pause_omis() {
        let fake = FakeDocker::start(&[INSPECT_HUB, INSPECT_PAUSED]);
        fake.state().ghosts.push(GHOST_ID.into());
        let list = fake.docker().running().await.unwrap();
        assert_eq!(names(&list), ["hub"]);
        let requests: Vec<String> = fake.state().requests.iter().map(|(_, p)| p.clone()).collect();
        assert!(requests.contains(&format!("/containers/{GHOST_ID}/json")), "{requests:?}");
        assert!(requests.contains(&format!("/containers/{PAUSED_ID}/json")), "{requests:?}");
        fake.assert_read_only();
    }

    #[tokio::test]
    async fn erreur_de_docker_remontee() {
        let fake = FakeDocker::start(&[INSPECT_HUB]);
        fake.state().down = true;
        let err = fake.docker().running().await.unwrap_err();
        assert!(format!("{err:#}").contains("daemon is restarting"), "{err:#}");
        // Socket absent
        let err = Docker::new("/nonexistent/docker.sock").running().await.unwrap_err();
        assert!(format!("{err:#}").contains("/nonexistent/docker.sock"), "{err:#}");
    }

    #[tokio::test]
    async fn publication_apres_evenement() {
        let fake = FakeDocker::start(&[INSPECT_HUB]);
        let mut rx = watch_with(fake.docker(), T);
        assert_eq!(names(&next(&mut rx).await), ["hub"]);
        // Abonnement au flux avant la première relecture
        assert_eq!(fake.event_connections(), 1);

        // Événement découpé en deux morceaux : les lignes sont réassemblées
        fake.add(INSPECT_UMAMI);
        let (a, b) = EVENT_START.split_at(40);
        fake.send_raw(a.as_bytes());
        sleep(Duration::from_millis(20)).await;
        fake.send_raw(format!("{b}\n").as_bytes());
        assert_eq!(names(&next(&mut rx).await), ["hub", "umami"]);

        // Événement réseau
        fake.add(INSPECT_CDN);
        fake.send_event(EVENT_CONNECT);
        assert_eq!(names(&next(&mut rx).await), ["cdn", "hub", "umami"]);

        // Arrêt : le conteneur disparaît de la liste
        fake.state().containers.retain(|(id, _)| id != UMAMI_ID);
        fake.send_event(&EVENT_START.replace("\"Action\":\"start\"", "\"Action\":\"die\""));
        assert_eq!(names(&next(&mut rx).await), ["cdn", "hub"]);
        assert_eq!(fake.event_connections(), 1);
        fake.assert_read_only();
    }

    #[tokio::test]
    async fn pas_de_republication_sans_changement() {
        let fake = FakeDocker::start(&[INSPECT_HUB, INSPECT_CDN]);
        let mut rx = watch_with(fake.docker(), T);
        next(&mut rx).await;
        let lists = fake.lists();

        // Rafale d'événements utiles sans changement réel : une seule relecture, aucune publication
        for _ in 0..10 {
            fake.send_event(EVENT_HEALTHY);
        }
        until("relecture après la rafale", || fake.lists() == lists + 1).await;
        sleep(T.debounce * 4).await;
        assert_eq!(fake.lists(), lists + 1);
        assert!(!rx.has_changed().unwrap());

        // Événement sans intérêt (exec d'une commande) et ligne vide : aucune relecture
        fake.send_event(EVENT_EXEC);
        fake.send_raw(b"\n");
        sleep(T.debounce * 4).await;
        assert_eq!(fake.lists(), lists + 1);
        assert!(!rx.has_changed().unwrap());

        // Un vrai changement (santé) est bien publié
        let unhealthy = INSPECT_HUB.replace(r#""Health":{"Status":"healthy""#, r#""Health":{"Status":"unhealthy""#);
        fake.state().containers[0].1 = inspect(&unhealthy);
        fake.send_event(&EVENT_HEALTHY.replace("healthy", "unhealthy"));
        let list = next(&mut rx).await;
        assert_eq!(list.iter().find(|c| c.name == "hub").unwrap().health.as_deref(), Some("unhealthy"));
    }

    #[tokio::test]
    async fn reconnexion_et_resynchronisation_apres_coupure() {
        let fake = FakeDocker::start(&[INSPECT_HUB]);
        let mut rx = watch_with(fake.docker(), T);
        assert_eq!(names(&next(&mut rx).await), ["hub"]);
        assert_eq!(fake.event_connections(), 1);

        // Changement manqué (aucun événement), puis coupure du flux : la resynchronisation le rattrape
        fake.add(INSPECT_CDN);
        fake.cut();
        assert_eq!(names(&next(&mut rx).await), ["cdn", "hub"]);
        assert_eq!(fake.event_connections(), 2);

        // Docker en panne (500) : nouvelles tentatives espacées, puis reprise et resynchronisation
        fake.state().down = true;
        fake.add(INSPECT_UMAMI);
        fake.cut();
        let before = fake.state().requests.len();
        until("plusieurs tentatives pendant la panne", || fake.state().requests.len() >= before + 3).await;
        assert!(!rx.has_changed().unwrap());
        fake.state().down = false;
        assert_eq!(names(&next(&mut rx).await), ["cdn", "hub", "umami"]);
        assert_eq!(fake.event_connections(), 3);

        // Le flux rétabli fonctionne
        fake.state().containers.retain(|(id, _)| id != HUB_ID);
        fake.send_event(EVENT_HEALTHY);
        assert_eq!(names(&next(&mut rx).await), ["cdn", "umami"]);
        fake.assert_read_only();
    }

    #[tokio::test]
    async fn rien_publie_tant_que_docker_est_absent() {
        let docker = Docker::new(std::env::temp_dir().join("hub-proxy-docker-absent/docker.sock"));
        let rx = watch_with(docker, T);
        sleep(Duration::from_millis(100)).await;
        assert!(rx.borrow().is_none());
    }

    #[tokio::test]
    async fn arret_quand_plus_personne_n_ecoute() {
        let fake = FakeDocker::start(&[INSPECT_HUB]);
        let mut rx = watch_with(fake.docker(), T);
        next(&mut rx).await;
        drop(rx);
        // La tâche s'arrête et ferme son flux : les envois suivants échouent côté serveur
        until("fermeture du flux", || {
            fake.send_event(EVENT_EXEC);
            fake.state().streams.is_empty()
        })
        .await;
    }

    /// `PROXY_TEST_DOCKER_SOCKET=/var/run/docker.sock cargo test -p hub-proxy docker::tests::vrai_socket -- --ignored
    /// --nocapture` : lecture seule du vrai démon, et mesure d'une relecture complète.
    #[tokio::test]
    #[ignore = "lit le vrai socket Docker (PROXY_TEST_DOCKER_SOCKET)"]
    async fn vrai_socket() {
        let Ok(socket) = std::env::var("PROXY_TEST_DOCKER_SOCKET") else {
            eprintln!("PROXY_TEST_DOCKER_SOCKET non défini : test ignoré");
            return;
        };
        let docker = Docker::new(socket);
        let list = docker.running().await.unwrap();
        assert!(!list.is_empty());
        for c in &list {
            assert!(!c.id.is_empty() && !c.name.is_empty() && !c.name.starts_with('/'));
            eprintln!(
                "{:<36} {:<26} {:<9} {:?} {:?}",
                c.name,
                c.network_mode,
                c.health.as_deref().unwrap_or("-"),
                c.exposed_ports,
                c.networks.iter().map(|(n, net)| (n, net.ip, &net.aliases)).collect::<Vec<_>>()
            );
        }
        let mut times = Vec::new();
        for _ in 0..20 {
            let started = Instant::now();
            docker.running().await.unwrap();
            times.push(started.elapsed());
        }
        times.sort();
        eprintln!(
            "{} conteneurs ; relecture complète : min {:?}, médiane {:?}, max {:?}",
            list.len(),
            times[0],
            times[times.len() / 2],
            times[times.len() - 1]
        );
        // Abonnement au flux et première publication
        let mut rx = super::watch(docker);
        timeout(Duration::from_secs(10), rx.wait_for(Option::is_some)).await.unwrap().unwrap();
    }
}
