//! Monitoring du hub : toutes les 20 s, métriques de l'hôte
//! (/proc, statvfs) et des conteneurs lues directement dans les cgroups v2 et /proc/<pid>/net/dev (plus de
//! `docker stats`). SQLite <état>/metrics.db : brut 48 h, agrégats 5 min (moyenne + max) 35 jours.
//! Alertes Discord (réglages <état>/alerts.json, 600) : CPU / RAM au-dessus du seuil sur toute la
//! fenêtre, disque, conteneur arrêté / en boucle / unhealthy, puis retour à la normale (hystérésis 5 points).

use crate::config::conf;
use crate::docker::{self, Dock, Projects};
use crate::error::{OpError, Res, bail};
use crate::i18n::t;
use crate::py::{py_int, truthy};
use crate::util::now_f64;
use bollard::models::ContainerSummary;
use regex::Regex;
use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

pub const INTERVAL: i64 = 20;
const RAW_KEEP: i64 = 48 * 3600;
const AGG_KEEP: i64 = 35 * 86400;
const BUCKET: i64 = 300;
pub const HOST_COLS: [&str; 12] = [
    "cpu",
    "load1",
    "mem_used",
    "mem_total",
    "swap_used",
    "swap_total",
    "disk_used",
    "disk_total",
    "disk_read",
    "disk_write",
    "net_rx",
    "net_tx",
];
pub const CTR_COLS: [&str; 5] = ["cpu", "mem", "mem_limit", "net_rx", "net_tx"];

pub fn range_span(range: &str) -> Option<i64> {
    match range {
        "1h" => Some(3600),
        "24h" => Some(86400),
        "7d" => Some(7 * 86400),
        "30d" => Some(30 * 86400),
        _ => None,
    }
}

/// Échantillon de l'hôte (mêmes clés et types que l'agent Python).
#[derive(Debug, Clone, Serialize, Default)]
pub struct Host {
    pub cpu: f64,
    pub load1: f64,
    pub mem_used: u64,
    pub mem_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    pub disk_used: u64,
    pub disk_total: u64,
    pub disk_read: f64,
    pub disk_write: f64,
    pub net_rx: f64,
    pub net_tx: f64,
}

impl Host {
    fn values(&self) -> [f64; 12] {
        [
            self.cpu,
            self.load1,
            self.mem_used as f64,
            self.mem_total as f64,
            self.swap_used as f64,
            self.swap_total as f64,
            self.disk_used as f64,
            self.disk_total as f64,
            self.disk_read,
            self.disk_write,
            self.net_rx,
            self.net_tx,
        ]
    }
}

// --- Lecture de l'hôte ---------------------------------------------------------------------------------------

fn default_iface() -> String {
    std::fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|t| {
            t.lines()
                .skip(1)
                .map(|l| l.split_whitespace().collect::<Vec<_>>())
                .find(|f| f.get(1) == Some(&"00000000"))
                .map(|f| f[0].to_string())
        })
        .unwrap_or_else(|| "eth0".into())
}

static NOT_DISK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(loop|ram|sr|dm-|zram)").unwrap());

fn disks() -> Vec<String> {
    std::fs::read_dir("/sys/block")
        .map(|it| {
            it.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|d| !NOT_DISK.is_match(d))
                .collect()
        })
        .unwrap_or_default()
}

/// Compteurs cumulés (CPU, disque, réseau) : les débits sont calculés par différence entre deux cycles.
#[derive(Debug, Clone, Default)]
pub struct Counters {
    t: f64,
    cpu_total: u64,
    cpu_idle: u64,
    rd: u64,
    wr: u64,
    rx: u64,
    tx: u64,
}

pub fn counters() -> Counters {
    let mut c = Counters { t: now_f64(), ..Default::default() };
    if let Some(line) = std::fs::read_to_string("/proc/stat").ok().and_then(|t| t.lines().next().map(str::to_string)) {
        let v: Vec<u64> = line.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
        c.cpu_total = v.iter().sum();
        c.cpu_idle = v.get(3).copied().unwrap_or(0) + v.get(4).copied().unwrap_or(0);
    }
    let names = disks();
    for line in std::fs::read_to_string("/proc/diskstats").unwrap_or_default().lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() > 9 && names.iter().any(|n| n == f[2]) {
            c.rd += f[5].parse::<u64>().unwrap_or(0) * 512;
            c.wr += f[9].parse::<u64>().unwrap_or(0) * 512;
        }
    }
    let iface = default_iface();
    for line in std::fs::read_to_string("/proc/net/dev").unwrap_or_default().lines().skip(2) {
        if let Some((name, data)) = line.split_once(':')
            && name.trim() == iface
        {
            let f: Vec<u64> = data.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            c.rx = f.first().copied().unwrap_or(0);
            c.tx = f.get(8).copied().unwrap_or(0);
        }
    }
    c
}

fn meminfo() -> HashMap<String, u64> {
    std::fs::read_to_string("/proc/meminfo")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.to_string(), v.split_whitespace().next()?.parse::<u64>().ok()? * 1024))
        })
        .collect()
}

fn statvfs_root() -> (u64, u64) {
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let path = c"/";
    // SAFETY : chemin C valide, structure initialisée à zéro et remplie par le noyau
    if unsafe { libc::statvfs(path.as_ptr(), &mut st) } != 0 {
        return (0, 0);
    }
    let frsize = st.f_frsize;
    ((st.f_blocks - st.f_bfree) * frsize, st.f_blocks * frsize)
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

pub fn host_sample(prev: &Counters, cur: &Counters) -> Host {
    let mem = meminfo();
    let m = |k: &str| mem.get(k).copied().unwrap_or(0);
    let (disk_used, disk_total) = statvfs_root();
    let dt = (cur.t - prev.t).max(1e-6);
    let total = cur.cpu_total.saturating_sub(prev.cpu_total);
    let rate = |a: u64, b: u64| a.saturating_sub(b) as f64 / dt;
    Host {
        cpu: if total > 0 {
            round2(100.0 * (1.0 - cur.cpu_idle.saturating_sub(prev.cpu_idle) as f64 / total as f64))
        } else {
            0.0
        },
        load1: std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|t| t.split_whitespace().next()?.parse().ok())
            .unwrap_or(0.0),
        mem_used: m("MemTotal").saturating_sub(m("MemAvailable")),
        mem_total: m("MemTotal"),
        swap_used: m("SwapTotal").saturating_sub(m("SwapFree")),
        swap_total: m("SwapTotal"),
        disk_used,
        disk_total,
        disk_read: rate(cur.rd, prev.rd),
        disk_write: rate(cur.wr, prev.wr),
        net_rx: rate(cur.rx, prev.rx),
        net_tx: rate(cur.tx, prev.tx),
    }
}

// --- Conteneurs : cgroups v2 ---------------------------------------------------------------------------------

/// Compteurs cumulés d'un conteneur (CPU en µs, réseau en octets) + mémoire instantanée.
#[derive(Debug, Clone, Default)]
struct CtrRaw {
    t: f64,
    cpu_usec: u64,
    mem: f64,
    mem_limit: f64,
    rx: u64,
    tx: u64,
}

fn cgroup_dir(id: &str) -> Option<PathBuf> {
    [format!("/sys/fs/cgroup/system.slice/docker-{id}.scope"), format!("/sys/fs/cgroup/docker/{id}")]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.is_dir())
}

fn read_u64(p: &Path) -> Option<u64> {
    std::fs::read_to_string(p).ok()?.trim().parse().ok()
}

fn stat_field(p: &Path, key: &str) -> Option<u64> {
    std::fs::read_to_string(p).ok()?.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.trim().parse().ok())
}

/// Octets reçus/émis dans l'espace réseau du conteneur (toutes interfaces sauf lo, comme `docker stats`) ;
/// 0 en `network_mode: host` (pas de réseau propre).
fn net_of(cg: &Path) -> (u64, u64) {
    let Some(pid) = std::fs::read_to_string(cg.join("cgroup.procs")).ok().and_then(|t| t.lines().next().map(str::to_string))
    else {
        return (0, 0);
    };
    let own = std::fs::read_link("/proc/self/ns/net").ok();
    if own.is_some() && std::fs::read_link(format!("/proc/{pid}/ns/net")).ok() == own {
        return (0, 0);
    }
    let (mut rx, mut tx) = (0, 0);
    for line in std::fs::read_to_string(format!("/proc/{pid}/net/dev")).unwrap_or_default().lines().skip(2) {
        if let Some((name, data)) = line.split_once(':')
            && name.trim() != "lo"
        {
            let f: Vec<u64> = data.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            rx += f.first().copied().unwrap_or(0);
            tx += f.get(8).copied().unwrap_or(0);
        }
    }
    (rx, tx)
}

/// Mémoire comme `docker stats` : usage − inactive_file ; limite = memory.max, sinon la RAM de l'hôte.
fn ctr_raw(id: &str, host_mem: u64) -> Option<CtrRaw> {
    let cg = cgroup_dir(id)?;
    let current = read_u64(&cg.join("memory.current")).unwrap_or(0);
    let inactive = stat_field(&cg.join("memory.stat"), "inactive_file").unwrap_or(0);
    let limit = read_u64(&cg.join("memory.max")).unwrap_or(host_mem);
    let (rx, tx) = net_of(&cg);
    Some(CtrRaw {
        t: now_f64(),
        cpu_usec: stat_field(&cg.join("cpu.stat"), "usage_usec").unwrap_or(0),
        mem: if inactive < current { (current - inactive) as f64 } else { current as f64 },
        mem_limit: limit as f64,
        rx,
        tx,
    })
}

fn running_raw(list: &[ContainerSummary]) -> HashMap<String, CtrRaw> {
    let host_mem = meminfo().get("MemTotal").copied().unwrap_or(0);
    list.iter()
        .filter(|c| c.state.as_ref().is_some_and(|s| s.to_string() == "running"))
        .filter_map(|c| Some((docker::ctr_name(c), ctr_raw(c.id.as_deref()?, host_mem)?)))
        .collect()
}

// --- État et base -------------------------------------------------------------------------------------------

#[derive(Default)]
struct Last {
    host: Option<Host>,
    at: i64,
    containers: Vec<Value>,
}

#[derive(Default)]
struct AlertState {
    active: HashMap<String, f64>,
    seen: HashMap<String, String>,
}

pub struct Metrics {
    db: PathBuf,
    alerts_path: PathBuf,
    collect: bool,
    send_alerts: bool,
    last: Mutex<Last>,
    silenced: Mutex<HashMap<String, f64>>,
    state: Mutex<AlertState>,
    http: reqwest::Client,
}

fn open(db: &Path) -> Res<Connection> {
    let con = Connection::open(db)?;
    con.busy_timeout(Duration::from_secs(10))?;
    con.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
    Ok(con)
}

pub fn init(db: &Path) -> Res<()> {
    if let Some(dir) = db.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let con = open(db)?;
    let cols = HOST_COLS.iter().map(|c| format!("{c} REAL")).collect::<Vec<_>>().join(", ");
    let aggs = HOST_COLS.iter().map(|c| format!("{c} REAL, {c}_max REAL")).collect::<Vec<_>>().join(", ");
    let ccols = CTR_COLS.iter().map(|c| format!("{c} REAL")).collect::<Vec<_>>().join(", ");
    let caggs = CTR_COLS.iter().map(|c| format!("{c} REAL, {c}_max REAL")).collect::<Vec<_>>().join(", ");
    con.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS host_raw (ts INTEGER PRIMARY KEY, {cols});
         CREATE TABLE IF NOT EXISTS host_5m (ts INTEGER PRIMARY KEY, {aggs});
         CREATE TABLE IF NOT EXISTS ctr_raw (ts INTEGER, name TEXT, {ccols}, PRIMARY KEY (ts, name));
         CREATE TABLE IF NOT EXISTS ctr_5m (ts INTEGER, name TEXT, {caggs}, PRIMARY KEY (ts, name));
         CREATE INDEX IF NOT EXISTS ctr_raw_name ON ctr_raw (name, ts);
         CREATE INDEX IF NOT EXISTS ctr_5m_name ON ctr_5m (name, ts);"
    ))?;
    Ok(())
}

type Row = (i64, String, [f64; 5]);

fn write_cycle(db: &Path, ts: i64, host: &Host, rows: &[Row]) -> Res<()> {
    let mut con = open(db)?;
    let tx = con.transaction()?;
    let marks = vec!["?"; HOST_COLS.len() + 1].join(", ");
    tx.execute(
        &format!("INSERT OR REPLACE INTO host_raw (ts, {}) VALUES ({marks})", HOST_COLS.join(", ")),
        rusqlite::params_from_iter(std::iter::once(ts as f64).chain(host.values())),
    )?;
    {
        let mut st = tx.prepare(&format!(
            "INSERT OR REPLACE INTO ctr_raw (ts, name, {}) VALUES (?, ?, ?, ?, ?, ?, ?)",
            CTR_COLS.join(", ")
        ))?;
        for (ts, name, v) in rows {
            st.execute(rusqlite::params![ts, name, v[0], v[1], v[2], v[3], v[4]])?;
        }
    }
    aggregate(&tx, ts)?;
    tx.commit()?;
    Ok(())
}

/// Agrège les tranches de 5 min terminées et purge selon la rétention (`aggregate()` de l'agent Python).
pub fn aggregate(con: &Connection, now: i64) -> Res<()> {
    let last: i64 = con.query_row("SELECT COALESCE(MAX(ts), 0) FROM host_5m", [], |r| r.get(0))?;
    let start = if last != 0 {
        last + BUCKET
    } else {
        let min: i64 = con.query_row("SELECT COALESCE(MIN(ts), 0) FROM host_raw", [], |r| r.get(0))?;
        min.div_euclid(BUCKET) * BUCKET
    };
    let end = now.div_euclid(BUCKET) * BUCKET;
    if start != 0 && start < end {
        let sel = HOST_COLS.iter().map(|c| format!("AVG({c}), MAX({c})")).collect::<Vec<_>>().join(", ");
        con.execute(
            &format!("INSERT OR REPLACE INTO host_5m SELECT (ts / {BUCKET}) * {BUCKET} AS b, {sel} FROM host_raw WHERE ts >= ? AND ts < ? GROUP BY b"),
            [start, end],
        )?;
        let csel = CTR_COLS.iter().map(|c| format!("AVG({c}), MAX({c})")).collect::<Vec<_>>().join(", ");
        con.execute(
            &format!("INSERT OR REPLACE INTO ctr_5m SELECT (ts / {BUCKET}) * {BUCKET} AS b, name, {csel} FROM ctr_raw WHERE ts >= ? AND ts < ? GROUP BY b, name"),
            [start, end],
        )?;
    }
    for (table, keep) in [("host_raw", RAW_KEEP), ("ctr_raw", RAW_KEEP), ("host_5m", AGG_KEEP), ("ctr_5m", AGG_KEEP)] {
        con.execute(&format!("DELETE FROM {table} WHERE ts < ?"), [now - keep])?;
    }
    Ok(())
}

fn sql_value(v: rusqlite::types::ValueRef) -> Value {
    use rusqlite::types::ValueRef;
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
        ValueRef::Blob(_) => Value::Null,
    }
}

/// Séries temporelles rééchantillonnées à ~240 points (brut jusqu'à 24 h, agrégats 5 min au-delà).
pub fn series(db: &Path, range: &str, container: Option<&str>, now: i64) -> Res<Value> {
    let span = range_span(range).unwrap_or(86400);
    let since = now - span;
    let step = (if span <= 86400 { INTERVAL } else { BUCKET }).max(span / 240);
    let cols: Vec<&str> = if container.is_some() { CTR_COLS.to_vec() } else { HOST_COLS.to_vec() };
    let table = format!("{}{}", if container.is_some() { "ctr" } else { "host" }, if span <= 86400 { "_raw" } else { "_5m" });
    let sel = cols.iter().map(|c| format!("AVG({c})")).collect::<Vec<_>>().join(", ");
    let con = open(db)?;
    let mut where_ = "ts >= ?".to_string();
    let mut params: Vec<rusqlite::types::Value> = vec![since.into()];
    if let Some(c) = container {
        where_.push_str(" AND name = ?");
        params.push(c.to_string().into());
    }
    let mut st =
        con.prepare(&format!("SELECT (ts / {step}) * {step} AS b, {sel} FROM {table} WHERE {where_} GROUP BY b ORDER BY b"))?;
    let n = cols.len() + 1;
    let rows: Vec<Value> = st
        .query_map(rusqlite::params_from_iter(params), |r| {
            Ok(Value::Array((0..n).map(|i| r.get_ref(i).map(sql_value).unwrap_or(Value::Null)).collect()))
        })?
        .collect::<Result<_, _>>()?;
    let mut columns = vec!["ts"];
    columns.extend(cols);
    Ok(json!({ "step": step, "columns": columns, "rows": rows }))
}

// --- Alertes -----------------------------------------------------------------------------------------------

static WEBHOOK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^https://(discord\.com|discordapp\.com|ptb\.discord\.com|canary\.discord\.com)/api/webhooks/\d+/[\w-]+$")
        .unwrap()
});
static MASK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(/api/webhooks/\d+/).+$").unwrap());
const RED: u32 = 0xE34948;
const GREEN: u32 = 0x1BAF7A;
pub const BLUE: u32 = 0x2A78D6;

fn default_alerts() -> indexmap::IndexMap<String, Value> {
    let mut m = indexmap::IndexMap::new();
    m.insert("webhook".into(), json!(""));
    m.insert("enabled".into(), json!(false));
    m.insert("cpu".into(), json!({"enabled": true, "threshold": 90, "minutes": 5}));
    m.insert("mem".into(), json!({"enabled": true, "threshold": 90, "minutes": 5}));
    m.insert("disk".into(), json!({"enabled": true, "threshold": 85, "minutes": 1}));
    m.insert("containers".into(), json!({"enabled": true}));
    m
}

/// `float(x)` de Python.
fn py_float_of(v: &Value) -> Res<f64> {
    match v {
        Value::Number(n) => Ok(n.as_f64().unwrap_or(0.0)),
        Value::Bool(b) => Ok(*b as i64 as f64),
        Value::String(s) => crate::py::py_strip(s)
            .parse()
            .map_err(|_| OpError::new("invalid_arguments", format!("could not convert string to float: '{s}'"))),
        _ => bail!("float() argument must be a string or a real number"),
    }
}

/// `hub-agent/<version>`, suivi de l'adresse publique du hub si elle est connue.
fn user_agent() -> String {
    let site = conf().public_url.as_ref().map(|u| format!(" (+{u})")).unwrap_or_default();
    format!("hub-agent/{}{site}", env!("CARGO_PKG_VERSION"))
}

impl Metrics {
    pub fn new(db: PathBuf, collect: bool, send_alerts: bool) -> Self {
        Metrics {
            db,
            alerts_path: conf().state.join("alerts.json"),
            collect,
            send_alerts,
            last: Mutex::default(),
            silenced: Mutex::default(),
            state: Mutex::default(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .user_agent(user_agent())
                .build()
                .expect("client HTTP"),
        }
    }

    #[cfg(test)]
    pub fn with_alerts_path(mut self, p: PathBuf) -> Self {
        self.alerts_path = p;
        self
    }

    /// Arrêt ou redémarrage demandé depuis le hub : pas d'alerte « conteneur arrêté » pour cette stack.
    pub fn silence(&self, stack: &str) {
        self.silenced.lock().unwrap().insert(stack.to_string(), now_f64());
    }

    pub fn snapshot(&self) -> Value {
        let last = self.last.lock().unwrap();
        let cores = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
        json!({ "host": last.host, "at": last.at, "containers": last.containers, "interval": INTERVAL, "cores": cores })
    }

    pub async fn series(&self, range: &str, container: Option<String>) -> Res<Value> {
        let (db, range) = (self.db.clone(), range.to_string());
        tokio::task::spawn_blocking(move || series(&db, &range, container.as_deref(), now_f64() as i64)).await?
    }

    /// Réglages des alertes (défauts + fichier) ; masqué : l'URL du webhook n'est pas renvoyée en entier.
    pub fn alerts_config(&self, masked: bool) -> Res<indexmap::IndexMap<String, Value>> {
        let mut cfg = default_alerts();
        if self.alerts_path.exists() {
            let saved: indexmap::IndexMap<String, Value> = serde_json::from_str(&std::fs::read_to_string(&self.alerts_path)?)?;
            for (k, v) in saved {
                match (cfg.get_mut(&k), v) {
                    (Some(Value::Object(cur)), Value::Object(new)) => cur.extend(new),
                    (_, v) => {
                        cfg.insert(k, v);
                    }
                }
            }
        }
        if masked {
            let hook = cfg.get("webhook").cloned().unwrap_or(Value::Null);
            cfg.insert("webhookSet".into(), json!(truthy(&hook)));
            let shown = match hook.as_str() {
                Some(h) if !h.is_empty() => MASK.replace(h, "${1}••••").into_owned(),
                _ => String::new(),
            };
            cfg.insert("webhook".into(), json!(shown));
        }
        let mut active: Vec<String> = self.state.lock().unwrap().active.keys().cloned().collect();
        active.sort();
        cfg.insert("active".into(), json!(active));
        Ok(cfg)
    }

    pub fn save_alerts(&self, new: &Map<String, Value>) -> Res<Value> {
        let mut current = self.alerts_config(false)?;
        if let Some(hook) = new.get("webhook").filter(|h| !h.is_null()) {
            let Some(hook) = hook.as_str() else { bail!("argument of type '{}' is not iterable", "int") };
            if !hook.contains("••••") {
                if !hook.is_empty() && !WEBHOOK.is_match(hook) {
                    bail!(
                        invalid_webhook,
                        "URL de webhook Discord invalide (https://discord.com/api/webhooks/...)",
                        "invalid Discord webhook URL (https://discord.com/api/webhooks/...)"
                    );
                }
                current.insert("webhook".into(), json!(hook));
            }
        }
        let enabled = new.get("enabled").cloned().unwrap_or_else(|| current.get("enabled").cloned().unwrap_or(json!(false)));
        current.insert("enabled".into(), json!(truthy(&enabled)));
        for k in ["cpu", "mem", "disk"] {
            if let Some(Value::Object(v)) = new.get(k) {
                let threshold = py_float_of(v.get("threshold").unwrap_or(&json!(90)))?.clamp(1.0, 100.0);
                let minutes = py_int(v.get("minutes").unwrap_or(&json!(5)))?.clamp(1, 120);
                current.insert(
                    k.into(),
                    json!({ "enabled": v.get("enabled").is_some_and(truthy), "threshold": threshold, "minutes": minutes }),
                );
            }
        }
        if let Some(Value::Object(v)) = new.get("containers") {
            current.insert("containers".into(), json!({ "enabled": v.get("enabled").is_some_and(truthy) }));
        }
        current.shift_remove("active");
        let tmp = self.alerts_path.with_extension("json.tmp");
        let mut text = Vec::new();
        let mut ser = serde_json::Serializer::with_formatter(&mut text, serde_json::ser::PrettyFormatter::with_indent(b" "));
        current.serialize(&mut ser)?;
        std::fs::write(&tmp, &text)?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, &self.alerts_path)?;
        Ok(serde_json::to_value(self.alerts_config(true)?)?)
    }

    /// Message Discord (embed) ; erreur si aucun webhook n'est configuré ou si Discord refuse.
    pub async fn send(&self, title: &str, description: &str, color: u32) -> Res<()> {
        let url = self.alerts_config(false)?.get("webhook").and_then(Value::as_str).unwrap_or("").to_string();
        if url.is_empty() {
            bail!(no_webhook, "aucun webhook Discord configuré", "no Discord webhook configured");
        }
        let body = json!({ "username": conf().hub_name, "embeds": [{ "title": title, "description": description, "color": color,
            "timestamp": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string() }] });
        let r = self.http.post(&url).json(&body).send().await?;
        if !r.status().is_success() {
            bail!("HTTP Error {}: {}", r.status().as_u16(), r.status().canonical_reason().unwrap_or(""));
        }
        Ok(())
    }

    /// Alerte au passage en alerte, message au retour à la normale (une seule fois chacun).
    async fn notify(&self, key: &str, firing: bool, title: &str, description: &str) {
        let msg = {
            let mut st = self.state.lock().unwrap();
            let active = st.active.contains_key(key);
            if firing && !active {
                st.active.insert(key.to_string(), now_f64());
                (format!("🔴 {title}"), description.to_string(), RED)
            } else if !firing && active {
                let since = now_f64() - st.active.remove(key).unwrap_or(0.0);
                (
                    t!("✅ {title} : retour à la normale", "✅ {title}: back to normal"),
                    t!("{description}\nDurée : {} min", "{description}\nDuration: {} min", (since / 60.0).floor() as i64),
                    GREEN,
                )
            } else {
                return;
            }
        };
        if !self.send_alerts {
            tracing::info!("monitoring: alert not sent (--no-alerts): {}", msg.0);
            return;
        }
        if let Err(e) = self.send(&msg.0, &msg.1, msg.2).await {
            tracing::warn!("monitoring: Discord alert not sent: {e}");
        }
    }

    async fn check_alerts(&self, host: &Host, containers: &Projects) -> Res<()> {
        let cfg = self.alerts_config(false)?;
        let enabled = cfg.get("enabled").is_some_and(truthy);
        let hook = cfg.get("webhook").and_then(Value::as_str).unwrap_or("");
        if !enabled || hook.is_empty() {
            return Ok(());
        }
        let pct = |k: &str| match k {
            "cpu" => host.cpu,
            "mem" => 100.0 * host.mem_used as f64 / host.mem_total.max(1) as f64,
            _ => 100.0 * host.disk_used as f64 / host.disk_total.max(1) as f64,
        };
        let label = |k: &str| match k {
            "cpu" => "CPU".to_string(),
            "mem" => t!("RAM", "Memory"),
            _ => t!("Disque", "Disk"),
        };
        for k in ["cpu", "mem", "disk"] {
            let rule = cfg.get(k).cloned().unwrap_or(Value::Null);
            if !rule.get("enabled").is_some_and(truthy) {
                self.notify(k, false, &t!("{} élevé", "{} usage high", label(k)), "").await;
                continue;
            }
            let threshold = py_float_of(rule.get("threshold").unwrap_or(&json!(90)))?;
            let minutes = py_int(rule.get("minutes").unwrap_or(&json!(5)))?;
            let since = now_f64() as i64 - minutes * 60;
            let vals: Vec<f64> = if k == "disk" {
                vec![pct("disk")]
            } else {
                let (db, k2) = (self.db.clone(), k.to_string());
                tokio::task::spawn_blocking(move || -> Res<Vec<f64>> {
                    let con = open(&db)?;
                    let sql = if k2 == "cpu" {
                        "SELECT cpu, 1 FROM host_raw WHERE ts >= ?"
                    } else {
                        "SELECT mem_used, mem_total FROM host_raw WHERE ts >= ?"
                    };
                    let mut st = con.prepare(sql)?;
                    let rows = st.query_map([since], |r| {
                        Ok((r.get::<_, Option<f64>>(0)?.unwrap_or(0.0), r.get::<_, Option<f64>>(1)?.unwrap_or(1.0)))
                    })?;
                    let mut out = Vec::new();
                    for r in rows {
                        let (a, b) = r?;
                        out.push(if k2 == "cpu" { a } else { 100.0 * a / b.max(1.0) });
                    }
                    Ok(out)
                })
                .await??
            };
            // Seuil dépassé sur TOUTE la fenêtre (assez d'échantillons pour la couvrir) ; disque : valeur actuelle
            let enough = k == "disk" || vals.len() as i64 >= (minutes * 60 / INTERVAL - 1).max(1);
            let min = vals.iter().copied().fold(f64::INFINITY, f64::min);
            let firing = !vals.is_empty() && enough && min >= threshold;
            let back = !vals.is_empty() && pct(k) < threshold - 5.0;
            if firing || back {
                let desc = t!(
                    "{} : **{:.0} %** (seuil {:.0} % pendant {} min)",
                    "{}: **{:.0}%** (threshold {:.0}% for {} min)",
                    label(k),
                    pct(k),
                    threshold,
                    minutes
                );
                self.notify(k, firing, &t!("{} élevé sur le VPS", "{} usage high on the server", label(k)), &desc).await;
            }
        }
        if !cfg.get("containers").and_then(|c| c.get("enabled")).is_some_and(truthy) {
            return Ok(());
        }
        for (stack, cs) in containers {
            let silenced = self.silenced.lock().unwrap().get(stack).copied();
            for c in cs {
                let key = format!("ctr:{}", c.name);
                let down = matches!(c.state.as_str(), "exited" | "dead" | "restarting") || c.health == "unhealthy";
                let (was_running, active) = {
                    let mut st = self.state.lock().unwrap();
                    let was = st.seen.get(&c.name).map(String::as_str) == Some("running");
                    st.seen.insert(c.name.clone(), c.state.clone());
                    (was, st.active.contains_key(&key))
                };
                if down && silenced.is_some() {
                    continue;
                }
                if c.state == "running" && silenced.is_some() {
                    self.silenced.lock().unwrap().remove(stack);
                }
                let desc = t!("Stack **{stack}** : {}", "Stack **{stack}**: {}", c.status);
                if down && (was_running || active || c.state == "restarting") {
                    self.notify(&key, true, &t!("Conteneur {} en panne", "Container {} is down", c.name), &desc).await;
                } else if !down {
                    self.notify(&key, false, &t!("Conteneur {}", "Container {}", c.name), &desc).await;
                }
            }
        }
        Ok(())
    }

    /// Démarre la collecte (si activée) : un cycle toutes les 20 s, jamais interrompu par une erreur.
    pub fn start(self: &Arc<Self>, docker: Arc<Dock>) {
        if !self.collect {
            tracing::info!("monitoring: collection disabled (--no-metrics)");
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let db = me.db.clone();
            if let Err(e) = tokio::task::spawn_blocking(move || init(&db)).await.map_err(OpError::from).and_then(|r| r) {
                tracing::error!("monitoring: unusable database: {e}");
                return;
            }
            let mut prev = counters();
            let mut prev_ctr = match docker.containers().await {
                Ok(l) => running_raw(&l),
                Err(_) => HashMap::new(),
            };
            tokio::time::sleep(Duration::from_secs(INTERVAL as u64)).await;
            loop {
                let started = now_f64();
                if let Err(e) = me.cycle(&docker, &mut prev, &mut prev_ctr, started).await {
                    tracing::warn!("monitoring: cycle failed: {e}");
                }
                let wait = (INTERVAL as f64 - (now_f64() - started)).max(1.0);
                tokio::time::sleep(Duration::from_secs_f64(wait)).await;
            }
        });
    }

    async fn cycle(&self, docker: &Dock, prev: &mut Counters, prev_ctr: &mut HashMap<String, CtrRaw>, started: f64) -> Res<()> {
        let cur = counters();
        let host = host_sample(prev, &cur);
        *prev = cur;
        let list = docker.containers().await?;
        let raw = running_raw(&list);
        let ts = started as i64;
        let mut rows: Vec<Row> = Vec::new();
        for (name, s) in &raw {
            let v = match prev_ctr.get(name) {
                Some(p) => {
                    let dt = (s.t - p.t).max(1e-6);
                    [
                        round2(s.cpu_usec.saturating_sub(p.cpu_usec) as f64 / (dt * 1e6) * 100.0),
                        s.mem,
                        s.mem_limit,
                        s.rx.saturating_sub(p.rx) as f64 / dt,
                        s.tx.saturating_sub(p.tx) as f64 / dt,
                    ]
                }
                None => [0.0, s.mem, s.mem_limit, 0.0, 0.0],
            };
            rows.push((ts, name.clone(), v));
        }
        rows.sort_by(|a, b| a.1.cmp(&b.1));
        *prev_ctr = raw;
        let (db, h2, r2) = (self.db.clone(), host.clone(), rows.clone());
        tokio::task::spawn_blocking(move || write_cycle(&db, ts, &h2, &r2)).await??;
        let containers = docker::group(&list);
        let usage: HashMap<&str, &[f64; 5]> = rows.iter().map(|(_, n, v)| (n.as_str(), v)).collect();
        let mut snap = Vec::new();
        for (stack, cs) in &containers {
            for c in cs {
                let mut o = serde_json::to_value(c)?;
                o["stack"] = json!(stack);
                if let Some(v) = usage.get(c.name.as_str()) {
                    for (i, col) in CTR_COLS.iter().enumerate() {
                        o[*col] = json!(v[i]);
                    }
                }
                snap.push(o);
            }
        }
        {
            let mut last = self.last.lock().unwrap();
            last.host = Some(host.clone());
            last.at = ts;
            last.containers = snap;
        }
        self.check_alerts(&host, &containers).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdb() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("metrics.db");
        init(&p).unwrap();
        (dir, p)
    }

    #[test]
    fn agregats_et_retention() {
        let (_d, db) = tmpdb();
        let now = 1_000_000_000 - 1_000_000_000 % BUCKET + 2 * BUCKET + 40;
        let host = |cpu: f64| Host { cpu, mem_total: 100, ..Default::default() };
        // Deux tranches de 5 min terminées + une en cours
        for (i, cpu) in [10.0, 30.0, 50.0].iter().enumerate() {
            write_cycle(&db, now - 2 * BUCKET - 40 + i as i64 * 20, &host(*cpu), &[(0, "x".into(), [1.0; 5])]).unwrap();
        }
        write_cycle(&db, now - BUCKET, &host(70.0), &[]).unwrap();
        write_cycle(&db, now, &host(90.0), &[]).unwrap();
        let con = open(&db).unwrap();
        let rows: Vec<(i64, f64, f64)> = con
            .prepare("SELECT ts, cpu, cpu_max FROM host_5m ORDER BY ts")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows, vec![(now - 2 * BUCKET - 40, 30.0, 50.0), (now - BUCKET - 40, 70.0, 70.0)]);
        // Rétention : un échantillon de plus de 48 h disparaît au cycle suivant
        write_cycle(&db, now - RAW_KEEP - 100, &host(1.0), &[]).unwrap();
        write_cycle(&db, now + 20, &host(1.0), &[]).unwrap();
        let old: i64 = con.query_row("SELECT COUNT(*) FROM host_raw WHERE ts < ?", [now - RAW_KEEP], |r| r.get(0)).unwrap();
        assert_eq!(old, 0);
    }

    #[test]
    fn series_au_format_python() {
        let (_d, db) = tmpdb();
        let now = 2_000_000_000;
        write_cycle(
            &db,
            now - 30,
            &Host { cpu: 20.0, ..Default::default() },
            &[(now - 30, "web".into(), [5.0, 100.0, 200.0, 1.0, 2.0])],
        )
        .unwrap();
        write_cycle(&db, now - 10, &Host { cpu: 40.0, ..Default::default() }, &[]).unwrap();
        let s = series(&db, "1h", None, now).unwrap();
        assert_eq!(s["step"], json!(20));
        assert_eq!(s["columns"][0], json!("ts"));
        assert_eq!(s["columns"].as_array().unwrap().len(), 13);
        let rows = s["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0][0], json!((now - 30) / 20 * 20));
        assert_eq!(rows[0][1], json!(20.0));
        let c = series(&db, "24h", Some("web"), now).unwrap();
        assert_eq!(c["step"], json!(360));
        assert_eq!(c["columns"], json!(["ts", "cpu", "mem", "mem_limit", "net_rx", "net_tx"]));
        assert_eq!(c["rows"][0][2], json!(100.0));
        assert_eq!(series(&db, "30d", None, now).unwrap()["step"], json!(10800));
        assert_eq!(series(&db, "7d", None, now).unwrap()["step"], json!(2520));
    }

    #[test]
    fn reglages_des_alertes() {
        let dir = tempfile::tempdir().unwrap();
        let m = Metrics::new(dir.path().join("m.db"), false, false).with_alerts_path(dir.path().join("alerts.json"));
        let cfg = m.alerts_config(true).unwrap();
        assert_eq!(cfg["webhookSet"], json!(false));
        assert_eq!(cfg["cpu"], json!({"enabled": true, "threshold": 90, "minutes": 5}));
        assert_eq!(cfg["active"], json!([]));
        let bad = json!({"webhook": "https://evil.example/api/webhooks/1/x"});
        assert!(m.save_alerts(bad.as_object().unwrap()).unwrap_err().0.starts_with("invalid Discord webhook URL"));
        let new = json!({"webhook": "https://discord.com/api/webhooks/123/abc-DEF_1", "enabled": true,
                         "cpu": {"enabled": "1", "threshold": "150", "minutes": 0}});
        let saved = m.save_alerts(new.as_object().unwrap()).unwrap();
        assert_eq!(saved["webhook"], json!("https://discord.com/api/webhooks/123/••••"));
        assert_eq!(saved["webhookSet"], json!(true));
        assert_eq!(saved["cpu"], json!({"enabled": true, "threshold": 100.0, "minutes": 1}));
        assert_eq!(saved["mem"]["threshold"], json!(90));
        // Le masque renvoyé tel quel ne remplace pas l'URL enregistrée
        m.save_alerts(json!({"webhook": "https://discord.com/api/webhooks/123/••••"}).as_object().unwrap()).unwrap();
        assert_eq!(m.alerts_config(false).unwrap()["webhook"], json!("https://discord.com/api/webhooks/123/abc-DEF_1"));
        let mode = std::fs::metadata(dir.path().join("alerts.json")).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode.mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn alertes_declenchees_puis_retour_a_la_normale() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("m.db");
        init(&db).unwrap();
        let m = Metrics::new(db.clone(), false, false).with_alerts_path(dir.path().join("alerts.json"));
        m.save_alerts(json!({"webhook": "https://discord.com/api/webhooks/1/x", "enabled": true, "cpu": {"enabled": true, "threshold": 90, "minutes": 5}}).as_object().unwrap()).unwrap();
        let now = now_f64() as i64;
        let host = |cpu: f64| Host { cpu, mem_used: 10, mem_total: 100, disk_used: 10, disk_total: 100, ..Default::default() };
        // CPU à 95 % sur toute la fenêtre de 5 min (assez d'échantillons) → alerte
        for i in 0..15 {
            write_cycle(&db, now - 290 + i * 20, &host(95.0), &[]).unwrap();
        }
        let ctr = |state: &str, status: &str| docker::Ctr {
            name: "web".into(),
            service: "app".into(),
            state: state.into(),
            status: status.into(),
            health: String::new(),
            image: "x".into(),
            id: "1".into(),
        };
        let projects = |c: docker::Ctr| Projects::from([("site".to_string(), vec![c])]);
        m.check_alerts(&host(95.0), &projects(ctr("running", "Up 1 hour"))).await.unwrap();
        assert_eq!(m.alerts_config(true).unwrap()["active"], json!(["cpu"]));
        // Hystérésis : 87 % ne suffit pas pour revenir à la normale, 80 % oui
        write_cycle(&db, now + 10, &host(87.0), &[]).unwrap();
        m.check_alerts(&host(87.0), &projects(ctr("running", "Up 1 hour"))).await.unwrap();
        assert_eq!(m.alerts_config(true).unwrap()["active"], json!(["cpu"]));
        m.check_alerts(&host(80.0), &projects(ctr("running", "Up 1 hour"))).await.unwrap();
        assert_eq!(m.alerts_config(true).unwrap()["active"], json!([]));
        // Conteneur qui tournait puis s'arrête → alerte ; arrêt demandé depuis le hub → pas d'alerte
        m.check_alerts(&host(10.0), &projects(ctr("exited", "Exited (1) 2 seconds ago"))).await.unwrap();
        assert_eq!(m.alerts_config(true).unwrap()["active"], json!(["ctr:web"]));
        m.check_alerts(&host(10.0), &projects(ctr("running", "Up 1 second"))).await.unwrap();
        assert_eq!(m.alerts_config(true).unwrap()["active"], json!([]));
        m.silence("site");
        m.check_alerts(&host(10.0), &projects(ctr("exited", "Exited (0) 1 second ago"))).await.unwrap();
        assert_eq!(m.alerts_config(true).unwrap()["active"], json!([]));
        // Redémarrage en boucle : alerte même sans état « running » vu avant
        let m2 = Metrics::new(db, false, false).with_alerts_path(dir.path().join("alerts.json"));
        m2.check_alerts(&host(10.0), &projects(ctr("restarting", "Restarting (1) 3 seconds ago"))).await.unwrap();
        assert_eq!(m2.alerts_config(true).unwrap()["active"], json!(["ctr:web"]));
    }

    /// Alerte puis retour à la normale, reçus par un faux Discord : dans la langue du réglage
    #[tokio::test]
    async fn alertes_dans_les_deux_langues() {
        use crate::i18n::{Lang, scope};
        let got: Arc<Mutex<Vec<String>>> = Arc::default();
        let g = got.clone();
        let app = axum::Router::new().fallback(move |axum::Json(v): axum::Json<Value>| async move {
            let e = &v["embeds"][0];
            g.lock().unwrap().push(format!("{} | {}", e["title"].as_str().unwrap(), e["description"].as_str().unwrap()));
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let dir = tempfile::tempdir().unwrap();
        let alerts = dir.path().join("alerts.json");
        std::fs::write(&alerts, json!({ "webhook": url, "enabled": true }).to_string()).unwrap();
        let host = |disk_used: u64| Host { mem_total: 100, disk_used, disk_total: 100, ..Default::default() };
        let ctr = |state: &str, status: &str| docker::Ctr {
            name: "web".into(),
            service: "app".into(),
            state: state.into(),
            status: status.into(),
            health: String::new(),
            image: "x".into(),
            id: "1".into(),
        };
        for lang in [Lang::En, Lang::Fr] {
            let db = dir.path().join(format!("{lang:?}.db"));
            init(&db).unwrap();
            let m = Metrics::new(db, false, true).with_alerts_path(alerts.clone());
            scope(lang, async {
                for (disk, state, status) in [(95, "restarting", "Restarting (1)"), (10, "running", "Up 1 second")] {
                    m.check_alerts(&host(disk), &Projects::from([("site".to_string(), vec![ctr(state, status)])])).await.unwrap();
                }
            })
            .await;
        }
        assert_eq!(
            *got.lock().unwrap(),
            [
                "🔴 Disk usage high on the server | Disk: **95%** (threshold 85% for 1 min)",
                "🔴 Container web is down | Stack **site**: Restarting (1)",
                "✅ Disk usage high on the server: back to normal | Disk: **10%** (threshold 85% for 1 min)\nDuration: 0 min",
                "✅ Container web: back to normal | Stack **site**: Up 1 second\nDuration: 0 min",
                "🔴 Disque élevé sur le VPS | Disque : **95 %** (seuil 85 % pendant 1 min)",
                "🔴 Conteneur web en panne | Stack **site** : Restarting (1)",
                "✅ Disque élevé sur le VPS : retour à la normale | Disque : **10 %** (seuil 85 % pendant 1 min)\nDurée : 0 min",
                "✅ Conteneur web : retour à la normale | Stack **site** : Up 1 second\nDurée : 0 min",
            ]
        );
    }

    #[test]
    fn echantillon_hote() {
        let a = counters();
        std::thread::sleep(Duration::from_millis(50));
        let b = counters();
        let h = host_sample(&a, &b);
        assert!(h.mem_total > 0 && h.disk_total > 0 && (0.0..=100.0).contains(&h.cpu));
    }
}
