//! Journal d'audit (table `events`). Jamais de secret dans `detail`.

use rusqlite::params;
use serde::Serialize;
use serde_json::Value;

use crate::db::{Db, now};

pub struct Event<'a> {
    pub action: &'a str,
    /// Stable id of the account (historical name)
    pub discord_id: Option<&'a str>,
    pub app: Option<&'a str>,
    pub ip: Option<&'a str>,
    pub detail: Value,
}

impl<'a> Event<'a> {
    pub fn new(action: &'a str) -> Self {
        Self { action, discord_id: None, app: None, ip: None, detail: Value::Object(Default::default()) }
    }
    pub fn user(mut self, discord_id: &'a str) -> Self {
        self.discord_id = Some(discord_id);
        self
    }
    pub fn app(mut self, app: &'a str) -> Self {
        self.app = Some(app);
        self
    }
    pub fn ip(mut self, ip: Option<&'a str>) -> Self {
        self.ip = ip;
        self
    }
    pub fn detail(mut self, detail: Value) -> Self {
        self.detail = detail;
        self
    }
}

pub async fn log(db: &Db, e: Event<'_>) {
    tracing::info!(action = e.action, user = e.discord_id, app = e.app, "audit");
    record(db, e);
}

/// Same, without a log line: on the command line, stdout is the result.
pub fn record(db: &Db, e: Event<'_>) {
    let r = db.conn().execute(
        "INSERT INTO events (at, action, discord_id, app, ip, detail) VALUES (?, ?, ?, ?, ?, ?)",
        params![now(), e.action, e.discord_id, e.app, e.ip, e.detail.to_string()],
    );
    if let Err(err) = r {
        tracing::error!("audit log: {err}");
    }
}

#[derive(Serialize)]
pub struct EventRow {
    pub id: i64,
    pub at: i64,
    pub action: String,
    pub discord_id: Option<String>,
    pub app: Option<String>,
    pub ip: Option<String>,
    pub detail: Value,
}

pub async fn recent(
    db: &Db,
    actions: &[String],
    user: Option<&str>,
    limit: i64,
    before: Option<i64>,
) -> anyhow::Result<Vec<EventRow>> {
    // Filtres passés en JSON à SQLite (pas de SQL construit à la main)
    let actions_json = serde_json::to_string(actions)?;
    let c = db.conn();
    let mut stmt = c.prepare_cached(
        "SELECT id, at, action, discord_id, app, ip, detail FROM events
         WHERE (?1 = '[]' OR action IN (SELECT value FROM json_each(?1)))
           AND (?2 IS NULL OR discord_id = ?2)
           AND (?3 IS NULL OR id < ?3)
         ORDER BY id DESC LIMIT ?4",
    )?;
    let rows = stmt
        .query_map(params![actions_json, user, before, limit.clamp(1, 500)], |r| {
            let detail: String = r.get(6)?;
            Ok(EventRow {
                id: r.get(0)?,
                at: r.get(1)?,
                action: r.get(2)?,
                discord_id: r.get(3)?,
                app: r.get(4)?,
                ip: r.get(5)?,
                detail: serde_json::from_str(&detail).unwrap_or_default(),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}
