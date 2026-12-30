//! Utilisateurs, groupes, apps, clients OIDC et politique d'accès.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, RwLock};

use anyhow::{Result, bail};
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};
use url::Url;

use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::accounts;
use crate::db::{Db, now};

pub const ADMINS: &str = "admins";

pub fn app_group(slug: &str) -> String {
    if slug == ADMINS { ADMINS.to_string() } else { format!("app:{slug}") }
}

pub fn valid_discord_id(id: &str) -> bool {
    (15..=21).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
}

pub fn valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-')
}

pub fn valid_mailbox(addr: &str) -> bool {
    let Some((local, domain)) = addr.split_once('@') else { return false };
    addr.len() <= 254
        && !local.is_empty()
        && local.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        && domain.contains('.')
        && domain.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        && !domain.starts_with(['.', '-'])
        && !domain.ends_with(['.', '-'])
}

pub fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
        && !host.starts_with(['.', '-'])
        && host.contains('.')
}

// --- Utilisateurs ----------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    /// Stable id of the account (OIDC `sub`): its Discord ID, or `local-…` for a local account. Not necessarily a
    /// Discord ID, despite the name of the column: see `User::discord`.
    pub discord_id: String,
    pub username: String,
    pub name: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub avatar: Option<String>,
    pub discord_username: Option<String>,
    pub is_active: bool,
    pub attributes: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_login: Option<i64>,
    /// Discord account linked to a local account
    pub linked_discord: Option<String>,
    pub has_password: bool,
    /// Temporary password, to be changed at the next sign-in
    pub must_change_password: bool,
    /// When all its sessions were last ended
    pub sessions_ended_at: Option<i64>,
}

const USER_COLUMNS: &str = "id, discord_id, username, name, email, email_verified, avatar, discord_username, is_active, \
                            attributes, created_at, updated_at, last_login, \
                            (SELECT l.discord_id FROM discord_links l WHERE l.user_id = users.id), \
                            EXISTS (SELECT 1 FROM passwords p WHERE p.user_id = users.id), \
                            EXISTS (SELECT 1 FROM passwords p WHERE p.user_id = users.id AND p.must_change = 1), \
                            (SELECT e.ended_at FROM session_ends e WHERE e.user_id = users.id)";

impl User {
    fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            discord_id: r.get(1)?,
            username: r.get(2)?,
            name: r.get(3)?,
            email: r.get(4)?,
            email_verified: r.get(5)?,
            avatar: r.get(6)?,
            discord_username: r.get(7)?,
            is_active: r.get(8)?,
            attributes: r.get(9)?,
            created_at: r.get(10)?,
            updated_at: r.get(11)?,
            last_login: r.get(12)?,
            linked_discord: r.get(13)?,
            has_password: r.get(14)?,
            must_change_password: r.get(15)?,
            sessions_ended_at: r.get(16)?,
        })
    }

    /// Discord ID that signs in to this account: its own, or the linked one
    pub fn discord(&self) -> Option<&str> {
        if valid_discord_id(&self.discord_id) { Some(&self.discord_id) } else { self.linked_discord.as_deref() }
    }

    pub fn attrs(&self) -> Map<String, Value> {
        serde_json::from_str(&self.attributes).unwrap_or_default()
    }

    pub fn mailbox(&self) -> Option<String> {
        self.attrs().get("mailbox").and_then(|v| v.as_str()).map(str::to_string)
    }
}

/// Sign-in methods an account has (whether or not this instance has them turned on)
#[derive(Clone, Debug, Serialize)]
pub struct SignIn {
    pub password: bool,
    /// Temporary password not changed yet
    pub password_change_required: bool,
    pub discord: bool,
    /// Discord ID that signs in to this account
    pub discord_id: Option<String>,
}

/// Vue JSON d'un utilisateur (API d'admin).
#[derive(Clone, Debug, Serialize)]
pub struct UserView {
    /// Stable id (`sub`), also under its historical name `discord_id`
    pub id: String,
    pub discord_id: String,
    pub username: String,
    pub name: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub avatar: Option<String>,
    pub discord_username: Option<String>,
    pub is_active: bool,
    pub is_admin: bool,
    pub groups: Vec<String>,
    pub attributes: Map<String, Value>,
    pub created_at: i64,
    pub last_login: Option<i64>,
    pub sign_in: SignIn,
    /// A session an app opened before this time is over
    pub sessions_ended_at: Option<i64>,
}

impl UserView {
    pub fn new(u: &User, groups: Vec<String>) -> Self {
        Self {
            id: u.discord_id.clone(),
            discord_id: u.discord_id.clone(),
            username: u.username.clone(),
            name: u.name.clone(),
            email: u.email.clone(),
            email_verified: u.email_verified,
            avatar: u.avatar.clone(),
            discord_username: u.discord_username.clone(),
            is_active: u.is_active,
            is_admin: groups.iter().any(|g| g == ADMINS),
            groups,
            attributes: u.attrs(),
            created_at: u.created_at,
            last_login: u.last_login,
            sign_in: SignIn {
                password: u.has_password,
                password_change_required: u.must_change_password,
                discord: u.discord().is_some(),
                discord_id: u.discord().map(str::to_string),
            },
            sessions_ended_at: u.sessions_ended_at,
        }
    }
}

/// Account by its exact stable id (OIDC `sub`)
pub async fn user_by_sub(db: &Db, sub: &str) -> Result<Option<User>> {
    let c = db.conn();
    Ok(c.query_row(&format!("SELECT {USER_COLUMNS} FROM users WHERE discord_id = ?"), [sub], User::from_row).optional()?)
}

pub async fn user_by_id(db: &Db, id: i64) -> Result<Option<User>> {
    let c = db.conn();
    Ok(c.query_row(&format!("SELECT {USER_COLUMNS} FROM users WHERE id = ?"), [id], User::from_row).optional()?)
}

pub async fn user_groups(db: &Db, user_id: i64) -> Result<Vec<String>> {
    let c = db.conn();
    let mut stmt = c.prepare_cached(
        "SELECT g.name FROM user_groups ug JOIN groups g ON g.id = ug.group_id WHERE ug.user_id = ? ORDER BY g.name",
    )?;
    Ok(stmt.query_map([user_id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
}

pub async fn list_users(db: &Db) -> Result<Vec<UserView>> {
    let (users, rows) = {
        let c = db.conn();
        let users: Vec<User> = c
            .prepare(&format!("SELECT {USER_COLUMNS} FROM users ORDER BY name COLLATE NOCASE"))?
            .query_map([], User::from_row)?
            .collect::<rusqlite::Result<_>>()?;
        let rows: Vec<(i64, String)> = c
            .prepare("SELECT ug.user_id, g.name FROM user_groups ug JOIN groups g ON g.id = ug.group_id ORDER BY g.name")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        (users, rows)
    };
    let mut by_user: HashMap<i64, Vec<String>> = HashMap::new();
    for (uid, g) in rows {
        by_user.entry(uid).or_default().push(g);
    }
    Ok(users.iter().map(|u| UserView::new(u, by_user.remove(&u.id).unwrap_or_default())).collect())
}

/// Account designated by its stable id, or by the Discord ID linked to it. The stable id wins: linking never diverts an
/// existing account.
pub async fn find_account(db: &Db, key: &str) -> Result<Option<User>> {
    let c = db.conn();
    Ok(c.query_row(
        &format!(
            "SELECT {USER_COLUMNS} FROM users
             WHERE discord_id = ?1 OR id = (SELECT user_id FROM discord_links WHERE discord_id = ?1)
             ORDER BY discord_id = ?1 DESC LIMIT 1"
        ),
        [key],
        User::from_row,
    )
    .optional()?)
}

/// Existing account (its id, or a linked Discord ID), or a new one for this Discord ID (`discord-<id>`). No free sign-up:
/// accounts are only created here and by `accounts::create_local`.
pub async fn ensure_user(db: &Db, key: &str, name: Option<&str>) -> Result<(User, bool)> {
    if let Some(u) = find_account(db, key).await? {
        return Ok((u, false));
    }
    if !valid_discord_id(key) {
        bail!("unknown account, and not a valid Discord ID");
    }
    let (id, created) = {
        let mut c = db.conn();
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let r = ensure_discord_account(&tx, key, name)?;
        tx.commit()?;
        r
    };
    match user_by_id(db, id).await? {
        Some(u) => Ok((u, created)),
        None => bail!("account removed meanwhile"),
    }
}

/// `ensure_user` inside a transaction: (row id, created). Checks the links again: a Discord ID linked meanwhile must not
/// get a second account.
pub fn ensure_discord_account(c: &Connection, discord_id: &str, name: Option<&str>) -> rusqlite::Result<(i64, bool)> {
    let existing: Option<i64> = c
        .query_row(
            "SELECT id FROM users WHERE discord_id = ?1 OR id = (SELECT user_id FROM discord_links WHERE discord_id = ?1)
             ORDER BY discord_id = ?1 DESC LIMIT 1",
            [discord_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        return Ok((id, false));
    }
    let t = now();
    let username = format!("discord-{discord_id}");
    let name = name.map(str::trim).filter(|n| !n.is_empty()).unwrap_or(&username).chars().take(100).collect::<String>();
    let id = c.query_row(
        "INSERT INTO users (discord_id, username, name, attributes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
        params![discord_id, username, name, serde_json::json!({ "discord_id": discord_id }).to_string(), t, t],
        |r| r.get(0),
    )?;
    Ok((id, true))
}

pub struct DiscordProfile {
    pub id: String,
    pub username: String,
    pub global_name: Option<String>,
    pub avatar_url: String,
    pub email: Option<String>,
    pub email_verified: bool,
}

/// Profile refreshed at each Discord sign-in.
pub async fn update_from_discord(db: &Db, user: &User, p: &DiscordProfile) -> Result<()> {
    Ok(apply_discord_profile(&db.conn(), user, p)?)
}

/// Avatar, Discord username, e-mail and its verification, and the display name, except for a local account, whose name
/// was chosen here. Without an e-mail on Discord's side, the known one is kept.
pub fn apply_discord_profile(c: &Connection, user: &User, p: &DiscordProfile) -> rusqlite::Result<()> {
    let mut attrs = user.attrs();
    attrs.insert("avatar".into(), Value::String(p.avatar_url.clone()));
    attrs.insert("discord_username".into(), Value::String(p.username.clone()));
    attrs.insert("discord_id".into(), Value::String(p.id.clone()));
    let name: String = if accounts::is_local_id(&user.discord_id) {
        user.name.clone()
    } else {
        p.global_name.as_deref().filter(|n| !n.trim().is_empty()).unwrap_or(&p.username).chars().take(100).collect()
    };
    c.execute(
        "UPDATE users SET name = ?1, avatar = ?2, discord_username = ?3, email = COALESCE(?4, email),
         email_verified = CASE WHEN ?4 IS NULL THEN email_verified ELSE ?5 END, attributes = ?6, updated_at = ?7 WHERE id = ?8",
        params![name, p.avatar_url, p.username, p.email, p.email_verified, Value::Object(attrs).to_string(), now(), user.id],
    )?;
    Ok(())
}

pub async fn group_add(db: &Db, user_id: i64, group: &str) -> Result<()> {
    let mut c = db.conn();
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    group_add_in(&tx, user_id, group)?;
    tx.commit()?;
    Ok(())
}

pub fn group_add_in(c: &Connection, user_id: i64, group: &str) -> rusqlite::Result<()> {
    c.execute("INSERT INTO groups (name, created_at) VALUES (?, ?) ON CONFLICT(name) DO NOTHING", params![group, now()])?;
    c.execute(
        "INSERT INTO user_groups (user_id, group_id) SELECT ?, id FROM groups WHERE name = ? ON CONFLICT DO NOTHING",
        params![user_id, group],
    )?;
    if group == ADMINS {
        accounts::bump_admin_epoch(c)?;
    }
    Ok(())
}

pub async fn group_remove(db: &Db, user_id: i64, group: &str) -> Result<()> {
    Ok(group_remove_in(&db.conn(), user_id, group)?)
}

pub fn group_remove_in(c: &Connection, user_id: i64, group: &str) -> rusqlite::Result<()> {
    c.execute(
        "DELETE FROM user_groups WHERE user_id = ? AND group_id = (SELECT id FROM groups WHERE name = ?)",
        params![user_id, group],
    )?;
    Ok(())
}

pub async fn set_attributes(db: &Db, user_id: i64, attrs: &Map<String, Value>) -> Result<()> {
    db.conn().execute(
        "UPDATE users SET attributes = ?, updated_at = ? WHERE id = ?",
        params![Value::Object(attrs.clone()).to_string(), now(), user_id],
    )?;
    Ok(())
}

/// Ferme toutes les sessions d'un utilisateur et révoque ses jetons de rafraîchissement.
pub async fn logout_everywhere(db: &Db, user_id: i64) -> Result<()> {
    let mut c = db.conn();
    let tx = c.transaction()?;
    accounts::end_everything(&tx, user_id)?;
    tx.commit()?;
    Ok(())
}

// --- Apps, règles forward-auth, clients OIDC (catalogue en mémoire) ---------------------------

/// Mode d'accès d'une app : `private` = seuls les comptes autorisés (comme toujours) ; `closed` = fermée
/// temporairement, tout le monde voit la page « fermé » sauf les admins.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppMode {
    #[default]
    Private,
    Closed,
}

impl AppMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AppMode::Private => "private",
            AppMode::Closed => "closed",
        }
    }

    fn parse(v: &str) -> Self {
        if v == "closed" { AppMode::Closed } else { AppMode::Private }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct App {
    #[serde(skip)]
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub launch_url: String,
    pub description: String,
    pub open_to_all: bool,
    pub mode: AppMode,
    /// Message affiché sur la page « fermé » (mode `closed`)
    pub closed_message: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Client {
    pub client_id: String,
    pub app_slug: String,
    pub secret_hash: Option<Vec<u8>>,
    pub redirect_uris: Vec<String>,
    pub redirect_regex: Option<Regex>,
    /// Regex telle que saisie (renvoyée par l'API, réutilisable telle quelle)
    pub redirect_regex_src: Option<String>,
    pub post_logout_uris: Vec<String>,
    pub cors_origins: Vec<String>,
    pub require_pkce: bool,
}

impl Client {
    pub fn is_public(&self) -> bool {
        self.secret_hash.is_none()
    }

    pub fn pkce_required(&self) -> bool {
        self.is_public() || self.require_pkce
    }

    /// Correspondance exacte ; regex (ancrée, URL entière) seulement pour les clients qui en ont une.
    pub fn redirect_allowed(&self, uri: &str) -> bool {
        if Url::parse(uri).map(|u| u.fragment().is_some()).unwrap_or(true) {
            return false;
        }
        self.redirect_uris.iter().any(|r| r == uri) || self.redirect_regex.as_ref().is_some_and(|re| re.is_match(uri))
    }

    pub fn post_logout_allowed(&self, uri: &str) -> bool {
        if Url::parse(uri).is_err() {
            return false;
        }
        self.post_logout_uris.iter().any(|r| r == uri) || self.redirect_regex.as_ref().is_some_and(|re| re.is_match(uri))
    }
}

/// Une regex de redirection est toujours ancrée sur l'URL entière.
pub fn compile_redirect_regex(src: &str) -> Result<Regex> {
    let inner = src.strip_prefix('^').unwrap_or(src);
    let inner = inner.strip_suffix('$').unwrap_or(inner);
    // Compilée seule d'abord : une regex aux parenthèses déséquilibrées (`a$)|(.*`) sortirait du groupe d'ancrage
    Regex::new(inner)?;
    Ok(Regex::new(&format!("^(?:{inner})$"))?)
}

#[derive(Clone, Debug, Serialize)]
pub struct ForwardRule {
    pub host: String,
    pub path_prefix: String,
}

#[derive(Default)]
pub struct Catalog {
    pub apps: HashMap<String, App>,
    pub rules: HashMap<String, Vec<(String, String)>>, // hôte → [(préfixe, slug)], préfixe le plus long d'abord
    pub clients: HashMap<String, Arc<Client>>,
    pub cors_origins: HashSet<String>,
    pub app_rules: HashMap<String, Vec<ForwardRule>>,
}

impl Catalog {
    pub async fn load(db: &Db) -> Result<Self> {
        struct C {
            client_id: String,
            app_id: i64,
            secret_hash: Option<Vec<u8>>,
            redirect_uris: String,
            redirect_regex: Option<String>,
            post_logout_uris: String,
            cors_origins: String,
            require_pkce: bool,
        }
        let (apps, rules, clients) = {
            let c = db.conn();
            let apps: Vec<App> = c
                .prepare(
                    "SELECT a.id, a.slug, a.name, a.launch_url, a.description, a.open_to_all, m.mode, m.message
                     FROM apps a LEFT JOIN app_modes m ON m.app_id = a.id",
                )?
                .query_map([], |r| {
                    Ok(App {
                        id: r.get(0)?,
                        slug: r.get(1)?,
                        name: r.get(2)?,
                        launch_url: r.get(3)?,
                        description: r.get(4)?,
                        open_to_all: r.get(5)?,
                        mode: r.get::<_, Option<String>>(6)?.as_deref().map(AppMode::parse).unwrap_or_default(),
                        closed_message: r.get(7)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            let rules: Vec<(i64, String, String)> = c
                .prepare("SELECT app_id, host, path_prefix FROM forward_rules")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let clients: Vec<C> = c
                .prepare(
                    "SELECT client_id, app_id, secret_hash, redirect_uris, redirect_regex, post_logout_uris, cors_origins, require_pkce
                     FROM oidc_clients",
                )?
                .query_map([], |r| {
                    Ok(C {
                        client_id: r.get(0)?,
                        app_id: r.get(1)?,
                        secret_hash: r.get(2)?,
                        redirect_uris: r.get(3)?,
                        redirect_regex: r.get(4)?,
                        post_logout_uris: r.get(5)?,
                        cors_origins: r.get(6)?,
                        require_pkce: r.get(7)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            (apps, rules, clients)
        };
        let by_id: HashMap<i64, String> = apps.iter().map(|a| (a.id, a.slug.clone())).collect();
        let mut cat = Catalog { apps: apps.into_iter().map(|a| (a.slug.clone(), a)).collect(), ..Default::default() };

        for (app_id, host, prefix) in rules {
            let Some(slug) = by_id.get(&app_id) else { continue };
            cat.rules.entry(host.clone()).or_default().push((prefix.clone(), slug.clone()));
            cat.app_rules.entry(slug.clone()).or_default().push(ForwardRule { host, path_prefix: prefix });
        }
        for v in cat.rules.values_mut() {
            v.sort_by_key(|r| std::cmp::Reverse(r.0.len()));
        }

        for c in clients {
            let Some(slug) = by_id.get(&c.app_id) else { continue };
            let redirect_uris: Vec<String> = serde_json::from_str(&c.redirect_uris).unwrap_or_default();
            let cors: Vec<String> = serde_json::from_str(&c.cors_origins).unwrap_or_default();
            // Origines CORS : celles déclarées + celles des redirect URIs exactes
            for o in cors.iter().cloned().chain(redirect_uris.iter().filter_map(|u| origin_of(u))) {
                cat.cors_origins.insert(o);
            }
            let redirect_regex = match c.redirect_regex.as_deref() {
                Some(r) => match compile_redirect_regex(r) {
                    Ok(re) => Some(re),
                    Err(e) => {
                        tracing::error!(client = %c.client_id, "invalid redirect regex: {e}");
                        None
                    }
                },
                None => None,
            };
            cat.clients.insert(
                c.client_id.clone(),
                Arc::new(Client {
                    client_id: c.client_id,
                    app_slug: slug.clone(),
                    secret_hash: c.secret_hash,
                    redirect_uris,
                    redirect_regex,
                    redirect_regex_src: c.redirect_regex.clone(),
                    post_logout_uris: serde_json::from_str(&c.post_logout_uris).unwrap_or_default(),
                    cors_origins: cors,
                    require_pkce: c.require_pkce,
                }),
            );
        }
        Ok(cat)
    }

    /// App protégée par forward-auth pour (hôte, chemin décodé et normalisé).
    pub fn forward_app(&self, host: &str, path: &str) -> Option<&App> {
        let rules = self.rules.get(host)?;
        rules.iter().find(|(prefix, _)| path_has_prefix(path, prefix)).and_then(|(_, slug)| self.apps.get(slug))
    }

    pub fn is_forward_host(&self, host: &str) -> bool {
        self.rules.contains_key(host)
    }

    /// App d'un site, verrouillé (règle forward-auth) ou non (hôte de son `launch_url`) : pour le reverse proxy du hub,
    /// qui sert la page « fermé » d'un site public dont l'app est en mode `closed` (`/fa/check?site=1`).
    pub fn app_for_site(&self, host: &str, path: &str) -> Option<&App> {
        self.forward_app(host, path).or_else(|| self.launch_app(host))
    }

    /// App d'un site public par l'hôte de son `launch_url`, parmi les apps **sans règle forward-auth** : une app
    /// verrouillée ne couvre que ses règles (`sso.py add-forward` lui donne un `launch_url` avec le préfixe protégé,
    /// `https://mail…/admin` : la fermer ne doit pas fermer tout l'hôte). Plusieurs apps sur le même hôte : la plus
    /// ancienne, pour un résultat stable.
    fn launch_app(&self, host: &str) -> Option<&App> {
        self.apps
            .values()
            .filter(|a| !self.app_rules.contains_key(&a.slug) && launch_host(a).as_deref() == Some(host))
            .min_by_key(|a| a.id)
    }

    /// Hôtes où `app_for_site` peut tomber sur une app fermée (à faire contrôler par le reverse proxy en mode site) :
    /// hôtes des règles forward-auth des apps fermées, hôte du `launch_url` des apps fermées sans règle. Triés, sans
    /// doublon ; calculés sur le catalogue en mémoire.
    pub fn closed_site_hosts(&self) -> BTreeSet<String> {
        let mut hosts = BTreeSet::new();
        for a in self.apps.values().filter(|a| a.mode == AppMode::Closed) {
            match self.app_rules.get(&a.slug) {
                Some(rules) => hosts.extend(rules.iter().map(|r| r.host.clone())),
                None => {
                    // Une app plus ancienne et ouverte sur le même hôte l'emporte (voir `launch_app`)
                    if let Some(h) = launch_host(a)
                        && self.launch_app(&h).is_some_and(|x| x.mode == AppMode::Closed)
                    {
                        hosts.insert(h);
                    }
                }
            }
        }
        hosts
    }
}

/// Hôte du `launch_url` d'une app (minuscules, sans port), s'il a la forme d'un nom d'hôte.
fn launch_host(app: &App) -> Option<String> {
    let url = Url::parse(&app.launch_url).ok()?;
    url.host_str().map(str::to_ascii_lowercase).filter(|h| valid_host(h))
}

/// Change le mode d'une app (table `app_modes`, hors migrations sqlx : voir `db::EXTRA_SCHEMA`).
pub async fn set_app_mode(db: &Db, app_id: i64, mode: AppMode, message: Option<&str>) -> Result<()> {
    db.conn().execute(
        "INSERT INTO app_modes (app_id, mode, message, updated_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(app_id) DO UPDATE SET mode = ?2, message = ?3, updated_at = ?4",
        params![app_id, mode.as_str(), message, now()],
    )?;
    Ok(())
}

pub fn origin_of(uri: &str) -> Option<String> {
    let u = Url::parse(uri).ok()?;
    match u.origin() {
        url::Origin::Tuple(..) => Some(u.origin().ascii_serialization()),
        url::Origin::Opaque(_) => None,
    }
}

/// Préfixe aligné sur les segments : `/admin` couvre `/admin` et `/admin/x`, pas `/administrateur`.
pub fn path_has_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    let prefix = prefix.trim_end_matches('/');
    path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

pub struct CatalogHandle(RwLock<Arc<Catalog>>);

impl CatalogHandle {
    pub fn new(c: Catalog) -> Self {
        Self(RwLock::new(Arc::new(c)))
    }
    pub fn get(&self) -> Arc<Catalog> {
        self.0.read().expect("catalog lock").clone()
    }
    pub async fn reload(&self, db: &Db) -> Result<()> {
        let c = Catalog::load(db).await?;
        *self.0.write().expect("catalog lock") = Arc::new(c);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Granted,
    Denied,
    /// App fermée temporairement (le compte y aurait peut-être accès sinon : on ne le dit pas)
    Closed,
}

/// Politique d'accès : compte désactivé refusé partout ; `admins` a tout, même une app fermée ; app fermée → fermé pour
/// tous les autres ; une app ouverte accepte tout compte existant ; sinon groupe `app:<slug>`.
pub fn access(user: &User, groups: &[String], app: &App) -> Access {
    if !user.is_active {
        return Access::Denied;
    }
    if groups.iter().any(|g| g == ADMINS) {
        return Access::Granted;
    }
    if app.mode == AppMode::Closed {
        return Access::Closed;
    }
    if app.open_to_all || groups.contains(&app_group(&app.slug)) { Access::Granted } else { Access::Denied }
}

pub fn can_access(user: &User, groups: &[String], app: &App) -> bool {
    access(user, groups, app) == Access::Granted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(active: bool) -> User {
        User {
            id: 1,
            discord_id: "100000000000000001".into(),
            username: "u".into(),
            name: "U".into(),
            email: None,
            email_verified: false,
            avatar: None,
            discord_username: None,
            is_active: active,
            attributes: "{}".into(),
            created_at: 0,
            updated_at: 0,
            last_login: None,
            linked_discord: None,
            has_password: false,
            must_change_password: false,
            sessions_ended_at: None,
        }
    }
    fn app(slug: &str, open: bool) -> App {
        App {
            id: 1,
            slug: slug.into(),
            name: slug.into(),
            launch_url: String::new(),
            description: String::new(),
            open_to_all: open,
            mode: AppMode::Private,
            closed_message: None,
        }
    }

    #[test]
    fn access_policy() {
        let g = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(can_access(&user(true), &g(&["admins"]), &app("traefik", false)));
        assert!(can_access(&user(true), &g(&["app:traefik"]), &app("traefik", false)));
        assert!(!can_access(&user(true), &g(&["app:analytics"]), &app("traefik", false)));
        assert!(!can_access(&user(true), &g(&["app:traefik-x"]), &app("traefik", false)));
        assert!(can_access(&user(true), &[], &app("hub", true)));
        assert!(!can_access(&user(false), &g(&["admins"]), &app("hub", true)), "compte désactivé refusé partout");
    }

    #[test]
    fn closed_app_lets_only_admins_in() {
        let g = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let closed = App { mode: AppMode::Closed, ..app("traefik", false) };
        assert_eq!(access(&user(true), &g(&["admins"]), &closed), Access::Granted);
        assert_eq!(access(&user(true), &g(&["app:traefik"]), &closed), Access::Closed, "membre : fermé");
        assert_eq!(access(&user(true), &[], &closed), Access::Closed, "sans droit : fermé, sans dire qu'il n'a pas accès");
        assert_eq!(access(&user(false), &g(&["admins"]), &closed), Access::Denied, "désactivé : refusé avant tout");
        let open = App { mode: AppMode::Closed, ..app("hub", true) };
        assert_eq!(access(&user(true), &[], &open), Access::Closed, "ouverte à tous mais fermée");
        assert_eq!(access(&user(true), &[], &app("traefik", false)), Access::Denied);
    }

    #[test]
    fn site_app_by_rule_or_launch_url() {
        let mut cat = Catalog::default();
        let a = App { launch_url: "https://www.example.test/".into(), ..app("site", false) };
        let b = App { id: 2, ..app("verrou", false) };
        cat.apps.insert(a.slug.clone(), a);
        cat.apps.insert(b.slug.clone(), b);
        cat.rules.insert("v.example.test".into(), vec![("/".into(), "verrou".into())]);
        assert_eq!(cat.app_for_site("v.example.test", "/x").map(|a| a.slug.as_str()), Some("verrou"));
        assert_eq!(cat.app_for_site("www.example.test", "/").map(|a| a.slug.as_str()), Some("site"));
        assert!(cat.app_for_site("autre.example.test", "/").is_none());
    }

    #[test]
    fn closed_site_hosts_follow_app_for_site() {
        let mut cat = Catalog::default();
        let closed = |a: App| App { mode: AppMode::Closed, ..a };
        let mut add = |a: App, rules: &[(&str, &str)]| {
            for (host, prefix) in rules {
                cat.rules.entry(host.to_string()).or_default().push((prefix.to_string(), a.slug.clone()));
                cat.app_rules
                    .entry(a.slug.clone())
                    .or_default()
                    .push(ForwardRule { host: host.to_string(), path_prefix: prefix.to_string() });
            }
            cat.apps.insert(a.slug.clone(), a);
        };
        // Site public fermé (launch_url seul), deux fois sur le même hôte : un seul hôte
        add(closed(App { id: 1, launch_url: "https://Blog.Example.test:8443/x".into(), ..app("blog", false) }), &[]);
        add(closed(App { id: 2, launch_url: "https://blog.example.test/".into(), ..app("blog-bis", false) }), &[]);
        // Verrou sur un préfixe, launch_url sur le même hôte (comme `sso.py add-forward`) : seul le préfixe est fermé
        add(
            closed(App { id: 3, launch_url: "https://mail.example.test/admin".into(), ..app("mail-admin", false) }),
            &[("mail.example.test", "/admin"), ("mail2.example.test", "/admin")],
        );
        // Une app ouverte plus ancienne l'emporte sur une app fermée plus récente du même hôte
        add(App { id: 4, launch_url: "https://www.example.test/".into(), ..app("www", false) }, &[]);
        add(closed(App { id: 5, launch_url: "https://www.example.test/".into(), ..app("www-bis", false) }), &[]);
        // launch_url sans hôte utilisable : ignoré
        add(closed(App { id: 6, launch_url: String::new(), ..app("vide", false) }), &[]);

        let hosts: Vec<String> = cat.closed_site_hosts().into_iter().collect();
        assert_eq!(hosts, ["blog.example.test", "mail.example.test", "mail2.example.test"]);
        assert_eq!(cat.app_for_site("blog.example.test", "/").map(|a| a.slug.as_str()), Some("blog"));
        assert_eq!(cat.app_for_site("mail.example.test", "/admin/x").map(|a| a.slug.as_str()), Some("mail-admin"));
        assert!(cat.app_for_site("mail.example.test", "/").is_none(), "hors du préfixe : pas l'app verrouillée");
        assert_eq!(cat.app_for_site("www.example.test", "/").map(|a| a.slug.as_str()), Some("www"));
    }

    #[test]
    fn prefix_is_segment_aligned() {
        assert!(path_has_prefix("/admin", "/admin"));
        assert!(path_has_prefix("/admin/x", "/admin"));
        assert!(path_has_prefix("/admin/x", "/admin/"));
        assert!(!path_has_prefix("/administrateur", "/admin"));
        assert!(path_has_prefix("/anything", "/"));
    }

    #[test]
    fn redirect_regex_is_anchored() {
        let re = compile_redirect_regex(r"^https://(mail\.example\.com|webmail\.example\.com)/.*$").unwrap();
        let c = Client {
            client_id: "c".into(),
            app_slug: "mail".into(),
            secret_hash: None,
            redirect_uris: vec!["https://exact.example.com/cb".into()],
            redirect_regex: Some(re),
            redirect_regex_src: None,
            post_logout_uris: vec![],
            cors_origins: vec![],
            require_pkce: false,
        };
        assert!(c.redirect_allowed("https://mail.example.com/admin/oauth"));
        assert!(c.redirect_allowed("https://exact.example.com/cb"));
        assert!(!c.redirect_allowed("https://exact.example.com/cb2"));
        assert!(!c.redirect_allowed("https://mail.example.com.evil.com/x"));
        assert!(!c.redirect_allowed("https://evil.com/?https://mail.example.com/"));
        assert!(!c.redirect_allowed("https://mail.example.com/x#frag"));
        // Regex non ancrée par l'admin : ancrée quand même
        let loose = compile_redirect_regex(r"https://a\.fr/.*").unwrap();
        assert!(!loose.is_match("https://evil.fr/?https://a.fr/x"));
        // Tentative de sortie du groupe d'ancrage
        assert!(compile_redirect_regex(r"^https://a\.fr/x$)|(.*$").is_err());
        assert!(compile_redirect_regex(r"^https://a\.fr/(x$").is_err());
    }

    #[test]
    fn validators() {
        assert!(valid_discord_id("100000000000000001"));
        assert!(!valid_discord_id("10000000000000000a"));
        assert!(!valid_discord_id("1234"));
        assert!(valid_mailbox("alice@example.com"));
        assert!(!valid_mailbox("alice@@example.com"));
        assert!(!valid_mailbox("al ice@example.com"));
        assert!(valid_slug("roblox-dashboard"));
        assert!(!valid_slug("Roblox"));
        assert!(valid_host("mail.example.com"));
        assert!(!valid_host("mail.example.com:443"));
    }
}
