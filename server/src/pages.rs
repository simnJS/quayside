//! Données des pages : ce que les server components de la version Next passaient aux panneaux clients.
//! Servies par `GET /api/page?path=…` (navigation dans la SPA) et injectées dans le HTML au premier chargement.

use crate::agent::{AgentError, EnvLists, MailAccount, MailList, Stack, Stacks};
use crate::cdn::{Cdn, CdnFile, kind};
use crate::error::ApiError;
use crate::identity::{ADMINS, App, AppKind, User, app_group};
use crate::preview::{self, Tile};
use crate::state::AppState;
use crate::t;
use crate::util::{cmp_fr, is_account_id};
use futures_util::stream::{self, StreamExt};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

pub enum Outcome {
    Page {
        title: Option<String>,
        data: Value,
        admin: bool,
    },
    Redirect(String),
    /// Route inconnue (404 de Next, titre par défaut)
    NotFound,
    /// `notFound()` d'une page existante (stack inconnue : titre « 404 : page introuvable »)
    Missing,
}

/// What the admin layout shows around every admin page
#[derive(Clone)]
pub struct AdminFrame {
    /// Accounts for the user pickers
    pub users: Value,
    /// "ID lists" tab: the host agent knows the operation and has at least one list
    pub id_lists: bool,
}

/// Réponse complète d'une page : utilisateur connecté (en-tête), cadre du layout admin, données
pub fn envelope(st: &AppState, me: &User, frame: Option<AdminFrame>, title: Option<String>, data: Value) -> Value {
    let mut v = json!({ "me": me, "title": title, "data": data });
    // Lien Mail de l'en-tête : boîte liée et webmail activé
    v["me"]["webmail"] = json!(me.mailbox.as_deref().is_some_and(|m| st.cfg.webmail_for(m)));
    if let Some(f) = frame {
        v["users"] = f.users;
        v["idLists"] = f.id_lists.into();
    }
    v
}

/// ID lists kept by the host agent; `None` when there is no agent or when it is too old to know the operation
async fn env_lists(st: &AppState, timeout: Duration) -> Result<Option<EnvLists>, AgentError> {
    if !st.cfg.agent() {
        return Ok(None);
    }
    st.agent.call_known("env_lists", json!({}), timeout).await
}

pub async fn admin_frame(st: &AppState) -> Result<AdminFrame, ApiError> {
    // A tab is not worth a failed or slow page: an unreachable agent only hides it
    let (users, lists) = tokio::join!(picker_users(st), env_lists(st, Duration::from_secs(3)));
    let id_lists = lists.ok().flatten().is_some_and(|l| !l.lists.is_empty());
    Ok(AdminFrame { users: users?, id_lists })
}

/// Comptes connus pour les sélecteurs d'utilisateur du layout admin (au lieu de taper un identifiant)
async fn picker_users(st: &AppState) -> Result<Value, ApiError> {
    let users = st.identity.users().await?;
    Ok(Value::Array(
        users
            .iter()
            .map(|u| json!({ "discordId": u.discord_id, "name": u.name, "avatar": u.avatar, "username": u.handle(), "discord": u.discord() }))
            .collect(),
    ))
}

pub async fn load(st: &AppState, me: &User, path: &str, query: &HashMap<String, String>) -> Result<Outcome, ApiError> {
    let path = if path.len() > 1 { path.trim_end_matches('/') } else { path };
    let page = |title: Option<String>, data: Value| Outcome::Page { title, data, admin: false };
    let admin_page = |title: String, data: Value| Outcome::Page { title: Some(title), data, admin: true };
    if let Some(rest) = path.strip_prefix("/admin") {
        if !me.is_admin() {
            return Ok(Outcome::Redirect("/".into()));
        }
        let (agent, mailboxes) = (st.cfg.agent(), st.cfg.mail_admin());
        return Ok(match rest {
            "" => Outcome::Redirect("/admin/services".into()),
            "/services" => admin_page(t!("Services", "Services"), services(st).await?),
            "/users" => admin_page(t!("Utilisateurs", "Users"), users(st).await?),
            "/stacks" if agent => admin_page(t!("Stacks", "Stacks"), st.agent.value("stacks", json!({})).await?),
            "/stacks/new" if agent => admin_page(t!("Nouvelle stack", "New stack"), json!({})),
            "/mail" if mailboxes => admin_page(t!("Mail", "Mail"), mail(st).await?),
            "/lists" => match id_lists(st).await? {
                Some(data) => admin_page(t!("Listes d'IDs", "ID lists"), data),
                None => Outcome::NotFound,
            },
            "/events" => admin_page(t!("Connexions", "Sign-ins"), events(st).await?),
            "/monitoring" if agent => admin_page(t!("Monitoring", "Monitoring"), monitoring(st).await?),
            r => match r.strip_prefix("/stacks/").filter(|n| agent && !n.is_empty() && !n.contains('/')) {
                Some(name) => match st.agent.value("stack_detail", json!({ "stack": name })).await {
                    Ok(stack) => admin_page(name.into(), json!({ "stack": stack })),
                    Err(e) if e.is("unknown_stack", |m| m.contains("inconnue")) => Outcome::Missing,
                    Err(e) => return Err(e.into()),
                },
                None => Outcome::NotFound,
            },
        });
    }
    Ok(match path {
        "/" => page(None, home(st, me, query.get("as").map(String::as_str)).await?),
        // Webmail : la boîte liée au compte (claim `mailbox`) ; les boîtes d'équipe viennent de la session JMAP
        "/mail" if st.cfg.webmail() => {
            let account_url = Some(&st.cfg.mail_account_url).filter(|u| !u.is_empty());
            page(Some(t!("Mail", "Mail")), json!({ "mailbox": me.mailbox, "accountUrl": account_url }))
        }
        "/files" if st.cfg.cdn() => page(
            Some(t!("Fichiers", "Files")),
            files(st, me, query.get("all").map(String::as_str) == Some("1"), query.get("folder").map(String::as_str)).await?,
        ),
        _ => Outcome::NotFound,
    })
}

// --- Accueil -----------------------------------------------------------------------------------------------

/// Boîtes mail d'un utilisateur : la sienne + celles auxquelles on lui a donné accès
async fn mailboxes_of(st: &AppState, user: &User) -> Vec<Value> {
    if !st.cfg.webmail() {
        return vec![];
    }
    let Some(login) = user.mailbox.as_deref().map(str::to_lowercase) else { return vec![] };
    let mut out = vec![json!({ "address": login, "login": true })];
    if st.cfg.mail_admin()
        && let Ok(list) = crate::mailsrv::call::<MailList>(st, "mail_list", json!({}), crate::agent::DEFAULT_TIMEOUT).await
    {
        out.extend(
            list.accounts
                .iter()
                .filter(|a| a.members.iter().any(|m| m.to_lowercase() == login))
                .map(|a| json!({ "address": a.email_address, "login": false })),
        );
    }
    out
}

async fn home(st: &AppState, me: &User, as_id: Option<&str>) -> Result<Value, ApiError> {
    // « Voir en tant que » (admins) : la page telle que la voit un autre compte, en lecture seule
    let mut user = me.clone();
    if let Some(id) = as_id.filter(|id| is_account_id(id) && me.is_admin())
        && let Some(target) = st.identity.user_fresh(id).await?
    {
        user = target;
    }
    let preview = user.discord_id != me.discord_id || as_id.is_some_and(|a| a == me.discord_id && me.is_admin());
    let mailboxes = mailboxes_of(st, &user).await;
    let apps: Vec<App> = st.identity.apps_for(&user).await?.into_iter().filter(|a| !a.launch_url.is_empty()).collect();
    Ok(json!({ "user": user, "preview": preview, "apps": apps, "mailboxes": mailboxes }))
}

/// Statut d'un service de l'accueil (par slug : jamais d'URL arbitraire)
pub async fn service_status(st: &AppState, me: &User, slug: &str) -> Result<Value, ApiError> {
    let apps = st.identity.apps().await?;
    let app = apps
        .iter()
        .find(|a| a.slug == slug && !a.launch_url.is_empty())
        .ok_or_else(|| ApiError::NotFound(t!("Service inconnu", "Unknown service")))?;
    if !me.is_admin() && !me.has_app(slug) {
        return Err(ApiError::NotFound(t!("Service inconnu", "Unknown service")));
    }
    Ok(serde_json::to_value(st.status.check(&app.launch_url).await).unwrap_or(Value::Null))
}

// --- Fichiers ----------------------------------------------------------------------------------------------

async fn file_tile(cdn: &Cdn, f: &CdnFile) -> Option<Tile> {
    if kind(&f.ext) != "file" || f.size == 0 || preview::is_binary_ext(&f.ext) {
        return None;
    }
    let max = if f.ext == "svg" { preview::TILE_SVG_MAX } else { preview::TILE_READ };
    let (head, more) = cdn.read_head(f, max).await.ok()?;
    preview::tile(&f.name, &f.ext, &head, more)
}

async fn files(st: &AppState, user: &User, all: bool, folder: Option<&str>) -> Result<Value, ApiError> {
    if !user.can_use_cdn() {
        return Ok(json!({ "denied": true }));
    }
    let admin = user.is_admin();
    let all = admin && all;
    let owner = if all { None } else { Some(user.discord_id.as_str()) };
    let cdn = st.cdn();
    let err = ApiError::from;
    // Dossiers : seulement pour ses propres fichiers (la vue admin « tout le monde » reste une liste à plat)
    let me = user.discord_id.as_str();
    let (folders, current) = if all {
        (Vec::new(), None)
    } else {
        let current = match folder {
            Some(id) => cdn.get_folder(me, id).await.map_err(err)?.map(|f| f.id),
            None => None,
        };
        let counts = cdn.folder_counts(me).await.map_err(err)?;
        let folders: Vec<Value> = cdn
            .list_folders(me)
            .await
            .map_err(err)?
            .iter()
            .map(|f| {
                let n = counts.get(&Some(f.id.clone())).copied().unwrap_or(0);
                json!({ "id": f.id, "name": f.name, "parent": f.parent, "created": f.created, "files": n })
            })
            .collect();
        (folders, current)
    };
    let list =
        if all { cdn.list_files(None).await } else { cdn.list_files_in(owner, Some(current.as_deref())).await }.map_err(err)?;
    // Vignettes des fichiers texte (début du fichier), 16 lectures à la fois
    let reads = list.iter().cloned().map(|f| {
        let st = st.clone();
        async move { file_tile(st.cdn(), &f).await }
    });
    let tiles: Vec<Option<Tile>> = stream::iter(reads).buffered(16).collect().await;
    let files: Vec<Value> = list
        .iter()
        .zip(tiles)
        .map(|(f, tile)| {
            let mut v = json!({
                "id": f.id, "name": f.name, "ext": f.ext, "mime": f.mime, "size": f.size, "created": f.created,
                "expires": f.expires, "views": f.views, "owner": f.owner, "url": cdn.file_url(f), "share": cdn.share_url(f),
                "width": f.width, "height": f.height, "folder": f.folder,
            });
            match tile {
                Some(Tile::Text { text, label }) => v["preview"] = json!({ "text": text, "label": preview::localized(label) }),
                Some(Tile::Svg(svg)) => v["preview"] = json!({ "svg": svg }),
                None => {}
            }
            v
        })
        .collect();
    let trash: Vec<Value> = cdn
        .list_trash(owner)
        .await
        .map_err(err)?
        .iter()
        .map(|f| {
            let deleted = f.deleted_at.unwrap_or(0);
            json!({
                "id": f.id, "name": f.name, "ext": f.ext, "size": f.size, "owner": f.owner, "deletedAt": deleted,
                "purgeAt": deleted + crate::cdn::TRASH_DAYS * 86_400_000,
            })
        })
        .collect();
    let tokens: Vec<Value> = cdn
        .list_tokens(&user.discord_id)
        .await
        .map_err(err)?
        .into_iter()
        .map(|t| json!({ "hash": t.hash, "label": t.label, "created": t.created, "lastUsed": t.last_used, "prefix": t.prefix }))
        .collect();
    Ok(json!({
        "files": files, "trash": trash, "tokens": tokens, "admin": admin, "all": all, "folders": folders, "current": current,
        "cdnUrl": cdn.public_url, "maxBytes": cdn.max_bytes,
    }))
}

// --- Services ----------------------------------------------------------------------------------------------

// Cas particuliers qu'un label Traefik ne dit pas ; `mail_hub` : bascule complète vers le serveur mail du hub
// (plus d'IMAP ni de mots de passe d'application)
fn note(stack: &str, mail_hub: bool) -> Option<String> {
    Some(match stack {
        s if s.starts_with("minecraft") => t!(
            "Serveur Minecraft : accès par la whitelist du jeu, sans compte du hub.",
            "Minecraft server: access through the game whitelist, not hub accounts."
        ),
        "stalwart" if mail_hub => t!(
            "Ancien serveur mail, arrêté et gardé intact pour un retour arrière ; le mail passe par la stack mail.",
            "Former mail server, stopped and kept intact for a rollback; mail now goes through the mail stack."
        ),
        "stalwart" => t!(
            "Clients mail (IMAP/SMTP) : mots de passe d'application ; chaque boîte est liée à un compte (onglet Mail).",
            "Mail clients (IMAP/SMTP): app passwords; each mailbox is linked to an account (Mail tab)."
        ),
        "mail" => t!(
            "Serveur mail du hub (SMTP 25) : webmail du hub seulement, ni IMAP ni SMTP authentifié ; boîtes dans l'onglet Mail.",
            "Hub mail server (SMTP 25): hub webmail only, no IMAP or authenticated SMTP; mailboxes in the Mail tab."
        ),
        "umami" => t!("Compte du hub, puis login interne d'Umami.", "Hub account, then Umami's own login."),
        "auth" => t!(
            "Serveur d'identité : verrou non modifiable depuis le hub.",
            "Identity server: lock can't be changed from the hub."
        ),
        "traefik" => {
            t!("Reverse proxy : verrou non modifiable depuis le hub.", "Reverse proxy: lock can't be changed from the hub.")
        }
        "proxy" => t!(
            "Reverse proxy du hub (remplace Traefik) : verrou non modifiable depuis le hub.",
            "Hub reverse proxy (replaces Traefik): lock can't be changed from the hub."
        ),
        "hub" => t!(
            "Ce portail : ouvert à tout compte existant, /admin réservé aux admins.",
            "This portal: open to any existing account, /admin for admins only."
        ),
        _ => return None,
    })
}

/// Connexion exigée : middleware forward-auth du serveur d'identité
fn is_sso(m: &str) -> bool {
    m == "sso@docker"
}

#[derive(Serialize)]
struct Member<'a> {
    #[serde(rename = "discordId")]
    discord_id: &'a str,
    name: &'a str,
    avatar: &'a Option<String>,
}

async fn services(st: &AppState) -> Result<Value, ApiError> {
    let stacks = async {
        if !st.cfg.agent() {
            return Ok(None);
        }
        st.agent.call::<Stacks>("stacks", json!({}), crate::agent::DEFAULT_TIMEOUT).await.map(Some)
    };
    let (stacks, apps, users) = tokio::join!(stacks, st.identity.apps(), st.identity.users());
    let (stacks, apps, users) = (stacks?, apps?, users?);
    let views = match stacks {
        Some(s) => service_views(&s.stacks, &apps, &users, st.cfg.mail_full()),
        None => app_views(&apps, &users),
    };
    Ok(json!({ "services": views, "adminCount": users.iter().filter(|u| u.is_admin()).count() }))
}

/// App of the identity server, with the accounts allowed in it
fn app_view(a: &App, users: &[User]) -> Value {
    let group = app_group(&a.slug);
    let members: Vec<Member> = users
        .iter()
        .filter(|u| u.groups.contains(&group))
        .map(|u| Member { discord_id: &u.discord_id, name: &u.name, avatar: &u.avatar })
        .collect();
    json!({
        "slug": a.slug, "name": a.name, "kind": a.kind, "url": a.launch_url, "members": members,
        "mode": a.mode, "closedMessage": a.closed_message,
    })
}

/// Services without a host agent: one card per app of the identity server, its accesses and nothing about stacks
fn app_views(apps: &[App], users: &[User]) -> Vec<Value> {
    apps.iter()
        .map(|a| {
            json!({
                "name": a.slug, "stack": false, "up": false, "containers": 0, "locked": false, "note": null, "ports": [],
                "routers": [], "apps": [app_view(a, users)],
            })
        })
        .collect()
}

fn service_views(stacks: &[Stack], apps: &[App], users: &[User], mail_hub: bool) -> Vec<Value> {
    let oidc_hosts: HashSet<String> = apps.iter().filter(|a| a.kind == AppKind::Oidc).filter_map(App::host).collect();
    stacks
        .iter()
        .map(|s| {
            let hosts: HashSet<&str> = s.routers.iter().flat_map(|r| r.hosts.iter().map(String::as_str)).collect();
            let locked =
                |h: &str| s.routers.iter().any(|r| r.hosts.iter().any(|x| x == h) && r.middlewares.iter().any(|m| is_sso(m)));
            let routers: Vec<Value> = s
                .routers
                .iter()
                .map(|r| {
                    let state = if r.middlewares.iter().any(|m| is_sso(m)) {
                        "discord"
                    } else if r.middlewares.iter().any(|m| m == "admin-auth@docker") {
                        "basic"
                    } else if !r.paths.is_empty() && r.hosts.iter().any(|h| locked(h) || oidc_hosts.contains(h)) {
                        "exception"
                    } else if r.hosts.iter().any(|h| oidc_hosts.contains(h)) {
                        "oidc"
                    } else {
                        "public"
                    };
                    json!({
                        "name": r.name, "hosts": r.hosts, "paths": r.paths, "state": state,
                        "toggleable": !s.sso_locked && state != "oidc" && !r.hosts.is_empty(),
                    })
                })
                .collect();
            let stack_apps: Vec<Value> = apps
                .iter()
                .filter(|a| a.host().is_some_and(|h| hosts.contains(h.as_str())))
                .map(|a| app_view(a, users))
                .collect();
            let mut ports: Vec<String> = Vec::new();
            for p in s.ports.iter().filter(|p| p.published != "80" && p.published != "443") {
                let v = format!("{}/{}", p.published, p.protocol);
                if !ports.contains(&v) {
                    ports.push(v);
                }
            }
            json!({
                "name": s.name,
                "stack": true,
                "up": !s.containers.is_empty() && s.containers.iter().all(|c| c.state == "running"),
                "containers": s.containers.len(),
                "locked": s.sso_locked,
                "note": note(&s.name, mail_hub),
                "ports": ports,
                "routers": routers,
                "apps": stack_apps,
            })
        })
        .collect()
}

// --- Utilisateurs --------------------------------------------------------------------------------------------

async fn users(st: &AppState) -> Result<Value, ApiError> {
    let (users, apps) = tokio::join!(st.identity.users(), st.identity.apps());
    let (users, apps) = (users?, apps?);
    let mut app_list = vec![json!({ "slug": ADMINS, "name": t!("Admin (tout)", "Admin (everything)") })];
    app_list.extend(apps.iter().map(|a| json!({ "slug": a.slug, "name": a.name })));
    // A separate identity server knows local accounts if it says how each one signs in
    let passwords = if st.cfg.builtin_identity { st.cfg.password_login } else { users.iter().any(|u| u.sign_in.is_some()) };
    let users: Vec<Value> = users
        .iter()
        .map(|u| {
            let mut access: Vec<String> = u
                .groups
                .iter()
                .filter(|g| *g == ADMINS || g.starts_with("app:"))
                .map(|g| g.strip_prefix("app:").unwrap_or(g).to_string())
                .collect();
            access.sort();
            json!({
                "name": u.name, "username": u.handle(), "discordId": u.discord_id, "avatar": u.avatar, "signIn": u.sign_in, "login": u.username,
                "active": u.is_active, "lastLogin": u.last_login, "email": if u.email.is_empty() { Value::Null } else { u.email.clone().into() },
                "emailVerified": u.email_verified, "mailbox": u.mailbox, "access": access,
            })
        })
        .collect();
    Ok(json!({ "apps": app_list, "users": users, "passwords": passwords }))
}

// --- Mail ----------------------------------------------------------------------------------------------------

async fn mail(st: &AppState) -> Result<Value, ApiError> {
    let (list, users) = tokio::join!(
        crate::mailsrv::call::<MailList>(st, "mail_list", json!({}), crate::agent::DEFAULT_TIMEOUT),
        st.identity.users()
    );
    let (list, users) = (list?, users?);
    // Personne ↔ sa boîte (attribut `mailbox` du serveur d'identité)
    let by_box: HashMap<String, &User> = users.iter().filter_map(|u| Some((u.mailbox.as_deref()?.to_lowercase(), u))).collect();
    let person = |u: &User, home: bool| json!({ "discordId": u.discord_id, "name": u.name, "avatar": u.avatar, "home": home });
    let mut accounts: Vec<&MailAccount> =
        list.accounts.iter().filter(|a| !st.cfg.mail_hidden_accounts.contains(&a.email_address.to_ascii_lowercase())).collect();
    accounts.sort_by(|a, b| cmp_fr(&a.email_address, &b.email_address));
    let boxes: Vec<Value> = accounts
        .iter()
        .map(|a| {
            let mut people = Vec::new();
            let owner = by_box.get(&a.email_address.to_lowercase());
            if let Some(owner) = owner {
                people.push(person(owner, true));
            }
            people.extend(a.members.iter().filter_map(|m| by_box.get(&m.to_lowercase())).map(|u| person(u, false)));
            // Type affiché : d'équipe (Group), perso (User liée à quelqu'un), partagée (User sans propriétaire)
            let kind = match (a.kind.as_str(), owner) {
                ("Group", _) => "team",
                (_, Some(_)) => "personal",
                _ => "shared",
            };
            json!({ "id": a.id, "address": a.email_address, "description": a.description, "aliases": a.aliases,
                "people": people, "kind": kind })
        })
        .collect();
    // Boîte perso de chaque compte (qui peut devenir membre d'une équipe ou invité d'un partage, qui peut encore
    // recevoir une boîte perso) : attribut `mailbox` vers une boîte de personne qui existe
    let homes: serde_json::Map<String, Value> = list
        .accounts
        .iter()
        .filter(|a| a.kind == "User")
        .filter_map(|a| Some((by_box.get(&a.email_address.to_lowercase())?.discord_id.clone(), a.email_address.clone().into())))
        .collect();
    Ok(json!({ "domains": list.domains, "boxes": boxes, "homes": homes }))
}

// --- ID lists -------------------------------------------------------------------------------------------------

async fn id_lists(st: &AppState) -> Result<Option<Value>, ApiError> {
    let (lists, users) = tokio::join!(env_lists(st, crate::agent::DEFAULT_TIMEOUT), st.identity.users());
    let Some(lists) = lists?.map(|l| l.lists).filter(|l| !l.is_empty()) else { return Ok(None) };
    let users = users?;
    // By stable id, or by the Discord ID linked to a local account
    let mut by_id: HashMap<&str, &User> = users.iter().filter_map(|u| Some((u.discord()?, u))).collect();
    by_id.extend(users.iter().map(|u| (u.discord_id.as_str(), u)));
    let lists: Vec<Value> = lists
        .iter()
        .map(|l| {
            let entries: Vec<Value> = l
                .ids
                .iter()
                .map(|id| {
                    let u = by_id.get(id.as_str());
                    json!({ "id": id, "name": u.map(|u| &u.name), "avatar": u.and_then(|u| u.avatar.as_ref()) })
                })
                .collect();
            let url = l.url.as_deref().filter(|u| u.starts_with("https://") || u.starts_with("http://"));
            json!({ "id": l.id, "label": l.label, "url": url, "entries": entries })
        })
        .collect();
    Ok(Some(json!({ "lists": lists })))
}

// --- Connexions ---------------------------------------------------------------------------------------------

async fn events(st: &AppState) -> Result<Value, ApiError> {
    let (events, users) = tokio::join!(st.identity.recent_events(80), st.identity.users());
    let (events, users) = (events?, users?);
    let by_id: HashMap<&str, &User> = users.iter().map(|u| (u.discord_id.as_str(), u)).collect();
    let events: Vec<Value> = events
        .iter()
        .map(|e| {
            let u = e.discord_id.as_deref().and_then(|id| by_id.get(id));
            let mut v = serde_json::to_value(e).unwrap_or(Value::Null);
            v["user"] = u.map(|u| json!({ "name": u.name, "avatar": u.avatar })).unwrap_or(Value::Null);
            v
        })
        .collect();
    Ok(json!({ "events": events }))
}

// --- Monitoring ---------------------------------------------------------------------------------------------

async fn monitoring(st: &AppState) -> Result<Value, ApiError> {
    let (snapshot, series, alerts) = tokio::join!(
        st.agent.value("metrics_snapshot", json!({})),
        st.agent.call::<Value>("metrics_series", json!({ "range": "24h" }), Duration::from_secs(30)),
        st.agent.value("alerts_get", json!({}))
    );
    Ok(json!({ "initialSnapshot": snapshot?, "initialSeries": series?, "alerts": alerts? }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{Lang, with_lang};
    use crate::identity::AppMode;

    fn user(id: &str, groups: &[&str]) -> User {
        User {
            discord_id: id.into(),
            username: id.into(),
            name: format!("U{id}"),
            email: String::new(),
            email_verified: false,
            avatar: None,
            is_active: true,
            admin: groups.contains(&ADMINS),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            mailbox: None,
            discord_username: None,
            last_login: None,
            sign_in: None,
            sessions_ended_at: None,
        }
    }

    #[test]
    fn etats_des_routeurs() {
        let stacks: Stacks = serde_json::from_value(json!({ "stacks": [
            { "name": "umami", "ssoLocked": false, "containers": [{"state": "running"}],
              "ports": [{"published": "80", "protocol": "tcp"}, {"published": "25565", "protocol": "tcp"}, {"published": "25565", "protocol": "tcp"}],
              "routers": [
                {"name": "umami", "hosts": ["analytics.example.com"], "paths": [], "middlewares": ["sso@docker"]},
                {"name": "umami-public", "hosts": ["analytics.example.com"], "paths": ["/script.js"], "middlewares": []},
                {"name": "old", "hosts": ["old.example.com"], "paths": [], "middlewares": ["admin-auth@docker"]}
              ]},
            { "name": "stalwart", "ssoLocked": false, "containers": [{"state": "exited"}],
              "routers": [{"name": "mail", "hosts": ["mail.example.com"], "paths": [], "middlewares": []}] },
            { "name": "hub", "ssoLocked": true, "containers": [], "routers": [{"name": "hub", "hosts": ["hub.example.com"], "paths": [], "middlewares": []}] }
        ]}))
        .unwrap();
        let apps = vec![
            App {
                slug: "analytics".into(),
                name: "Analytics".into(),
                launch_url: "https://analytics.example.com".into(),
                description: String::new(),
                kind: AppKind::Forward,
                mode: AppMode::Closed,
                closed_message: Some("Maintenance".into()),
            },
            App {
                slug: "mail".into(),
                name: "Mail".into(),
                launch_url: "https://mail.example.com".into(),
                description: String::new(),
                kind: AppKind::Oidc,
                mode: AppMode::Private,
                closed_message: None,
            },
        ];
        let users = vec![user("111111111111111111", &["app:analytics"]), user("222222222222222222", &["admins"])];
        let v = with_lang(Lang::Fr, || service_views(&stacks.stacks, &apps, &users, false));
        assert!(v[1]["note"].as_str().unwrap().contains("IMAP"));
        // Après la bascule vers le serveur mail du hub : plus d'IMAP ni de mots de passe d'application
        let after = with_lang(Lang::Fr, || service_views(&stacks.stacks, &apps, &users, true));
        assert!(!after[1]["note"].as_str().unwrap().contains("IMAP"), "{}", after[1]["note"]);
        let states: Vec<&str> = v[0]["routers"].as_array().unwrap().iter().map(|r| r["state"].as_str().unwrap()).collect();
        assert_eq!(states, ["discord", "exception", "basic"]);
        assert_eq!(v[0]["ports"], json!(["25565/tcp"]));
        assert_eq!(v[0]["up"], true);
        assert_eq!(v[0]["apps"][0]["members"][0]["discordId"], "111111111111111111");
        assert_eq!((&v[0]["apps"][0]["mode"], &v[0]["apps"][0]["closedMessage"]), (&json!("closed"), &json!("Maintenance")));
        assert_eq!((&v[1]["apps"][0]["mode"], &v[1]["apps"][0]["closedMessage"]), (&json!("private"), &Value::Null));
        assert_eq!(v[1]["routers"][0]["state"], "oidc");
        assert_eq!(v[1]["routers"][0]["toggleable"], false);
        assert_eq!(v[1]["up"], false);
        assert_eq!(v[2]["routers"][0]["toggleable"], false);
        assert_eq!(v[2]["note"], "Ce portail : ouvert à tout compte existant, /admin réservé aux admins.");
        assert_eq!(v[2]["up"], false);
    }
}
