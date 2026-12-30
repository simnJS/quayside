//! Actions (équivalent des server actions de la version Next) : `POST /api/action/<nom>` `{"args": [...]}`,
//! arguments positionnels comme les fonctions TypeScript appelées par les composants. Les actions « gardées »
//! renvoient toujours un `ActionResult` (`ok: false` + message en cas d'échec) ; droits revérifiés à chaque appel.

use crate::agent::{DEFAULT_TIMEOUT, MailAccount, MailList, Stacks};
use crate::error::{ActionResult, ApiError, Fail, action, fail};
use crate::identity::{ADMINS, AppMode, CLOSED_MESSAGE_MAX, User};
use crate::mailsrv;
use crate::session::{current_user, session_account};
use crate::state::AppState;
use crate::t;
use crate::util::{is_account_id, is_discord_id, is_local_id};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use std::time::Duration;

const SECS: fn(u64) -> Duration = Duration::from_secs;

#[derive(Deserialize, Default)]
struct Body {
    #[serde(default)]
    args: Vec<Value>,
}

struct Args(Vec<Value>);

impl Args {
    fn get<T: DeserializeOwned>(&self, i: usize) -> Result<T, ApiError> {
        serde_json::from_value(self.0.get(i).cloned().unwrap_or(Value::Null))
            .map_err(|e| ApiError::bad(t!("argument {i} invalide : {e}", "invalid argument {i}: {e}")))
    }

    /// Champs d'un FormData (converti en objet par le client)
    fn form(&self, i: usize) -> Map<String, Value> {
        self.0.get(i).and_then(Value::as_object).cloned().unwrap_or_default()
    }
}

fn field(fd: &Map<String, Value>, k: &str) -> String {
    fd.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string()
}

/// Account named by its stable id, or by a Discord ID
fn account_id(id: &str) -> Result<&str, Fail> {
    let id = id.trim();
    if is_account_id(id) { Ok(id) } else { fail(t!("Compte invalide : {id}", "Invalid account: {id}")) }
}

/// Same, for what creates the account of a Discord ID never seen before: only while Discord sign-in is on, an account
/// nobody could open otherwise
async fn known_or_discord(st: &AppState, id: &str) -> Result<Option<User>, Fail> {
    let user = st.identity.user_fresh(account_id(id)?).await?;
    if user.is_none() && !(st.cfg.discord_login && is_discord_id(id.trim())) {
        return fail(t!("Compte introuvable", "Account not found"));
    }
    Ok(user)
}

fn is_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else { return false };
    let local_ok = local.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && !local.ends_with('.')
        && !local.contains("..")
        && local.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._+-".contains(c));
    let Some((host, tld)) = domain.rsplit_once('.') else { return false };
    let host_ok = !host.is_empty() && host.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-".contains(c));
    local_ok && host_ok && tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_lowercase())
}

pub async fn dispatch(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let args = Args(serde_json::from_slice::<Body>(&body).unwrap_or_default().args);
    match run(&st, &headers, &name, args).await {
        Ok(v) => ([("Cache-Control", "no-store")], Json(v)).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn admin(st: &AppState, headers: &HeaderMap) -> Result<User, ApiError> {
    let user = current_user(st, headers).await?.ok_or(ApiError::Unauthorized)?;
    if !user.is_admin() {
        return Err(ApiError::Forbidden(t!("Réservé aux admins", "Admins only")));
    }
    Ok(user)
}

/// API tokens end with the access to the files. The access itself is already removed and checked at each use of a token:
/// an error here is only logged
async fn revoke_file_tokens(st: &AppState, user: &User) {
    if st.cfg.cdn()
        && let Err(e) = st.cdn().revoke_all_tokens(&user.discord_id).await
    {
        tracing::error!("cdn: tokens of {} not deleted: {}", user.discord_id, e.0);
    }
}

fn res(r: Result<ActionResult, Fail>) -> Value {
    serde_json::to_value(action(r).0).unwrap_or(Value::Null)
}

/// Is the module behind this action on? (`true` for actions that need none, and for unknown names)
fn enabled(st: &AppState, name: &str) -> bool {
    let is = |prefixes: &[&str]| prefixes.iter().any(|p| name.starts_with(p));
    if is(&["cdn"]) {
        st.cfg.cdn()
    } else if is(&["mail"]) {
        st.cfg.mail_admin()
    } else if name != "appModeAction" && is(&["stack", "discordLock", "gh", "app", "metrics", "alerts", "envList"]) {
        st.cfg.agent()
    } else {
        true
    }
}

async fn run(st: &AppState, headers: &HeaderMap, name: &str, a: Args) -> Result<Value, ApiError> {
    if !enabled(st, name) {
        return Err(ApiError::NotFound(t!("action inconnue : {name}", "unknown action: {name}")));
    }
    // Fichiers : tout compte ayant accès au CDN
    if name.starts_with("cdn") {
        let user = match session_account(st, headers).await {
            Ok(u) => u.ok_or(ApiError::Unauthorized)?,
            Err(e) => {
                tracing::error!("cdn: access not checked: {}", e.0.log);
                return Err(ApiError::Status(StatusCode::SERVICE_UNAVAILABLE, crate::error::server_error().shown));
            }
        };
        return files(st, &user, name, a).await.map_err(|e| e.public(user.is_admin()));
    }
    let me = admin(st, headers).await?;
    let ag = &st.agent;
    Ok(match name {
        // --- Accès aux services -----------------------------------------------------------------------------
        "grantAction" => {
            let fd = a.form(1);
            res(async {
                let id = field(&fd, "discordId");
                known_or_discord(st, &id).await?;
                let app = field(&fd, "app");
                let n = field(&fd, "name");
                let user = st.identity.grant(&id, &app, Some(n.as_str()).filter(|s| !s.is_empty())).await?;
                Ok(ActionResult::ok(t!("{} a maintenant accès à {app}", "{} now has access to {app}", user.name)))
            }
            .await)
        }
        "revokeAction" => {
            let (id, app): (String, String) = (a.get(0)?, a.get(1)?);
            res(async {
                account_id(&id)?;
                if app == ADMINS && me.is(&id) {
                    return fail(t!("Tu ne peux pas retirer tes propres droits admin", "You can't remove your own admin rights"));
                }
                let user = st.identity.revoke(&id, &app).await?;
                if !(user.is_active && user.can_use_cdn()) {
                    revoke_file_tokens(st, &user).await;
                }
                Ok(ActionResult::ok(t!("Accès {app} retiré à {}", "{app} access removed from {}", user.name)))
            }
            .await)
        }
        "appModeAction" => {
            let (slug, mode, message): (String, String, Option<String>) = (a.get(0)?, a.get(1)?, a.get(2)?);
            res(app_mode(st, &slug, &mode, message).await)
        }
        "deleteUserAction" => {
            let id: String = a.get(0)?;
            res(async {
                account_id(&id)?;
                if me.is(&id) {
                    return fail(t!("Tu ne peux pas supprimer ton propre compte", "You can't delete your own account"));
                }
                let user = st.identity.delete_user(&id).await?;
                revoke_file_tokens(st, &user).await;
                Ok(ActionResult::ok(t!("Compte {} supprimé", "Account {} deleted", user.name)))
            }
            .await)
        }
        "userCreateAction" => {
            let new: NewUser = a.get(0)?;
            res(create_user(st, new).await)
        }
        "userPasswordAction" => {
            let id: String = a.get(0)?;
            res(async {
                let (user, password) = st.identity.reset_password(account_id(&id)?).await?;
                Ok(ActionResult {
                    temporary_password: Some(password),
                    ..ActionResult::ok(t!("Nouveau mot de passe temporaire pour {}", "New temporary password for {}", user.name))
                })
            }
            .await)
        }
        "userActiveAction" => {
            let (id, active): (String, bool) = (a.get(0)?, a.get(1)?);
            res(async {
                account_id(&id)?;
                if !active && me.is(&id) {
                    return fail(t!("Tu ne peux pas désactiver ton propre compte", "You can't disable your own account"));
                }
                let user = st.identity.set_active(&id, active).await?;
                if !user.is_active {
                    revoke_file_tokens(st, &user).await;
                }
                Ok(ActionResult::ok(if active {
                    t!("Compte {} réactivé", "Account {} enabled again", user.name)
                } else {
                    t!(
                        "Compte {} désactivé, ses sessions sont fermées",
                        "Account {} disabled, its sessions are closed",
                        user.name
                    )
                }))
            }
            .await)
        }
        // --- ID lists -----------------------------------------------------------------------------------------
        "envListAction" => {
            let (list, act, id): (String, String, String) = (a.get(0)?, a.get(1)?, a.get(2)?);
            res(async {
                let act = if act == "remove" { "remove" } else { "add" };
                let id = id.trim();
                // Anything already in the list can be removed; what goes in is an account ID, and the list's own pattern
                // (agent side, Discord IDs by default) has the last word
                if act == "add" {
                    account_id(id)?;
                }
                if let Err(e) = ag.value("env_list_edit", json!({ "list": list, "action": act, "id": id })).await {
                    if act == "add" && is_local_id(id) && e.is("invalid_id", |m| m == "identifiant invalide") {
                        return fail(t!(
                            "Cette liste n'accepte pas les comptes locaux (réglage « pattern » de la liste, côté agent)",
                            "This list doesn't accept local accounts (the list's “pattern” setting, on the agent's side)"
                        ));
                    }
                    return Err(e.into());
                }
                Ok(ActionResult::ok(if act == "add" {
                    t!("{id} ajouté à la liste", "{id} added to the list")
                } else {
                    t!("{id} retiré de la liste", "{id} removed from the list")
                }))
            }
            .await)
        }
        // --- Mail ---------------------------------------------------------------------------------------------
        "mailCreateAction" => {
            let req: NewBox = a.get(0)?;
            res(create_box(st, req).await)
        }
        "mailCheckAction" => {
            let addresses: Vec<String> = a.get(0)?;
            if addresses.len() > CHECK_MAX {
                return Err(ApiError::bad(t!("{CHECK_MAX} adresses au plus", "{CHECK_MAX} addresses at most")));
            }
            let results = check_addresses(st, &addresses).await.map_err(|Fail(m)| ApiError::bad(m))?;
            json!({ "results": results })
        }
        "mailDeleteAction" => {
            let address: String = a.get(0)?;
            res(async {
                let b = mailbox(st, &address).await?;
                // La personne dont c'était la boîte ne peut plus se connecter au mail (sans boîte à elle)
                let owners: Vec<User> = st
                    .identity
                    .users()
                    .await?
                    .into_iter()
                    .filter(|u| u.mailbox.as_deref().map(str::to_lowercase).as_deref() == Some(&b.email_address))
                    .collect();
                mailsrv::call::<Value>(st, "mail_delete", json!({ "account_id": b.id }), SECS(600)).await?;
                for o in owners {
                    st.identity.set_mailbox(&o.discord_id, None).await?;
                }
                Ok(ActionResult::ok(t!(
                    "Boîte {address} supprimée (sauvegarde des mails gardée sur le serveur)",
                    "Mailbox {address} deleted (mail backup kept on the server)"
                )))
            }
            .await)
        }
        "mailAccessAction" => {
            let (address, act, id): (String, String, String) = (a.get(0)?, a.get(1)?, a.get(2)?);
            res(async {
                account_id(&id)?;
                if act == "add" {
                    known_or_discord(st, &id).await?;
                    return Ok(ActionResult::ok(give_access(st, &address, &id).await?));
                }
                let user = st.identity.user_fresh(&id).await?;
                let own = user.as_ref().and_then(|u| u.mailbox.as_deref()).map(str::to_lowercase);
                let b = mailbox(st, &address).await?;
                match own {
                    // C'était sa boîte : il ne peut plus s'y connecter (les mails restent, la boîte n'est pas supprimée)
                    Some(o) if o == b.email_address => {
                        st.identity.set_mailbox(&id, None).await?;
                    }
                    Some(o) if b.kind == "Group" => {
                        mailsrv::value(st, "mail_group_member", json!({ "group_id": b.id, "member": o, "action": "remove" }))
                            .await?;
                    }
                    Some(o) => {
                        mailsrv::value(st, "mail_share", json!({ "account_id": b.id, "member": o, "action": "remove" })).await?;
                    }
                    None => {}
                }
                Ok(ActionResult::ok(t!(
                    "{} n'a plus accès à {address}",
                    "{} no longer has access to {address}",
                    user.map(|u| u.name).unwrap_or(id)
                )))
            }
            .await)
        }
        "mailAliasAction" => {
            let (account, alias, act): (String, String, String) = (a.get(0)?, a.get(1)?, a.get(2)?);
            res(async {
                if alias.trim().is_empty() {
                    return fail(t!("Alias vide", "Empty alias"));
                }
                let args = json!({ "account_id": account, "alias": alias.trim().to_lowercase(), "action": act });
                mailsrv::value(st, "mail_alias", args).await?;
                Ok(ActionResult::ok(if act == "add" {
                    t!("Alias {alias} ajouté", "Alias {alias} added")
                } else {
                    t!("Alias {alias} retiré", "Alias {alias} removed")
                }))
            }
            .await)
        }
        // --- Stacks -------------------------------------------------------------------------------------------
        "stackAction" => {
            let (stack, act): (String, String) = (a.get(0)?, a.get(1)?);
            res(async {
                if act == "deploy" {
                    let r: Value = ag.call("stack_deploy", json!({ "stack": stack }), SECS(660)).await?;
                    let mut out = ActionResult::ok(t!("{stack} redéployée", "{stack} redeployed"));
                    out.log = r.get("log").and_then(Value::as_str).map(str::to_string);
                    return Ok(out);
                }
                ag.call::<Value>("stack_restart", json!({ "stack": stack }), SECS(320)).await?;
                Ok(ActionResult::ok(t!("{stack} redémarrée", "{stack} restarted")))
            }
            .await)
        }
        "discordLockAction" => {
            let (stack, router, enabled): (String, String, bool) = (a.get(0)?, a.get(1)?, a.get(2)?);
            let public: Vec<String> = a.get::<Option<Vec<String>>>(3)?.unwrap_or_default();
            res(discord_lock(st, &stack, &router, enabled, public).await)
        }
        "stackLogs" => {
            let (stack, service, since): (String, Option<String>, Option<String>) = (a.get(0)?, a.get(1)?, a.get(2)?);
            match ag
                .call::<Value>("stack_logs", json!({ "stack": stack, "service": service, "since": since, "tail": 400 }), SECS(40))
                .await
            {
                Ok(v) => v,
                Err(e) => json!({ "text": "", "now": since.unwrap_or_default(), "error": e.text.shown }),
            }
        }
        "stackEnvReveal" => {
            let (stack, key): (String, String) = (a.get(0)?, a.get(1)?);
            ag.value("stack_env_reveal", json!({ "stack": stack, "key": key }))
                .await
                .ok()
                .and_then(|v| v.get("value").cloned())
                .unwrap_or(Value::Null)
        }
        "stackConsole" => {
            let (stack, line): (String, String) = (a.get(0)?, a.get(1)?);
            ag.call::<Value>("stack_console", json!({ "stack": stack, "line": line }), SECS(70))
                .await
                .unwrap_or_else(|e| json!({ "ok": false, "output": e.text.shown }))
        }
        "stackOp" => {
            let (stack, act, service): (String, String, Option<String>) = (a.get(0)?, a.get(1)?, a.get(2)?);
            res(async {
                let label = match act.as_str() {
                    "start" => t!("démarrée", "started"),
                    "stop" => t!("arrêtée", "stopped"),
                    "restart" => t!("redémarrée", "restarted"),
                    "up" => t!("relancée (up -d)", "brought up (up -d)"),
                    "pull" => t!("mise à jour (pull + up -d)", "updated (pull + up -d)"),
                    _ => return fail(t!("action inconnue", "unknown action")),
                };
                ag.call::<Value>("stack_action", json!({ "stack": stack, "action": act, "service": service }), SECS(960)).await?;
                let target = match &service {
                    Some(s) if !s.is_empty() => format!("{stack}/{s}"),
                    _ => stack.clone(),
                };
                Ok(ActionResult::ok(format!("{target} {label}")))
            }
            .await)
        }
        "stackSave" => {
            let (stack, compose, env): (String, Option<String>, Option<Map<String, Value>>) = (a.get(0)?, a.get(1)?, a.get(2)?);
            res(async {
                ag.call::<Value>("stack_save", json!({ "stack": stack, "compose": compose, "env": env }), SECS(660)).await?;
                Ok(ActionResult::ok(t!("{stack} enregistrée et relancée", "{stack} saved and restarted")))
            }
            .await)
        }
        "stackCreate" => {
            let s: Map<String, Value> = a.get(0)?;
            res(stack_create(st, s).await)
        }
        "ghRepos" => ag.call::<Value>("gh_repos", json!({}), SECS(60)).await?.get("repos").cloned().unwrap_or(json!([])),
        "ghBranches" => {
            let repo: String = a.get(0)?;
            ag.call::<Value>("gh_branches", json!({ "repo": repo }), SECS(60))
                .await
                .ok()
                .and_then(|v| v.get("branches").cloned())
                .unwrap_or(json!([]))
        }
        "appCreate" => {
            let s: Map<String, Value> = a.get(0)?;
            res(app_create(st, s).await)
        }
        "appDetail" => {
            let name: String = a.get(0)?;
            ag.call::<Value>("app_detail", json!({ "name": name }), SECS(30)).await?
        }
        "appBuildLog" => {
            let (name, build, offset): (String, String, i64) = (a.get(0)?, a.get(1)?, a.get(2)?);
            ag.call::<Value>("app_build_log", json!({ "name": name, "build_id": build, "offset": offset }), SECS(30))
                .await
                .unwrap_or_else(|_| json!({ "text": "", "offset": offset }))
        }
        "appDeploy" => {
            let name: String = a.get(0)?;
            res(async {
                ag.call::<Value>("app_deploy", json!({ "name": name }), SECS(30)).await?;
                Ok(ActionResult::ok(t!("Déploiement de {name} lancé", "Deployment of {name} started")))
            }
            .await)
        }
        "appRollback" => {
            let (name, build): (String, String) = (a.get(0)?, a.get(1)?);
            res(async {
                ag.call::<Value>("app_rollback", json!({ "name": name, "build_id": build }), SECS(660)).await?;
                Ok(ActionResult::ok(t!("{name} : version précédente remise en ligne", "{name}: previous version back online")))
            }
            .await)
        }
        "appWebhookInstall" => {
            let name: String = a.get(0)?;
            res(async {
                let r: Value = ag.call("app_webhook_install", json!({ "name": name }), SECS(60)).await?;
                let w = r.get("webhook").and_then(Value::as_str).unwrap_or("").to_string();
                Ok(ActionResult {
                    // An older agent only says it in its French text
                    ok: r.get("webhookOk").and_then(Value::as_bool).unwrap_or_else(|| !w.starts_with("échec")),
                    message: t!("Webhook GitHub : {w}", "GitHub webhook: {w}"),
                    ..Default::default()
                })
            }
            .await)
        }
        "stackDelete" => {
            let stack: String = a.get(0)?;
            res(async {
                let r: Value = ag.call("stack_delete", json!({ "stack": stack }), SECS(660)).await?;
                let trash = r.get("trash").and_then(Value::as_str).unwrap_or("");
                let dns: Vec<&str> = r
                    .get("dns")
                    .and_then(Value::as_array)
                    .map(|d| d.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let mut msg = t!("{stack} supprimée. Données gardées dans {trash}", "{stack} deleted. Data kept in {trash}");
                if !dns.is_empty() {
                    msg += &t!(" ; DNS retiré : {}", "; DNS removed: {}", dns.join(", "));
                }
                if let Some(w) = r.get("webhook").and_then(Value::as_str).filter(|w| !w.is_empty()) {
                    msg += &t!(" ; webhook GitHub : {w}", "; GitHub webhook: {w}");
                }
                Ok(ActionResult::ok(msg))
            }
            .await)
        }
        // --- Monitoring ---------------------------------------------------------------------------------------
        "metricsSnapshot" => ag.value("metrics_snapshot", json!({})).await?,
        "metricsSeries" => {
            let (range, container): (String, Option<String>) = (a.get(0)?, a.get(1)?);
            ag.call::<Value>("metrics_series", json!({ "range": range, "container": container }), SECS(30)).await?
        }
        "alertsSave" => {
            let config: Value = a.get(0)?;
            res(async {
                ag.value("alerts_save", json!({ "config": config })).await?;
                Ok(ActionResult::ok(t!("Alertes enregistrées", "Alerts saved")))
            }
            .await)
        }
        "alertsTest" => res(async {
            ag.call::<Value>("alerts_test", json!({}), SECS(20)).await?;
            Ok(ActionResult::ok(t!("Message de test envoyé sur Discord", "Test message sent to Discord")))
        }
        .await),
        _ => return Err(ApiError::NotFound(t!("action inconnue : {name}", "unknown action: {name}"))),
    })
}

#[derive(Deserialize)]
struct NewUser {
    username: String,
    #[serde(default)]
    name: String,
    /// Accesses: `admins`, or slugs of services
    #[serde(default)]
    apps: Vec<String>,
}

/// Local account with its accesses. Once it exists, a refused access is only reported: the password is shown once and
/// must not be lost.
async fn create_user(st: &AppState, new: NewUser) -> Result<ActionResult, Fail> {
    let name = Some(new.name.trim()).filter(|n| !n.is_empty());
    let (user, password) = st.identity.create_local(new.username.trim(), name).await?;
    let mut refused = Vec::new();
    for app in &new.apps {
        if let Err(e) = st.identity.grant(&user.discord_id, app, None).await {
            refused.push(format!("{app} ({e})"));
        }
    }
    let message = if refused.is_empty() {
        t!("Compte {} créé", "Account {} created", user.name)
    } else {
        t!(
            "Compte {} créé, mais accès non donnés : {}",
            "Account {} created, but these accesses were not given: {}",
            user.name,
            refused.join(", ")
        )
    };
    Ok(ActionResult { temporary_password: Some(password), ..ActionResult::ok(message) })
}

async fn mailbox(st: &AppState, address: &str) -> Result<MailAccount, Fail> {
    let list: MailList = mailsrv::call(st, "mail_list", json!({}), DEFAULT_TIMEOUT).await?;
    let a = address.to_lowercase();
    list.accounts
        .into_iter()
        .find(|b| b.email_address == a)
        .ok_or_else(|| Fail(t!("Boîte {address} introuvable", "Mailbox {address} not found")))
}

/// Adresses vérifiées par appel (le formulaire de création en envoie une poignée)
const CHECK_MAX: usize = 50;

/// Disponibilité d'adresses pour le formulaire de création : verdict du serveur mail (`free`, `taken`, `invalid`,
/// `unknownDomain`), plus `linked` pour une adresse libre encore liée à un compte (boîte supprimée sans
/// retirer le lien : la nouvelle boîte serait la sienne)
async fn check_addresses(st: &AppState, addresses: &[String]) -> Result<Vec<Value>, Fail> {
    if !st.cfg.mail_full() {
        return fail(t!(
            "Vérification indisponible sans le serveur mail du hub",
            "Check unavailable without the hub mail server"
        ));
    }
    let (checked, users) = tokio::join!(mailsrv::value(st, "mail_check", json!({ "addresses": addresses })), st.identity.users());
    let (checked, users) = (checked?, users?);
    let mut results = checked.get("results").and_then(Value::as_array).cloned().unwrap_or_default();
    for r in &mut results {
        let address = r.get("address").and_then(Value::as_str).unwrap_or("").to_string();
        if r.get("status").and_then(Value::as_str) != Some("free") {
            continue;
        }
        if let Some(u) = users.iter().find(|u| u.mailbox.as_deref().is_some_and(|m| m.eq_ignore_ascii_case(&address))) {
            r["status"] = json!("linked");
            r["linkedTo"] = json!({ "discordId": u.discord_id, "name": u.name });
        }
    }
    Ok(results)
}

/// Refus d'une adresse vérifiée par `check_addresses`, dans la langue de la requête
fn unavailable(r: &Value) -> Option<String> {
    let s = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let (address, by) = (s("address"), s("usedBy"));
    let domain = address.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
    Some(match (s("status").as_str(), s("via").as_str()) {
        ("free", _) => return None,
        ("taken", "box") => t!("{address} est déjà une boîte", "{address} is already a mailbox"),
        ("taken", "alias") => t!("{address} est déjà un alias de {by}", "{address} is already an alias of {by}"),
        ("taken", _) => t!("{address} arrive déjà dans {by} (sous-adresse)", "{address} already goes to {by} (sub-address)"),
        ("unknownDomain", _) => t!("{domain} n'est pas un domaine du serveur mail", "{domain} is not a mail server domain"),
        ("linked", _) => {
            let name = r["linkedTo"]["name"].as_str().unwrap_or("?");
            t!(
                "{address} est encore liée au compte de {name} : crée-la comme boîte perso de {name}, ou retire d'abord ce lien",
                "{address} is still linked to {name}'s account: create it as {name}'s personal mailbox, or remove that link first"
            )
        }
        _ => t!("Adresse invalide : {address}", "Invalid address: {address}"),
    })
}

/// Type d'une nouvelle boîte (formulaire de création de l'onglet Mail)
#[derive(Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
enum BoxKind {
    /// À une personne, qui s'y connecte directement et envoie depuis l'adresse (compte mail User lié à son compte du hub)
    Personal,
    /// D'équipe : chaque personne la voit depuis sa boîte et envoie depuis l'adresse (compte Group, membres)
    Team,
    /// Partagée : chaque personne la voit et la range depuis sa boîte, sans envoyer (compte User sans propriétaire)
    Shared,
}

#[derive(Deserialize)]
struct NewBox {
    address: String,
    #[serde(default)]
    name: String,
    /// Adresses complètes, sur n'importe quel domaine du serveur mail
    #[serde(default)]
    aliases: Vec<String>,
    kind: BoxKind,
    /// Account ids
    #[serde(default)]
    people: Vec<String>,
}

/// Création guidée : tout est vérifié avant d'écrire (domaines, disponibilité, personnes), puis le serveur mail crée
/// la boîte avec ses alias, membres ou partages en une transaction, et une boîte perso est liée à son compte.
async fn create_box(st: &AppState, r: NewBox) -> Result<ActionResult, Fail> {
    let address = r.address.trim().to_lowercase();
    if !is_email(&address) {
        return fail(t!("Adresse invalide : {address}", "Invalid address: {address}"));
    }
    let mut aliases: Vec<String> = Vec::new();
    for a in r.aliases.iter().map(|a| a.trim().to_lowercase()).filter(|a| !a.is_empty() && *a != address) {
        if !is_email(&a) {
            return fail(t!("Alias invalide : {a}", "Invalid alias: {a}"));
        }
        if !aliases.contains(&a) {
            aliases.push(a);
        }
    }
    let mut people: Vec<String> = Vec::new();
    // Comptes choisis relus sans cache : un lien posé à l'instant compte
    let mut users = Vec::new();
    for p in &r.people {
        let user = known_or_discord(st, p).await?;
        let id = user.as_ref().map_or(p.trim(), |u| u.discord_id.as_str()).to_string();
        if !people.contains(&id) {
            people.push(id);
            users.extend(user);
        }
    }
    if r.kind == BoxKind::Personal && people.len() > 1 {
        return fail(t!(
            "Une boîte perso est à une seule personne : choisis « d'équipe » ou « partagée » pour plusieurs",
            "A personal mailbox belongs to one person: choose “team” or “shared” for several"
        ));
    }
    if r.kind == BoxKind::Personal && people.is_empty() {
        return fail(t!("Choisis la personne à qui est cette boîte perso", "Choose who this personal mailbox belongs to"));
    }
    let list: MailList = mailsrv::call(st, "mail_list", json!({}), DEFAULT_TIMEOUT).await?;
    let all: Vec<String> = std::iter::once(address.clone()).chain(aliases.iter().cloned()).collect();
    for a in &all {
        let domain = a.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
        if !list.domains.iter().any(|d| d == domain) {
            return fail(t!("{domain} n'est pas un domaine du serveur mail", "{domain} is not a mail server domain"));
        }
    }
    if st.cfg.mail_full() {
        for c in check_addresses(st, &all).await? {
            // Le lien qui reste vers l'adresse est celui de la personne choisie : elle retrouve sa boîte
            let mine = c["status"] == "linked"
                && r.kind == BoxKind::Personal
                && people.first().map(String::as_str) == c["linkedTo"]["discordId"].as_str();
            if let Some(m) = unavailable(&c).filter(|_| !mine) {
                return fail(m);
            }
        }
    }
    let name_of = |id: &str| users.iter().find(|u| u.discord_id == id).map(|u| u.name.clone()).unwrap_or_else(|| id.to_string());
    // Boîte perso d'un compte : son attribut `mailbox`, si cette boîte existe encore
    let home_of = |id: &str| {
        let m = users.iter().find(|u| u.discord_id == id)?.mailbox.as_deref()?.to_lowercase();
        list.accounts.iter().any(|b| b.email_address == m && b.kind == "User").then_some(m)
    };
    let mut args = json!({ "address": address, "name": r.name.trim(), "aliases": aliases, "shared": r.kind == BoxKind::Team });
    if r.kind == BoxKind::Personal {
        if let Some(h) = people.first().and_then(|p| home_of(p)) {
            return fail(t!(
                "{} a déjà sa boîte perso ({h}) : choisis « d'équipe » ou « partagée »",
                "{} already has a personal mailbox ({h}): choose “team” or “shared”",
                name_of(&people[0])
            ));
        }
    } else {
        let mut boxes = Vec::new();
        for p in &people {
            match home_of(p) {
                Some(h) => boxes.push(h),
                None => {
                    return fail(t!(
                        "{} n'a pas encore de boîte perso : crée-la d'abord (type « perso »)",
                        "{} has no personal mailbox yet: create it first (“personal” type)",
                        name_of(p)
                    ));
                }
            }
        }
        // Clés seulement si besoin : l'agent (Stalwart, avant la bascule) refuse les arguments qu'il ne connaît pas
        if !boxes.is_empty() {
            args[if r.kind == BoxKind::Team { "members" } else { "shares" }] = json!(boxes);
        }
    }
    mailsrv::value(st, "mail_create", args).await?;
    let names = people.iter().map(|p| name_of(p)).collect::<Vec<_>>().join(", ");
    Ok(ActionResult::ok(match (r.kind, people.first()) {
        (_, None) => t!("Boîte {address} créée : choisis qui y a accès", "Mailbox {address} created: choose who can access it"),
        (BoxKind::Personal, Some(p)) => {
            // Liée à son compte : la personne s'y connecte directement
            if let Err(e) = st.identity.set_mailbox(p, Some(&address)).await {
                return fail(t!(
                    "Boîte {address} créée, mais pas liée à {names} ({e}) : donne-lui l'accès depuis la liste",
                    "Mailbox {address} created, but not linked to {names} ({e}): give them access from the list"
                ));
            }
            t!(
                "Boîte {address} créée : {names} s'y connecte directement",
                "Mailbox {address} created: {names} signs in to it directly"
            )
        }
        (BoxKind::Team, _) => t!("Boîte d'équipe {address} créée pour {names}", "Team mailbox {address} created for {names}"),
        (BoxKind::Shared, _) => {
            t!("Boîte {address} créée, partagée avec {names}", "Mailbox {address} created, shared with {names}")
        }
    }))
}

/// Donne l'accès à une boîte. Chaque personne se connecte dans UNE boîte « à elle » (compte User, attribut
/// `mailbox`) ; elle voit les autres boîtes depuis celle-ci.
///  - la personne n'a pas encore de boîte → cette boîte devient la sienne (convertie si c'était une boîte d'équipe
///    vide de membres) : elle y arrive directement en se connectant et envoie depuis son adresse ;
///  - elle a déjà sa boîte → boîte d'équipe : membre (voit + envoie) ; boîte d'une autre personne : partage.
async fn give_access(st: &AppState, address: &str, discord_id: &str) -> Result<String, Fail> {
    let user = st.identity.user_fresh(discord_id).await?;
    let own = user.as_ref().and_then(|u| u.mailbox.as_deref()).map(str::to_lowercase);
    let mut b = mailbox(st, address).await?;
    let owner = if b.kind == "User" {
        st.identity
            .users()
            .await?
            .into_iter()
            .find(|u| u.mailbox.as_deref().map(str::to_lowercase).as_deref() == Some(&b.email_address))
    } else {
        None
    };
    let name = user.as_ref().map(|u| u.name.clone()).unwrap_or_else(|| discord_id.to_string());
    let Some(own) = own else {
        if b.kind == "Group" && !b.members.is_empty() {
            return fail(t!(
                "{name} n'a pas encore de boîte à lui et {address} est déjà utilisée par d'autres : donne-lui d'abord une boîte à lui seul",
                "{name} has no mailbox of their own yet and {address} is already used by others: first give them a mailbox of their own"
            ));
        }
        if let Some(o) = owner {
            return fail(t!(
                "{address} est déjà la boîte de {} : donne d'abord à {name} une boîte à lui",
                "{address} is already {}'s mailbox: first give {name} a mailbox of their own",
                o.name
            ));
        }
        if b.kind == "Group" {
            mailsrv::call::<Value>(st, "mail_to_user", json!({ "address": b.email_address }), SECS(600)).await?;
            b = mailbox(st, address).await?;
        }
        st.identity.set_mailbox(discord_id, Some(&b.email_address)).await?;
        return Ok(t!("{name} se connecte maintenant directement dans {address}", "{name} now signs in directly to {address}"));
    };
    if own == b.email_address {
        return Ok(t!("{address} est déjà la boîte de {name}", "{address} is already {name}'s mailbox"));
    }
    if b.kind == "Group" {
        mailsrv::value(st, "mail_group_member", json!({ "group_id": b.id, "member": own, "action": "add" })).await?;
    } else {
        mailsrv::value(st, "mail_share", json!({ "account_id": b.id, "member": own, "action": "add" })).await?;
    }
    Ok(t!("{name} a accès à {address}", "{name} has access to {address}"))
}

async fn discord_lock(
    st: &AppState,
    stack: &str,
    router: &str,
    enabled: bool,
    public_paths: Vec<String>,
) -> Result<ActionResult, Fail> {
    let list: Stacks = st.agent.call("stacks", json!({}), DEFAULT_TIMEOUT).await?;
    let s = list.stacks.iter().find(|x| x.name == stack);
    let Some((s, r)) = s.and_then(|s| Some((s, s.routers.iter().find(|x| x.name == router)?))) else {
        return fail(t!("Routeur introuvable", "Router not found"));
    };
    if s.sso_locked {
        return fail(t!(
            "{stack} fait partie de l'infra critique : verrou non modifiable",
            "{stack} is critical infrastructure: lock can't be changed"
        ));
    }
    if enabled {
        let Some(host) = r.hosts.first() else {
            return fail(t!(
                "Ce routeur n'a pas d'hôte (Host) : impossible de le protéger",
                "This router has no Host: it can't be protected"
            ));
        };
        // 1. l'app forward-auth d'abord (sinon le middleware refuserait tout le monde)
        st.identity.ensure_forward_app(host, router, stack).await?;
    }
    // 2. puis le compose (édition + up -d + commit git, côté hôte)
    let paths = if enabled { public_paths } else { vec![] };
    let r: Value = st
        .agent
        .call("sso_set", json!({ "stack": stack, "router": router, "enabled": enabled, "public_paths": paths }), SECS(320))
        .await?;
    Ok(ActionResult::ok(if r.get("changed").and_then(Value::as_bool) == Some(true) {
        r.get("message").and_then(Value::as_str).unwrap_or("").to_string()
    } else {
        t!("Aucun changement", "No change")
    }))
}

/// Mode d'accès d'une app (`private` / `closed`). `message` : `None` = inchangé, vide = aucun.
async fn app_mode(st: &AppState, slug: &str, mode: &str, message: Option<String>) -> Result<ActionResult, Fail> {
    let mode = match mode {
        "private" => AppMode::Private,
        "closed" => AppMode::Closed,
        _ => return fail(t!("Mode inconnu : {mode} (private ou closed)", "Unknown mode: {mode} (private or closed)")),
    };
    // `OIDC_SLUG` (st.cfg.oidc_slug) et les slugs connus du hub
    if mode == AppMode::Closed && st.identity.is_hub_app(slug) {
        return fail(t!(
            "Le hub ne peut pas être fermé : c'est le portail de connexion de tous les comptes",
            "The hub can't be closed: it's the sign-in portal for every account"
        ));
    }
    let message = message.map(|m| m.trim().to_string());
    if message.as_ref().is_some_and(|m| m.chars().count() > CLOSED_MESSAGE_MAX) {
        return fail(t!(
            "Message trop long ({CLOSED_MESSAGE_MAX} caractères au plus)",
            "Message too long ({CLOSED_MESSAGE_MAX} characters at most)"
        ));
    }
    let Some(before) = st.identity.apps().await?.into_iter().find(|a| a.slug == slug) else {
        return fail(t!("Service inconnu : {slug}", "Unknown service: {slug}"));
    };
    let app = st.identity.set_app_mode(slug, mode, message.as_deref()).await?;
    Ok(ActionResult::ok(match (before.mode, app.mode) {
        (AppMode::Closed, AppMode::Closed) => {
            t!("Message de fermeture de {} enregistré", "Closure message for {} saved", app.name)
        }
        (AppMode::Private, AppMode::Closed) => {
            t!("{} fermé temporairement : seuls les admins passent", "{} temporarily closed: only admins get in", app.name)
        }
        (AppMode::Closed, AppMode::Private) => {
            t!("{} rouvert : les comptes autorisés passent à nouveau", "{} reopened: allowed accounts get in again", app.name)
        }
        (AppMode::Private, AppMode::Private) => t!("Aucun changement", "No change"),
    }))
}

fn opt_trim(m: &Map<String, Value>, k: &str) -> Option<String> {
    m.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

/// `port || undefined` : 0, absent ou invalide → pas de port
fn opt_port(m: &Map<String, Value>) -> Option<i64> {
    m.get("port").and_then(Value::as_i64).filter(|p| *p != 0)
}

async fn stack_create(st: &AppState, s: Map<String, Value>) -> Result<ActionResult, Fail> {
    let name = s.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    let domain = opt_trim(&s, "domain").map(|d| d.to_lowercase());
    let compose_mode = s.get("mode").and_then(Value::as_str) == Some("compose");
    let env = s.get("env").cloned().unwrap_or(json!({}));
    let mut args = if compose_mode {
        json!({ "name": name, "compose": s.get("compose"), "env": env })
    } else {
        json!({ "name": name, "image": s.get("image").and_then(Value::as_str).map(str::trim), "env": env })
    };
    if !compose_mode {
        if let Some(p) = opt_port(&s) {
            args["port"] = p.into();
        }
        if let Some(v) = opt_trim(&s, "volume") {
            args["volume"] = v.into();
        }
    }
    if let Some(d) = &domain {
        args["domain"] = d.clone().into();
    }
    st.agent.call::<Value>("stack_create", args, SECS(960)).await?;
    if s.get("discord").and_then(Value::as_bool) == Some(true)
        && let Some(d) = &domain
        && !compose_mode
    {
        // Connexion exigée : app forward-auth puis middleware sur le routeur généré (nommé comme la stack)
        st.identity.ensure_forward_app(d, &name, &name).await?;
        st.agent
            .call::<Value>("sso_set", json!({ "stack": name, "router": name, "enabled": true, "public_paths": [] }), SECS(320))
            .await?;
    }
    Ok(ActionResult::ok(t!(
        "Stack {name} créée{}",
        "Stack {name} created{}",
        domain.map(|d| t!(" sur https://{d}", " at https://{d}")).unwrap_or_default()
    )))
}

async fn app_create(st: &AppState, s: Map<String, Value>) -> Result<ActionResult, Fail> {
    let name = s.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    let domain = opt_trim(&s, "domain").map(|d| d.to_lowercase());
    let mut args = json!({
        "name": name, "repo": s.get("repo"), "branch": s.get("branch"), "env": s.get("env").cloned().unwrap_or(json!({})),
        "dockerfile": opt_trim(&s, "dockerfile").unwrap_or_else(|| "Dockerfile".into()),
    });
    if let Some(p) = opt_port(&s) {
        args["port"] = p.into();
    }
    if let Some(d) = &domain {
        args["domain"] = d.clone().into();
    }
    if let Some(v) = opt_trim(&s, "volume") {
        args["volume"] = v.into();
    }
    let r: Value = st.agent.call("app_create", args, SECS(300)).await?;
    if s.get("discord").and_then(Value::as_bool) == Some(true)
        && let Some(d) = &domain
    {
        st.identity.ensure_forward_app(d, &name, &name).await?;
        st.agent
            .call::<Value>("sso_set", json!({ "stack": name, "router": name, "enabled": true, "public_paths": [] }), SECS(320))
            .await?;
    }
    let webhook = r.get("webhook").and_then(Value::as_str).unwrap_or("");
    Ok(ActionResult::ok(t!(
        "App {name} créée, premier build lancé (webhook : {webhook})",
        "App {name} created, first build started (webhook: {webhook})"
    )))
}

// --- Fichiers (CDN) ------------------------------------------------------------------------------------------

async fn files(st: &AppState, user: &User, name: &str, a: Args) -> Result<Value, ApiError> {
    let cdn = st.cdn();
    let owner = &user.discord_id;
    let admin = user.is_admin();
    let mine = |f: &crate::cdn::CdnFile| f.owner == *owner || admin;
    let check = || if user.can_use_cdn() { Ok(()) } else { fail(t!("accès refusé", "access denied")) };
    Ok(match name {
        "cdnDelete" => {
            let id: String = a.get(0)?;
            res(async {
                check()?;
                let f = cdn.get_file(&id).await?.filter(mine).ok_or_else(|| Fail(t!("fichier introuvable", "file not found")))?;
                cdn.delete_file(&f).await?;
                Ok(ActionResult::ok(t!(
                    "{} mis à la corbeille (restaurable {} jours)",
                    "{} moved to the trash (restorable for {} days)",
                    f.name,
                    crate::cdn::TRASH_DAYS
                )))
            }
            .await)
        }
        "cdnRestore" => {
            let id: String = a.get(0)?;
            res(async {
                check()?;
                let f = cdn
                    .get_trashed(&id)
                    .await?
                    .filter(mine)
                    .ok_or_else(|| Fail(t!("fichier introuvable dans la corbeille", "file not found in the trash")))?;
                cdn.restore_file(&f).await?;
                Ok(ActionResult::ok(t!("{} restauré, même lien qu'avant", "{} restored, same link as before", f.name)))
            }
            .await)
        }
        "cdnPurge" => {
            let id: String = a.get(0)?;
            res(async {
                check()?;
                let f = cdn
                    .get_trashed(&id)
                    .await?
                    .filter(mine)
                    .ok_or_else(|| Fail(t!("fichier introuvable dans la corbeille", "file not found in the trash")))?;
                cdn.purge_file(&f).await?;
                Ok(ActionResult::ok(t!("{} supprimé définitivement", "{} permanently deleted", f.name)))
            }
            .await)
        }
        // --- Dossiers (rangement : les liens publics ne changent pas) ---
        "cdnFolderCreate" => {
            let (name, parent): (String, Option<String>) = (a.get(0)?, a.get(1)?);
            res(async {
                check()?;
                let f = cdn.create_folder(owner, &name, parent.as_deref()).await?;
                Ok(ActionResult::ok(t!("Dossier « {} » créé", "Folder “{}” created", f.name)))
            }
            .await)
        }
        "cdnFolderRename" => {
            let (id, name): (String, String) = (a.get(0)?, a.get(1)?);
            res(async {
                check()?;
                let f = cdn.update_folder(owner, &id, Some(&name), None).await?;
                Ok(ActionResult::ok(t!("Dossier renommé en « {} »", "Folder renamed to “{}”", f.name)))
            }
            .await)
        }
        "cdnFolderMove" => {
            let (id, parent): (String, Option<String>) = (a.get(0)?, a.get(1)?);
            res(async {
                check()?;
                let f = cdn.update_folder(owner, &id, None, Some(parent.as_deref())).await?;
                Ok(ActionResult::ok(t!("Dossier « {} » déplacé", "Folder “{}” moved", f.name)))
            }
            .await)
        }
        "cdnFolderDelete" => {
            let id: String = a.get(0)?;
            res(async {
                check()?;
                let f = cdn.delete_folder(owner, &id).await?;
                let dest = match &f.parent {
                    Some(p) => cdn.get_folder(owner, p).await?.map(|p| t!("« {} »", "“{}”", p.name)).unwrap_or_default(),
                    None => t!("la racine", "the root"),
                };
                Ok(ActionResult::ok(t!(
                    "Dossier « {} » supprimé, son contenu est dans {dest}",
                    "Folder “{}” deleted, its contents are in {dest}",
                    f.name
                )))
            }
            .await)
        }
        // Déplace un ou plusieurs fichiers ; le dossier doit appartenir au propriétaire de chaque fichier
        "cdnFileMove" => {
            let (ids, folder): (Vec<String>, Option<String>) = (a.get(0)?, a.get(1)?);
            res(async {
                check()?;
                let mut moved = 0;
                for id in ids.iter().take(500) {
                    let f =
                        cdn.get_file(id).await?.filter(mine).ok_or_else(|| Fail(t!("fichier introuvable", "file not found")))?;
                    cdn.update_file(&f, Some(folder.as_deref()), None).await?;
                    moved += 1;
                }
                let dest = match folder.as_deref() {
                    Some(p) => cdn
                        .get_folder(owner, p)
                        .await?
                        .map(|p| t!("« {} »", "“{}”", p.name))
                        .unwrap_or_else(|| t!("le dossier", "the folder")),
                    None => t!("la racine", "the root"),
                };
                let s = if moved > 1 { "s" } else { "" };
                Ok(ActionResult::ok(t!("{moved} fichier{s} déplacé{s} dans {dest}", "{moved} file{s} moved to {dest}")))
            }
            .await)
        }
        "cdnFileRename" => {
            let (id, name): (String, String) = (a.get(0)?, a.get(1)?);
            res(async {
                check()?;
                let f = cdn.get_file(&id).await?.filter(mine).ok_or_else(|| Fail(t!("fichier introuvable", "file not found")))?;
                let f = cdn.update_file(&f, None, Some(&name)).await?;
                Ok(ActionResult::ok(t!(
                    "Renommé en « {} » (le lien ne change pas)",
                    "Renamed to “{}” (the link doesn't change)",
                    f.name
                )))
            }
            .await)
        }
        // Nouveau jeton d'API : renvoyé une seule fois (seule son empreinte est stockée)
        "cdnTokenCreate" => {
            if !user.can_use_cdn() {
                return Err(ApiError::Forbidden(t!("accès refusé", "access denied")));
            }
            let label: String = a.get(0)?;
            Value::String(cdn.create_token(owner, &label).await.map_err(ApiError::from)?)
        }
        "cdnTokenRevoke" => {
            let hash: String = a.get(0)?;
            res(async {
                check()?;
                cdn.revoke_token(owner, &hash).await?;
                Ok(ActionResult::ok(t!("Jeton révoqué", "Token revoked")))
            }
            .await)
        }
        _ => return Err(ApiError::NotFound(t!("action inconnue : {name}", "unknown action: {name}"))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adresses() {
        assert!(is_email("bob@example.com") && is_email("a.b+c@sub-domain.example.org"));
        assert!(
            !is_email("Bob@example.com")
                && !is_email(".a@x.fr")
                && !is_email("a@x.f")
                && !is_email("a@x")
                && !is_email("a@@x.fr")
                && !is_email("a.@x.fr")
                && !is_email("a..b@x.fr")
        );
    }
}
