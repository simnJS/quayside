//! Liste FERMÉE des opérations (mêmes noms, mêmes arguments, mêmes réponses que l'agent Python).

use crate::Agent;
use crate::error::{Res, bail, err};
use crate::i18n::{default_lang, scope, t};
use crate::py::{Kw, py_str};
use crate::{apps, env_lists, mail, metrics, stacks, util};
use serde_json::{Map, Value};
use std::sync::Arc;

/// Opérations sans effet sur les conteneurs : la liste Docker en cache reste valable après elles.
const READS: [&str; 16] = [
    "capabilities",
    "env_lists",
    "stacks",
    "stack_detail",
    "stack_logs",
    "stack_env_reveal",
    "mail_list",
    "gh_repos",
    "gh_branches",
    "app_detail",
    "app_build_log",
    "metrics_snapshot",
    "metrics_series",
    "alerts_get",
    "alerts_save",
    "alerts_test",
];

/// `None` : opération inconnue (404).
pub async fn dispatch(a: &Arc<Agent>, op: &str, args: Map<String, Value>) -> Option<Res<Value>> {
    let r = run(a, op, args).await;
    if !READS.contains(&op) {
        // Les lectures suivantes voient l'état des conteneurs après l'action (comme un `docker ps` à chaque appel)
        a.docker.invalidate();
    }
    r
}

async fn run(a: &Arc<Agent>, op: &str, args: Map<String, Value>) -> Option<Res<Value>> {
    Some(match op {
        "capabilities" => capabilities(a, args).await,
        "env_lists" => env_lists::env_lists(a, args).await,
        "env_list_edit" => env_lists::env_list_edit(a, args).await,
        "mail_list" => mail::mail_list(a, args).await,
        "mail_create" => mail::mail_create(a, args).await,
        "mail_alias" => mail::mail_alias(a, args).await,
        "mail_group_member" => mail::mail_group_member(a, args).await,
        "mail_share" => mail::mail_share(a, args).await,
        "mail_to_user" => mail::mail_to_user(a, args).await,
        "mail_delete" => mail::mail_delete(a, args).await,
        "stacks" => stacks::stacks(a, args).await,
        "stack_restart" => stacks::stack_restart(a, args).await,
        "stack_deploy" => stacks::stack_deploy(a, args).await,
        "sso_set" => stacks::sso_set(a, args).await,
        "stack_detail" => stacks::stack_detail(a, args).await,
        "stack_logs" => stacks::stack_logs(a, args).await,
        "stack_env_reveal" => stacks::stack_env_reveal(a, args).await,
        "stack_action" => stacks::stack_action(a, args).await,
        "stack_save" => stacks::stack_save(a, args).await,
        "stack_create" => stacks::stack_create(a, args).await,
        "stack_console" => stacks::stack_console(a, args).await,
        "stack_delete" => stacks::stack_delete(a, args).await,
        "gh_repos" => apps::gh_repos(a, args).await,
        "gh_branches" => apps::gh_branches(a, args).await,
        "app_create" => apps::app_create(a, args).await,
        "app_detail" => apps::app_detail(a, args).await,
        "app_deploy" => apps::app_deploy(a, args).await,
        "app_rollback" => apps::app_rollback(a, args).await,
        "app_build_log" => apps::app_build_log(a, args).await,
        "app_webhook" => apps::app_webhook(a, args).await,
        "app_webhook_install" => apps::app_webhook_install(a, args).await,
        "metrics_snapshot" => metrics_snapshot(a, args),
        "metrics_series" => metrics_series(a, args).await,
        "alerts_get" => alerts_get(a, args),
        "alerts_save" => alerts_save(a, args),
        "alerts_test" => alerts_test(a, args).await,
        _ => return None,
    })
}

/// Ce que cette machine permet : historique git des stacks, apps depuis GitHub, boîtes mail Stalwart.
async fn capabilities(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    Kw::new("op_capabilities", args, &[])?;
    Ok(serde_json::json!({ "git": util::git_ready(), "gh": apps::gh_ready(), "stalwart": a.mail.sw.ready().await }))
}

// --- Monitoring --------------------------------------------------------------------------------------------------

fn metrics_snapshot(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    Kw::new("op_metrics_snapshot", args, &[])?;
    Ok(a.metrics.snapshot())
}

async fn metrics_series(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_metrics_series", args, &["range", "container"])?;
    let range = kw.or("range", Value::String("24h".into()));
    let Some(range) = range.as_str().filter(|r| metrics::range_span(r).is_some()) else {
        bail!(invalid_range, "période invalide", "invalid period")
    };
    let container = match kw.opt("container") {
        None => None,
        Some(c) => {
            let c = py_str(c);
            if !stacks::SERVICE.is_match(&c) {
                bail!(unknown_container, "conteneur invalide", "invalid container");
            }
            Some(c)
        }
    };
    a.metrics.series(range, container).await
}

fn alerts_get(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    Kw::new("op_alerts_get", args, &[])?;
    Ok(serde_json::to_value(a.metrics.alerts_config(true)?)?)
}

fn alerts_save(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_alerts_save", args, &["config"])?;
    match kw.req("config")? {
        Value::Object(cfg) => a.metrics.save_alerts(cfg),
        _ => Ok(serde_json::to_value(a.metrics.alerts_config(true)?)?),
    }
}

async fn alerts_test(a: &Agent, args: Map<String, Value>) -> Res<Value> {
    Kw::new("op_alerts_test", args, &[])?;
    // Dans la langue des alertes à venir (réglage), pas dans celle de la requête
    let (title, text) = scope(default_lang(), async {
        (
            t!("🔔 Test des alertes du hub", "🔔 Test of the hub's alerts"),
            t!("Les alertes du monitoring arriveront ici.", "Monitoring alerts will arrive here."),
        )
    })
    .await;
    a.metrics
        .send(&title, &text, metrics::BLUE)
        .await
        .map_err(|e| err!(alert_not_sent, "envoi impossible : {e}", "could not send: {e}"))?;
    Ok(serde_json::json!({ "ok": true }))
}
