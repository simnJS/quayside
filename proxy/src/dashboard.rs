//! Tableau de bord (`api@internal`, comme celui de Traefik) : routeurs, services, middlewares, certificats, erreurs
//! de configuration, sites fermés, compteurs. Lecture seule ; protégé par les middlewares de son routeur
//! (`sso@docker` sur traefik.example.com).

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode};
use serde_json::{Value, json};

use crate::model::Middleware;
use crate::req::{Body, full, redirect};
use crate::server::Shared;
use crate::table::Target;

pub fn serve(shared: &Arc<Shared>, req: &Request<Body>) -> Response<Body> {
    match req.uri().path() {
        "/" => redirect(StatusCode::FOUND, "/dashboard/"),
        "/api/rawdata" => {
            let mut r = Response::new(full(serde_json::to_vec_pretty(&rawdata(shared)).unwrap_or_default()));
            r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
            no_store(r)
        }
        "/dashboard" => redirect(StatusCode::FOUND, "/dashboard/"),
        "/dashboard/" => {
            let mut r = Response::new(full(html(&rawdata(shared))));
            r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
            r.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"),
            );
            no_store(r)
        }
        _ => crate::req::text(StatusCode::NOT_FOUND, "404 page not found"),
    }
}

fn no_store(mut r: Response<Body>) -> Response<Body> {
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Mémoire résidente du processus (Kio), d'après /proc
pub fn rss_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines().find_map(|l| l.strip_prefix("VmRSS:")).and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
}

fn kind(m: &Middleware) -> String {
    match m {
        Middleware::ForwardAuth(f) => format!("forwardauth → {}", f.address),
        Middleware::Headers(_) => "headers".into(),
        Middleware::RedirectRegex { replacement, .. } => format!("redirectregex → {replacement}"),
        Middleware::RedirectScheme { scheme, .. } => format!("redirectscheme → {scheme}"),
        Middleware::BasicAuth { users, .. } => format!("basicauth ({} user(s))", users.len()),
        Middleware::StripPrefix { prefixes } => format!("stripprefix {prefixes:?}"),
        Middleware::StripPrefixRegex { .. } => "stripprefixregex".into(),
        Middleware::AddPrefix { prefix } => format!("addprefix {prefix}"),
        Middleware::ReplacePath { path } => format!("replacepath {path}"),
        Middleware::ReplacePathRegex { .. } => "replacepathregex".into(),
        Middleware::Chain { middlewares } => format!("chain {middlewares:?}"),
        Middleware::IpAllowList { source_range, .. } => format!("ipallowlist {source_range:?}"),
        Middleware::RateLimit { average, burst, .. } => format!("ratelimit {average}/{burst}"),
        Middleware::InFlightReq { amount } => format!("inflightreq {amount}"),
        Middleware::Buffering { .. } => "buffering".into(),
        Middleware::Retry { attempts, .. } => format!("retry {attempts}"),
        Middleware::Compress => "compress".into(),
        Middleware::Invalid { reason } => format!("INVALID: {reason}"),
    }
}

pub fn rawdata(shared: &Shared) -> Value {
    let table = shared.table.load();
    let routers: Vec<Value> = table
        .routes
        .iter()
        .map(|r| {
            let (target, servers, closed) = match &r.target {
                Target::Upstream(u) => (
                    u.name.clone(),
                    u.servers.iter().map(|s| format!("{}://{} ({})", s.scheme, s.addr, s.container)).collect(),
                    None,
                ),
                Target::Dashboard => ("api@internal".into(), Vec::new(), None),
                Target::Noop => ("noop@internal".into(), Vec::new(), None),
                Target::Closed(why) => (String::new(), Vec::new(), Some(why.clone())),
            };
            let def = table.config.routers.get(&r.name);
            json!({
                "name": r.name,
                "rule": def.map(|d| d.rule.as_str()).unwrap_or_default(),
                "priority": r.priority,
                "service": target,
                "servers": servers,
                "middlewares": def.map(|d| d.middlewares.clone()).unwrap_or_default(),
                "sources": def.map(|d| d.sources.clone()).unwrap_or_default(),
                "closed": closed,
            })
        })
        .collect();
    let middlewares: Vec<Value> = table
        .config
        .middlewares
        .iter()
        .map(|(n, m)| json!({ "name": n, "type": kind(m), "invalid": matches!(m, Middleware::Invalid { .. }) }))
        .collect();
    let s = &shared.stats;
    json!({
        "routers": routers,
        "middlewares": middlewares,
        "errors": table.errors,
        "certificates": shared.certs.summary(),
        "closedSites": shared.sites.closed(),
        "stats": {
            "connections": s.connections.load(Ordering::Relaxed),
            "requests": s.requests.load(Ordering::Relaxed),
            "responses5xx": s.responses_5xx.load(Ordering::Relaxed),
            "reloads": s.reloads.load(Ordering::Relaxed),
            "uptimeSeconds": shared.started.elapsed().as_secs(),
            "rssKiB": rss_kib(),
        },
    })
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn html(d: &Value) -> String {
    let mut o = String::from(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'>\
         <title>Hub proxy</title><style>body{font:14px system-ui,sans-serif;margin:16px;color:#222;background:#fff}\
         table{border-collapse:collapse;width:100%;margin-bottom:24px}td,th{border-bottom:1px solid #ddd;padding:4px 6px;\
         text-align:left;vertical-align:top;word-break:break-word}code{font-size:12px}.ko{color:#b00020;font-weight:600}\
         @media(prefers-color-scheme:dark){body{background:#111;color:#ddd}td,th{border-color:#333}.ko{color:#ff6b81}}</style>\
         <h1>Hub proxy</h1>",
    );
    let st = &d["stats"];
    let _ = write!(
        o,
        "<p>{} connections · {} requests · {} 5xx responses · {} reloads · up for {} s · RAM {} KiB</p>",
        st["connections"], st["requests"], st["responses5xx"], st["reloads"], st["uptimeSeconds"], st["rssKiB"]
    );
    if let Some(errs) = d["errors"].as_array().filter(|e| !e.is_empty()) {
        o.push_str("<h2>Configuration errors</h2><ul>");
        for e in errs {
            let _ = write!(o, "<li class=ko>{}</li>", esc(e.as_str().unwrap_or_default()));
        }
        o.push_str("</ul>");
    }
    o.push_str("<h2>Routers</h2><table><tr><th>Name</th><th>Rule</th><th>Priority</th><th>Middlewares</th><th>Service</th></tr>");
    for r in d["routers"].as_array().into_iter().flatten() {
        let service = match r["closed"].as_str() {
            Some(why) => format!("<span class=ko>closed (503): {}</span>", esc(why)),
            None => format!(
                "{}<br><code>{}</code>",
                esc(r["service"].as_str().unwrap_or_default()),
                esc(&r["servers"].as_array().into_iter().flatten().filter_map(|s| s.as_str()).collect::<Vec<_>>().join(", "))
            ),
        };
        let mws: Vec<&str> = r["middlewares"].as_array().into_iter().flatten().filter_map(|m| m.as_str()).collect();
        let _ = write!(
            o,
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(r["name"].as_str().unwrap_or_default()),
            esc(r["rule"].as_str().unwrap_or_default()),
            r["priority"],
            esc(&mws.join(", ")),
            service
        );
    }
    o.push_str("</table><h2>Middlewares</h2><table><tr><th>Name</th><th>Type</th></tr>");
    for m in d["middlewares"].as_array().into_iter().flatten() {
        let cls = if m["invalid"].as_bool() == Some(true) { " class=ko" } else { "" };
        let _ = write!(
            o,
            "<tr><td>{}</td><td{cls}>{}</td></tr>",
            esc(m["name"].as_str().unwrap_or_default()),
            esc(m["type"].as_str().unwrap_or_default())
        );
    }
    o.push_str("</table><h2>Certificates</h2><table><tr><th>Names</th><th>Valid until</th><th>Renewed</th><th>Error</th></tr>");
    for c in d["certificates"].as_array().into_iter().flatten() {
        let names: Vec<&str> = c["domains"].as_array().into_iter().flatten().filter_map(|n| n.as_str()).collect();
        let _ = write!(
            o,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td class=ko>{}</td></tr>",
            esc(&names.join(", ")),
            esc(c["not_after"].as_str().filter(|d| !d.is_empty()).unwrap_or("no certificate")),
            if c["wanted"].as_bool() == Some(true) { "yes" } else { "no (not routed any more)" },
            esc(c["error"].as_str().unwrap_or_default())
        );
    }
    o.push_str("</table><h2>Closed sites</h2><p>");
    let closed: Vec<&str> = d["closedSites"].as_array().into_iter().flatten().filter_map(|h| h.as_str()).collect();
    o.push_str(&if closed.is_empty() { "none".to_string() } else { esc(&closed.join(", ")) });
    o.push_str("</p><p><a href='/api/rawdata'>JSON</a></p></html>");
    o
}
