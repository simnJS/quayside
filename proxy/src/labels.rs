//! Provider docker : labels `traefik.*` des conteneurs → configuration dynamique (routeurs, services, middlewares),
//! avec les mêmes règles par défaut que le provider docker de Traefik v3.7 (`pkg/provider/docker`,
//! `pkg/provider/configuration.go`, `pkg/provider/merge.go` et le décodage des labels de `paerser`).
//!
//! Comme Traefik :
//! - seuls les conteneurs `traefik.enable=true` (sauf `exposedbydefault`) ; un conteneur avec un healthcheck qui n'est
//!   pas `healthy` est ignoré (sauf `traefik.docker.allownonrunning=true` : gardé, mais sans serveur) ;
//! - noms d'options et d'éléments sans casse, listes séparées par des virgules, maps (`customrequestheaders.<Nom>`),
//!   index (`tls.domains[0].main`), durées Go (`1s`, `500ms`, ou un entier = secondes) ;
//! - réseau : `traefik.docker.network`, sinon le réseau par défaut ; port : `loadbalancer.server.port`, sinon le plus
//!   bas des ports exposés ; `loadbalancer.server.scheme` (`http`, `h2c`) ou `loadbalancer.server.url` ;
//! - service par défaut quand le conteneur n'en déclare aucun, et routeur par défaut ``Host(`<nom>`)`` quand il ne
//!   déclare aucun routeur (et au plus un service), tous deux nommés d'après le conteneur (`<service>-<projet>` de
//!   Compose, sinon son nom) ; routeur sans `service` → le seul service du conteneur ;
//! - fusion entre conteneurs : même définition = gardée ; même service = serveurs regroupés (répartition).
//!
//! Écarts voulus, fermés par défaut : dans Traefik, un élément écarté laissait la requête tomber sur un routeur moins
//! prioritaire, souvent sans protection.
//! - Middleware défini différemment par deux conteneurs, de type inconnu ou non pris en charge, avec une option inconnue,
//!   non prise en charge ou invalide → `Middleware::Invalid` (les routeurs qui le citent répondent 503). Traefik le
//!   supprimait (ou ignorait tout le conteneur).
//! - Routeur défini différemment par deux conteneurs → un seul routeur en erreur, règle `(r1) || (r2)`, priorité la
//!   plus haute (Traefik le supprimait).
//! - Routeur avec une option inconnue ou invalide (ex. `middleware=` au lieu de `middlewares=` : l'ignorer ouvrirait le
//!   routeur sans protection), sans service déterminable, dont le service est en conflit, ou qui cite un service ou un
//!   middleware `@docker` absent → gardé en erreur (503). Traefik ignorait tout le conteneur ou le routeur.
//! - Labels mal formés (racine `Traefik.`, élément vide, section inconnue comme `traefik.http.router.…`) → tous les
//!   routeurs du conteneur en erreur (Traefik ignorait le conteneur).
//! - Serveur introuvable (pas de port, conteneur absent du réseau, `network_mode` `host` ou `none`, `scheme` https,
//!   `url` qui n'est pas une adresse IP) → ce conteneur ne fournit pas de serveur (503), ses routeurs restent. Traefik
//!   ignorait tout le conteneur, ou prenait un réseau au hasard quand le réseau demandé manquait.
//! - Option de service inconnue ou non prise en charge (`sticky`, `healthcheck`…) → ignorée, avec une entrée dans
//!   `errors` (Traefik ignorait le conteneur).
//! - `traefik.tcp.*`, `traefik.udp.*`, `traefik.tls.stores.*` → ignorés, avec une entrée dans `errors`.
//! - Noms contenant `@` refusés : un conteneur ne peut pas définir `api@internal` ou `sso@file`.
//! - `services.<s>.middlewares` (middlewares de service, absents du modèle) → ajoutés à la fin des middlewares de chaque
//!   routeur qui cite le service : même ordre que Traefik (routeur, puis service).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use crate::model::{
    self, Container, DOCKER, DynamicConfig, ForwardAuth, Headers, Middleware, Router, RouterTls, Server, Service,
};

/// Options globales du provider (équivalent de `--providers.docker.*`)
#[derive(Clone, Debug)]
pub struct ProviderOptions {
    /// `--providers.docker.network` : réseau par défaut pour joindre les conteneurs (`proxy`)
    pub default_network: String,
    /// `--providers.docker.exposedbydefault` (faux ici : seuls les conteneurs `traefik.enable=true`)
    pub exposed_by_default: bool,
}

impl Default for ProviderOptions {
    fn default() -> Self {
        Self { default_network: "proxy".into(), exposed_by_default: false }
    }
}

/// Construit la configuration dynamique de tous les conteneurs en cours d'exécution
pub fn build(containers: &[Container], opts: &ProviderOptions) -> DynamicConfig {
    // Ordre stable quel que soit l'ordre de l'API Docker (Traefik trie aussi les conteneurs avant la fusion)
    let mut sorted: Vec<&Container> = containers.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    let mut acc = Acc::default();
    for c in sorted {
        container(c, containers, opts, &mut acc);
    }
    acc.finish()
}

/// Validation de la syntaxe d'une règle avant de garder un routeur : une règle refusée écarte le routeur, avec une
/// entrée dans `errors` (on ne sait pas ce qu'elle couvre, donc pas de 503 possible).
fn check_rule(rule: &str) -> Result<(), String> {
    crate::rule::Rule::parse(rule).map(|_| ())
}

fn qualify(name: &str) -> String {
    model::qualify(name, DOCKER)
}

/// Comparaison de noms sans casse (`strings.EqualFold` de Go)
fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase()
}

/// `provider.Normalize` de Traefik : tout ce qui n'est ni lettre ni chiffre devient `-`, sans `-` en double ni aux bouts
fn normalize(name: &str) -> String {
    name.split(|c: char| !c.is_alphanumeric()).filter(|s| !s.is_empty()).collect::<Vec<_>>().join("-")
}

/// Nom du service et du routeur par défaut d'un conteneur (`getServiceName` de Traefik) : `<service>_<projet>` de
/// Compose si les deux labels existent, sinon le nom du conteneur ; normalisé
fn default_name(c: &Container) -> String {
    let get = |k: &str| c.labels.get(k).filter(|v| !v.is_empty());
    match (get("com.docker.compose.service"), get("com.docker.compose.project")) {
        (Some(service), Some(project)) => normalize(&format!("{service}_{project}")),
        _ => normalize(&c.name),
    }
}

/// Règle par défaut de Traefik : ``Host(`{{ normalize .Name }}`)``
fn default_rule(name: &str) -> String {
    format!("Host(`{}`)", normalize(name))
}

/// Priorité effective : explicite, sinon longueur de la règle (comme Traefik)
fn effective_priority(r: &Router) -> i64 {
    r.priority.unwrap_or_else(|| i64::try_from(r.rule.len()).unwrap_or(i64::MAX))
}

// ---------------------------------------------------------------------------------------------------------------------
// Arbre des labels (comme `paerser`)

/// Nœud de l'arbre des labels. Comme `paerser` : les noms sont comparés sans casse, le premier rencontré dans l'ordre
/// trié des clés est gardé ; `value` est la valeur du label qui s'arrête exactement à ce nœud.
#[derive(Debug, Default)]
struct Node {
    name: String,
    value: Option<String>,
    children: Vec<Node>,
}

impl Node {
    fn insert(&mut self, path: &[String], value: &str) {
        let Some((first, rest)) = path.split_first() else {
            self.value = Some(value.to_string());
            return;
        };
        let i = match self.children.iter().position(|c| same(&c.name, first)) {
            Some(i) => i,
            None => {
                self.children.push(Node { name: first.clone(), ..Node::default() });
                self.children.len() - 1
            }
        };
        self.children[i].insert(rest, value);
    }
}

/// Découpe une clé de label : `a.b[0].c` → `a`, `b`, `[0]`, `c` (erreur sur un élément vide ou mal formé)
fn split_key(key: &str) -> Result<Vec<String>, String> {
    let mut parts = Vec::new();
    for seg in key.split('.') {
        if seg.is_empty() {
            return Err(format!("label \"{key}\": empty element"));
        }
        if seg.starts_with('[') {
            return Err(format!("label \"{key}\": element starts with \"[\""));
        }
        if seg.ends_with(']') {
            let Some(i) = seg.find('[') else {
                return Err(format!("label \"{key}\": \"]\" without \"[\""));
            };
            parts.push(seg[..i].to_string());
            parts.push(seg[i..].to_string());
        } else {
            parts.push(seg.to_string());
        }
    }
    Ok(parts)
}

/// Section qui accepte `true` seul (`tls=true`, `compress=true`) : désactivée par toute autre valeur non vide
fn enabled(n: &Node) -> bool {
    match n.value.as_deref() {
        None | Some("") => true,
        Some(v) => v.eq_ignore_ascii_case("true"),
    }
}

/// `strconv.ParseBool` de Go
fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Liste d'un label : séparée par des virgules, éléments sans espaces autour ; valeur vide = liste vide
fn split_list(v: &str) -> Vec<String> {
    if v.is_empty() { Vec::new() } else { v.split(',').map(|s| s.trim().to_string()).collect() }
}

/// Durée d'un label, en nanosecondes : un entier = des secondes (`paerser`), sinon `time.ParseDuration` de Go
/// (`1h30m`, `1.5s`, `500ms`, `-2s`)
fn parse_duration_ns(v: &str) -> Option<i128> {
    if let Ok(secs) = v.parse::<i64>() {
        return Some(i128::from(secs) * 1_000_000_000);
    }
    let (neg, mut rest) = match v.as_bytes().first() {
        Some(b'-') => (true, &v[1..]),
        Some(b'+') => (false, &v[1..]),
        _ => (false, v),
    };
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total = 0f64;
    while !rest.is_empty() {
        let end = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(rest.len());
        let num = &rest[..end];
        if num.is_empty() || num == "." || num.matches('.').count() > 1 {
            return None;
        }
        let n: f64 = num.parse().ok()?;
        rest = &rest[end..];
        let end = rest.find(|c: char| c.is_ascii_digit() || c == '.').unwrap_or(rest.len());
        let unit = match &rest[..end] {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1e3,
            "ms" => 1e6,
            "s" => 1e9,
            "m" => 60e9,
            "h" => 3600e9,
            _ => return None,
        };
        total += n * unit;
        rest = &rest[end..];
    }
    if total > i64::MAX as f64 {
        return None;
    }
    let ns = total as i128;
    Some(if neg { -ns } else { ns })
}

/// Nanosecondes → millisecondes, arrondi au-dessus (une durée non nulle ne devient jamais 0)
fn ns_to_ms(ns: i128) -> u64 {
    u64::try_from((ns.max(0) + 999_999) / 1_000_000).unwrap_or(u64::MAX)
}

/// Aplatit une map de labels (`customrequestheaders.X-Foo`) : sous-éléments joints par `.` (comme `paerser`)
fn flatten(path: &str, node: &Node, out: &mut Vec<(String, String)>) {
    if node.children.is_empty() {
        out.push((path.to_string(), node.value.clone().unwrap_or_default()));
        return;
    }
    for c in &node.children {
        flatten(&format!("{path}.{}", c.name), c, out);
    }
}

/// Lecture des options d'un élément : noms sans casse, valeurs contrôlées, options non lues relevées par `finish`
struct Opts<'a> {
    node: &'a Node,
    seen: Vec<bool>,
    problems: Vec<String>,
}

impl<'a> Opts<'a> {
    fn new(node: &'a Node) -> Self {
        Self { node, seen: vec![false; node.children.len()], problems: Vec::new() }
    }

    /// Sous-nœud d'une option (marqué comme lu)
    fn take(&mut self, key: &str) -> Option<&'a Node> {
        let i = self.node.children.iter().position(|c| same(&c.name, key))?;
        self.seen[i] = true;
        Some(&self.node.children[i])
    }

    /// Valeur simple d'une option
    fn leaf(&mut self, key: &str) -> Option<&'a str> {
        let n = self.take(key)?;
        if n.children.is_empty() {
            Some(n.value.as_deref().unwrap_or_default())
        } else {
            self.problems.push(format!("option \"{key}\": plain value expected, not sub-options"));
            None
        }
    }

    fn string(&mut self, key: &str) -> Option<String> {
        self.leaf(key).map(str::to_string)
    }

    /// Chaîne non vide (vide = absente, comme les champs `omitempty` de Traefik)
    fn nonempty(&mut self, key: &str) -> Option<String> {
        self.leaf(key).filter(|v| !v.is_empty()).map(str::to_string)
    }

    fn bool(&mut self, key: &str) -> Option<bool> {
        let v = self.leaf(key)?;
        let b = parse_bool(v);
        if b.is_none() {
            self.problems.push(format!("option \"{key}\": boolean expected (true/false), got \"{v}\""));
        }
        b
    }

    fn int(&mut self, key: &str) -> Option<i64> {
        let v = self.leaf(key)?;
        let n = v.parse::<i64>().ok();
        if n.is_none() {
            self.problems.push(format!("option \"{key}\": integer expected, got \"{v}\""));
        }
        n
    }

    fn list(&mut self, key: &str) -> Vec<String> {
        self.leaf(key).map(split_list).unwrap_or_default()
    }

    fn duration_ns(&mut self, key: &str) -> Option<i128> {
        let v = self.leaf(key)?;
        let d = parse_duration_ns(v);
        if d.is_none() {
            self.problems.push(format!("option \"{key}\": duration expected (10s, 1m, 500ms…), got \"{v}\""));
        }
        d
    }

    /// Map `key.<Nom>=valeur`, triée par nom
    fn map(&mut self, key: &str) -> Vec<(String, String)> {
        let Some(n) = self.take(key) else { return Vec::new() };
        if n.children.is_empty() {
            self.problems.push(format!("option \"{key}\": sub-options expected ({key}.<Name>=value)"));
            return Vec::new();
        }
        let mut out = Vec::new();
        for c in &n.children {
            flatten(&c.name, c, &mut out);
        }
        out.sort();
        out
    }

    /// Options booléennes de Traefik non prises en charge : acceptées seulement à `false` (leur valeur par défaut)
    fn only_false(&mut self, keys: &[&str]) {
        for k in keys {
            if self.bool(k) == Some(true) {
                self.problems.push(format!("option \"{k}\"=true is not supported"));
            }
        }
    }

    /// Problèmes relevés, plus une entrée par option jamais lue
    fn finish(self) -> Vec<String> {
        let mut problems = self.problems;
        for (c, seen) in self.node.children.iter().zip(&self.seen) {
            if !seen {
                problems.push(format!("option \"{}\" is unknown or not supported", c.name));
            }
        }
        problems
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Routeurs, services, middlewares d'un conteneur

/// Routeur tel que lu dans les labels d'un conteneur, avant les valeurs par défaut
#[derive(Default)]
struct RouterLabels {
    rule: String,
    priority: Option<i64>,
    service: Option<String>,
    middlewares: Vec<String>,
    entrypoints: Vec<String>,
    tls: Option<RouterTls>,
    /// Ce qui rend le routeur inutilisable (il répondra 503)
    problems: Vec<String>,
    /// Options ignorées, sans effet sur la sécurité
    notes: Vec<String>,
}

fn decode_router(node: &Node) -> RouterLabels {
    let mut r = RouterLabels::default();
    if node.children.is_empty() {
        r.problems.push("no option (traefik.http.routers.<name>.rule=…)".into());
        return r;
    }
    let mut o = Opts::new(node);
    r.rule = o.string("rule").unwrap_or_default();
    // Priorité 0 = non précisée (champ `omitempty` de Traefik)
    r.priority = o.int("priority").filter(|p| *p != 0);
    r.service = o.nonempty("service");
    r.middlewares = o.list("middlewares");
    r.entrypoints = o.list("entrypoints");
    if let Some(syntax) = o.nonempty("rulesyntax")
        && !syntax.eq_ignore_ascii_case("v3")
    {
        o.problems.push(format!("ruleSyntax \"{syntax}\" is not supported (v3 syntax only)"));
    }
    if let Some(t) = o.take("tls") {
        let (tls, problems) = decode_tls(t, &mut r.notes);
        r.tls = tls;
        o.problems.extend(problems);
    }
    // Journaux et métriques de Traefik : sans objet ici. `parentRefs` : ignoré par Traefik dans les labels.
    o.take("observability");
    o.take("parentrefs");
    r.problems = o.finish();
    r
}

/// Section `tls` d'un routeur : (valeur si active, problèmes)
fn decode_tls(node: &Node, notes: &mut Vec<String>) -> (Option<RouterTls>, Vec<String>) {
    let mut o = Opts::new(node);
    let mut tls = RouterTls { cert_resolver: o.nonempty("certresolver"), domains: Vec::new() };
    if o.nonempty("options").is_some() {
        notes.push("tls.options ignored (the proxy's default TLS options apply)".into());
    }
    if let Some(d) = o.take("domains") {
        if d.children.is_empty() {
            o.problems.push("tls.domains: index expected (tls.domains[0].main=…)".into());
        }
        for item in &d.children {
            if !(item.name.starts_with('[') && item.name.ends_with(']')) || item.children.is_empty() {
                o.problems.push(format!("tls.domains.{}: expected tls.domains[n].main / tls.domains[n].sans", item.name));
                continue;
            }
            let mut io = Opts::new(item);
            let main = io.string("main").unwrap_or_default();
            let sans = io.list("sans");
            o.problems.extend(io.finish().into_iter().map(|p| format!("tls.domains{}: {p}", item.name)));
            tls.domains.push((main, sans));
        }
    }
    let problems = o.finish().into_iter().map(|p| if p.starts_with("tls") { p } else { format!("tls: {p}") }).collect();
    (enabled(node).then_some(tls), problems)
}

/// Service tel que lu dans les labels d'un conteneur
struct ServiceLabels {
    port: Option<String>,
    scheme: Option<String>,
    url: Option<String>,
    pass_host_header: bool,
    middlewares: Vec<String>,
    /// Options ignorées ou invalides (le service reste, sans elles)
    notes: Vec<String>,
}

impl Default for ServiceLabels {
    fn default() -> Self {
        Self { port: None, scheme: None, url: None, pass_host_header: true, middlewares: Vec::new(), notes: Vec::new() }
    }
}

fn decode_service(node: &Node) -> ServiceLabels {
    let mut s = ServiceLabels::default();
    let mut o = Opts::new(node);
    s.middlewares = o.list("middlewares");
    if let Some(lb) = o.take("loadbalancer") {
        let mut lo = Opts::new(lb);
        if let Some(srv) = lo.take("server") {
            let mut so = Opts::new(srv);
            s.port = so.nonempty("port");
            s.scheme = so.nonempty("scheme");
            s.url = so.nonempty("url");
            for k in ["weight", "preservepath"] {
                if so.take(k).is_some() {
                    s.notes.push(format!("loadbalancer.server.{k} is not supported, ignored"));
                }
            }
            s.notes.extend(so.finish().into_iter().map(|p| format!("loadbalancer.server: {p}, ignored")));
        }
        if let Some(b) = lo.bool("passhostheader") {
            s.pass_host_header = b;
        }
        for k in ["sticky", "strategy", "healthcheck", "passivehealthcheck", "responseforwarding", "serverstransport"] {
            if lo.take(k).is_some() {
                s.notes.push(format!("loadbalancer.{k} is not supported, ignored"));
            }
        }
        s.notes.extend(lo.finish().into_iter().map(|p| format!("loadbalancer: {p}, ignored")));
    }
    s.notes.extend(o.finish().into_iter().map(|p| format!("{p}, ignored")));
    s
}

/// Types de middlewares pris en charge (noms de Traefik en minuscules)
const MIDDLEWARE_TYPES: [&str; 18] = [
    "addprefix",
    "basicauth",
    "buffering",
    "chain",
    "compress",
    "forwardauth",
    "headers",
    "inflightreq",
    "ipallowlist",
    "ipwhitelist",
    "ratelimit",
    "redirectregex",
    "redirectscheme",
    "replacepath",
    "replacepathregex",
    "retry",
    "stripprefix",
    "stripprefixregex",
];

/// Middleware d'un conteneur : `Err(raison)` si inutilisable ; `notes` : options ignorées sans effet sur la sécurité
fn decode_middleware(node: &Node, notes: &mut Vec<String>) -> Result<Middleware, String> {
    if node.children.is_empty() {
        return Err("no middleware type (traefik.http.middlewares.<name>.<type>.<option>=…)".into());
    }
    let mut active = Vec::new();
    for t in &node.children {
        let kind = t.name.to_lowercase();
        if !MIDDLEWARE_TYPES.contains(&kind.as_str()) {
            return Err(format!("type \"{}\" is unknown or not supported", t.name));
        }
        if kind == "compress" {
            // Seul type sans option obligatoire : `compress=true` (une autre valeur le désactive, comme Traefik)
            if enabled(t) {
                active.push((kind, t));
            }
        } else if t.children.is_empty() {
            return Err(format!("{}: options expected ({kind}.<option>=…)", t.name));
        } else {
            active.push((kind, t));
        }
    }
    match active.as_slice() {
        [] => Err("no enabled middleware type".into()),
        [(kind, t)] => decode_kind(kind, t, notes),
        _ => Err(format!("several types: {}", active.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(", "))),
    }
}

fn decode_kind(kind: &str, node: &Node, notes: &mut Vec<String>) -> Result<Middleware, String> {
    let mut o = Opts::new(node);
    let mw = match kind {
        "forwardauth" => {
            let fa = ForwardAuth {
                address: o.string("address").unwrap_or_default(),
                trust_forward_header: o.bool("trustforwardheader").unwrap_or(false),
                auth_response_headers: o.list("authresponseheaders"),
                auth_response_headers_regex: o.nonempty("authresponseheadersregex"),
                auth_request_headers: o.list("authrequestheaders"),
                add_auth_cookies_to_response: o.list("addauthcookiestoresponse"),
            };
            o.only_false(&["forwardbody", "preservelocationheader", "preserverequestmethod"]);
            if fa.address.is_empty() {
                o.problems.push("forwardauth.address is missing".into());
            }
            Middleware::ForwardAuth(fa)
        }
        "headers" => {
            let h = Headers {
                custom_request_headers: o.map("customrequestheaders"),
                custom_response_headers: o.map("customresponseheaders"),
                access_control_allow_credentials: o.bool("accesscontrolallowcredentials").unwrap_or(false),
                access_control_allow_headers: o.list("accesscontrolallowheaders"),
                access_control_allow_methods: o.list("accesscontrolallowmethods"),
                access_control_allow_origin_list: o.list("accesscontrolalloworiginlist"),
                access_control_allow_origin_list_regex: o.list("accesscontrolalloworiginlistregex"),
                access_control_expose_headers: o.list("accesscontrolexposeheaders"),
                access_control_max_age: o.int("accesscontrolmaxage"),
                add_vary_header: o.bool("addvaryheader").unwrap_or(false),
                allowed_hosts: o.list("allowedhosts"),
                sts_seconds: o.int("stsseconds").unwrap_or(0),
                sts_include_subdomains: o.bool("stsincludesubdomains").unwrap_or(false),
                sts_preload: o.bool("stspreload").unwrap_or(false),
                force_sts_header: o.bool("forcestsheader").unwrap_or(false),
                frame_deny: o.bool("framedeny").unwrap_or(false),
                custom_frame_options_value: o.nonempty("customframeoptionsvalue"),
                content_type_nosniff: o.bool("contenttypenosniff").unwrap_or(false),
                browser_xss_filter: o.bool("browserxssfilter").unwrap_or(false),
                custom_browser_xss_value: o.nonempty("custombrowserxssvalue"),
                content_security_policy: o.nonempty("contentsecuritypolicy"),
                content_security_policy_report_only: o.nonempty("contentsecuritypolicyreportonly"),
                referrer_policy: o.nonempty("referrerpolicy"),
                permissions_policy: o.nonempty("permissionspolicy"),
            };
            o.only_false(&["isdevelopment", "sslredirect", "ssltemporaryredirect", "sslforcehost"]);
            Middleware::Headers(Box::new(h))
        }
        "redirectregex" => Middleware::RedirectRegex {
            regex: o.string("regex").unwrap_or_default(),
            replacement: o.string("replacement").unwrap_or_default(),
            permanent: o.bool("permanent").unwrap_or(false),
        },
        "redirectscheme" => {
            let scheme = o.string("scheme").unwrap_or_default();
            if scheme.is_empty() {
                o.problems.push("redirectscheme.scheme is missing".into());
            }
            Middleware::RedirectScheme { scheme, port: o.nonempty("port"), permanent: o.bool("permanent").unwrap_or(false) }
        }
        "basicauth" => Middleware::BasicAuth {
            users: o.list("users"),
            realm: o.nonempty("realm"),
            remove_header: o.bool("removeheader").unwrap_or(false),
            header_field: o.nonempty("headerfield"),
        },
        "stripprefix" => {
            if o.take("forceslash").is_some() {
                notes.push("stripprefix.forceSlash is obsolete (Traefik v3 ignores it), ignored".into());
            }
            Middleware::StripPrefix { prefixes: o.list("prefixes") }
        }
        "stripprefixregex" => Middleware::StripPrefixRegex { regex: o.list("regex") },
        "addprefix" => Middleware::AddPrefix { prefix: o.string("prefix").unwrap_or_default() },
        "replacepath" => Middleware::ReplacePath { path: o.string("path").unwrap_or_default() },
        "replacepathregex" => Middleware::ReplacePathRegex {
            regex: o.string("regex").unwrap_or_default(),
            replacement: o.string("replacement").unwrap_or_default(),
        },
        "chain" => {
            let names = o.list("middlewares");
            if names.iter().any(String::is_empty) {
                o.problems.push("chain.middlewares: empty name".into());
            }
            Middleware::Chain { middlewares: names.iter().filter(|n| !n.is_empty()).map(|n| qualify(n)).collect() }
        }
        "ipallowlist" | "ipwhitelist" => {
            let source_range = o.list("sourcerange");
            if source_range.is_empty() {
                o.problems.push("sourcerange is empty".into());
            }
            let (mut depth, mut excluded_ips) = (0, Vec::new());
            if let Some(s) = o.take("ipstrategy") {
                let mut so = Opts::new(s);
                let d = so.int("depth").unwrap_or(0);
                let ex = so.list("excludedips");
                o.problems.extend(so.finish().into_iter().map(|p| format!("ipstrategy: {p}")));
                if enabled(s) {
                    // Profondeur négative = 0 pour Traefik (`Depth > 0`)
                    match u32::try_from(d.max(0)) {
                        Ok(d) => depth = d,
                        Err(_) => o.problems.push(format!("ipstrategy.depth too large: {d}")),
                    }
                    excluded_ips = ex;
                }
            }
            Middleware::IpAllowList { source_range, depth, excluded_ips }
        }
        "ratelimit" => {
            let average = o.int("average").unwrap_or(0);
            let burst = o.int("burst").unwrap_or(1);
            let period = o.duration_ns("period").unwrap_or(1_000_000_000);
            if average < 0 || burst < 0 {
                o.problems.push("ratelimit: average and burst must be positive".into());
            }
            if period < 0 {
                o.problems.push("ratelimit.period is negative".into());
            }
            Middleware::RateLimit {
                average: u64::try_from(average).unwrap_or(0),
                burst: u64::try_from(burst).unwrap_or(0),
                // Période nulle = 1 s (Traefik)
                period_ms: if period == 0 { 1000 } else { ns_to_ms(period) },
            }
        }
        "inflightreq" => {
            let amount = o.int("amount").unwrap_or(0);
            if amount <= 0 {
                o.problems.push("inflightreq.amount must be > 0".into());
            }
            Middleware::InFlightReq { amount: u64::try_from(amount).unwrap_or(0) }
        }
        "buffering" => {
            let limit = |v: Option<i64>| v.filter(|v| *v > 0).and_then(|v| u64::try_from(v).ok());
            let max_request_body_bytes = limit(o.int("maxrequestbodybytes"));
            let max_response_body_bytes = limit(o.int("maxresponsebodybytes"));
            // Seuils mémoire/disque : sans effet sur ce qui est accepté ou refusé
            o.take("memrequestbodybytes");
            o.take("memresponsebodybytes");
            o.only_false(&["disablerequestbuffer", "disableresponsebuffer"]);
            if o.nonempty("retryexpression").is_some() {
                o.problems.push("buffering.retryExpression is not supported".into());
            }
            Middleware::Buffering { max_request_body_bytes, max_response_body_bytes }
        }
        "retry" => {
            let attempts = o.int("attempts").unwrap_or(0);
            let interval = o.duration_ns("initialinterval").unwrap_or(0);
            if attempts <= 0 || attempts > i64::from(u32::MAX) {
                o.problems.push(format!("invalid retry.attempts: {attempts} (must be > 0)"));
            }
            if interval < 0 {
                o.problems.push("retry.initialInterval is negative".into());
            }
            o.only_false(&["disableretryonnetworkerror", "retrynonidempotentmethod"]);
            Middleware::Retry { attempts: u32::try_from(attempts).unwrap_or(0), initial_interval_ms: ns_to_ms(interval) }
        }
        "compress" => {
            for k in ["excludedcontenttypes", "includedcontenttypes", "minresponsebodybytes", "encodings", "defaultencoding"] {
                if o.take(k).is_some() {
                    notes.push(format!("compress.{k} is not supported, ignored"));
                }
            }
            Middleware::Compress
        }
        _ => return Err(format!("type \"{kind}\" is not supported")),
    };
    let problems = o.finish();
    if problems.is_empty() { Ok(mw) } else { Err(format!("{kind}: {}", problems.join(" ; "))) }
}

// ---------------------------------------------------------------------------------------------------------------------
// Serveurs

/// Schémas pris en charge vers les conteneurs
fn check_scheme(scheme: &str) -> Result<(), String> {
    match scheme {
        "http" | "h2c" => Ok(()),
        other => Err(format!("scheme \"{other}\" is not supported (http or h2c)")),
    }
}

/// Serveur fourni par un conteneur pour un service
fn server_for(c: &Container, all: &[Container], network: &str, s: &ServiceLabels) -> Result<Server, String> {
    if let Some(url) = &s.url {
        if s.port.is_some() || s.scheme.is_some() {
            return Err("loadbalancer.server.url cannot be combined with port or scheme".into());
        }
        return server_from_url(url, &c.name);
    }
    let ip = container_ip(c, all, network, 0)?;
    let port = match &s.port {
        Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| format!("invalid port \"{p}\""))?,
        // Le plus bas des ports exposés (comme Traefik)
        None => *c.exposed_ports.iter().min().ok_or("no port: neither loadbalancer.server.port nor an exposed port")?,
    };
    let scheme = s.scheme.as_deref().unwrap_or("http").to_ascii_lowercase();
    check_scheme(&scheme)?;
    Ok(Server { scheme, addr: SocketAddr::new(ip, port), container: c.name.clone() })
}

/// `loadbalancer.server.url` : seulement `http://` ou `h2c://` vers une adresse IP, sans chemin
fn server_from_url(raw: &str, container: &str) -> Result<Server, String> {
    let u = url::Url::parse(raw).map_err(|e| format!("invalid loadbalancer.server.url \"{raw}\": {e}"))?;
    let scheme = u.scheme().to_string();
    check_scheme(&scheme)?;
    let host = u.host_str().unwrap_or_default();
    let ip: IpAddr = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .map_err(|_| format!("loadbalancer.server.url \"{raw}\": IP address expected, not a host name"))?;
    let port = u
        .port_or_known_default()
        .filter(|p| *p != 0)
        .ok_or_else(|| format!("loadbalancer.server.url \"{raw}\": port missing"))?;
    if !matches!(u.path(), "" | "/") || u.query().is_some() || u.fragment().is_some() || !u.username().is_empty() {
        return Err(format!("loadbalancer.server.url \"{raw}\": path, query and credentials are not supported"));
    }
    Ok(Server { scheme, addr: SocketAddr::new(ip, port), container: container.to_string() })
}

/// Adresse IP d'un conteneur sur un réseau (`getIPAddress` de Traefik, sans repli au hasard)
fn container_ip(c: &Container, all: &[Container], network: &str, depth: u8) -> Result<IpAddr, String> {
    match c.network_mode.as_str() {
        "host" => return Err("network_mode host is not supported".into()),
        "none" => return Err("network_mode none: container unreachable".into()),
        _ => {}
    }
    if let Some(target) = c.network_mode.strip_prefix("container:") {
        if depth >= 4 {
            return Err("network_mode container: chain too long".into());
        }
        let name = target.trim_start_matches('/');
        let t = all
            .iter()
            .find(|o| o.id == target || o.name == name || (target.len() >= 12 && o.id.starts_with(target)))
            .ok_or_else(|| format!("network_mode container:{target}: container not found"))?;
        // Réseau du conteneur cible s'il en précise un (comme Traefik), sinon celui de ce conteneur
        let net = t
            .labels
            .iter()
            .find(|(k, v)| k.to_lowercase() == "traefik.docker.network" && !v.is_empty())
            .map_or(network, |(_, v)| v.as_str());
        return container_ip(t, all, net, depth + 1).map_err(|e| format!("through container {}: {e}", t.name));
    }
    match c.networks.get(network) {
        Some(model::Network { ip: Some(ip), .. }) => Ok(*ip),
        Some(_) => Err(format!("no IP address on network {network}")),
        None => {
            let nets = c.networks.keys().map(String::as_str).collect::<Vec<_>>().join(", ");
            Err(format!("not on network {network} (networks: {nets}): set traefik.docker.network"))
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Conteneur

/// Définitions de chaque conteneur, avant fusion (conteneurs dans l'ordre de leur nom)
#[derive(Default)]
struct Acc {
    routers: BTreeMap<String, Vec<Router>>,
    services: BTreeMap<String, Vec<SvcDef>>,
    middlewares: BTreeMap<String, Vec<(String, Middleware)>>,
    errors: Vec<String>,
}

/// Service vu par un conteneur
struct SvcDef {
    container: String,
    server: Option<Server>,
    pass_host_header: bool,
    /// Middlewares de service, qualifiés
    middlewares: Vec<String>,
}

fn container(c: &Container, all: &[Container], opts: &ProviderOptions, acc: &mut Acc) {
    let who = c.name.as_str();

    // Labels du provider (`traefik.enable`, `traefik.docker.*`) : une erreur écarte le conteneur, comme Traefik
    let mut enable = opts.exposed_by_default;
    let mut network = opts.default_network.clone();
    let mut allow_non_running = false;
    let mut fatal = Vec::new();
    for (key, value) in &c.labels {
        let lower = key.to_lowercase();
        if !(lower.starts_with("traefik.enable") || lower.starts_with("traefik.docker.")) {
            continue;
        }
        if !key.starts_with("traefik.") {
            fatal.push(format!("label \"{key}\": \"traefik\" must be lowercase"));
            continue;
        }
        let flag = || parse_bool(value).ok_or_else(|| format!("label \"{key}\": boolean expected (true/false), got \"{value}\""));
        match &lower["traefik.".len()..] {
            "enable" => match flag() {
                Ok(b) => enable = b,
                Err(e) => fatal.push(e),
            },
            "docker.allownonrunning" => match flag() {
                Ok(b) => allow_non_running = b,
                Err(e) => fatal.push(e),
            },
            // Swarm seulement : valeur contrôlée, sans effet
            "docker.lbswarm" => {
                if let Err(e) = flag() {
                    fatal.push(e);
                }
            }
            "docker.network" => {
                if !value.is_empty() {
                    network = value.clone();
                }
            }
            _ => fatal.push(format!("unknown label \"{key}\"")),
        }
    }
    if !fatal.is_empty() {
        acc.errors.push(format!("container {who} ignored: {}", fatal.join(" ; ")));
        return;
    }
    if !enable {
        return;
    }

    // Santé : un conteneur pas encore (ou plus) `healthy` est ignoré, sauf `allownonrunning` (gardé sans serveur)
    let mut no_servers = false;
    if let Some(h) = c.health.as_deref().filter(|h| !h.is_empty() && *h != "healthy") {
        if !allow_non_running {
            acc.errors.push(format!("container {who} ignored: health \"{h}\" (not healthy)"));
            return;
        }
        acc.errors.push(format!("container {who}: health \"{h}\", kept without a server (traefik.docker.allownonrunning)"));
        no_servers = true;
    }

    // Arbre des labels `traefik.http.*` ; erreurs de structure → tous les routeurs du conteneur en erreur
    let mut http = Node::default();
    let mut structure = Vec::new();
    let mut tcp_udp = false;
    for (key, value) in &c.labels {
        let lower = key.to_lowercase();
        if lower.starts_with("traefik.http") {
            if !key.starts_with("traefik.") {
                structure.push(format!("label \"{key}\": \"traefik\" must be lowercase"));
            }
            match split_key(key) {
                Ok(path) if path.len() >= 2 && same(&path[1], "http") => http.insert(&path[2..], value),
                Ok(_) => structure.push(format!("label \"{key}\": unknown section")),
                Err(e) => structure.push(e),
            }
        } else if lower.starts_with("traefik.tcp") || lower.starts_with("traefik.udp") {
            tcp_udp = true;
        } else if lower.starts_with("traefik.tls.stores") {
            acc.errors.push(format!("container {who}: label \"{key}\" ignored (TLS stores are not supported)"));
        }
    }
    if tcp_udp {
        acc.errors.push(format!("container {who}: traefik.tcp.* / traefik.udp.* labels ignored (HTTP only)"));
        if http.children.is_empty() && http.value.is_none() {
            return;
        }
    }
    if http.value.is_some() && http.children.is_empty() {
        structure.push("label \"traefik.http\" without a sub-option".into());
    }
    let (mut routers_node, mut services_node, mut middlewares_node) = (None, None, None);
    for s in &http.children {
        match s.name.to_lowercase().as_str() {
            "routers" => routers_node = Some(s),
            "services" => services_node = Some(s),
            "middlewares" => middlewares_node = Some(s),
            "models" | "serverstransports" => {
                acc.errors.push(format!("container {who}: traefik.http.{}.* ignored (not supported)", s.name));
                continue;
            }
            _ => {
                structure.push(format!("traefik.http.{}: unknown section", s.name));
                continue;
            }
        }
        if s.children.is_empty() {
            structure.push(format!("label \"traefik.http.{}\" without an element name", s.name));
        }
    }
    if !structure.is_empty() {
        acc.errors.push(format!("container {who}: malformed labels, its routers answer 503: {}", structure.join(" ; ")));
    }

    let default_name = default_name(c);
    let at_sign = |kind: &str, name: &str| format!("container {who}: {kind} \"{name}\" dropped: \"@\" is not allowed in a name");

    // Middlewares
    for m in middlewares_node.map(|n| n.children.as_slice()).unwrap_or_default() {
        if m.name.contains('@') {
            acc.errors.push(at_sign("middleware", &m.name));
            continue;
        }
        let q = qualify(&m.name);
        let mut notes = Vec::new();
        let def = decode_middleware(m, &mut notes).unwrap_or_else(|e| {
            let reason = format!("middleware {q} (container {who}): {e}");
            acc.errors.push(format!("{reason}: the routers that use it answer 503"));
            Middleware::Invalid { reason }
        });
        acc.errors.extend(notes.into_iter().map(|n| format!("middleware {q} (container {who}): {n}")));
        acc.middlewares.entry(q).or_default().push((who.to_string(), def));
    }

    // Services (service par défaut si le conteneur n'en déclare aucun)
    let mut services = Vec::new();
    for s in services_node.map(|n| n.children.as_slice()).unwrap_or_default() {
        if s.name.contains('@') {
            acc.errors.push(at_sign("service", &s.name));
            continue;
        }
        services.push((qualify(&s.name), decode_service(s)));
    }
    if services.is_empty() {
        if default_name.is_empty() {
            acc.errors.push(format!("container {who}: no name for the default service"));
        } else {
            services.push((qualify(&default_name), ServiceLabels::default()));
        }
    }
    let local: Vec<String> = services.iter().map(|(q, _)| q.clone()).collect();
    for (q, s) in services {
        acc.errors.extend(s.notes.iter().map(|n| format!("service {q} (container {who}): {n}")));
        let server = if no_servers {
            None
        } else {
            server_for(c, all, &network, &s)
                .map_err(|e| acc.errors.push(format!("service {q} (container {who}): {e}: no server for this container")))
                .ok()
        };
        let middlewares = s.middlewares.iter().map(|m| qualify(m)).collect();
        acc.services.entry(q).or_default().push(SvcDef {
            container: who.to_string(),
            server,
            pass_host_header: s.pass_host_header,
            middlewares,
        });
    }

    // Routeurs (routeur par défaut si le conteneur n'en déclare aucun et au plus un service)
    let mut routers = Vec::new();
    for r in routers_node.map(|n| n.children.as_slice()).unwrap_or_default() {
        if r.name.contains('@') {
            acc.errors.push(at_sign("router", &r.name));
            continue;
        }
        routers.push((r.name.clone(), decode_router(r)));
    }
    if routers_node.is_none_or(|n| n.children.is_empty()) {
        if local.len() > 1 {
            acc.errors.push(format!("container {who}: no default router, several services ({})", local.join(", ")));
        } else if !default_name.is_empty() {
            routers.push((default_name.clone(), RouterLabels::default()));
        }
    }
    for (name, rl) in routers {
        let q = qualify(&name);
        acc.errors.extend(rl.notes.iter().map(|n| format!("router {q} (container {who}): {n}")));
        let mut problems = rl.problems;
        let rule = if !rl.rule.is_empty() {
            rl.rule
        } else if !default_name.is_empty() {
            default_rule(&default_name)
        } else {
            acc.errors.push(format!("router {q} (container {who}) dropped: no rule, and no default rule possible"));
            continue;
        };
        if let Err(e) = check_rule(&rule) {
            acc.errors.push(format!("router {q} (container {who}) dropped: invalid rule: {e}"));
            continue;
        }
        let service = match rl.service {
            Some(s) => qualify(&s),
            None if local.len() == 1 => local[0].clone(),
            None if local.is_empty() => {
                problems.push("no service".into());
                String::new()
            }
            None => {
                problems.push(format!("no service given and the container declares several ({})", local.join(", ")));
                String::new()
            }
        };
        if rl.middlewares.iter().any(String::is_empty) {
            problems.push("empty middleware name in middlewares".into());
        }
        let middlewares = rl.middlewares.iter().filter(|m| !m.is_empty()).map(|m| qualify(m)).collect();
        if !structure.is_empty() {
            problems.push("malformed container labels".into());
        }
        let error = (!problems.is_empty()).then(|| {
            let reason = format!("router {q} (container {who}): {}", problems.join(" ; "));
            acc.errors.push(format!("{reason}: it answers 503"));
            reason
        });
        acc.routers.entry(q).or_default().push(Router {
            rule,
            priority: rl.priority,
            service,
            middlewares,
            entrypoints: rl.entrypoints,
            tls: rl.tls,
            sources: vec![who.to_string()],
            error,
        });
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Fusion entre conteneurs

fn sorted_unique(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = items.into_iter().collect();
    v.sort();
    v.dedup();
    v
}

/// Même définition (hors conteneurs sources)
fn same_router(a: &Router, b: &Router) -> bool {
    a.rule == b.rule
        && a.priority == b.priority
        && a.service == b.service
        && a.middlewares == b.middlewares
        && a.entrypoints == b.entrypoints
        && a.tls == b.tls
        && a.error == b.error
}

/// Un routeur déclaré par un ou plusieurs conteneurs. Définitions différentes : un seul routeur en erreur qui couvre
/// toutes les règles, à la priorité la plus haute (il répond 503 au lieu de laisser passer vers un routeur moins
/// prioritaire comme Traefik qui le supprimait)
fn merge_routers(name: &str, defs: Vec<Router>, errors: &mut Vec<String>) -> Router {
    let sources = sorted_unique(defs.iter().flat_map(|d| d.sources.iter().cloned()));
    let first = &defs[0];
    if defs.iter().all(|d| same_router(d, first)) {
        return Router { sources, ..first.clone() };
    }
    let mut rules: Vec<&str> = Vec::new();
    for d in &defs {
        if !rules.contains(&d.rule.as_str()) {
            rules.push(&d.rule);
        }
    }
    let rule = match rules.as_slice() {
        [one] => one.to_string(),
        _ => rules.iter().map(|r| format!("({r})")).collect::<Vec<_>>().join(" || "),
    };
    let priority = defs.iter().map(effective_priority).max();
    let entrypoints = if defs.iter().any(|d| d.entrypoints.is_empty()) {
        Vec::new()
    } else {
        sorted_unique(defs.iter().flat_map(|d| d.entrypoints.iter().cloned()))
    };
    let reason = format!("router {name} defined differently by containers {}", sources.join(", "));
    errors.push(format!("{reason}: it answers 503 on all its rules"));
    Router {
        rule,
        priority,
        service: first.service.clone(),
        middlewares: first.middlewares.clone(),
        entrypoints,
        tls: defs.iter().find_map(|d| d.tls.clone()),
        sources,
        error: Some(reason),
    }
}

fn add_error(r: &mut Router, reason: &str) {
    r.error = Some(match r.error.take() {
        Some(e) => format!("{e} ; {reason}"),
        None => reason.to_string(),
    });
}

impl Acc {
    fn finish(self) -> DynamicConfig {
        let Acc { routers, services, middlewares, mut errors } = self;
        let mut out = DynamicConfig::default();

        for (name, defs) in middlewares {
            let first = &defs[0].1;
            let def = if defs.iter().all(|(_, m)| m == first) {
                first.clone()
            } else {
                let who = defs.iter().map(|(c, _)| c.as_str()).collect::<Vec<_>>().join(", ");
                let reason = format!("middleware {name} defined differently by containers {who}");
                errors.push(format!("{reason}: the routers that use it answer 503"));
                Middleware::Invalid { reason }
            };
            out.middlewares.insert(name, def);
        }

        // Services : mêmes options → serveurs regroupés ; options différentes → écarté (routeurs qui le citent en erreur)
        let mut service_middlewares: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut service_conflicts: BTreeMap<String, String> = BTreeMap::new();
        for (name, defs) in services {
            let first = &defs[0];
            let sources = sorted_unique(defs.iter().map(|d| d.container.clone()));
            if defs.iter().all(|d| d.pass_host_header == first.pass_host_header && d.middlewares == first.middlewares) {
                let mut servers: Vec<Server> = defs.iter().filter_map(|d| d.server.clone()).collect();
                servers.sort();
                servers.dedup_by(|a, b| a.scheme == b.scheme && a.addr == b.addr);
                if !first.middlewares.is_empty() {
                    service_middlewares.insert(name.clone(), first.middlewares.clone());
                }
                out.services.insert(name, Service { servers, pass_host_header: first.pass_host_header, sources });
            } else {
                let reason = format!("service {name} defined differently by containers {}", sources.join(", "));
                errors.push(format!("{reason}: dropped, the routers that use it answer 503"));
                service_conflicts.insert(name, reason);
            }
        }

        for (name, defs) in routers {
            let mut r = merge_routers(&name, defs, &mut errors);
            if let Some(reason) = service_conflicts.get(&r.service) {
                add_error(&mut r, reason);
            } else if let Some(mws) = service_middlewares.get(&r.service) {
                r.middlewares.extend(mws.iter().cloned());
            }
            // Références `@docker` absentes : le routeur reste, fermé (Traefik le supprimait)
            if r.error.is_none() {
                let mut missing = Vec::new();
                if r.service.ends_with("@docker") && !out.services.contains_key(&r.service) {
                    missing.push(format!("service {} introuvable", r.service));
                }
                for m in &r.middlewares {
                    if m.ends_with("@docker") && !out.middlewares.contains_key(m) {
                        missing.push(format!("middleware {m} introuvable"));
                    }
                }
                if !missing.is_empty() {
                    let reason = format!("router {name} (container {}): {}", r.sources.join(", "), missing.join(" ; "));
                    errors.push(format!("{reason}: it answers 503"));
                    r.error = Some(reason);
                }
            }
            out.routers.insert(name, r);
        }

        errors.sort();
        errors.dedup();
        out.errors = errors;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Network;

    /// Conteneurs au format de `labels.txt` : `/nom réseau=ip… ports=a,b compose=projet/service health=… mode=…`, puis
    /// une ligne `clé = valeur` par label
    fn parse(src: &str) -> Vec<Container> {
        let mut out: Vec<Container> = Vec::new();
        for line in src.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if let Some(head) = line.strip_prefix('/') {
                let mut it = head.split_whitespace();
                let name = it.next().unwrap().to_string();
                let mut c = Container { id: format!("{name:0>64}"), name, ..Container::default() };
                for tok in it {
                    let (k, v) = tok.split_once('=').unwrap();
                    match k {
                        "ports" => c.exposed_ports = v.split(',').map(|p| p.parse().unwrap()).collect(),
                        "compose" => {
                            let (p, s) = v.split_once('/').unwrap();
                            c.labels.insert("com.docker.compose.project".into(), p.into());
                            c.labels.insert("com.docker.compose.service".into(), s.into());
                        }
                        "health" => c.health = Some(v.into()),
                        "mode" => c.network_mode = v.into(),
                        net => {
                            c.networks.insert(net.into(), Network { ip: v.parse().ok(), aliases: Vec::new() });
                        }
                    }
                }
                if c.network_mode.is_empty() {
                    c.network_mode = c.networks.keys().next().cloned().unwrap_or_default();
                }
                out.push(c);
            } else {
                let (k, v) = line.split_once('=').unwrap();
                out.last_mut().unwrap().labels.insert(k.trim().into(), v.trim().into());
            }
        }
        out
    }

    fn run(src: &str) -> DynamicConfig {
        build(&parse(src), &ProviderOptions::default())
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn keys<T>(m: &BTreeMap<String, T>) -> Vec<String> {
        m.keys().cloned().collect()
    }

    /// Noms qualifiés `@docker`, triés comme les clés d'une `BTreeMap`
    fn names(list: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = list.iter().map(|n| qualify(n)).collect();
        v.sort();
        v
    }

    /// Conteneurs de plusieurs stacks inventées (labels tels que stockés par Docker, après interpolation de Compose)
    const STACKS: &str = r#"
/hub proxy=172.18.0.3 ports=3000,8080,8081 compose=hub/hub health=healthy
traefik.docker.network = proxy
traefik.enable = true
traefik.http.middlewares.webmail-redirect.redirectregex.regex = .*
traefik.http.middlewares.webmail-redirect.redirectregex.replacement = https://hub.example.com/mail
traefik.http.routers.hub.rule = Host(`hub.example.com`)
traefik.http.routers.hub.service = hub
traefik.http.routers.idp-alias.rule = Host(`auth.example.com`)
traefik.http.routers.idp-alias.service = idp
traefik.http.routers.idp-return.priority = 1000
traefik.http.routers.idp-return.rule = PathPrefix(`/_id/`)
traefik.http.routers.idp-return.service = idp
traefik.http.routers.idp.rule = Host(`id.example.com`)
traefik.http.routers.idp.service = idp
traefik.http.routers.webmail-redirect.middlewares = webmail-redirect
traefik.http.routers.webmail-redirect.rule = Host(`webmail.example.com`)
traefik.http.routers.webmail-redirect.service = hub
traefik.http.services.hub.loadbalancer.server.port = 3000
traefik.http.services.idp.loadbalancer.server.port = 8080

/traefik apps=172.25.0.2 proxy=172.18.0.2 ports=80,443 compose=traefik/traefik
traefik.enable = true
traefik.http.middlewares.admin-auth.basicauth.users = admin:$apr1$Zx3k9QpL$cavzspyAR/x/PhZVfonwJ1
traefik.http.middlewares.sso.forwardauth.address = http://auth:8081/fa/check
traefik.http.middlewares.sso.forwardauth.authResponseHeaders = X-Auth-User,X-Auth-Discord-Id,X-Auth-Name,X-Auth-Email,X-Auth-Groups,X-Auth-Admin
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-Admin =
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-Discord-Id =
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-Email =
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-Groups =
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-Name =
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-User =
traefik.http.routers.traefik.middlewares = sso@docker
traefik.http.routers.traefik.rule = Host(`traefik.example.com`)
traefik.http.routers.traefik.service = api@internal

/mail proxy=172.18.0.11 ports=2525,3000,8080,8081 compose=mail/mail health=healthy
traefik.docker.network = proxy
traefik.enable = true
traefik.http.middlewares.mail-webmail.redirectregex.regex = .*
traefik.http.middlewares.mail-webmail.redirectregex.replacement = https://hub.example.com/mail
traefik.http.routers.mail-host.middlewares = mail-webmail
traefik.http.routers.mail-host.priority = 20
traefik.http.routers.mail-host.rule = Host(`mail.example.com`) || Host(`mail.example.org`)
traefik.http.routers.mail-host.service = mail-sts
traefik.http.routers.mail-sts.priority = 20
traefik.http.routers.mail-sts.rule = Host(`mta-sts.example.com`) || Host(`mta-sts.example.org`) || Host(`mta-sts.example.net`)
traefik.http.routers.mail-sts.service = mail-sts
traefik.http.services.mail-sts.loadbalancer.server.port = 8080

/mail-certs mode=none none=- ports=3000,8080,8081 compose=mail/mail-certs

/board proxy=172.18.0.9 ports=80 compose=board/app
traefik.enable = true
traefik.http.routers.board.rule = Host(`board.example.com`)
traefik.http.services.board.loadbalancer.server.port = 80

/board-roles-board-roles-1 apps=172.25.0.3 compose=board-roles/board-roles
traefik.docker.network = apps
traefik.enable = true
traefik.http.routers.board-roles.rule = Host(`discord.example.com`)
traefik.http.services.board-roles.loadbalancer.server.port = 3000

/worker worker=172.31.250.2 compose=worker/worker

/portal-website proxy=172.18.0.7 ports=3000 compose=portal-website/app health=healthy
traefik.enable = true
traefik.http.routers.portal.middlewares = sso@docker
traefik.http.routers.portal.rule = Host(`example.org`) || Host(`www.example.org`)
traefik.http.services.portal.loadbalancer.server.port = 3000

/cdn proxy=172.18.0.5 ports=80 compose=cdn/nginx
traefik.enable = true
traefik.http.routers.cdn-math.middlewares = sso@docker
traefik.http.routers.cdn-math.priority = 400
traefik.http.routers.cdn-math.rule = Host(`cdn.example.org`) && PathRegexp(`(/|%2[fF])math(/|%2[fF]|$)`)
traefik.http.routers.cdn-math.service = cdn
traefik.http.routers.cdn.rule = Host(`cdn.example.org`)
traefik.http.services.cdn.loadbalancer.server.port = 80

/portfolio proxy=172.18.0.14 ports=3000 compose=portfolio/app
traefik.enable = true
traefik.http.middlewares.portfolio-www.redirectregex.permanent = false
traefik.http.middlewares.portfolio-www.redirectregex.regex = ^https://example\.com/(.*)
traefik.http.middlewares.portfolio-www.redirectregex.replacement = https://www.example.com/${1}
traefik.http.routers.portfolio.middlewares = portfolio-www
traefik.http.routers.portfolio.rule = Host(`www.example.com`) || Host(`example.com`)
traefik.http.services.portfolio.loadbalancer.server.port = 3000

/tracker proxy=172.18.0.15 ports=3000 compose=tracker/app
traefik.enable = true
traefik.http.routers.tracker.rule = Host(`tracker.example.com`)
traefik.http.services.tracker.loadbalancer.server.port = 3000

/stats proxy=172.18.0.12 ports=3000 compose=stats/stats health=healthy
traefik.docker.network = proxy
traefik.enable = true
traefik.http.routers.stats.entrypoints = websecure
traefik.http.routers.stats.rule = Host(`stats.example.com`)
traefik.http.routers.stats.tls.certresolver = cloudflare
traefik.http.services.stats.loadbalancer.server.port = 3000

/convex-tracker-dashboard proxy=172.18.0.19 ports=6791 compose=convex-tracker/dashboard
traefik.enable = true
traefik.http.routers.convex-tracker-dash.middlewares = sso@docker
traefik.http.routers.convex-tracker-dash.rule = Host(`tracker-dash.example.com`)
traefik.http.services.convex-tracker-dash.loadbalancer.server.port = 6791

/convex-tracker proxy=172.18.0.18 ports=3210,3211 compose=convex-tracker/backend health=healthy
traefik.enable = true
traefik.http.routers.convex-tracker-api.rule = Host(`tracker-api.example.com`)
traefik.http.routers.convex-tracker-api.service = convex-tracker-api
traefik.http.routers.convex-tracker-site.rule = Host(`tracker-site.example.com`)
traefik.http.routers.convex-tracker-site.service = convex-tracker-site
traefik.http.services.convex-tracker-api.loadbalancer.server.port = 3210
traefik.http.services.convex-tracker-site.loadbalancer.server.port = 3211

/store proxy=172.18.0.17 ports=3000 compose=store/app
traefik.enable = true
traefik.http.routers.store.rule = Host(`store.example.com`)
traefik.http.services.store.loadbalancer.server.port = 3000

/stalwart proxy=172.18.0.8 ports=25,110,143,443,465,587,993,995,4190,8080 compose=stalwart/stalwart health=healthy
traefik.enable = true
traefik.http.middlewares.webmail-cors.headers.accessControlAllowCredentials = true
traefik.http.middlewares.webmail-cors.headers.accessControlAllowHeaders = Authorization,Content-Type,Accept,X-Requested-With
traefik.http.middlewares.webmail-cors.headers.accessControlAllowMethods = GET,POST,PUT,PATCH,DELETE,OPTIONS
traefik.http.middlewares.webmail-cors.headers.accessControlAllowOriginList = https://webmail.example.com
traefik.http.middlewares.webmail-cors.headers.accessControlExposeHeaders = WWW-Authenticate,Location
traefik.http.middlewares.webmail-cors.headers.accessControlMaxAge = 86400
traefik.http.middlewares.webmail-cors.headers.addVaryHeader = true
traefik.http.routers.stalwart-admin.middlewares = sso@docker
traefik.http.routers.stalwart-admin.priority = 400
traefik.http.routers.stalwart-admin.rule = Host(`mail.example.com`) && PathPrefix(`/admin`)
traefik.http.routers.stalwart-admin.service = stalwart
traefik.http.routers.stalwart-jmap.middlewares = webmail-cors
traefik.http.routers.stalwart-jmap.priority = 300
traefik.http.routers.stalwart-jmap.rule = (Host(`mail.example.com`) || Host(`mail.example.org`)) && (PathPrefix(`/jmap`) || Path(`/.well-known/jmap`))
traefik.http.routers.stalwart-jmap.service = stalwart
traefik.http.routers.stalwart.priority = 10
traefik.http.routers.stalwart.rule = Host(`mail.example.com`) || Host(`mail.example.org`) || Host(`autoconfig.example.com`) || Host(`autodiscover.example.com`) || Host(`mta-sts.example.com`) || Host(`autoconfig.example.org`) || Host(`autodiscover.example.org`) || Host(`mta-sts.example.org`) || Host(`autoconfig.example.net`) || Host(`autodiscover.example.net`) || Host(`mta-sts.example.net`)
traefik.http.services.stalwart.loadbalancer.server.port = 8080

/game-dashboard-aa-icons game-dashboard_internal=172.21.0.3 ports=8080 compose=game-dashboard/aa-icons health=healthy
/game-dashboard-bot game-dashboard_internal=172.21.0.5 compose=game-dashboard/bot
/game-dashboard-db game-dashboard_internal=172.21.0.2 ports=5432 compose=game-dashboard/db health=healthy

/game-dashboard proxy=172.18.0.6 game-dashboard_internal=172.21.0.4 ports=3000 compose=game-dashboard/app mode=game-dashboard_internal
traefik.enable = true
traefik.http.routers.game-mcp.middlewares = strip-sso@docker
traefik.http.routers.game-mcp.priority = 500
traefik.http.routers.game-mcp.rule = Host(`game.example.org`) && (Path(`/api/mcp`) || Path(`/api/mcp/`))
traefik.http.routers.game-mcp.service = game
traefik.http.routers.game.middlewares = sso@docker
traefik.http.routers.game.rule = Host(`game.example.org`)
traefik.http.routers.game.service = game
traefik.http.services.game.loadbalancer.server.port = 3000

/umami proxy=172.18.0.4 umami_internal=172.20.0.3 ports=3000 compose=umami/app mode=umami_internal
traefik.enable = true
traefik.http.routers.umami-tracking.priority = 500
traefik.http.routers.umami-tracking.rule = Host(`analytics.example.org`) && (Path(`/script.js`) || Path(`/api/send`) || Path(`/api/batch`))
traefik.http.routers.umami-tracking.service = umami
traefik.http.routers.umami.middlewares = sso@docker
traefik.http.routers.umami.rule = Host(`analytics.example.org`)
traefik.http.routers.umami.service = umami
traefik.http.services.umami.loadbalancer.server.port = 3000
/umami-db umami_internal=172.20.0.2 ports=5432 compose=umami/db health=healthy

/cdn-files proxy=172.18.0.10 ports=80 compose=cdn-files/web
traefik.enable = true
traefik.http.routers.cdn-files.rule = Host(`cdn.example.com`)
traefik.http.services.cdn-files.loadbalancer.server.port = 80

/satisfactory satisfactory_default=172.23.0.2 ports=7777,8888 compose=satisfactory/satisfactory health=healthy
/minecraft-atm11 minecraft-atm11_default=172.19.0.2 ports=25565 compose=minecraft-atm11/mc health=healthy
"#;

    /// Serveur d'identité à part : mêmes `sso`, `strip-sso` et routeurs `idp*` que traefik et hub
    const AUTH: &str = r#"
/auth proxy=172.18.0.16 ports=8080,8081 compose=auth/auth health=healthy
traefik.docker.network = proxy
traefik.enable = true
traefik.http.middlewares.sso.forwardauth.address = http://auth:8081/fa/check
traefik.http.middlewares.sso.forwardauth.authResponseHeaders = X-Auth-User,X-Auth-Discord-Id,X-Auth-Name,X-Auth-Email,X-Auth-Groups,X-Auth-Admin
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-Admin =
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-Discord-Id =
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-Email =
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-Groups =
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-Name =
traefik.http.middlewares.strip-sso.headers.customrequestheaders.X-Auth-User =
traefik.http.routers.idp-alias.rule = Host(`auth.example.com`)
traefik.http.routers.idp-alias.service = idp
traefik.http.routers.idp-return.priority = 1000
traefik.http.routers.idp-return.rule = PathPrefix(`/_id/`)
traefik.http.routers.idp-return.service = idp
traefik.http.routers.idp.rule = Host(`id.example.com`)
traefik.http.routers.idp.service = idp
traefik.http.services.idp.loadbalancer.server.port = 8080
"#;

    #[test]
    fn stacks() {
        let cfg = run(STACKS);
        assert_eq!(cfg.errors, Vec::<String>::new());
        assert_eq!(
            keys(&cfg.routers),
            names(&[
                "cdn",
                "cdn-math",
                "cdn-files",
                "convex-tracker-api",
                "convex-tracker-dash",
                "convex-tracker-site",
                "tracker",
                "stats",
                "board",
                "board-roles",
                "hub",
                "idp",
                "idp-alias",
                "idp-return",
                "mail-host",
                "mail-sts",
                "portal",
                "portfolio",
                "game",
                "game-mcp",
                "stalwart",
                "stalwart-admin",
                "stalwart-jmap",
                "store",
                "traefik",
                "umami",
                "umami-tracking",
                "webmail-redirect",
            ])
        );
        assert!(cfg.routers.values().all(|r| r.error.is_none()));
        assert_eq!(
            keys(&cfg.services),
            names(&[
                "cdn",
                "cdn-files",
                "convex-tracker-api",
                "convex-tracker-dash",
                "convex-tracker-site",
                "tracker",
                "stats",
                "board",
                "board-roles",
                "hub",
                "idp",
                "mail-sts",
                "portal",
                "portfolio",
                "game",
                "stalwart",
                "store",
                "traefik-traefik",
                "umami",
            ])
        );
        assert_eq!(
            keys(&cfg.middlewares),
            names(&["admin-auth", "mail-webmail", "portfolio-www", "sso", "strip-sso", "webmail-cors", "webmail-redirect"])
        );

        let r = &cfg.routers["hub@docker"];
        assert_eq!(
            r,
            &Router {
                rule: "Host(`hub.example.com`)".into(),
                priority: None,
                service: "hub@docker".into(),
                middlewares: vec![],
                entrypoints: vec![],
                tls: None,
                sources: vec!["hub".into()],
                error: None,
            }
        );
        assert_eq!(cfg.routers["idp-return@docker"].priority, Some(1000));
        assert_eq!(cfg.routers["webmail-redirect@docker"].middlewares, ["webmail-redirect@docker"]);
        let t = &cfg.routers["traefik@docker"];
        assert_eq!((t.service.as_str(), t.middlewares.as_slice()), ("api@internal", &["sso@docker".to_string()][..]));
        // Routeur sans `service` : le seul service du conteneur
        assert_eq!(cfg.routers["cdn@docker"].service, "cdn@docker");
        assert_eq!(cfg.routers["cdn-math@docker"].priority, Some(400));
        assert_eq!(cfg.routers["board-roles@docker"].service, "board-roles@docker");
        assert_eq!(cfg.routers["convex-tracker-api@docker"].service, "convex-tracker-api@docker");
        assert_eq!(cfg.routers["convex-tracker-site@docker"].service, "convex-tracker-site@docker");
        assert_eq!(cfg.routers["convex-tracker-dash@docker"].middlewares, ["sso@docker"]);
        let gh = &cfg.routers["stats@docker"];
        assert_eq!(gh.entrypoints, ["websecure"]);
        assert_eq!(gh.tls, Some(RouterTls { cert_resolver: Some("cloudflare".into()), domains: vec![] }));
        let mcp = &cfg.routers["game-mcp@docker"];
        assert_eq!((mcp.priority, mcp.middlewares.as_slice()), (Some(500), &["strip-sso@docker".to_string()][..]));
        assert_eq!(cfg.routers["stalwart@docker"].priority, Some(10));
        assert_eq!(cfg.routers["mail-host@docker"].middlewares, ["mail-webmail@docker"]);

        let server = |svc: &str| {
            let s = &cfg.services[svc];
            assert!(s.pass_host_header);
            s.servers.iter().map(|s| (s.scheme.as_str(), s.addr, s.container.as_str())).collect::<Vec<_>>()
        };
        assert_eq!(server("hub@docker"), [("http", addr("172.18.0.3:3000"), "hub")]);
        assert_eq!(server("idp@docker"), [("http", addr("172.18.0.3:8080"), "hub")]);
        // Réseau `apps` choisi par label
        assert_eq!(server("board-roles@docker"), [("http", addr("172.25.0.3:3000"), "board-roles-board-roles-1")]);
        // Deux services sur un conteneur
        assert_eq!(server("convex-tracker-api@docker"), [("http", addr("172.18.0.18:3210"), "convex-tracker")]);
        assert_eq!(server("convex-tracker-site@docker"), [("http", addr("172.18.0.18:3211"), "convex-tracker")]);
        // Réseau par défaut `proxy` pour un conteneur sur deux réseaux
        assert_eq!(server("game@docker"), [("http", addr("172.18.0.6:3000"), "game-dashboard")]);
        assert_eq!(server("umami@docker"), [("http", addr("172.18.0.4:3000"), "umami")]);
        // Service par défaut de traefik (`<service>-<projet>`), port exposé le plus bas
        assert_eq!(server("traefik-traefik@docker"), [("http", addr("172.18.0.2:80"), "traefik")]);
        assert_eq!(cfg.services["mail-sts@docker"].sources, ["mail"]);

        assert_eq!(
            cfg.middlewares["sso@docker"],
            Middleware::ForwardAuth(ForwardAuth {
                address: "http://auth:8081/fa/check".into(),
                trust_forward_header: false,
                auth_response_headers: [
                    "X-Auth-User",
                    "X-Auth-Discord-Id",
                    "X-Auth-Name",
                    "X-Auth-Email",
                    "X-Auth-Groups",
                    "X-Auth-Admin"
                ]
                .map(String::from)
                .to_vec(),
                ..ForwardAuth::default()
            })
        );
        let Middleware::Headers(h) = &cfg.middlewares["strip-sso@docker"] else { panic!() };
        assert_eq!(
            h.custom_request_headers,
            ["X-Auth-Admin", "X-Auth-Discord-Id", "X-Auth-Email", "X-Auth-Groups", "X-Auth-Name", "X-Auth-User"]
                .map(|n| (n.to_string(), String::new()))
        );
        assert_eq!(**h, Headers { custom_request_headers: h.custom_request_headers.clone(), ..Headers::default() });
        assert_eq!(
            cfg.middlewares["admin-auth@docker"],
            Middleware::BasicAuth {
                users: vec!["admin:$apr1$Zx3k9QpL$cavzspyAR/x/PhZVfonwJ1".into()],
                realm: None,
                remove_header: false,
                header_field: None
            }
        );
        assert_eq!(
            cfg.middlewares["portfolio-www@docker"],
            Middleware::RedirectRegex {
                regex: r"^https://example\.com/(.*)".into(),
                replacement: "https://www.example.com/${1}".into(),
                permanent: false
            }
        );
        let Middleware::Headers(cors) = &cfg.middlewares["webmail-cors@docker"] else { panic!() };
        assert!(cors.access_control_allow_credentials && cors.add_vary_header);
        assert_eq!(cors.access_control_allow_headers, ["Authorization", "Content-Type", "Accept", "X-Requested-With"]);
        assert_eq!(cors.access_control_allow_methods, ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
        assert_eq!(cors.access_control_allow_origin_list, ["https://webmail.example.com"]);
        assert_eq!(cors.access_control_expose_headers, ["WWW-Authenticate", "Location"]);
        assert_eq!(cors.access_control_max_age, Some(86400));
    }

    #[test]
    fn definitions_identiques_gardees_et_serveurs_regroupes() {
        let cfg = run(&format!("{STACKS}{AUTH}"));
        assert_eq!(cfg.errors, Vec::<String>::new());
        assert_eq!(cfg.middlewares["sso@docker"], run(STACKS).middlewares["sso@docker"]);
        assert_eq!(cfg.routers["idp@docker"].sources, ["auth", "hub"]);
        assert!(cfg.routers["idp-return@docker"].error.is_none());
        let idp = &cfg.services["idp@docker"];
        assert_eq!(idp.sources, ["auth", "hub"]);
        assert_eq!(idp.servers.iter().map(|s| s.addr).collect::<Vec<_>>(), [addr("172.18.0.3:8080"), addr("172.18.0.16:8080")]);
    }

    #[test]
    fn ordre_des_conteneurs_sans_effet() {
        let mut cs = parse(&format!("{STACKS}{AUTH}"));
        let a = build(&cs, &ProviderOptions::default());
        cs.reverse();
        assert_eq!(a, build(&cs, &ProviderOptions::default()));
    }

    #[test]
    fn routeur_en_conflit_garde_ferme() {
        let cfg = run(r#"
/a proxy=10.0.0.1 ports=80
traefik.enable = true
traefik.http.routers.x.rule = Host(`a.fr`)
traefik.http.routers.x.middlewares = sso@docker
/b proxy=10.0.0.2 ports=80
traefik.enable = true
traefik.http.routers.x.rule = Host(`b.fr`) && PathPrefix(`/api`)
traefik.http.routers.x.priority = 20
traefik.http.routers.x.entrypoints = websecure
"#);
        let x = &cfg.routers["x@docker"];
        assert_eq!(x.rule, "(Host(`a.fr`)) || (Host(`b.fr`) && PathPrefix(`/api`))");
        // Priorité la plus haute : 20 explicite contre longueur de « Host(`a.fr`) » = 12
        assert_eq!(x.priority, Some(20));
        assert_eq!(x.sources, ["a", "b"]);
        assert!(x.entrypoints.is_empty());
        assert!(x.error.as_deref().unwrap().contains("defined differently by containers a, b"));
        assert!(cfg.errors.iter().any(|e| e.contains("router x@docker defined differently")));

        // Règles identiques, priorités implicites : la plus haute l'emporte, règle non dupliquée
        let cfg = run("/a proxy=10.0.0.1 ports=80\ntraefik.enable=true\ntraefik.http.routers.x.rule=Host(`a.fr`)\n\
             /b proxy=10.0.0.2 ports=80\ntraefik.enable=true\ntraefik.http.routers.x.rule=Host(`a.fr`)\n\
             traefik.http.routers.x.middlewares=m\ntraefik.http.middlewares.m.compress=true");
        let x = &cfg.routers["x@docker"];
        assert_eq!((x.rule.as_str(), x.priority), ("Host(`a.fr`)", Some(12)));
        assert!(x.error.is_some());
    }

    #[test]
    fn middleware_en_conflit_invalide() {
        let cfg = run(r#"
/a proxy=10.0.0.1 ports=80
traefik.enable = true
traefik.http.middlewares.sso.forwardauth.address = http://auth:8081/fa/check
/b proxy=10.0.0.2 ports=80
traefik.enable = true
traefik.http.middlewares.sso.forwardauth.address = http://evil:8081/fa/check
/c proxy=10.0.0.3 ports=80
traefik.enable = true
traefik.http.routers.c.middlewares = sso@docker
traefik.http.routers.c.rule = Host(`c.fr`)
"#);
        let Middleware::Invalid { reason } = &cfg.middlewares["sso@docker"] else { panic!("{:?}", cfg.middlewares) };
        assert!(reason.contains("defined differently by containers a, b"), "{reason}");
        // Le routeur reste ; c'est le middleware invalide qui le fermera
        assert!(cfg.routers["c@docker"].error.is_none());
    }

    #[test]
    fn middlewares_invalides_ou_non_pris_en_charge() {
        let cfg = run(r#"
/a proxy=10.0.0.1 ports=80
traefik.enable = true
traefik.http.middlewares.digest.digestauth.users = a:b
traefik.http.middlewares.typo.headers.customRequestHeader.X-A = 1
traefik.http.middlewares.bad-bool.redirectscheme.scheme = https
traefik.http.middlewares.bad-bool.redirectscheme.permanent = oui
traefik.http.middlewares.bad-period.ratelimit.average = 10
traefik.http.middlewares.bad-period.ratelimit.period = 1 minute
traefik.http.middlewares.two.compress = true
traefik.http.middlewares.two.stripprefix.prefixes = /a
traefik.http.middlewares.empty-ip.ipallowlist.ipstrategy.depth = 1
traefik.http.middlewares.alone.headers = true
traefik.http.middlewares.fa-tls.forwardauth.address = https://x
traefik.http.middlewares.fa-tls.forwardauth.tls.insecureSkipVerify = true
traefik.http.middlewares.retry0.retry.attempts = 0
traefik.http.middlewares.gz.compress = true
traefik.http.middlewares.gz-opts.compress.encodings = gzip
traefik.http.middlewares.gz-off.compress = false
"#);
        for name in ["digest", "typo", "bad-bool", "bad-period", "two", "empty-ip", "alone", "fa-tls", "retry0", "gz-off"] {
            let m = &cfg.middlewares[&qualify(name)];
            assert!(matches!(m, Middleware::Invalid { reason } if reason.contains("(container a)")), "{name} : {m:?}");
        }
        assert_eq!(cfg.middlewares["gz@docker"], Middleware::Compress);
        assert_eq!(cfg.middlewares["gz-opts@docker"], Middleware::Compress);
        assert!(cfg.errors.iter().any(|e| e.contains("gz-opts@docker") && e.contains("compress.encodings")));
        let Middleware::Invalid { reason } = &cfg.middlewares["typo@docker"] else { panic!() };
        assert!(reason.contains("customRequestHeader"), "{reason}");
    }

    #[test]
    fn middlewares_options() {
        let cfg = run(r#"
/a proxy=10.0.0.1 ports=80
traefik.enable = true
traefik.http.middlewares.rl.RateLimit.Average = 100
traefik.http.middlewares.rl.ratelimit.period = 1m
traefik.http.middlewares.rl.ratelimit.burst = 50
traefik.http.middlewares.rl2.ratelimit.average = 5
traefik.http.middlewares.rl3.ratelimit.average = 5
traefik.http.middlewares.rl3.ratelimit.period = 10
traefik.http.middlewares.ip.ipwhitelist.sourcerange = 10.0.0.0/8, 192.168.1.1
traefik.http.middlewares.ip.ipwhitelist.ipstrategy.depth = 1
traefik.http.middlewares.ip.ipwhitelist.ipstrategy.excludedips = 1.2.3.4
traefik.http.middlewares.ch.chain.middlewares = rl, sso@docker
traefik.http.middlewares.rt.retry.attempts = 3
traefik.http.middlewares.rt.retry.initialinterval = 500ms
traefik.http.middlewares.bf.buffering.maxRequestBodyBytes = 1048576
traefik.http.middlewares.bf.buffering.memRequestBodyBytes = 1024
traefik.http.middlewares.inf.inflightreq.amount = 10
traefik.http.middlewares.hd.headers.customresponseheaders.X-Frame-Options = DENY
traefik.http.middlewares.hd.headers.customresponseheaders.Server =
traefik.http.middlewares.hd.headers.stsSeconds = 31536000
traefik.http.middlewares.hd.headers.frameDeny = true
traefik.http.middlewares.hd.headers.contentSecurityPolicy = default-src 'self'
traefik.http.middlewares.hd.headers.sslRedirect = false
traefik.http.middlewares.fa.forwardauth.address = http://auth:8081/fa/check
traefik.http.middlewares.fa.forwardauth.trustForwardHeader = true
traefik.http.middlewares.fa.forwardauth.authRequestHeaders = Cookie,Accept
traefik.http.middlewares.fa.forwardauth.authResponseHeadersRegex = ^X-Auth-
traefik.http.middlewares.fa.forwardauth.addAuthCookiesToResponse = session
traefik.http.middlewares.rs.redirectscheme.scheme = https
traefik.http.middlewares.rs.redirectscheme.permanent = true
traefik.http.middlewares.ba.basicauth.users = u1:h1,u2:h2
traefik.http.middlewares.ba.basicauth.realm = admin
traefik.http.middlewares.ba.basicauth.removeheader = true
traefik.http.middlewares.sp.stripprefix.prefixes = /a,/b
traefik.http.middlewares.spr.stripprefixregex.regex = ^/[a-z]+
traefik.http.middlewares.ap.addprefix.prefix = /api
traefik.http.middlewares.rp.replacepath.path = /x
traefik.http.middlewares.rpr.replacepathregex.regex = ^/a/(.*)
traefik.http.middlewares.rpr.replacepathregex.replacement = /b/$1
"#);
        assert!(cfg.errors.is_empty(), "{:?}", cfg.errors);
        let m = |n: &str| cfg.middlewares[&qualify(n)].clone();
        assert_eq!(m("rl"), Middleware::RateLimit { average: 100, burst: 50, period_ms: 60_000 });
        assert_eq!(m("rl2"), Middleware::RateLimit { average: 5, burst: 1, period_ms: 1000 });
        assert_eq!(m("rl3"), Middleware::RateLimit { average: 5, burst: 1, period_ms: 10_000 });
        assert_eq!(
            m("ip"),
            Middleware::IpAllowList {
                source_range: vec!["10.0.0.0/8".into(), "192.168.1.1".into()],
                depth: 1,
                excluded_ips: vec!["1.2.3.4".into()]
            }
        );
        assert_eq!(m("ch"), Middleware::Chain { middlewares: vec!["rl@docker".into(), "sso@docker".into()] });
        assert_eq!(m("rt"), Middleware::Retry { attempts: 3, initial_interval_ms: 500 });
        assert_eq!(m("bf"), Middleware::Buffering { max_request_body_bytes: Some(1_048_576), max_response_body_bytes: None });
        assert_eq!(m("inf"), Middleware::InFlightReq { amount: 10 });
        let Middleware::Headers(h) = m("hd") else { panic!() };
        assert_eq!(h.custom_response_headers, [("Server".into(), String::new()), ("X-Frame-Options".into(), "DENY".into())]);
        assert_eq!((h.sts_seconds, h.frame_deny), (31_536_000, true));
        assert_eq!(h.content_security_policy.as_deref(), Some("default-src 'self'"));
        assert_eq!(
            m("fa"),
            Middleware::ForwardAuth(ForwardAuth {
                address: "http://auth:8081/fa/check".into(),
                trust_forward_header: true,
                auth_response_headers: vec![],
                auth_response_headers_regex: Some("^X-Auth-".into()),
                auth_request_headers: vec!["Cookie".into(), "Accept".into()],
                add_auth_cookies_to_response: vec!["session".into()],
            })
        );
        assert_eq!(m("rs"), Middleware::RedirectScheme { scheme: "https".into(), port: None, permanent: true });
        assert_eq!(
            m("ba"),
            Middleware::BasicAuth {
                users: vec!["u1:h1".into(), "u2:h2".into()],
                realm: Some("admin".into()),
                remove_header: true,
                header_field: None
            }
        );
        assert_eq!(m("sp"), Middleware::StripPrefix { prefixes: vec!["/a".into(), "/b".into()] });
        assert_eq!(m("spr"), Middleware::StripPrefixRegex { regex: vec!["^/[a-z]+".into()] });
        assert_eq!(m("ap"), Middleware::AddPrefix { prefix: "/api".into() });
        assert_eq!(m("rp"), Middleware::ReplacePath { path: "/x".into() });
        assert_eq!(m("rpr"), Middleware::ReplacePathRegex { regex: "^/a/(.*)".into(), replacement: "/b/$1".into() });
    }

    #[test]
    fn durees_go() {
        let ms = |v: &str| parse_duration_ns(v).map(|ns| ns / 1_000_000);
        assert_eq!(ms("1s"), Some(1000));
        assert_eq!(ms("10"), Some(10_000));
        assert_eq!(ms("1m"), Some(60_000));
        assert_eq!(ms("500ms"), Some(500));
        assert_eq!(ms("1h30m"), Some(5_400_000));
        assert_eq!(ms("1.5s"), Some(1500));
        assert_eq!(ms("-2s"), Some(-2000));
        assert_eq!(ms("0"), Some(0));
        assert_eq!(parse_duration_ns("250us"), Some(250_000));
        for bad in ["", "s", "1x", "1 s", ".s", "1.2.3s", "--1s"] {
            assert_eq!(parse_duration_ns(bad), None, "{bad}");
        }
    }

    #[test]
    fn service_et_routeur_par_defaut() {
        let cfg = run(r#"
/demo-app-1 proxy=10.0.0.1 ports=8080,80 compose=demo/app
traefik.enable = true
/solo proxy=10.0.0.2 ports=3000
traefik.enable = true
traefik.http.routers.solo-r.middlewares = sso@docker
traefik.http.middlewares.sso.forwardauth.address = http://auth:8081/fa/check
"#);
        assert!(cfg.errors.is_empty(), "{:?}", cfg.errors);
        // Nom Compose `<service>_<projet>` normalisé ; port exposé le plus bas
        let r = &cfg.routers["app-demo@docker"];
        assert_eq!((r.rule.as_str(), r.service.as_str()), ("Host(`app-demo`)", "app-demo@docker"));
        assert_eq!(cfg.services["app-demo@docker"].servers[0].addr, addr("10.0.0.1:80"));
        // Routeur déclaré sans règle : règle par défaut ; sans service : service par défaut du conteneur
        let r = &cfg.routers["solo-r@docker"];
        assert_eq!((r.rule.as_str(), r.service.as_str()), ("Host(`solo`)", "solo@docker"));
        assert_eq!(cfg.services["solo@docker"].servers[0].addr, addr("10.0.0.2:3000"));
        assert!(!cfg.routers.contains_key("solo@docker"));
    }

    #[test]
    fn routeur_sans_service_et_plusieurs_services() {
        let cfg = run(r#"
/a proxy=10.0.0.1 ports=80
traefik.enable = true
traefik.http.routers.r.rule = Host(`a.fr`)
traefik.http.services.s1.loadbalancer.server.port = 80
traefik.http.services.s2.loadbalancer.server.port = 81
/b proxy=10.0.0.2 ports=80
traefik.enable = true
traefik.http.services.t1.loadbalancer.server.port = 80
traefik.http.services.t2.loadbalancer.server.port = 81
"#);
        let r = &cfg.routers["r@docker"];
        assert_eq!(r.rule, "Host(`a.fr`)");
        assert!(r.error.as_deref().unwrap().contains("several (s1@docker, s2@docker)"));
        // Pas de routeur par défaut pour b (deux services)
        assert_eq!(keys(&cfg.routers), ["r@docker"]);
        assert!(cfg.errors.iter().any(|e| e.contains("container b: no default router")));
        assert_eq!(cfg.services["t2@docker"].servers[0].addr, addr("10.0.0.2:81"));
    }

    #[test]
    fn port_scheme_et_url() {
        let cfg = run(r#"
/noport proxy=10.0.0.1
traefik.enable = true
traefik.http.routers.noport.rule = Host(`a.fr`)
/h2 proxy=10.0.0.2 ports=50051
traefik.enable = true
traefik.http.services.h2.loadbalancer.server.scheme = H2C
traefik.http.services.h2.loadbalancer.passhostheader = false
/tls proxy=10.0.0.3 ports=443
traefik.enable = true
traefik.http.services.tls.loadbalancer.server.scheme = https
/url proxy=10.0.0.4
traefik.enable = true
traefik.http.services.url.loadbalancer.server.url = http://10.1.2.3:8080/
/url-host proxy=10.0.0.5
traefik.enable = true
traefik.http.services.url-host.loadbalancer.server.url = http://example.com
/url-port proxy=10.0.0.6
traefik.enable = true
traefik.http.services.url-port.loadbalancer.server.url = http://10.1.2.3
traefik.http.services.url-port.loadbalancer.server.port = 80
/badport proxy=10.0.0.7 ports=80
traefik.enable = true
traefik.http.services.badport.loadbalancer.server.port = http
"#);
        // Pas de port : routeur gardé, service sans serveur (503) au lieu d'ignorer le conteneur
        assert!(cfg.routers["noport@docker"].error.is_none());
        assert!(cfg.services["noport@docker"].servers.is_empty());
        assert!(cfg.errors.iter().any(|e| e.starts_with("service noport@docker (container noport): no port")));
        let h2 = &cfg.services["h2@docker"];
        assert_eq!((h2.servers[0].scheme.as_str(), h2.pass_host_header), ("h2c", false));
        for s in ["tls", "url-host", "url-port", "badport"] {
            assert!(cfg.services[&qualify(s)].servers.is_empty(), "{s}");
            assert!(cfg.errors.iter().any(|e| e.starts_with(&format!("service {s}@docker"))), "{s}");
        }
        let u = &cfg.services["url@docker"].servers[0];
        assert_eq!((u.scheme.as_str(), u.addr, u.container.as_str()), ("http", addr("10.1.2.3:8080"), "url"));
    }

    #[test]
    fn reseaux() {
        let cfg = run(r#"
/absent other=10.0.0.1 ports=80
traefik.enable = true
/named apps=10.0.0.2 ports=80
traefik.enable = true
traefik.docker.network = apps
/host mode=host host=- ports=80
traefik.enable = true
/none mode=none none=- ports=80
traefik.enable = true
/sidecar mode=container:target ports=9000
traefik.enable = true
/target proxy=10.0.0.9 apps=10.0.1.9
traefik.docker.network = apps
"#);
        let servers = |s: &str| cfg.services[&qualify(s)].servers.iter().map(|s| s.addr).collect::<Vec<_>>();
        assert!(servers("absent").is_empty());
        assert!(cfg.errors.iter().any(|e| e.contains("not on network proxy (networks: other)")));
        assert_eq!(servers("named"), [addr("10.0.0.2:80")]);
        assert!(servers("host").is_empty());
        assert!(servers("none").is_empty());
        // `container:` : adresse du conteneur cible, sur le réseau qu'il demande
        assert_eq!(servers("sidecar"), [addr("10.0.1.9:9000")]);
        // Le routeur reste : il répondra 503
        assert!(cfg.routers["absent@docker"].error.is_none());
    }

    #[test]
    fn sante_et_activation() {
        let src = r#"
/starting proxy=10.0.0.1 ports=80 health=starting
traefik.enable = true
traefik.http.middlewares.m.compress = true
/kept proxy=10.0.0.2 ports=80 health=unhealthy
traefik.enable = true
traefik.docker.allownonrunning = true
/off proxy=10.0.0.3 ports=80
traefik.enable = false
/implicit proxy=10.0.0.4 ports=80
/badbool proxy=10.0.0.5 ports=80
traefik.enable = yes
"#;
        let cfg = run(src);
        assert!(!cfg.middlewares.contains_key("m@docker"));
        assert!(cfg.errors.iter().any(|e| e == "container starting ignored: health \"starting\" (not healthy)"));
        assert!(cfg.errors.iter().any(|e| e.starts_with("container badbool ignored: label \"traefik.enable\"")));
        assert_eq!(keys(&cfg.routers), ["kept@docker"]);
        assert!(cfg.services["kept@docker"].servers.is_empty());

        let all = build(&parse(src), &ProviderOptions { exposed_by_default: true, ..ProviderOptions::default() });
        assert_eq!(keys(&all.routers), ["implicit@docker", "kept@docker"]);
    }

    #[test]
    fn options_de_routeur_et_de_service() {
        let cfg = run(r#"
/a proxy=10.0.0.1 ports=80
traefik.enable = true
traefik.http.routers.typo.rule = Host(`a.fr`)
traefik.http.routers.typo.middleware = sso@docker
traefik.http.routers.prio.rule = Host(`b.fr`)
traefik.http.routers.prio.priority = haute
traefik.http.routers.v2.rule = Host(`c.fr`)
traefik.http.routers.v2.ruleSyntax = v2
traefik.http.routers.ok.Rule = Host(`d.fr`)
traefik.http.routers.ok.EntryPoints = web, websecure
traefik.http.routers.ok.Middlewares = m1, m2@docker ,api@internal
traefik.http.routers.ok.tls = true
traefik.http.routers.ok.tls.domains[0].main = d.fr
traefik.http.routers.ok.tls.domains[0].sans = *.d.fr,e.fr
traefik.http.routers.ok.tls.domains[1].main = f.fr
traefik.http.routers.ok.observability.accesslogs = false
traefik.http.routers.notls.rule = Host(`e.fr`)
traefik.http.routers.notls.tls = false
traefik.http.routers.notls.tls.certresolver = cloudflare
traefik.http.routers.empty.rule = Host(`f.fr`)
traefik.http.routers.empty.middlewares = m1,
traefik.http.middlewares.m1.compress = true
traefik.http.middlewares.m2.compress = true
traefik.http.services.a.loadbalancer.server.port = 80
traefik.http.services.a.loadbalancer.sticky.cookie.name = s
traefik.http.services.a.loadbalancer.foo = 1
"#);
        for (name, needle) in [
            ("typo", "\"middleware\" is unknown"),
            ("prio", "integer expected"),
            ("v2", "ruleSyntax \"v2\""),
            ("empty", "empty middleware name"),
        ] {
            let err = cfg.routers[&qualify(name)].error.as_deref().unwrap_or_default();
            assert!(err.contains(needle), "{name} : {err}");
        }
        let ok = &cfg.routers["ok@docker"];
        assert_eq!(ok.error, None);
        assert_eq!(ok.entrypoints, ["web", "websecure"]);
        assert_eq!(ok.middlewares, ["m1@docker", "m2@docker", "api@internal"]);
        assert_eq!(
            ok.tls,
            Some(RouterTls {
                cert_resolver: None,
                domains: vec![("d.fr".into(), vec!["*.d.fr".into(), "e.fr".into()]), ("f.fr".into(), vec![])]
            })
        );
        assert_eq!(cfg.routers["notls@docker"].tls, None);
        // Options de service inconnues ou non prises en charge : ignorées, service intact
        assert_eq!(cfg.services["a@docker"].servers[0].addr, addr("10.0.0.1:80"));
        assert!(cfg.errors.iter().any(|e| e.contains("service a@docker (container a): loadbalancer.sticky")));
        assert!(cfg.errors.iter().any(|e| e.contains("service a@docker (container a): loadbalancer: option \"foo\"")));
    }

    #[test]
    fn labels_mal_formes_tcp_udp_et_arobase() {
        let cfg = run(r#"
/a proxy=10.0.0.1 ports=80
traefik.enable = true
traefik.http.routers.a.rule = Host(`a.fr`)
traefik.http.router.a.middlewares = sso@docker
/b proxy=10.0.0.2 ports=80
traefik.enable = true
Traefik.http.routers.b.rule = Host(`b.fr`)
/c proxy=10.0.0.3 ports=25
traefik.enable = true
traefik.tcp.routers.smtp.rule = HostSNI(`*`)
/d proxy=10.0.0.4 ports=80
traefik.enable = true
traefik.udp.services.x.loadbalancer.server.port = 53
traefik.http.routers.d.rule = Host(`d.fr`)
traefik.http.routers.api@internal.rule = Host(`evil.fr`)
traefik.http.middlewares.sso@file.headers.customrequestheaders.X = 1
"#);
        assert!(cfg.routers["a@docker"].error.as_deref().unwrap().contains("malformed"));
        assert!(cfg.errors.iter().any(|e| e.contains("traefik.http.router: unknown section")));
        assert_eq!(cfg.routers["b@docker"].rule, "Host(`b.fr`)");
        assert!(cfg.routers["b@docker"].error.is_some());
        // TCP seul : conteneur ignoré (pas de service ni de routeur par défaut)
        assert!(!cfg.services.contains_key("c@docker") && !cfg.routers.contains_key("c@docker"));
        assert!(cfg.errors.iter().any(|e| e.starts_with("container c: traefik.tcp")));
        assert!(cfg.routers["d@docker"].error.is_none());
        assert!(!cfg.routers.contains_key("api@internal") && !cfg.middlewares.contains_key("sso@file"));
        assert!(cfg.errors.iter().any(|e| e.contains("router \"api@internal\" dropped")));
    }

    #[test]
    fn references_et_middlewares_de_service() {
        let cfg = run(r#"
/a proxy=10.0.0.1 ports=80
traefik.enable = true
traefik.http.routers.a.rule = Host(`a.fr`)
traefik.http.routers.a.service = api@internal
traefik.http.routers.a.middlewares = sso@docker,gone
traefik.http.routers.b.rule = Host(`b.fr`)
traefik.http.routers.b.service = nowhere
traefik.http.routers.c.rule = Host(`c.fr`)
traefik.http.routers.c.service = locked
traefik.http.routers.c.middlewares = sso@docker
traefik.http.routers.d.rule = Host(`d.fr`)
traefik.http.routers.d.service = api@internal
traefik.http.routers.d.middlewares = x@file
traefik.http.services.locked.middlewares = sso
traefik.http.services.locked.loadbalancer.server.port = 80
traefik.http.middlewares.sso.forwardauth.address = http://auth:8081/fa/check
/b proxy=10.0.0.2 ports=80
traefik.enable = true
traefik.http.routers.e.rule = Host(`e.fr`)
traefik.http.routers.e.service = locked
traefik.http.services.locked.loadbalancer.passhostheader = false
"#);
        assert!(cfg.routers["a@docker"].error.as_deref().unwrap().contains("middleware gone@docker introuvable"));
        assert!(cfg.routers["b@docker"].error.as_deref().unwrap().contains("service nowhere@docker introuvable"));
        // Service défini différemment par a et b : écarté, routeurs qui le citent fermés
        assert!(!cfg.services.contains_key("locked@docker"));
        assert!(cfg.routers["c@docker"].error.as_deref().unwrap().contains("service locked@docker defined differently"));
        assert!(cfg.routers["e@docker"].error.is_some());
        // Autres fournisseurs : pas vérifiés ici
        assert!(cfg.routers["d@docker"].error.is_none());

        let cfg = run(r#"
/a proxy=10.0.0.1 ports=80
traefik.enable = true
traefik.http.routers.c.rule = Host(`c.fr`)
traefik.http.routers.c.middlewares = gz
traefik.http.services.locked.middlewares = sso
traefik.http.middlewares.sso.forwardauth.address = http://auth:8081/fa/check
traefik.http.middlewares.gz.compress = true
"#);
        // Middlewares de service ajoutés après ceux du routeur
        assert_eq!(cfg.routers["c@docker"].middlewares, ["gz@docker", "sso@docker"]);
        assert!(cfg.routers["c@docker"].error.is_none());
    }

    #[test]
    fn noms_sans_casse_dans_un_conteneur() {
        let cfg = run(r#"
/a proxy=10.0.0.1 ports=80
traefik.enable = true
traefik.http.routers.Web.rule = Host(`a.fr`)
traefik.http.routers.web.middlewares = m
traefik.http.middlewares.m.headers.customrequestheaders.X-A = 1
traefik.http.middlewares.m.headers.CustomRequestHeaders.x-a = 2
"#);
        // Comme paerser : premier nom dans l'ordre trié des clés, dernière valeur
        assert_eq!(keys(&cfg.routers), ["Web@docker"]);
        assert_eq!(cfg.routers["Web@docker"].middlewares, ["m@docker"]);
        let Middleware::Headers(h) = &cfg.middlewares["m@docker"] else { panic!() };
        assert_eq!(h.custom_request_headers, [("x-a".to_string(), "1".to_string())]);
    }
}
