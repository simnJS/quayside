//! Modèle partagé entre les modules : conteneurs vus par l'API Docker, et configuration dynamique (routeurs, services,
//! middlewares) tirée de leurs labels `traefik.*`, comme le provider docker de Traefik v3.
//!
//! Les noms sont qualifiés par leur fournisseur, comme dans Traefik : `hub@docker`, `sso@docker`, `api@internal`.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

/// Fournisseur des éléments tirés des labels Docker
pub const DOCKER: &str = "docker";
/// Fournisseur des éléments propres au proxy (`api@internal` = tableau de bord, `noop@internal`)
pub const INTERNAL: &str = "internal";

/// Conteneur en cours d'exécution, réduit à ce que lit le proxy (`GET /containers/<id>/json`)
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Container {
    pub id: String,
    /// Nom sans le `/` initial (`hub`, `board-roles-board-roles-1`)
    pub name: String,
    pub labels: BTreeMap<String, String>,
    /// Réseaux du conteneur : nom du réseau → adresse et alias
    pub networks: BTreeMap<String, Network>,
    /// Ports TCP exposés (`Config.ExposedPorts`, ex. `80/tcp`), triés, sans doublon
    pub exposed_ports: Vec<u16>,
    /// `HostConfig.NetworkMode` : `bridge`, `host`, `none`, `container:<id>`, ou nom de réseau
    pub network_mode: String,
    /// `State.Health.Status` : `None` sans healthcheck, sinon `healthy`, `unhealthy` ou `starting`
    pub health: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Network {
    pub ip: Option<IpAddr>,
    pub aliases: Vec<String>,
}

/// Configuration dynamique complète, reconstruite à chaque changement des conteneurs
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DynamicConfig {
    /// Clé : nom qualifié (`hub@docker`)
    pub routers: BTreeMap<String, Router>,
    pub services: BTreeMap<String, Service>,
    pub middlewares: BTreeMap<String, Middleware>,
    /// Éléments écartés et pourquoi (labels invalides, définitions contradictoires…), pour les journaux et le tableau
    /// de bord. Un routeur écarté n'existe pas ; un middleware invalide existe en `Middleware::Invalid` (voir plus bas).
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Router {
    pub rule: String,
    /// `None` : priorité implicite = longueur de la règle (comportement de Traefik)
    pub priority: Option<i64>,
    /// Service qualifié (`hub@docker`, `api@internal`)
    pub service: String,
    /// Middlewares qualifiés, dans l'ordre (`sso@docker`, `webmail-redirect@docker`)
    pub middlewares: Vec<String>,
    /// Points d'entrée (`web`, `websecure`) ; vide = tous
    pub entrypoints: Vec<String>,
    /// Section `tls` du routeur (`tls=true`, `tls.certresolver=…`, `tls.domains[n]…`) ; `None` si absente
    pub tls: Option<RouterTls>,
    /// Conteneurs qui le déclarent (diagnostic)
    pub sources: Vec<String>,
    /// Routeur inutilisable mais gardé fermé : il répond 503 sur tout ce que sa règle couvre au lieu de disparaître
    /// (dans Traefik, un routeur écarté laissait passer la requête vers un routeur moins prioritaire, souvent sans
    /// protection). Ex. : même nom défini différemment par deux conteneurs (règle = `(r1) || (r2)`, priorité la plus
    /// haute des deux).
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouterTls {
    pub cert_resolver: Option<String>,
    /// `tls.domains[n].main` / `tls.domains[n].sans` : (principal, autres noms)
    pub domains: Vec<(String, Vec<String>)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Service {
    /// Serveurs (un par conteneur qui déclare le service), triés
    pub servers: Vec<Server>,
    /// `loadbalancer.passhostheader` (défaut : vrai, l'en-tête Host du client est transmis tel quel)
    pub pass_host_header: bool,
    pub sources: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Server {
    /// `http` (défaut) ou `h2c`
    pub scheme: String,
    pub addr: SocketAddr,
    /// Conteneur qui fournit ce serveur
    pub container: String,
}

/// Middleware tel que déclaré (avant compilation : regex en texte, utilisateurs non décodés)
#[derive(Clone, Debug, PartialEq)]
pub enum Middleware {
    ForwardAuth(ForwardAuth),
    Headers(Box<Headers>),
    RedirectRegex {
        regex: String,
        replacement: String,
        permanent: bool,
    },
    RedirectScheme {
        scheme: String,
        port: Option<String>,
        permanent: bool,
    },
    BasicAuth {
        /// `user:hash` (apr1, bcrypt, {SHA}), déjà dédoublés de `$$` par Docker Compose
        users: Vec<String>,
        realm: Option<String>,
        remove_header: bool,
        header_field: Option<String>,
    },
    StripPrefix {
        prefixes: Vec<String>,
    },
    StripPrefixRegex {
        regex: Vec<String>,
    },
    AddPrefix {
        prefix: String,
    },
    ReplacePath {
        path: String,
    },
    ReplacePathRegex {
        regex: String,
        replacement: String,
    },
    /// Middlewares qualifiés appliqués dans l'ordre
    Chain {
        middlewares: Vec<String>,
    },
    IpAllowList {
        source_range: Vec<String>,
        /// `ipstrategy.depth` (0 = pair direct, ou IP réelle derrière Cloudflare)
        depth: u32,
        excluded_ips: Vec<String>,
    },
    RateLimit {
        /// Requêtes par `period` (défaut 1 s) ; 0 = pas de limite
        average: u64,
        burst: u64,
        period_ms: u64,
    },
    InFlightReq {
        amount: u64,
    },
    Buffering {
        max_request_body_bytes: Option<u64>,
        max_response_body_bytes: Option<u64>,
    },
    Retry {
        attempts: u32,
        initial_interval_ms: u64,
    },
    Compress,
    /// Middleware déclaré mais inutilisable (type inconnu ou non pris en charge, option invalide) : les routeurs qui
    /// le citent répondent 503 (fermé) au lieu d'être ignorés comme dans Traefik (où la requête tombait alors sur un
    /// routeur moins prioritaire, souvent sans protection).
    Invalid {
        reason: String,
    },
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ForwardAuth {
    /// `http://auth:8081/fa/check`
    pub address: String,
    /// Faux par défaut : les `X-Forwarded-*` du client ne sont jamais transmis au serveur d'authentification
    pub trust_forward_header: bool,
    /// En-têtes recopiés de la réponse d'authentification (2xx) vers la requête transmise à l'app
    pub auth_response_headers: Vec<String>,
    pub auth_response_headers_regex: Option<String>,
    /// En-têtes du client transmis au serveur d'authentification (vide = tous)
    pub auth_request_headers: Vec<String>,
    /// Cookies de la réponse d'authentification (2xx) ajoutés à la réponse de l'app
    pub add_auth_cookies_to_response: Vec<String>,
}

/// Middleware `headers` de Traefik (noms d'options en minuscules dans les labels : la casse est ignorée)
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Headers {
    /// Valeur vide = en-tête supprimé
    pub custom_request_headers: Vec<(String, String)>,
    pub custom_response_headers: Vec<(String, String)>,
    pub access_control_allow_credentials: bool,
    pub access_control_allow_headers: Vec<String>,
    pub access_control_allow_methods: Vec<String>,
    pub access_control_allow_origin_list: Vec<String>,
    pub access_control_allow_origin_list_regex: Vec<String>,
    pub access_control_expose_headers: Vec<String>,
    pub access_control_max_age: Option<i64>,
    pub add_vary_header: bool,
    pub allowed_hosts: Vec<String>,
    pub sts_seconds: i64,
    pub sts_include_subdomains: bool,
    pub sts_preload: bool,
    pub force_sts_header: bool,
    pub frame_deny: bool,
    pub custom_frame_options_value: Option<String>,
    pub content_type_nosniff: bool,
    pub browser_xss_filter: bool,
    pub custom_browser_xss_value: Option<String>,
    pub content_security_policy: Option<String>,
    pub content_security_policy_report_only: Option<String>,
    pub referrer_policy: Option<String>,
    pub permissions_policy: Option<String>,
}

/// Nom qualifié : `nom` → `nom@<fournisseur>` ; un nom déjà qualifié est gardé
pub fn qualify(name: &str, provider: &str) -> String {
    if name.contains('@') { name.to_string() } else { format!("{name}@{provider}") }
}
