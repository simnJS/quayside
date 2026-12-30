//! Serveur : écoutes 80 (défi HTTP-01, sinon redirection HTTPS) et 443 (TLS, HTTP/1.1 et HTTP/2), suivi de Docker et reconstruction de la
//! table de routage à chaud, puis pour chaque requête : nettoyage du chemin, IP réelle, routeur, site fermé,
//! middlewares, service.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use crate::auth::{AuthClient, Sites};
use crate::certs::CertStore;
use crate::config::Config;
use crate::forward::{IdleBody, Upstreams};
use crate::middleware::{Env, Flow, Pass};
use crate::model::Container;
use crate::req::{Body, BoxError, Ctx, text};
use crate::rule::ReqView;
use crate::table::{Table, Target};

/// Compteurs (tableau de bord)
#[derive(Default)]
pub struct Stats {
    pub connections: AtomicUsize,
    pub requests: AtomicU64,
    pub responses_5xx: AtomicU64,
    pub reloads: AtomicU64,
}

/// État partagé par toutes les connexions
pub struct Shared {
    pub cfg: Config,
    pub table: ArcSwap<Table>,
    pub certs: Arc<CertStore>,
    pub upstreams: Upstreams,
    pub sites: Arc<Sites>,
    pub env: Env,
    pub stats: Stats,
    pub started: Instant,
}

impl Shared {
    pub fn new(cfg: Config, certs: Arc<CertStore>) -> Arc<Self> {
        let hostname =
            std::fs::read_to_string("/etc/hostname").map(|h| h.trim().to_string()).unwrap_or_else(|_| "hub-proxy".into());
        let auth = AuthClient::new(cfg.auth_timeout);
        let sites = Arc::new(Sites::new(&cfg.sites_url, &cfg.site_check_url, &auth, cfg.data_dir.join("closed-sites.json")));
        Arc::new(Self {
            upstreams: Upstreams::new(cfg.dial_timeout, cfg.response_header_timeout, &hostname),
            table: ArcSwap::from_pointee(Table::empty()),
            env: Env { auth },
            sites,
            certs,
            stats: Stats::default(),
            started: Instant::now(),
            cfg,
        })
    }

    /// Nouvelle liste de conteneurs : configuration, table, certificats voulus
    pub fn apply(&self, containers: &[Container]) {
        let kept: Vec<Container> = containers
            .iter()
            .filter(|c| self.cfg.constraint.as_ref().is_none_or(|(k, v)| c.labels.get(k) == Some(v)))
            .map(|c| {
                let mut c = c.clone();
                // Le proxy tourne forcément : ses propres labels valent dès son démarrage
                if c.name == self.cfg.self_name {
                    c.health = None;
                }
                c
            })
            .collect();
        let cfg = crate::labels::build(&kept, &self.cfg.provider);
        let prev = self.table.load();
        // La première table passe toujours, même vide : c'est elle qui demande aussi les certificats de PROXY_EXTRA_CERTS
        if *prev.config == cfg && self.stats.reloads.load(Ordering::Relaxed) > 0 {
            return;
        }
        let table = Table::build(cfg, &prev, &self.env);
        let old_errors: std::collections::BTreeSet<&String> = prev.errors.iter().collect();
        for e in table.errors.iter().filter(|e| !old_errors.contains(e)) {
            tracing::warn!("configuration: {e}");
        }
        tracing::info!(routers = table.routes.len(), errors = table.errors.len(), "routing table reloaded");
        let mut groups = table.cert_groups();
        groups.extend(self.cfg.extra_certs.iter().cloned());
        self.table.store(Arc::new(table));
        self.stats.reloads.fetch_add(1, Ordering::Relaxed);
        self.certs.want(groups);
    }
}

/// `hub proxy serve`
pub async fn run(cfg: Config) -> Result<()> {
    crate::init_crypto();
    std::fs::create_dir_all(&cfg.data_dir)
        .with_context(|| format!("cannot use the data directory {}", cfg.data_dir.display()))?;
    let certs = CertStore::open(cfg.certs.clone())?;
    let shared = Shared::new(cfg.clone(), certs.clone());

    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(certs.clone().run());
    tokio::spawn(shared.sites.clone().run(shared.env.auth.clone(), cfg.sites_every));
    tokio::spawn(reload_on_sighup(certs.clone()));

    // Suivi de Docker : on n'accepte de connexions qu'une fois la première table construite (30 s max), pour ne pas
    // répondre 404 partout pendant un redémarrage
    let mut docker = crate::docker::watch(crate::docker::Docker::new(&cfg.docker_socket));
    let first = match tokio::time::timeout(Duration::from_secs(30), docker.wait_for(Option::is_some)).await {
        Ok(Ok(list)) => list.clone(),
        _ => None,
    };
    match first {
        Some(list) => shared.apply(&list),
        None => tracing::error!("no container list from Docker within 30 s: starting with an empty table"),
    }
    {
        let shared = shared.clone();
        tokio::spawn(async move {
            while docker.changed().await.is_ok() {
                let list = docker.borrow_and_update().clone();
                if let Some(list) = list {
                    shared.apply(&list);
                }
            }
        });
    }

    let tls = Arc::new(tls_config(&certs)?);
    let limit = Arc::new(Semaphore::new(cfg.max_connections));
    let http = TcpListener::bind(cfg.http_listen).await.with_context(|| format!("listening on {}", cfg.http_listen))?;
    let https = TcpListener::bind(cfg.https_listen).await.with_context(|| format!("listening on {}", cfg.https_listen))?;
    let admin = TcpListener::bind(cfg.admin_listen).await.with_context(|| format!("listening on {}", cfg.admin_listen))?;
    tracing::info!("listening: web {}, websecure {}, ping {}", cfg.http_listen, cfg.https_listen, cfg.admin_listen);
    let tasks = [
        tokio::spawn(accept_loop(shared.clone(), http, None, limit.clone(), stop_rx.clone())),
        tokio::spawn(accept_loop(shared.clone(), https, Some(tls), limit.clone(), stop_rx.clone())),
        tokio::spawn(admin_loop(admin, stop_rx.clone())),
    ];
    shutdown_signal().await;
    tracing::info!("stopping: no new connections, finishing the requests in progress (8 s at most)");
    let _ = stop_tx.send(true);
    let deadline = Instant::now() + Duration::from_secs(8);
    while shared.stats.connections.load(Ordering::Relaxed) > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for t in tasks {
        t.abort();
    }
    Ok(())
}

/// Écoutes déjà ouvertes (tests) : renvoie les adresses réelles et une fonction d'arrêt
pub struct Running {
    pub http: SocketAddr,
    pub https: SocketAddr,
    pub shared: Arc<Shared>,
    stop: watch::Sender<bool>,
}

impl Running {
    pub fn stop(&self) {
        let _ = self.stop.send(true);
    }
}

/// Démarre un serveur sur des écoutes locales, avec une liste de conteneurs fournie à la main (tests, bancs)
pub async fn start_with(
    cfg: Config,
    certs: Arc<CertStore>,
    containers: watch::Receiver<Option<Arc<Vec<Container>>>>,
) -> Result<Running> {
    crate::init_crypto();
    let shared = Shared::new(cfg.clone(), certs.clone());
    let (stop_tx, stop_rx) = watch::channel(false);
    if let Some(list) = containers.borrow().clone() {
        shared.apply(&list);
    }
    {
        let shared = shared.clone();
        let mut rx = containers;
        tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                let list = rx.borrow_and_update().clone();
                if let Some(list) = list {
                    shared.apply(&list);
                }
            }
        });
    }
    tokio::spawn(shared.sites.clone().run(shared.env.auth.clone(), cfg.sites_every));
    let tls = Arc::new(tls_config(&certs)?);
    let limit = Arc::new(Semaphore::new(cfg.max_connections));
    let http = TcpListener::bind(cfg.http_listen).await?;
    let https = TcpListener::bind(cfg.https_listen).await?;
    let addrs = (http.local_addr()?, https.local_addr()?);
    tokio::spawn(accept_loop(shared.clone(), http, None, limit.clone(), stop_rx.clone()));
    tokio::spawn(accept_loop(shared.clone(), https, Some(tls), limit, stop_rx));
    Ok(Running { http: addrs.0, https: addrs.1, shared, stop: stop_tx })
}

pub fn tls_config(certs: &Arc<CertStore>) -> Result<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .context("TLS versions")?
        .with_no_client_auth()
        .with_cert_resolver(certs.resolver());
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    tls.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().context("TLS tickets")?;
    Ok(tls)
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

async fn reload_on_sighup(certs: Arc<CertStore>) {
    let Ok(mut hup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) else { return };
    while hup.recv().await.is_some() {
        match certs.reload() {
            Ok(()) => tracing::info!("SIGHUP: certificates read again"),
            Err(e) => tracing::error!("SIGHUP: cannot read the certificates again: {e:#}"),
        }
    }
}

/// `/ping` sur l'écoute locale (healthcheck du conteneur)
async fn admin_loop(listener: TcpListener, mut stop: watch::Receiver<bool>) {
    loop {
        let (tcp, _) = tokio::select! {
            r = listener.accept() => match r { Ok(c) => c, Err(_) => continue },
            _ = stop.changed() => return,
        };
        tokio::spawn(async move {
            let svc = service_fn(|req: Request<Incoming>| async move {
                Ok::<_, Infallible>(match req.uri().path() {
                    "/ping" => text(StatusCode::OK, "OK"),
                    _ => text(StatusCode::NOT_FOUND, "404 page not found"),
                })
            });
            let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tcp), svc).await;
        });
    }
}

/// Infos d'une connexion client
struct Conn {
    peer: SocketAddr,
    tls: bool,
    /// Requêtes en cours (corps de réponse compris)
    inflight: AtomicUsize,
    /// Dernière activité (lecture ou écriture), en ms depuis `epoch`
    last: AtomicU64,
    epoch: Instant,
}

impl Conn {
    fn touch(&self) {
        self.last.store(self.epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn idle_for(&self) -> Duration {
        Duration::from_millis((self.epoch.elapsed().as_millis() as u64).saturating_sub(self.last.load(Ordering::Relaxed)))
    }
}

async fn accept_loop(
    shared: Arc<Shared>,
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    limit: Arc<Semaphore>,
    mut stop: watch::Receiver<bool>,
) {
    let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
    loop {
        let permit = tokio::select! {
            p = limit.clone().acquire_owned() => match p { Ok(p) => p, Err(_) => return },
            _ = stop.changed() => return,
        };
        let (tcp, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    // EMFILE & co : on souffle un peu au lieu de boucler
                    tracing::warn!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = stop.changed() => return,
        };
        let _ = tcp.set_nodelay(true);
        let shared = shared.clone();
        let acceptor = acceptor.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            shared.stats.connections.fetch_add(1, Ordering::Relaxed);
            serve_tcp(&shared, tcp, peer, acceptor, stop).await;
            shared.stats.connections.fetch_sub(1, Ordering::Relaxed);
            drop(permit);
        });
    }
}

async fn serve_tcp(
    shared: &Arc<Shared>,
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
    stop: watch::Receiver<bool>,
) {
    let conn = Arc::new(Conn {
        peer,
        tls: acceptor.is_some(),
        inflight: AtomicUsize::new(0),
        last: AtomicU64::new(0),
        epoch: Instant::now(),
    });
    match acceptor {
        Some(acceptor) => {
            let handshake = tokio::time::timeout(Duration::from_secs(10).min(shared.cfg.header_timeout), acceptor.accept(tcp));
            match handshake.await {
                Ok(Ok(stream)) => serve_io(shared, Tracked { io: stream, conn: conn.clone() }, conn, stop).await,
                Ok(Err(e)) => tracing::debug!(%peer, "TLS handshake: {e}"),
                Err(_) => tracing::debug!(%peer, "TLS handshake: timed out"),
            }
        }
        None => serve_io(shared, Tracked { io: tcp, conn: conn.clone() }, conn, stop).await,
    }
}

async fn serve_io<I>(shared: &Arc<Shared>, io: I, conn: Arc<Conn>, mut stop: watch::Receiver<bool>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder.http1().timer(TokioTimer::new()).header_read_timeout(shared.cfg.header_timeout).keep_alive(true);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(250)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    let svc = {
        let shared = shared.clone();
        let conn = conn.clone();
        service_fn(move |req| {
            let shared = shared.clone();
            let conn = conn.clone();
            async move { Ok::<_, Infallible>(handle(shared, conn, req).await) }
        })
    };
    let served = builder.serve_connection_with_upgrades(TokioIo::new(io), svc);
    tokio::pin!(served);
    let idle = shared.cfg.idle_timeout;
    let mut tick = tokio::time::interval(Duration::from_secs(5).min(idle));
    let mut closing = false;
    loop {
        tokio::select! {
            r = served.as_mut() => {
                if let Err(e) = r {
                    tracing::debug!(peer = %conn.peer, "connection: {e}");
                }
                return;
            }
            _ = tick.tick(), if !closing => {
                if conn.inflight.load(Ordering::Relaxed) == 0 && conn.idle_for() >= idle {
                    closing = true;
                    served.as_mut().graceful_shutdown();
                }
            }
            r = stop.changed(), if !closing => {
                let _ = r;
                closing = true;
                served.as_mut().graceful_shutdown();
            }
        }
    }
}

/// Flux client qui note sa dernière activité (fermeture des connexions inactives)
struct Tracked<I> {
    io: I,
    conn: Arc<Conn>,
}

impl<I: AsyncRead + Unpin> AsyncRead for Tracked<I> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        if r.is_ready() {
            self.conn.touch();
        }
        r
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for Tracked<I> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, buf);
        if r.is_ready() {
            self.conn.touch();
        }
        r
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        if r.is_ready() {
            self.conn.touch();
        }
        r
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Corps de réponse qui garde la requête « en cours » (et les jetons des middlewares) jusqu'à sa fin
struct Guarded {
    inner: Body,
    _guard: InflightGuard,
    _pass: Vec<Box<dyn std::any::Any + Send + Sync>>,
}

struct InflightGuard(Arc<Conn>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Ordering::Relaxed);
        self.0.touch();
    }
}

impl HttpBody for Guarded {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Hôte demandé : `:authority` (HTTP/2, forme absolue) ou `Host`, en minuscules, sans port ni point final
pub(crate) fn request_host<B>(req: &Request<B>) -> String {
    let raw = req
        .uri()
        .authority()
        .map(|a| a.host().to_string())
        .or_else(|| req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(|h| strip_port(h).to_string()))
        .unwrap_or_default();
    raw.trim_end_matches('.').to_ascii_lowercase()
}

fn strip_port(h: &str) -> &str {
    if h.starts_with('[') {
        return h.split_once(']').map(|(a, _)| &h[..a.len() + 1]).unwrap_or(h);
    }
    match h.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => h,
    }
}

async fn handle(shared: Arc<Shared>, conn: Arc<Conn>, req: Request<Incoming>) -> Response<Body> {
    conn.inflight.fetch_add(1, Ordering::Relaxed);
    let guard = InflightGuard(conn.clone());
    shared.stats.requests.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    // Journal d'accès : seulement s'il est demandé (rien d'alloué sinon)
    let log = shared.cfg.access_log.then(|| (req.method().clone(), request_host(&req), req.uri().path().to_string()));
    let (mut resp, pass) = if conn.tls { route(&shared, &conn, req).await } else { (port_80(&shared, &req), Vec::new()) };
    if resp.status().is_server_error() {
        shared.stats.responses_5xx.fetch_add(1, Ordering::Relaxed);
    }
    if conn.tls
        && let Some(secs) = shared.cfg.hsts_seconds
        && !resp.headers().contains_key(header::STRICT_TRANSPORT_SECURITY)
        && let Ok(v) = HeaderValue::from_str(&format!("max-age={secs}"))
    {
        resp.headers_mut().insert(header::STRICT_TRANSPORT_SECURITY, v);
    }
    if let Some((method, host, path)) = log {
        tracing::info!(
            ip = %conn.peer.ip(), %method, %host, %path, status = resp.status().as_u16(),
            ms = started.elapsed().as_millis() as u64, "request"
        );
    }
    resp.map(|inner| Guarded { inner, _guard: guard, _pass: pass }.boxed_unsync())
}

/// Port 80: the HTTP-01 challenge of an order in progress, otherwise the redirect to HTTPS
fn port_80(shared: &Shared, req: &Request<Incoming>) -> Response<Body> {
    if matches!(*req.method(), http::Method::GET | http::Method::HEAD)
        && let Some(answer) = shared.certs.challenge_answer(req.uri().path())
    {
        let mut r = Response::new(crate::req::full(answer));
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return r;
    }
    to_https(req)
}

/// Point d'entrée `web` : tout part en HTTPS, même hôte (sans port), même chemin (301 en GET/HEAD, 308 sinon)
fn to_https(req: &Request<Incoming>) -> Response<Body> {
    let host = req
        .uri()
        .authority()
        .map(|a| a.host().to_string())
        .or_else(|| req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(|h| strip_port(h).to_string()))
        .unwrap_or_default();
    if host.is_empty() {
        return text(StatusCode::BAD_REQUEST, "400 Bad Request");
    }
    let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let status = if matches!(*req.method(), http::Method::GET | http::Method::HEAD) {
        StatusCode::MOVED_PERMANENTLY
    } else {
        StatusCode::PERMANENT_REDIRECT
    };
    let mut r = crate::req::redirect(status, &format!("https://{host}{pq}"));
    // Même corps que Traefik : le texte du statut
    *r.body_mut() = crate::req::full(status.canonical_reason().unwrap_or_default());
    r
}

type Guards = Vec<Box<dyn std::any::Any + Send + Sync>>;

async fn route(shared: &Arc<Shared>, conn: &Arc<Conn>, req: Request<Incoming>) -> (Response<Body>, Guards) {
    let host = request_host(&req);
    let Some((raw_path, path)) = crate::net::clean_path(req.uri().path()) else {
        return (text(StatusCode::BAD_REQUEST, "400 Bad Request"), Vec::new());
    };
    let peer_ip = conn.peer.ip().to_canonical();
    let client_ip = crate::net::client_ip(peer_ip, req.headers());
    let table = shared.table.load();
    let query = req.uri().query();
    let view =
        ReqView { host: &host, path: &path, raw_path: &raw_path, query, method: req.method(), headers: req.headers(), client_ip };
    let Some(route) = table.find(&view) else {
        return (text(StatusCode::NOT_FOUND, "404 page not found"), Vec::new());
    };
    let ctx = Ctx {
        client_ip,
        peer_ip,
        tls: conn.tls,
        host: host.clone(),
        entrypoint: "websecure",
        router: route.name.clone(),
        method: req.method().clone(),
        origin: req.headers().get(header::ORIGIN).cloned(),
    };

    // Requête transmise : chemin nettoyé, corps en flux coupé s'il ne vient plus
    let pq = match query {
        Some(q) => format!("{raw_path}?{q}"),
        None => raw_path.clone(),
    };
    let idle = shared.cfg.body_idle_timeout;
    let mut req = req.map(|b| IdleBody::new(b, idle).boxed_unsync());
    let mut parts = req.uri().clone().into_parts();
    // Le chemin nettoyé est celui que voient le routeur, l'identité et le service : sans lui, rien n'est transmis
    let Ok(pq) = pq.parse() else {
        return (text(StatusCode::BAD_REQUEST, "400 Bad Request"), Vec::new());
    };
    parts.path_and_query = Some(pq);
    if let Ok(uri) = Uri::from_parts(parts) {
        *req.uri_mut() = uri;
    }

    if let Target::Closed(why) = &route.target {
        tracing::debug!(router = %route.name, "router closed: {why}");
        return (text(StatusCode::SERVICE_UNAVAILABLE, "503 Service Unavailable"), Vec::new());
    }

    // Site public fermé temporairement (app en mode `closed`) : contrôle de l'identité avant tout, sauf sur le
    // chemin de retour de l'identité (`/_id/…`, sinon les admins ne pourraient pas se connecter)
    if !route.forward_auth
        && shared.sites.is_closed(&host)
        && !raw_path.starts_with("/_id/")
        && let Flow::Respond(r) = shared.sites.check(&mut req, &ctx).await
    {
        return (r, Vec::new());
    }

    // Phase réponse : seulement les middlewares qui ont laissé passer (celui qui répond lui-même n'enveloppe pas sa
    // propre réponse, comme le `ResponseModifier` de Traefik)
    let mut pass = Pass::default();
    let mut passed = 0;
    let mut early = None;
    for mw in &route.middlewares {
        if let Flow::Respond(r) = mw.on_request(&mut req, &ctx, &mut pass).await {
            early = Some(r);
            break;
        }
        passed += 1;
    }
    let mut resp = match early {
        Some(r) => r,
        None => match &route.target {
            Target::Upstream(up) => {
                let retry = route.middlewares.iter().find_map(|m| m.retry());
                shared.upstreams.forward(up, req, &ctx, retry).await
            }
            Target::Dashboard => crate::dashboard::serve(shared, &req),
            Target::Noop => text(StatusCode::NOT_FOUND, "404 page not found"),
            Target::Closed(_) => text(StatusCode::SERVICE_UNAVAILABLE, "503 Service Unavailable"),
        },
    };
    for mw in route.middlewares[..passed].iter().rev() {
        mw.on_response(&mut resp, &ctx);
    }
    for (k, v) in pass.add_response_headers {
        resp.headers_mut().append(k, v);
    }
    (resp, pass.guards)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_retires() {
        assert_eq!(strip_port("hub.example.com:443"), "hub.example.com");
        assert_eq!(strip_port("hub.example.com"), "hub.example.com");
        assert_eq!(strip_port("[::1]:443"), "[::1]");
        assert_eq!(strip_port("[::1]"), "[::1]");
    }
}
