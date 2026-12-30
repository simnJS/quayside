//! Transmission au service : en-têtes (`X-Forwarded-*`, sauts), corps en flux dans les deux sens (gros envois, SSE,
//! téléchargements), WebSocket et autres `Upgrade` en HTTP/1.1, nouvelles tentatives (`retry`) sur échec de connexion.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri, Version};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::time::Sleep;

use crate::model::Server;
use crate::req::{Body, BoxError, Ctx, text};
use crate::table::Upstream;

/// Clients HTTP vers les services, connexions gardées ouvertes (90 s d'inactivité au plus, comme Traefik)
#[derive(Clone)]
pub struct Upstreams {
    http1: Client<HttpConnector, Body>,
    h2c: Client<HttpConnector, Body>,
    response_header_timeout: Option<Duration>,
    /// Nom de ce proxy (`X-Forwarded-Server`)
    hostname: HeaderValue,
}

pub fn connector(dial_timeout: Duration) -> HttpConnector {
    let mut c = HttpConnector::new();
    c.set_nodelay(true);
    c.set_connect_timeout(Some(dial_timeout));
    c.set_keepalive(Some(Duration::from_secs(60)));
    c
}

impl Upstreams {
    pub fn new(dial_timeout: Duration, response_header_timeout: Option<Duration>, hostname: &str) -> Self {
        let mut b = Client::builder(TokioExecutor::new());
        b.pool_idle_timeout(Duration::from_secs(90)).pool_max_idle_per_host(64).pool_timer(TokioTimer::new());
        let http1 = b.build(connector(dial_timeout));
        let h2c = b.clone().http2_only(true).build(connector(dial_timeout));
        Self {
            http1,
            h2c,
            response_header_timeout,
            hostname: HeaderValue::from_str(hostname).unwrap_or_else(|_| HeaderValue::from_static("hub-proxy")),
        }
    }

    /// Transmet `req` (chemin déjà réécrit par les middlewares) à un serveur du service ; ne renvoie jamais
    /// d'erreur : 502/503/504 générés ici.
    pub async fn forward(
        &self,
        up: &Upstream,
        mut req: Request<Body>,
        ctx: &Ctx,
        retry: Option<(u32, Duration)>,
    ) -> Response<Body> {
        let upgrade = upgrade_protocol(req.headers());
        let client_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));
        prepare_request(&mut req, ctx, up.pass_host_header, &self.hostname, upgrade.as_ref());

        // Nouvelles tentatives seulement sans corps (rien à rejouer) et sans Upgrade
        let attempts = match retry {
            Some((n, _)) if upgrade.is_none() && req.body().is_end_stream() => n.max(1),
            _ => 1,
        };
        let mut wait = retry.map(|(_, d)| d).unwrap_or_default();
        let (parts, body) = req.into_parts();
        let mut body = Some(body);
        for attempt in 0..attempts {
            let Some(server) = up.pick() else {
                return text(StatusCode::SERVICE_UNAVAILABLE, "no available server");
            };
            let mut r = Request::new(body.take().unwrap_or_else(crate::req::empty));
            *r.method_mut() = parts.method.clone();
            *r.uri_mut() = upstream_uri(server, &parts.uri);
            *r.version_mut() = Version::HTTP_11;
            *r.headers_mut() = parts.headers.clone();
            let client = if server.scheme == "h2c" { &self.h2c } else { &self.http1 };
            let fut = client.request(r);
            let res = match self.response_header_timeout {
                Some(t) => match tokio::time::timeout(t, fut).await {
                    Ok(r) => r,
                    Err(_) => return text(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout"),
                },
                None => fut.await,
            };
            match res {
                Ok(mut resp) => {
                    if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                        return match (client_upgrade, upgrade) {
                            (Some(client_up), Some(_)) => tunnel(client_up, &mut resp, &ctx.router),
                            _ => text(StatusCode::BAD_GATEWAY, "Bad Gateway"),
                        };
                    }
                    strip_hop_headers(resp.headers_mut(), false);
                    return resp.map(|b| b.map_err(BoxError::from).boxed_unsync());
                }
                Err(e) => {
                    tracing::warn!(router = %ctx.router, server = %server.addr, "service unreachable: {e:#}");
                    if !e.is_connect() || attempt + 1 == attempts {
                        break;
                    }
                    tokio::time::sleep(wait).await;
                    wait *= 2;
                }
            }
        }
        text(StatusCode::BAD_GATEWAY, "Bad Gateway")
    }
}

fn upstream_uri(server: &Server, uri: &Uri) -> Uri {
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    format!("http://{}{pq}", server.addr).parse().unwrap_or_else(|_| Uri::from_static("http://invalid/"))
}

/// En-têtes « de saut » (RFC 9110 § 7.6.1), jamais transmis d'un côté à l'autre
const HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
];

/// Retire les en-têtes de saut et ceux que nomme `Connection` ; `Upgrade` gardé seulement pour un 101/une demande
/// d'upgrade
pub fn strip_hop_headers(h: &mut HeaderMap, keep_upgrade: bool) {
    let named: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect();
    for n in named {
        if !(keep_upgrade && n == header::UPGRADE) {
            h.remove(n);
        }
    }
    for n in HOP {
        h.remove(n);
    }
    if !keep_upgrade {
        h.remove(header::UPGRADE);
    }
}

/// Protocole demandé par `Connection: upgrade` + `Upgrade: <proto>` (HTTP/1.1 seulement)
fn upgrade_protocol(h: &HeaderMap) -> Option<HeaderValue> {
    let wants = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")));
    if !wants {
        return None;
    }
    // h2c par Upgrade : jamais vers un service (Go et Traefik le refusent aussi)
    h.get(header::UPGRADE).filter(|v| !v.as_bytes().eq_ignore_ascii_case(b"h2c")).cloned()
}

/// En-têtes transmis au service, comme Traefik sans `forwardedHeaders.trustedIPs` : les `X-Forwarded-*` et
/// `X-Real-Ip` du client sont remplacés par les nôtres ; `X-Forwarded-For` = pair TCP (le dernier saut, que le hub
/// compare aux plages de Cloudflare) ; `CF-Connecting-IP` gardé seulement s'il vient vraiment de Cloudflare.
pub fn prepare_request(
    req: &mut Request<Body>,
    ctx: &Ctx,
    pass_host: bool,
    server_name: &HeaderValue,
    upgrade: Option<&HeaderValue>,
) {
    let host = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string));
    // `headers.customrequestheaders.X-Forwarded-For=` (vide) : pas de X-Forwarded-For du tout, comme Traefik
    let no_xff = req.extensions().get::<crate::middleware::NoForwardedFor>().is_some();
    let h = req.headers_mut();
    let te_trailers = h.get(header::TE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
    strip_hop_headers(h, upgrade.is_some());
    if let Some(proto) = upgrade {
        h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        h.insert(header::UPGRADE, proto.clone());
    }
    if te_trailers {
        h.insert(header::TE, HeaderValue::from_static("trailers"));
    }
    // HTTP/2 permet plusieurs en-têtes cookie ; un service HTTP/1.1 n'en lit souvent qu'un (Go les fusionne aussi)
    let cookies: Vec<&[u8]> = h.get_all(header::COOKIE).iter().map(HeaderValue::as_bytes).collect();
    if cookies.len() > 1 {
        let joined = cookies.join(&b"; "[..]);
        if let Ok(v) = HeaderValue::from_bytes(&joined) {
            h.insert(header::COOKIE, v);
        }
    }
    for n in [
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-port",
        "x-forwarded-proto",
        "x-forwarded-server",
        "x-forwarded-uri",
        "x-forwarded-method",
        "x-forwarded-tls-client-cert",
        "x-forwarded-tls-client-cert-info",
        "x-real-ip",
    ] {
        h.remove(n);
    }
    if !crate::net::is_cloudflare(ctx.peer_ip) {
        h.remove("cf-connecting-ip");
    }
    let proto = match (upgrade.is_some_and(|u| u.as_bytes().eq_ignore_ascii_case(b"websocket")), ctx.tls) {
        (true, true) => "wss",
        (true, false) => "ws",
        (false, true) => "https",
        (false, false) => "http",
    };
    h.insert("x-forwarded-proto", HeaderValue::from_static(proto));
    if let Some(host) = &host
        && let Ok(v) = HeaderValue::from_str(host)
    {
        h.insert("x-forwarded-host", v.clone());
        if pass_host {
            h.insert(header::HOST, v);
        }
    }
    h.insert("x-forwarded-port", HeaderValue::from_static(if ctx.tls { "443" } else { "80" }));
    h.insert("x-forwarded-server", server_name.clone());
    if !no_xff {
        h.insert("x-forwarded-for", ip_value(ctx.peer_ip));
    }
    h.insert("x-real-ip", ip_value(ctx.client_ip));
    if !pass_host {
        h.remove(header::HOST);
    }
}

fn ip_value(ip: IpAddr) -> HeaderValue {
    HeaderValue::from_str(&ip.to_canonical().to_string()).expect("an IP address is a valid header value")
}

/// 101 du service : on rend le 101 au client, puis une tâche relie les deux connexions octet pour octet
fn tunnel(client_up: hyper::upgrade::OnUpgrade, resp: &mut Response<hyper::body::Incoming>, router: &str) -> Response<Body> {
    let server_up = hyper::upgrade::on(&mut *resp);
    let mut out = Response::new(crate::req::empty());
    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *out.headers_mut() = resp.headers().clone();
    strip_hop_headers(out.headers_mut(), true);
    if let Some(proto) = resp.headers().get(header::UPGRADE) {
        out.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        out.headers_mut().insert(header::UPGRADE, proto.clone());
    }
    let router = router.to_string();
    tokio::spawn(async move {
        let (client, server) = match tokio::try_join!(client_up, server_up) {
            Ok(io) => io,
            Err(e) => {
                tracing::debug!(%router, "upgrade interrupted: {e}");
                return;
            }
        };
        let (mut c, mut s) = (TokioIo::new(client), TokioIo::new(server));
        if let Err(e) = tokio::io::copy_bidirectional(&mut c, &mut s).await {
            tracing::debug!(%router, "tunnel closed: {e}");
        }
    });
    out
}

/// Corps de requête du client : coupé si rien n'arrive pendant `idle` (aucune limite de durée totale : un envoi de
/// 10 Gio lent mais régulier passe, contrairement au `readTimeout` global de Traefik)
pub struct IdleBody<B> {
    inner: B,
    idle: Duration,
    timer: Pin<Box<Sleep>>,
}

impl<B> IdleBody<B> {
    pub fn new(inner: B, idle: Duration) -> Self {
        Self { inner, idle, timer: Box::pin(tokio::time::sleep(idle)) }
    }
}

#[derive(Debug)]
pub struct BodyIdle;

impl std::fmt::Display for BodyIdle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request body: nothing received within the timeout")
    }
}

impl std::error::Error for BodyIdle {}

impl<B> HttpBody for IdleBody<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(f) => {
                let deadline = tokio::time::Instant::now() + this.idle;
                this.timer.as_mut().reset(deadline);
                Poll::Ready(f.map(|r| r.map_err(Into::into)))
            }
            Poll::Pending => match this.timer.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Some(Err(Box::new(BodyIdle)))),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(peer: &str, client: &str, tls: bool) -> Ctx {
        Ctx {
            client_ip: client.parse().unwrap(),
            peer_ip: peer.parse().unwrap(),
            tls,
            host: "app.example.com".into(),
            entrypoint: "websecure",
            router: "app@docker".into(),
            method: http::Method::GET,
            origin: None,
        }
    }

    fn req(headers: &[(&str, &str)]) -> Request<Body> {
        let mut b = Request::builder().uri("/x?y=1");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(crate::req::empty()).unwrap()
    }

    #[test]
    fn en_tetes_transmis_comme_traefik() {
        let name = HeaderValue::from_static("proxy-1");
        let mut r = req(&[
            ("host", "app.example.com"),
            ("x-forwarded-for", "6.6.6.6"),
            ("x-real-ip", "6.6.6.6"),
            ("x-forwarded-host", "evil.fr"),
            ("cf-connecting-ip", "6.6.6.6"),
            ("connection", "keep-alive, x-secret"),
            ("x-secret", "1"),
            ("keep-alive", "timeout=5"),
            ("cookie", "a=1"),
            ("cookie", "b=2"),
            ("te", "trailers"),
        ]);
        prepare_request(&mut r, &ctx("9.9.9.9", "9.9.9.9", true), true, &name, None);
        let h = r.headers();
        let g = |k: &str| h.get(k).map(|v| v.to_str().unwrap().to_string());
        assert_eq!(g("x-forwarded-for").as_deref(), Some("9.9.9.9"), "XFF du client remplacé par le pair");
        assert_eq!(g("x-real-ip").as_deref(), Some("9.9.9.9"));
        assert_eq!(g("x-forwarded-host").as_deref(), Some("app.example.com"));
        assert_eq!(g("x-forwarded-proto").as_deref(), Some("https"));
        assert_eq!(g("x-forwarded-port").as_deref(), Some("443"));
        assert_eq!(g("x-forwarded-server").as_deref(), Some("proxy-1"));
        assert_eq!(g("host").as_deref(), Some("app.example.com"));
        assert_eq!(g("cf-connecting-ip"), None, "CF-Connecting-IP falsifié retiré hors Cloudflare");
        assert_eq!(g("x-secret"), None, "en-tête nommé par Connection retiré");
        assert_eq!(g("connection"), None);
        assert_eq!(g("keep-alive"), None);
        assert_eq!(g("te").as_deref(), Some("trailers"));
        assert_eq!(h.get_all("cookie").iter().count(), 1);
        assert_eq!(g("cookie").as_deref(), Some("a=1; b=2"));
    }

    #[test]
    fn derriere_cloudflare() {
        let name = HeaderValue::from_static("p");
        let mut r = req(&[("host", "app.example.com"), ("cf-connecting-ip", "2.2.2.2")]);
        prepare_request(&mut r, &ctx("162.158.1.2", "2.2.2.2", true), true, &name, None);
        let h = r.headers();
        assert_eq!(h["x-forwarded-for"], "162.158.1.2", "dernier saut = Cloudflare : le hub croit alors CF-Connecting-IP");
        assert_eq!(h["cf-connecting-ip"], "2.2.2.2");
        assert_eq!(h["x-real-ip"], "2.2.2.2", "X-Real-Ip = IP réelle vérifiée");
    }

    #[test]
    fn websocket_garde_upgrade() {
        let name = HeaderValue::from_static("p");
        let mut r = req(&[("host", "a.fr"), ("connection", "Upgrade"), ("upgrade", "websocket"), ("sec-websocket-key", "k")]);
        let up = upgrade_protocol(r.headers());
        assert_eq!(up.as_ref().map(|v| v.as_bytes()), Some(&b"websocket"[..]));
        prepare_request(&mut r, &ctx("1.1.1.1", "1.1.1.1", true), true, &name, up.as_ref());
        assert_eq!(r.headers()["connection"], "Upgrade");
        assert_eq!(r.headers()["upgrade"], "websocket");
        assert_eq!(r.headers()["x-forwarded-proto"], "wss");
        assert!(upgrade_protocol(&req(&[("connection", "upgrade"), ("upgrade", "h2c")]).headers().clone()).is_none());
    }

    #[test]
    fn sans_passhostheader() {
        let name = HeaderValue::from_static("p");
        let mut r = req(&[("host", "app.example.com")]);
        prepare_request(&mut r, &ctx("1.1.1.1", "1.1.1.1", false), false, &name, None);
        assert!(r.headers().get("host").is_none(), "le client HTTP mettra l'adresse du service");
        assert_eq!(r.headers()["x-forwarded-proto"], "http");
    }
}
