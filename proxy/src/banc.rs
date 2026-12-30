//! Bancs du proxy contre Traefik (ignorés en CI) : latence ajoutée, débit, gros transferts. La RAM se mesure de
//! l'extérieur (cgroups des conteneurs). Mode d'emploi et environnement isolé : `proxy/banc/banc.sh` (réseau Docker
//! dédié, même service nginx derrière Traefik 3.7 et derrière le proxy, mêmes limites de CPU).
//!
//! Variables : `BANC_TARGETS=direct=http://banc-backend,traefik=https://banc-traefik:8443,proxy=https://banc-proxy:8443`,
//! `BANC_HOST` (Host et SNI, `bench.test`), `BANC_SECS` (10 s par mesure), `BANC_CONNS` (50 connexions).
//!   cargo test --release -p hub-proxy banc -- --ignored --nocapture

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;

type Io = Box<dyn IoStream>;
trait IoStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> IoStream for T {}

struct Target {
    name: String,
    tls: bool,
    addr: String,
}

fn targets() -> Vec<Target> {
    std::env::var("BANC_TARGETS")
        .unwrap_or_default()
        .split(',')
        .filter_map(|t| t.split_once('='))
        .map(|(name, url)| {
            let tls = url.starts_with("https://");
            let rest = url.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/');
            let addr = if rest.contains(':') { rest.to_string() } else { format!("{rest}:{}", if tls { 443 } else { 80 }) };
            Target { name: name.to_string(), tls, addr }
        })
        .collect()
}

async fn connect(t: &Target, host: &str, alpn: &[u8]) -> Io {
    let tcp = TcpStream::connect(&t.addr).await.expect("connexion");
    tcp.set_nodelay(true).unwrap();
    if !t.tls {
        return Box::new(tcp);
    }
    let mut cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::e2e::NoVerify))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    Box::new(tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.expect("TLS"))
}

fn pct(v: &mut [u64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_unstable();
    v[((v.len() as f64 - 1.0) * p).round() as usize] as f64 / 1000.0
}

/// `conns` connexions HTTP/1.1 gardées ouvertes, requêtes en boucle pendant `secs` : (req/s, latences en µs, erreurs)
async fn load_h1(t: &Target, host: &str, path: &str, conns: usize, secs: u64) -> (f64, Vec<u64>, u64) {
    let stop = Arc::new(AtomicBool::new(false));
    let errors = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for _ in 0..conns {
        let io = connect(t, host, b"http/1.1").await;
        let (mut send, conn) = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(io)).await.unwrap();
        tokio::spawn(conn);
        let (stop, errors, host, path) = (stop.clone(), errors.clone(), host.to_string(), path.to_string());
        tasks.push(tokio::spawn(async move {
            let mut lat = Vec::with_capacity(100_000);
            while !stop.load(Ordering::Relaxed) {
                let req = Request::get(&path).header("host", &host).body(Empty::new()).unwrap();
                let t0 = Instant::now();
                match send.send_request(req).await {
                    Ok(r) if r.status().is_success() => {
                        let _ = r.into_body().collect().await;
                        lat.push(t0.elapsed().as_micros() as u64);
                    }
                    _ => {
                        errors.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
            lat
        }));
    }
    let t0 = Instant::now();
    tokio::time::sleep(Duration::from_secs(secs)).await;
    stop.store(true, Ordering::Relaxed);
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    let rps = all.len() as f64 / t0.elapsed().as_secs_f64();
    (rps, all, errors.load(Ordering::Relaxed))
}

/// HTTP/2 : `conns` connexions, `streams` requêtes simultanées par connexion
async fn load_h2(t: &Target, host: &str, path: &str, conns: usize, streams: usize, secs: u64) -> (f64, Vec<u64>, u64) {
    let stop = Arc::new(AtomicBool::new(false));
    let errors = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for _ in 0..conns {
        let io = connect(t, host, b"h2").await;
        let (send, conn) =
            hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(TokioExecutor::new(), TokioIo::new(io)).await.unwrap();
        tokio::spawn(conn);
        for _ in 0..streams {
            let mut send = send.clone();
            let (stop, errors) = (stop.clone(), errors.clone());
            let uri = format!("https://{host}{path}");
            tasks.push(tokio::spawn(async move {
                let mut lat = Vec::with_capacity(50_000);
                while !stop.load(Ordering::Relaxed) {
                    let req = Request::get(&uri).body(Empty::new()).unwrap();
                    let t0 = Instant::now();
                    match send.send_request(req).await {
                        Ok(r) if r.status().is_success() => {
                            let _ = r.into_body().collect().await;
                            lat.push(t0.elapsed().as_micros() as u64);
                        }
                        _ => {
                            errors.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    }
                }
                lat
            }));
        }
    }
    let t0 = Instant::now();
    tokio::time::sleep(Duration::from_secs(secs)).await;
    stop.store(true, Ordering::Relaxed);
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    (all.len() as f64 / t0.elapsed().as_secs_f64(), all, errors.load(Ordering::Relaxed))
}

/// Téléchargement d'un gros fichier (`/big`, 256 Mio) sur une connexion : Mio/s
async fn download(t: &Target, host: &str, alpn: &[u8]) -> f64 {
    let io = connect(t, host, alpn).await;
    let (mut send, conn) = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(io)).await.unwrap();
    tokio::spawn(conn);
    let t0 = Instant::now();
    let r = send.send_request(Request::get("/big").header("host", host).body(Empty::new()).unwrap()).await.unwrap();
    let mut body = r.into_body();
    let mut n = 0usize;
    while let Some(f) = body.frame().await {
        if let Ok(d) = f.unwrap().into_data() {
            n += d.len();
        }
    }
    n as f64 / (1 << 20) as f64 / t0.elapsed().as_secs_f64()
}

/// Envoi de 256 Mio (`PUT /upload/banc.bin`, lu en entier par nginx avant sa réponse) sur une connexion : Mio/s
async fn upload(t: &Target, host: &str) -> f64 {
    let io = connect(t, host, b"http/1.1").await;
    let (mut send, conn) =
        hyper::client::conn::http1::handshake::<_, http_body_util::StreamBody<_>>(TokioIo::new(io)).await.unwrap();
    tokio::spawn(conn);
    let chunk = Bytes::from(vec![7u8; 1 << 20]);
    let stream = futures_util::stream::iter(
        (0..256).map(move |_| Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(chunk.clone()))),
    );
    let t0 = Instant::now();
    let req = Request::put("/upload/banc.bin")
        .header("host", host)
        .header("content-length", (256u64 << 20).to_string())
        .body(http_body_util::StreamBody::new(stream))
        .unwrap();
    let r = send.send_request(req).await.unwrap();
    assert!(r.status().is_success(), "upload : {}", r.status());
    let _ = r.into_body().collect().await;
    256.0 / t0.elapsed().as_secs_f64()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn banc() {
    crate::init_crypto();
    let host = std::env::var("BANC_HOST").unwrap_or_else(|_| "bench.test".into());
    let secs: u64 = std::env::var("BANC_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(10);
    let conns: usize = std::env::var("BANC_CONNS").ok().and_then(|v| v.parse().ok()).unwrap_or(50);
    println!("| cible | mesure | req/s | p50 ms | p90 ms | p99 ms | max ms | erreurs |");
    println!("|---|---|---|---|---|---|---|---|");
    for t in targets() {
        // Chauffe
        let _ = load_h1(&t, &host, "/small", 4, 2).await;
        let row = |what: &str, (rps, mut lat, err): (f64, Vec<u64>, u64)| {
            let max = lat.iter().max().copied().unwrap_or(0) as f64 / 1000.0;
            println!(
                "| {} | {what} | {rps:.0} | {:.3} | {:.3} | {:.3} | {max:.1} | {err} |",
                t.name,
                pct(&mut lat, 0.5),
                pct(&mut lat, 0.9),
                pct(&mut lat, 0.99)
            );
        };
        // Latence à vide : une connexion, requêtes l'une après l'autre
        row("1 conn. HTTP/1.1 (latence)", load_h1(&t, &host, "/small", 1, secs).await);
        row(&format!("{conns} conn. HTTP/1.1"), load_h1(&t, &host, "/small", conns, secs).await);
        if t.tls {
            row("4 conn. × 25 flux HTTP/2", load_h2(&t, &host, "/small", 4, 25, secs).await);
        }
        let down = download(&t, &host, b"http/1.1").await;
        let up = upload(&t, &host).await;
        println!("| {} | 256 Mio : téléchargement {down:.0} Mio/s, envoi {up:.0} Mio/s | | | | | | |", t.name);
    }
}
