//! Web public (routé par Traefik) : politique MTA-STS de chaque domaine servi (`mta-sts.<domaine>`), santé.
//! Pas d'autoconfig ni d'autodiscover : plus d'IMAP ni de SMTP authentifié, le webmail du hub est le seul client.

use crate::SharedCtx;
use crate::config::Config;
use crate::store::account;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

/// Politique MTA-STS (RFC 8461) : mêmes MX pour tous les domaines (les noms de `MAIL_TLS_HOSTS`)
pub fn mta_sts_policy(cfg: &Config) -> String {
    let mode = match cfg.mta_sts_mode.as_str() {
        m @ ("enforce" | "testing" | "none") => m,
        _ => "testing",
    };
    let mut s = format!("version: STSv1\r\nmode: {mode}\r\n");
    for h in &cfg.tls_hosts {
        s.push_str(&format!("mx: {h}\r\n"));
    }
    s.push_str("max_age: 604800\r\n");
    s
}

/// Identifiant de la politique pour le TXT `_mta-sts.<domaine>` (`v=STSv1; id=…`) : change avec la politique
pub fn mta_sts_id(cfg: &Config) -> String {
    crate::store::blob::sha256_hex(mta_sts_policy(cfg).as_bytes())[..20].to_string()
}

/// Nom d'hôte demandé, sans port ni point final
fn host(headers: &HeaderMap) -> Option<String> {
    let h = headers.get(header::HOST)?.to_str().ok()?.trim();
    let h = match h.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => h,
    };
    Some(h.trim_end_matches('.').to_ascii_lowercase())
}

async fn policy(State(ctx): State<SharedCtx>, headers: HeaderMap) -> Response {
    let Some(domain) = host(&headers).and_then(|h| h.strip_prefix("mta-sts.").map(str::to_string)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match ctx.store.read(move |c| account::is_local_domain(c, &domain)).await {
        Ok(true) => ([(header::CONTENT_TYPE, "text/plain"), (header::CACHE_CONTROL, "max-age=3600")], mta_sts_policy(&ctx.cfg))
            .into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!("MTA-STS: {e:#}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub fn router(ctx: SharedCtx) -> axum::Router {
    axum::Router::new()
        .route("/.well-known/mta-sts.txt", get(policy))
        .route("/healthz", get(|| async { "ok" }))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .with_state(ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testing::TempDir;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    async fn get(ctx: &SharedCtx, host: &str, path: &str) -> (StatusCode, String, String) {
        let req = Request::get(path).header(header::HOST, host).body(Body::empty()).unwrap();
        let res = router(ctx.clone()).oneshot(req).await.unwrap();
        let status = res.status();
        let ctype = res.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let body = axum::body::to_bytes(res.into_body(), 1 << 16).await.unwrap();
        (status, ctype, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn politique_mta_sts() {
        let d = TempDir::new("web");
        let mut cfg = Config::test(&d.0);
        cfg.tls_hosts = vec!["mail.test.local".into(), "mail.autre.local".into()];
        cfg.mta_sts_mode = "enforce".into();
        let ctx = crate::serve::context(cfg).unwrap();
        ctx.store.write(|tx| account::add_domain(tx, "test.local")).await.unwrap();
        let (s, ctype, body) = get(&ctx, "mta-sts.test.local", "/.well-known/mta-sts.txt").await;
        assert_eq!((s, ctype.as_str()), (StatusCode::OK, "text/plain"));
        assert_eq!(body, "version: STSv1\r\nmode: enforce\r\nmx: mail.test.local\r\nmx: mail.autre.local\r\nmax_age: 604800\r\n");
        // Port et casse ignorés ; domaine inconnu, autre hôte : 404
        assert_eq!(get(&ctx, "MTA-STS.Test.Local:443", "/.well-known/mta-sts.txt").await.0, StatusCode::OK);
        assert_eq!(get(&ctx, "mta-sts.inconnu.fr", "/.well-known/mta-sts.txt").await.0, StatusCode::NOT_FOUND);
        assert_eq!(get(&ctx, "mail.test.local", "/.well-known/mta-sts.txt").await.0, StatusCode::NOT_FOUND);
        assert_eq!(get(&ctx, "autoconfig.test.local", "/mail/config-v1.1.xml").await.0, StatusCode::NOT_FOUND);
        assert_eq!(get(&ctx, "x", "/healthz").await.2, "ok");
        // Mode inconnu → testing ; l'identifiant suit la politique
        let mut cfg = ctx.cfg.clone();
        let id = mta_sts_id(&cfg);
        assert!(id.len() == 20 && id.bytes().all(|b| b.is_ascii_alphanumeric()));
        cfg.mta_sts_mode = "n'importe".into();
        assert!(mta_sts_policy(&cfg).contains("mode: testing\r\n"));
        assert_ne!(mta_sts_id(&cfg), id);
    }
}
