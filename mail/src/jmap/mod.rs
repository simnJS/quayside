//! JMAP (RFC 8620/8621) : le sous-ensemble qu'utilise le webmail du hub (`web/src/lib/jmap.ts`).
//!
//! Routes de l'API interne, chacune authentifiée par `crate::serve::login` (secret du hub + `X-Hub-User`) :
//! `GET /jmap/session`, `POST /jmap/`, `POST /jmap/upload/{account}/`, `GET /jmap/download/{account}/{blob}/{name}`,
//! `GET /jmap/eventsource/`. Les URL de la session sont relatives : le hub les remplace par celles de son proxy.
//!
//! Méthodes : Core/echo, Mailbox/get|set, Email/get|query|set, Thread/get, Identity/get|set, EmailSubmission/get|set,
//! Quota/get ; les `*/changes` et `*/queryChanges` répondent `cannotCalculateChanges` (le webmail recharge).
//!
//! Chaque demande tient sa mémoire dans `crate::memory`, de la réception du corps à la fin de la réponse. Sans place à
//! temps, la réponse est un 429 avec `Retry-After` (le webmail reprend de lui-même une requête JMAP).

mod answer;
mod budget;
mod email;
mod mailbox;
mod part;
mod request;
mod submission;
#[cfg(test)]
mod tests;

use crate::SharedCtx;
use crate::i18n::{refusal, t};
use crate::memory::{self, Claim, OVERHEAD, TRANSFER};
use crate::serve::{deny, storage_unavailable};
use crate::store::account::{Access, Login};
use crate::store::blob::Incoming;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::{StreamExt, stream};
use part::{Part, PartReader};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";
pub const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
pub const QUOTA: &str = "urn:ietf:params:jmap:quota";

/// Limites annoncées dans la session (celles de Stalwart, que le webmail connaît)
pub const MAX_SIZE_REQUEST: usize = 10_000_000;
pub const MAX_SIZE_UPLOAD: usize = 50_000_000;
pub const MAX_CALLS: usize = 32;
pub const MAX_OBJECTS: usize = 500;

/// Réception du corps d'une requête JMAP : le hub l'a déjà reçu en entier
const RECEIVE_LIMIT: Duration = Duration::from_secs(60);
/// Réception d'un fichier : durée totale, et plus long silence (mêmes délais que le hub)
const UPLOAD_LIMIT: Duration = Duration::from_secs(900);
const UPLOAD_SILENCE: Duration = Duration::from_secs(120);
/// Envoi d'une réponse, d'un fichier : le hub n'attend pas plus longtemps
const ANSWER_LIMIT: Duration = Duration::from_secs(120);
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(600);
/// Un fichier reçu est écrit par morceaux de cette taille
const WRITE: usize = 64 << 10;

pub fn router(ctx: SharedCtx) -> Router {
    Router::new()
        .route("/jmap/session", get(session))
        .route("/.well-known/jmap", get(session))
        .route("/jmap", post(api))
        .route("/jmap/", post(api))
        .route("/jmap/upload/{account}", post(upload))
        .route("/jmap/upload/{account}/", post(upload))
        .route("/jmap/download/{account}/{blob}/{name}", get(download))
        .route("/jmap/eventsource", get(events))
        .route("/jmap/eventsource/", get(events))
        .with_state(ctx)
        .layer(axum::middleware::from_fn(crate::i18n::layer))
}

/// Erreur au niveau de la requête (RFC 8620 §3.6.1), en `application/problem+json`
fn problem(kind: &str, detail: &str) -> Response {
    let body = json!({ "type": format!("urn:ietf:params:jmap:error:{kind}"), "status": 400, "detail": detail });
    (StatusCode::BAD_REQUEST, [(header::CONTENT_TYPE, "application/problem+json")], body.to_string()).into_response()
}

/// Pas de place en ce moment (429) : `limit` pour un client JMAP, `error` pour le webmail
fn busy() -> Response {
    let text = memory::Refusal::Busy.to_string();
    let body =
        json!({ "type": "urn:ietf:params:jmap:error:limit", "status": 429, "detail": text, "error": text, "code": "busy" });
    let headers =
        [(header::CONTENT_TYPE, "application/problem+json"), (header::RETRY_AFTER, "2"), (header::CACHE_CONTROL, "no-store")];
    (StatusCode::TOO_MANY_REQUESTS, headers, body.to_string()).into_response()
}

fn json_response(v: &Value) -> Response {
    ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], v.to_string()).into_response()
}

/// État de la session : change quand la liste des comptes visibles change
fn session_state(login: &Login) -> String {
    let mut s = String::new();
    for (a, x) in &login.accounts {
        s.push_str(&format!("{}:{}:{:?};", a.id, a.address, x));
    }
    crate::store::blob::sha256_hex(s.as_bytes())[..16].to_string()
}

fn account_capabilities(access: Access) -> Value {
    let mut caps = json!({
        MAIL: {
            "maxMailboxesPerEmail": null,
            "maxMailboxDepth": 10,
            "maxSizeMailboxName": 255,
            "maxSizeAttachmentsPerEmail": MAX_SIZE_UPLOAD,
            "emailQuerySortOptions": ["receivedAt", "sentAt", "size", "subject"],
            "mayCreateTopLevelMailbox": true
        },
        QUOTA: {}
    });
    if access.may_submit() {
        caps[SUBMISSION] = json!({ "maxDelayedSend": 0, "submissionExtensions": {} });
    }
    caps
}

/// Objet Session JMAP (RFC 8620 §2) d'un utilisateur
pub fn session_object(login: &Login) -> Value {
    let mut accounts = serde_json::Map::new();
    for (a, access) in &login.accounts {
        accounts.insert(
            a.id.clone(),
            json!({
                "name": a.address,
                "isPersonal": *access == Access::Owner,
                "isReadOnly": false,
                "accountCapabilities": account_capabilities(*access),
            }),
        );
    }
    let me = &login.account.id;
    json!({
        "capabilities": {
            CORE: {
                "maxSizeUpload": MAX_SIZE_UPLOAD,
                "maxConcurrentUpload": 4,
                "maxSizeRequest": MAX_SIZE_REQUEST,
                "maxConcurrentRequests": 8,
                "maxCallsInRequest": MAX_CALLS,
                "maxObjectsInGet": MAX_OBJECTS,
                "maxObjectsInSet": MAX_OBJECTS,
                "collationAlgorithms": ["i;ascii-casemap", "i;unicode-casemap"]
            },
            MAIL: {},
            SUBMISSION: { "maxDelayedSend": 0, "submissionExtensions": {} },
            QUOTA: {}
        },
        "accounts": accounts,
        "primaryAccounts": { MAIL: me, SUBMISSION: me, QUOTA: me },
        "username": login.account.address,
        "apiUrl": "/jmap/",
        "downloadUrl": "/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
        "uploadUrl": "/jmap/upload/{accountId}/",
        "eventSourceUrl": "/jmap/eventsource/?types={types}&closeafter={closeafter}&ping={ping}",
        "state": session_state(login),
    })
}

/// Réponse de refus de `serve::login`, quelle que soit sa forme (réponse ou réponse en boîte)
trait Refusal {
    fn boxed(self) -> Box<Response>;
}

impl Refusal for Response {
    fn boxed(self) -> Box<Response> {
        Box::new(self)
    }
}

impl Refusal for Box<Response> {
    fn boxed(self) -> Box<Response> {
        self
    }
}

/// Utilisateur du webmail (secret du hub + `X-Hub-User`), sinon la réponse de refus
async fn login(ctx: &SharedCtx, headers: &HeaderMap) -> Result<Login, Box<Response>> {
    crate::serve::login(ctx, headers).await.map_err(Refusal::boxed)
}

/// GET /jmap/session
async fn session(State(ctx): State<SharedCtx>, headers: HeaderMap) -> Response {
    match login(&ctx, &headers).await {
        Ok(l) => json_response(&session_object(&l)),
        Err(r) => *r,
    }
}

/// Corps d'une requête JMAP, compté dans `claim`
async fn receive(headers: &HeaderMap, body: Body, claim: &Claim, wait: Instant) -> Result<Vec<u8>, Box<Response>> {
    let too_large =
        || Box::new(problem("limit", &t!("requête trop grosse (maxSizeRequest)", "request too large (maxSizeRequest)")));
    let until = Instant::now() + RECEIVE_LIMIT;
    let announced = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).unwrap_or(0);
    if announced > MAX_SIZE_REQUEST {
        return Err(too_large());
    }
    let room = claim.wait_for(OVERHEAD + announced, wait).await.and_then(|()| claim.take(OVERHEAD + announced));
    let mut chunks = body.into_data_stream();
    // Sans place, le corps est lu sans être gardé : l'appelant ne lit la réponse qu'après l'avoir envoyé
    let mut out = room.is_ok().then(|| Vec::with_capacity(announced));
    let mut size = 0;
    loop {
        let chunk = match timeout_at(until, chunks.next()).await {
            Ok(None) => {
                claim.settle();
                return out.ok_or_else(|| Box::new(busy()));
            }
            Ok(Some(Ok(c))) => c,
            Ok(Some(Err(_))) => return Err(too_large()),
            Err(_) => {
                return Err(Box::new(problem("limit", &t!("requête reçue trop lentement", "request received too slowly"))));
            }
        };
        size += chunk.len();
        if size > MAX_SIZE_REQUEST {
            return Err(too_large());
        }
        let Some(kept) = &mut out else { continue };
        if size > kept.capacity() {
            // L'ancien exemplaire et le nouveau, le temps de la copie
            let (old, new) = (kept.capacity(), size.max(kept.capacity() * 3 / 2));
            if claim.wait_for(new, wait).await.and_then(|()| claim.take(new)).is_err() {
                out = None;
                continue;
            }
            kept.reserve_exact(new - kept.len());
            claim.give(old);
        }
        kept.extend_from_slice(&chunk);
    }
}

/// POST /jmap/ : requête JMAP
async fn api(State(ctx): State<SharedCtx>, headers: HeaderMap, body: Body) -> Response {
    let login = match login(&ctx, &headers).await {
        Ok(l) => l,
        Err(r) => return *r,
    };
    let claim = ctx.memory.claim(&login.account.id);
    let wait = Instant::now() + ctx.memory.request_wait;
    let raw = match receive(&headers, body, &claim, wait).await {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let answer = match answer(&ctx, &login, &raw, &claim, wait).await {
        Ok(v) => v,
        Err(r) => return *r,
    };
    // Reste la réponse, déjà pesée quand elle a été construite, et ses morceaux en route. Elle est toujours donnée : un 429
    // dit que rien n'a été fait.
    claim.give(raw.capacity());
    drop(raw);
    let _ = claim.take(budget::weight(&answer));
    claim.settle();
    let chunks = stream::iter(answer::JsonChunks::new(answer).map(Ok));
    let body = answer::body(chunks, Instant::now() + ANSWER_LIMIT, claim);
    ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], body).into_response()
}

/// Réponse à une requête JMAP. Si la place vient à manquer avant toute écriture, ce qui était construit est abandonné et
/// la requête reprise de zéro quand il y a de quoi aller plus loin, jusqu'à `wait`.
async fn answer(ctx: &SharedCtx, login: &Login, raw: &[u8], claim: &Arc<Claim>, wait: Instant) -> Result<Value, Box<Response>> {
    let too_complex = || Box::new(problem("limit", &t!("requête trop complexe", "request too complex")));
    let parsed = budget::json_weight(raw, budget::MAX_WEIGHT).map_err(|_| too_complex())?;
    let refused = |e| if e == memory::Refusal::Busy { Box::new(busy()) } else { too_complex() };
    let mut room = parsed;
    loop {
        claim.wait_for(room, wait).await.map_err(refused)?;
        let before = claim.used();
        let values = claim.working(parsed).map_err(refused)?;
        let req = serde_json::from_slice(raw)
            .map_err(|e| Box::new(problem("notJSON", &t!("JSON illisible : {e}", "unreadable JSON: {e}"))))?;
        match request::process(ctx, login, req, claim).await {
            Ok(v) => return Ok(v),
            Err(request::Reject::Problem(kind, detail)) => return Err(Box::new(problem(kind, &detail))),
            Err(request::Reject::Busy) => {}
        }
        if Instant::now() >= wait {
            return Err(Box::new(busy()));
        }
        // Un peu plus que ce qui a manqué, pour ne pas recommencer à chaque pas
        let wanted = claim.wanted();
        room = (wanted + wanted / 4).min(ctx.memory.largest()).saturating_sub(before).max(parsed);
        drop(values);
        claim.settle();
    }
}

/// Utilisateur, s'il est authentifié et voit le compte (sinon 404 JSON)
async fn login_to(ctx: &SharedCtx, headers: &HeaderMap, account: &str) -> Result<Login, Box<Response>> {
    let l = login(ctx, headers).await?;
    if l.access(account).is_none() {
        let r = refusal!(unknown_account, "compte introuvable", "account not found");
        return Err(Box::new(deny(StatusCode::NOT_FOUND, r)));
    }
    Ok(l)
}

/// Fichier reçu, écrit sur le disque au fil de son arrivée
async fn receive_file(ctx: &SharedCtx, body: Body) -> Result<Incoming, Box<Response>> {
    let failed = |e: anyhow::Error| {
        tracing::error!("file upload: {e:#}");
        Box::new(storage_unavailable())
    };
    let until = Instant::now() + UPLOAD_LIMIT;
    let mut chunks = body.into_data_stream();
    let mut file = ctx.store.blobs().incoming().map_err(failed)?;
    let mut pending = Vec::with_capacity(WRITE);
    loop {
        let limit = until.min(Instant::now() + UPLOAD_SILENCE);
        let chunk = match timeout_at(limit, chunks.next()).await {
            Ok(c) => c,
            Err(_) => {
                let r = refusal!(upload_interrupted, "Envoi trop lent : fichier abandonné", "Upload too slow: file dropped");
                return Err(Box::new(deny(StatusCode::BAD_REQUEST, r)));
            }
        };
        let end = chunk.is_none();
        match chunk {
            None => {}
            Some(Ok(c)) if file.size() + pending.len() + c.len() <= MAX_SIZE_UPLOAD => pending.extend_from_slice(&c),
            Some(_) => {
                let r = refusal!(file_too_large, "Fichier trop gros (50 Mo maximum)", "File too large (50 MB at most)");
                return Err(Box::new(deny(StatusCode::PAYLOAD_TOO_LARGE, r)));
            }
        }
        if end || pending.len() >= WRITE {
            let write = move || file.write_all(&pending).map(|()| (file, pending));
            (file, pending) =
                tokio::task::spawn_blocking(write).await.map_err(|e| failed(e.into()))?.map_err(|e| failed(e.into()))?;
            pending.clear();
        }
        if end {
            return Ok(file);
        }
    }
}

/// POST /jmap/upload/{account}/ : pièce jointe (50 Mo au plus), gardée 24 h si aucun message ne l'utilise
async fn upload(State(ctx): State<SharedCtx>, headers: HeaderMap, Path(account): Path<String>, body: Body) -> Response {
    let login = match login_to(&ctx, &headers, &account).await {
        Ok(l) => l,
        Err(r) => return *r,
    };
    let claim = ctx.memory.transfer(&login.account.id);
    if claim.wait_for(TRANSFER, Instant::now() + ctx.memory.transfer_wait).await.is_err() {
        return busy();
    }
    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && v.len() < 256 && v.contains('/') && !v.contains(['\r', '\n']))
        .unwrap_or_else(|| "application/octet-stream".into());
    let data = match receive_file(&ctx, body).await {
        Ok(f) => f,
        Err(r) => return *r,
    };
    let size = data.size();
    let (store, acc, ct) = (ctx.store.clone(), account.clone(), ctype.clone());
    match tokio::task::spawn_blocking(move || store.put_upload_sync(&acc, data, &ct)).await {
        Ok(Ok(hash)) => (
            StatusCode::CREATED,
            [(header::CACHE_CONTROL, "no-store")],
            axum::Json(json!({ "accountId": account, "blobId": crate::ids::blob(&hash), "type": ctype, "size": size })),
        )
            .into_response(),
        Ok(Err(e)) => {
            tracing::error!("file upload: {e:#}");
            storage_unavailable()
        }
        Err(e) => {
            tracing::error!("file upload: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct DownloadQuery {
    accept: Option<String>,
}

fn enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// GET /jmap/download/{account}/{blob}/{name}?accept= : message entier ou partie MIME décodée
async fn download(
    State(ctx): State<SharedCtx>,
    headers: HeaderMap,
    Path((account, blob, name)): Path<(String, String, String)>,
    Query(q): Query<DownloadQuery>,
) -> Response {
    let login = match login_to(&ctx, &headers, &account).await {
        Ok(l) => l,
        Err(r) => return *r,
    };
    let not_found = || deny(StatusCode::NOT_FOUND, refusal!(unknown_file, "fichier introuvable", "file not found"));
    let Some((hash, part)) = crate::ids::parse_blob(&blob) else { return not_found() };
    let visible = if part.is_some() { crate::store::Store::is_message } else { crate::store::Store::blob_visible };
    let h = hash.clone();
    let size = match ctx.store.read(move |c| visible(c, &account, &h)).await {
        Ok(true) => ctx.store.blobs().size(&hash),
        Ok(false) => return not_found(),
        Err(e) => Err(e),
    };
    let size = match size {
        Ok(n) => n,
        Err(e) => {
            tracing::error!("download: {e:#}");
            return not_found();
        }
    };
    // Une partie se repère dans le message entier ; ensuite, le fichier est lu au fil de l'envoi
    let claim = ctx.memory.transfer(&login.account.id);
    let room = TRANSFER + if part.is_some() { size } else { 0 };
    if claim.wait_for(room, Instant::now() + ctx.memory.transfer_wait).await.is_err() || claim.take(room).is_err() {
        return busy();
    }
    let (store, keep) = (ctx.store.clone(), claim.clone());
    let opened = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<(PartReader, usize)>> {
        let _keep = keep;
        let place = match part {
            None => Some(Part::whole(size)),
            Some(p) => part::locate(&store.blobs().get(&hash)?, &[p])[0],
        };
        let Some(place) = place else { return Ok(None) };
        Ok(Some((PartReader::new(store.blobs().open_file(&hash)?, &place)?, place.size)))
    })
    .await;
    let (reader, size) = match opened {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => return not_found(),
        Ok(Err(e)) => {
            tracing::error!("download: {e:#}");
            return not_found();
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    claim.give(room - TRANSFER);
    claim.settle();
    let chunks = stream::try_unfold(reader, |mut r| async move {
        let read = move || r.next_chunk().map(|c| c.map(|c| (Bytes::from(c), r)));
        tokio::task::spawn_blocking(read).await.map_err(std::io::Error::other)?
    });
    let body = answer::body(chunks, Instant::now() + DOWNLOAD_LIMIT, claim);
    let ctype = q
        .accept
        .filter(|a| a.len() < 128 && a.contains('/') && !a.contains(['\r', '\n']))
        .unwrap_or_else(|| "application/octet-stream".into());
    let safe: String = name.chars().filter(|c| !c.is_control() && *c != '"' && *c != '\\').take(200).collect();
    let disposition =
        format!("attachment; filename=\"{}\"; filename*=UTF-8''{}", safe.replace(|c: char| !c.is_ascii(), "_"), enc(&safe));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, ctype)
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::CONTENT_LENGTH, size)
        .header("X-Content-Type-Options", "nosniff")
        .header(header::CACHE_CONTROL, "private, max-age=86400, immutable")
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[derive(Deserialize)]
struct EventsQuery {
    types: Option<String>,
    closeafter: Option<String>,
    ping: Option<String>,
}

/// GET /jmap/eventsource/ : changements d'état des comptes de l'utilisateur (SSE)
async fn events(State(ctx): State<SharedCtx>, headers: HeaderMap, Query(q): Query<EventsQuery>) -> Response {
    use axum::response::sse::{Event, Sse};
    use futures_util::StreamExt;
    use std::collections::HashSet;
    let login = match login(&ctx, &headers).await {
        Ok(l) => l,
        Err(r) => return *r,
    };
    let accounts: HashSet<String> = login.accounts.iter().map(|(a, _)| a.id.clone()).collect();
    let types: Option<HashSet<String>> = q
        .types
        .filter(|t| !t.trim().is_empty() && t.trim() != "*")
        .map(|t| t.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect());
    let close_after_state = q.closeafter.as_deref() == Some("state");
    let ping = q.ping.and_then(|p| p.parse::<u64>().ok()).unwrap_or(0);
    let changes = tokio_stream::wrappers::BroadcastStream::new(ctx.store.push().subscribe()).filter_map(move |c| {
        let out = c.ok().filter(|c| accounts.contains(&c.account_id)).and_then(|c| {
            let changed: serde_json::Map<String, Value> = c
                .changed
                .iter()
                .filter(|(t, _)| types.as_ref().is_none_or(|ts| ts.contains(**t)))
                .map(|(t, s)| (t.to_string(), json!(s)))
                .collect();
            (!changed.is_empty()).then(|| {
                let data = json!({ "@type": "StateChange", "changed": { c.account_id: changed } });
                Event::default().event("state").data(data.to_string())
            })
        });
        std::future::ready(out)
    });
    // Battement JMAP (`event: ping`) : une connexion muette serait coupée en route (Cloudflare : 100 s)
    let secs = ping.clamp(5, 300);
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(secs));
    tick.reset();
    struct St {
        changes: futures_util::stream::BoxStream<'static, Event>,
        tick: tokio::time::Interval,
        done: bool,
    }
    let st = St { changes: changes.boxed(), tick, done: false };
    let stream = futures_util::stream::unfold(st, move |mut st| async move {
        if st.done {
            return None;
        }
        tokio::select! {
            ev = st.changes.next() => {
                let ev = ev?;
                st.done = close_after_state;
                Some((Ok::<_, std::convert::Infallible>(ev), st))
            }
            _ = st.tick.tick(), if ping > 0 => {
                let ev = Event::default().event("ping").data(json!({ "interval": secs }).to_string());
                Some((Ok(ev), st))
            }
        }
    });
    let mut res = Sse::new(stream).into_response();
    res.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-cache, no-store"));
    res.headers_mut().insert("x-accel-buffering", header::HeaderValue::from_static("no"));
    res
}
