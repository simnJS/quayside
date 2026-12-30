//! Routes du CDN : upload ShareX par jeton (corps brut), upload par morceaux depuis le hub, conversion GIF,
//! compteur de vues (miroir nginx), page de partage (/v/<id>, proxifiée par nginx), lien de suppression ShareX.

use crate::cdn::{CdnError, CdnFile, Denied, Folder, GifOptions, UploadMeta, kind, may_use, safe_eq};
use crate::config::host_of;
use crate::i18n::{Lang, Text, lang, with_lang};
use crate::identity::User;
use crate::preview::{self, Preview};
use crate::session::session_account;
use crate::state::AppState;
use crate::util::html_escape as esc;
use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::collections::HashMap;

use crate::t;

const DAY: i64 = 86_400_000;

fn json_ok(v: Value) -> Response {
    (StatusCode::OK, [(header::CACHE_CONTROL, "no-store")], Json(v)).into_response()
}

fn fail(msg: &str, status: StatusCode) -> Response {
    crate::error::ApiError::Status(status, msg.into()).into_response()
}

pub fn expiry(v: Option<&str>) -> Option<i64> {
    let now = crate::cdn::now_ms();
    match v? {
        "1h" => Some(now + 3_600_000),
        "1d" => Some(now + DAY),
        "7d" => Some(now + 7 * DAY),
        "30d" => Some(now + 30 * DAY),
        _ => None,
    }
}

/// Temporary refusal: without the identity server, nobody's access can be checked
pub fn unavailable(why: &Text) -> Response {
    tracing::error!("cdn: access not checked: {}", why.log);
    let msg =
        t!("Serveur d'identité injoignable, réessaie dans un instant", "Identity server unreachable, try again in a moment");
    ([(header::RETRY_AFTER, "15")], fail(&msg, StatusCode::SERVICE_UNAVAILABLE)).into_response()
}

/// Answer to a request by token that does not go through; `failed`: status of an error of the CDN itself
fn denied(e: Denied, failed: StatusCode) -> Response {
    match e {
        Denied::Refused => fail(&t!("jeton invalide", "invalid token"), StatusCode::UNAUTHORIZED),
        Denied::Unavailable(why) => unavailable(&why),
        Denied::Failed(e) => fail(&e.0, failed),
    }
}

/// Utilisateur connecté au hub ayant accès au CDN (groupe app:cdn ou admins), sinon la réponse à rendre
async fn cdn_user(st: &AppState, headers: &HeaderMap) -> Result<User, Box<Response>> {
    let user = session_account(st, headers).await.map_err(|e| Box::new(unavailable(&e.0)))?;
    user.filter(User::can_use_cdn).ok_or_else(|| Box::new(fail(&t!("accès refusé", "access denied"), StatusCode::FORBIDDEN)))
}

fn body_stream(body: Body) -> impl futures_util::Stream<Item = Result<bytes::Bytes, axum::Error>> + Unpin {
    body.into_data_stream()
}

/// Propriétaire (identifiant du compte) du jeton d'API : en-tête `Authorization: Bearer cdn_…` ou `?token=`
async fn token_owner(st: &AppState, headers: &HeaderMap, q: &HashMap<String, String>) -> Result<String, Box<Response>> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            let v = v.trim_start();
            if v.len() >= 7 && v[..7].eq_ignore_ascii_case("bearer ") { v[7..].trim_start().to_string() } else { v.to_string() }
        })
        .or_else(|| q.get("token").cloned());
    let owner = st.cdn().token_owner(auth.as_deref(), &st.identity).await;
    owner.map_err(|e| Box::new(denied(e, StatusCode::INTERNAL_SERVER_ERROR)))
}

fn api_file_json(st: &AppState, f: &CdnFile) -> Value {
    json!({
        "id": f.id, "name": f.name, "ext": f.ext, "mime": f.mime, "kind": kind(&f.ext), "size": f.size,
        "created": f.created, "expires": f.expires, "views": f.views, "width": f.width, "height": f.height,
        "url": st.cdn().file_url(f), "share": st.cdn().share_url(f), "folder": f.folder,
    })
}

/// Liste des fichiers du propriétaire du jeton ({CDN_PUBLIC_URL}/api/files) :
/// `?limit=` (1-500, 100 par défaut), `?kind=image|video|audio|file`, `?folder=<id>|root`. Les plus récents d'abord.
pub async fn api_list(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let owner = match token_owner(&st, &headers, &q).await {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let limit = q.get("limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(100).clamp(1, 500);
    let want = q.get("kind").map(|k| if k == "other" { "file" } else { k.as_str() }).filter(|k| !k.is_empty());
    let folder = match q.get("folder").map(String::as_str) {
        None | Some("") => None,
        Some("root") => Some(None),
        Some(id) => match st.cdn().get_folder(&owner, id).await {
            Ok(Some(f)) => Some(Some(f.id)),
            Ok(None) => return fail(&t!("dossier introuvable", "folder not found"), StatusCode::NOT_FOUND),
            Err(e) => return fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR),
        },
    };
    match st.cdn().list_files_in(Some(&owner), folder.as_ref().map(|f| f.as_deref())).await {
        Ok(files) => {
            let files: Vec<Value> = files
                .iter()
                .filter(|f| want.is_none_or(|k| kind(&f.ext) == k))
                .take(limit)
                .map(|f| api_file_json(&st, f))
                .collect();
            json_ok(json!({ "count": files.len(), "files": files }))
        }
        Err(e) => fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Détail d'un fichier du propriétaire du jeton
pub async fn api_get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let owner = match token_owner(&st, &headers, &q).await {
        Ok(o) => o,
        Err(r) => return *r,
    };
    match st.cdn().owned_file(&owner, &id).await {
        Ok(Some(f)) => json_ok(api_file_json(&st, &f)),
        Ok(None) => fail(&t!("fichier introuvable", "file not found"), StatusCode::NOT_FOUND),
        Err(e) => fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Suppression par jeton : mise à la corbeille (restaurable depuis le hub pendant TRASH_DAYS jours)
pub async fn api_delete(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let owner = match token_owner(&st, &headers, &q).await {
        Ok(o) => o,
        Err(r) => return *r,
    };
    match st.cdn().owned_file(&owner, &id).await {
        Ok(Some(f)) => match st.cdn().delete_file(&f).await {
            Ok(()) => json_ok(json!({
                "ok": true, "id": f.id, "trashed": true,
                "purgeAt": crate::cdn::now_ms() + crate::cdn::TRASH_DAYS * DAY,
            })),
            Err(e) => fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR),
        },
        Ok(None) => fail(&t!("fichier introuvable", "file not found"), StatusCode::NOT_FOUND),
        Err(e) => fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Dossier de destination d'un upload (`?folder=` ou champ `folder`) : vide ou `root` = racine, inconnu = 404
async fn folder_param(st: &AppState, owner: &str, v: Option<&str>) -> Result<Option<String>, Box<Response>> {
    match v.filter(|v| !v.is_empty() && *v != "root") {
        None => Ok(None),
        Some(id) => match st.cdn().get_folder(owner, id).await {
            Ok(Some(f)) => Ok(Some(f.id)),
            Ok(None) => Err(Box::new(fail(&t!("dossier introuvable", "folder not found"), StatusCode::NOT_FOUND))),
            Err(e) => Err(Box::new(fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR))),
        },
    }
}

/// Erreur d'une opération sur les dossiers : introuvable → 404, sinon requête invalide
fn cdn_fail(e: CdnError) -> Response {
    let missing = e.0.contains("introuvable") || e.0.contains("not found");
    let status = if missing { StatusCode::NOT_FOUND } else { StatusCode::BAD_REQUEST };
    fail(&e.0, status)
}

/// Corps JSON d'une requête de l'API (objet)
fn json_body(body: &[u8]) -> Result<serde_json::Map<String, Value>, Box<Response>> {
    serde_json::from_slice(body)
        .map_err(|_| Box::new(fail(&t!("corps JSON attendu (objet)", "JSON body expected (object)"), StatusCode::BAD_REQUEST)))
}

/// Champ « dossier » d'un corps JSON : absent = inchangé, null / "" / "root" = racine, sinon l'id
fn folder_field(b: &serde_json::Map<String, Value>, key: &str) -> Result<Option<Option<String>>, Box<Response>> {
    match b.get(key) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(Value::String(s)) if s.is_empty() || s == "root" => Ok(Some(None)),
        Some(Value::String(s)) => Ok(Some(Some(s.clone()))),
        Some(_) => Err(Box::new(fail(
            &t!("« {key} » : id de dossier, \"root\" ou null", "“{key}”: folder id, \"root\" or null"),
            StatusCode::BAD_REQUEST,
        ))),
    }
}

fn name_field(b: &serde_json::Map<String, Value>) -> Result<Option<&str>, Box<Response>> {
    match b.get("name") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(Box::new(fail(&t!("« name » : texte attendu", "“name”: text expected"), StatusCode::BAD_REQUEST))),
    }
}

fn folder_json(f: &Folder, files: i64) -> Value {
    json!({ "id": f.id, "name": f.name, "parent": f.parent, "created": f.created, "files": files })
}

/// Dossiers du propriétaire du jeton (GET /api/folders), triés par nom ; `files` = fichiers en ligne dedans
pub async fn api_folders(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let owner = match token_owner(&st, &headers, &q).await {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let (folders, counts) = match (st.cdn().list_folders(&owner).await, st.cdn().folder_counts(&owner).await) {
        (Ok(f), Ok(c)) => (f, c),
        (Err(e), _) | (_, Err(e)) => return fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR),
    };
    let list: Vec<Value> =
        folders.iter().map(|f| folder_json(f, counts.get(&Some(f.id.clone())).copied().unwrap_or(0))).collect();
    json_ok(json!({ "count": list.len(), "root_files": counts.get(&None).copied().unwrap_or(0), "folders": list }))
}

/// Création (POST /api/folders, JSON `{ "name": "…", "parent": "<id>" | null }`)
pub async fn api_folder_create(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: bytes::Bytes,
) -> Response {
    let owner = match token_owner(&st, &headers, &q).await {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let b = match json_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let (name, parent) = match (name_field(&b), folder_field(&b, "parent")) {
        (Ok(Some(n)), Ok(p)) => (n.to_string(), p.flatten()),
        (Ok(None), _) => return fail(&t!("« name » requis", "“name” required"), StatusCode::BAD_REQUEST),
        (Err(r), _) | (_, Err(r)) => return *r,
    };
    match st.cdn().create_folder(&owner, &name, parent.as_deref()).await {
        Ok(f) => (StatusCode::CREATED, [(header::CACHE_CONTROL, "no-store")], Json(folder_json(&f, 0))).into_response(),
        Err(e) => cdn_fail(e),
    }
}

/// Contenu d'un dossier (GET /api/folders/<id>) : le dossier, ses sous-dossiers et ses fichiers
pub async fn api_folder_get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let owner = match token_owner(&st, &headers, &q).await {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let r = async {
        let f = st.cdn().get_folder(&owner, &id).await?.ok_or_else(|| CdnError(t!("dossier introuvable", "folder not found")))?;
        let counts = st.cdn().folder_counts(&owner).await?;
        let subs: Vec<Value> = st
            .cdn()
            .list_folders(&owner)
            .await?
            .iter()
            .filter(|s| s.parent.as_deref() == Some(f.id.as_str()))
            .map(|s| folder_json(s, counts.get(&Some(s.id.clone())).copied().unwrap_or(0)))
            .collect();
        let files: Vec<Value> =
            st.cdn().list_files_in(Some(&owner), Some(Some(&f.id))).await?.iter().map(|x| api_file_json(&st, x)).collect();
        let mut v = folder_json(&f, files.len() as i64);
        v["folders"] = Value::Array(subs);
        v["items"] = Value::Array(files);
        Ok::<_, CdnError>(v)
    }
    .await;
    match r {
        Ok(v) => json_ok(v),
        Err(e) => cdn_fail(e),
    }
}

/// Renommer et/ou déplacer (PATCH /api/folders/<id>, JSON `{ "name"?: "…", "parent"?: "<id>" | null }`)
pub async fn api_folder_update(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    body: bytes::Bytes,
) -> Response {
    let owner = match token_owner(&st, &headers, &q).await {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let b = match json_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let (name, parent) = match (name_field(&b), folder_field(&b, "parent")) {
        (Ok(n), Ok(p)) => (n.map(str::to_string), p),
        (Err(r), _) | (_, Err(r)) => return *r,
    };
    let parent = parent.as_ref().map(|p| p.as_deref());
    match st.cdn().update_folder(&owner, &id, name.as_deref(), parent).await {
        Ok(f) => {
            let n = st.cdn().folder_counts(&owner).await.ok().and_then(|c| c.get(&Some(f.id.clone())).copied()).unwrap_or(0);
            json_ok(folder_json(&f, n))
        }
        Err(e) => cdn_fail(e),
    }
}

/// Suppression (DELETE /api/folders/<id>) : rien n'est perdu, le contenu remonte dans le dossier parent
pub async fn api_folder_delete(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let owner = match token_owner(&st, &headers, &q).await {
        Ok(o) => o,
        Err(r) => return *r,
    };
    match st.cdn().delete_folder(&owner, &id).await {
        Ok(f) => json_ok(json!({ "ok": true, "id": f.id, "contents_moved_to": f.parent })),
        Err(e) => cdn_fail(e),
    }
}

/// Déplacer et/ou renommer un fichier (PATCH /api/files/<id>, JSON `{ "folder"?: "<id>" | null, "name"?: "…" }`) ;
/// le lien public ne change pas
pub async fn api_file_update(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    body: bytes::Bytes,
) -> Response {
    let owner = match token_owner(&st, &headers, &q).await {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let b = match json_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let (name, folder) = match (name_field(&b), folder_field(&b, "folder")) {
        (Ok(n), Ok(p)) => (n.map(str::to_string), p),
        (Err(r), _) | (_, Err(r)) => return *r,
    };
    let f = match st.cdn().owned_file(&owner, &id).await {
        Ok(Some(f)) => f,
        Ok(None) => return fail(&t!("fichier introuvable", "file not found"), StatusCode::NOT_FOUND),
        Err(e) => return fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR),
    };
    match st.cdn().update_file(&f, folder.as_ref().map(|p| p.as_deref()), name.as_deref()).await {
        Ok(f) => json_ok(api_file_json(&st, &f)),
        Err(e) => cdn_fail(e),
    }
}

/// Upload par jeton, corps brut (ShareX « Binary », Flameshot, raccourci iOS), via {CDN_PUBLIC_URL}/api/upload
/// (DNS only : pas de limite Cloudflare). Nom : ?name= ou en-tête X-Filename ; expiration : ?expires=1h|1d|7d|30d.
pub async fn upload(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    let owner = match token_owner(&st, &headers, &q).await {
        Ok(o) => o,
        Err(r) => return *r,
    };
    let name = q
        .get("name")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| headers.get("x-filename").and_then(|v| v.to_str().ok()).filter(|s| !s.is_empty()).map(str::to_string))
        .unwrap_or_else(|| "fichier.bin".into());
    let name = percent_encoding::percent_decode_str(&name).decode_utf8().map(|s| s.to_string()).unwrap_or(name);
    let mime = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let folder = match folder_param(&st, &owner, q.get("folder").map(String::as_str)).await {
        Ok(f) => f,
        Err(r) => return *r,
    };
    let meta = UploadMeta {
        name,
        mime,
        owner,
        expires: expiry(q.get("expires").map(String::as_str)),
        width: None,
        height: None,
        folder,
    };
    let owner = meta.owner.clone();
    match st.cdn().upload_stream(body_stream(body), meta, may_use(&st.identity, &owner)).await {
        Ok(f) => json_ok(json!({
            "url": st.cdn().file_url(&f), "share": st.cdn().share_url(&f),
            "delete": format!("{}/api/delete/{}/{}", st.cdn().public_url, f.id, f.delete_key), "id": f.id,
        })),
        Err(e) => denied(e, StatusCode::BAD_REQUEST),
    }
}

/// Début d'un upload par morceaux (depuis le hub : Cloudflare limite chaque requête à 100 Mo)
pub async fn uploads_start(State(st): State<AppState>, headers: HeaderMap, body: bytes::Bytes) -> Response {
    let me = match cdn_user(&st, &headers).await {
        Ok(me) => me,
        Err(r) => return *r,
    };
    let Ok(b) = serde_json::from_slice::<serde_json::Map<String, Value>>(&body) else {
        return fail(&t!("requête invalide", "invalid request"), StatusCode::BAD_REQUEST);
    };
    let (Some(name), Some(size)) = (b.get("name").and_then(Value::as_str), b.get("size").and_then(Value::as_f64)) else {
        return fail(&t!("requête invalide", "invalid request"), StatusCode::BAD_REQUEST);
    };
    let dim = |k: &str| b.get(k).and_then(Value::as_f64).filter(|v| *v > 0.0 && *v < 100_000.0).map(|v| v.round() as i64);
    if size.fract() != 0.0 {
        return fail(
            &t!("taille invalide (max {} Mo)", "invalid size (max {} MB)", st.cdn().max_bytes / (1024 * 1024)),
            StatusCode::BAD_REQUEST,
        );
    }
    let folder = match folder_param(&st, &me.discord_id, b.get("folder").and_then(Value::as_str)).await {
        Ok(f) => f,
        Err(r) => return *r,
    };
    let meta = UploadMeta {
        name: name.to_string(),
        mime: b.get("mime").and_then(Value::as_str).unwrap_or("").to_string(),
        owner: me.discord_id.clone(),
        expires: expiry(b.get("expires").and_then(Value::as_str)),
        width: dim("width"),
        height: dim("height"),
        folder,
    };
    match st.cdn().start_upload(meta, size as i64).await {
        Ok((id, chunk, parts)) => json_ok(json!({ "id": id, "chunk": chunk, "parts": parts })),
        Err(e) => fail(&e.0, StatusCode::BAD_REQUEST),
    }
}

/// Reprise : morceaux déjà reçus
pub async fn uploads_parts(State(st): State<AppState>, headers: HeaderMap, Path(u): Path<String>) -> Response {
    let me = match cdn_user(&st, &headers).await {
        Ok(me) => me,
        Err(r) => return *r,
    };
    match st.cdn().get_upload(&u, &me.discord_id).await {
        Ok(Some(up)) => json_ok(json!({ "parts": st.cdn().received_parts(&up).await })),
        Ok(None) => fail(&t!("upload inconnu", "unknown upload"), StatusCode::NOT_FOUND),
        Err(e) => fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR),
    }
}

pub async fn uploads_part(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((u, part)): Path<(String, String)>,
    body: Body,
) -> Response {
    let me = match cdn_user(&st, &headers).await {
        Ok(me) => me,
        Err(r) => return *r,
    };
    let up = match st.cdn().get_upload(&u, &me.discord_id).await {
        Ok(Some(up)) => up,
        Ok(None) => return fail(&t!("upload inconnu", "unknown upload"), StatusCode::NOT_FOUND),
        Err(e) => return fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR),
    };
    let Ok(part) = part.parse::<u64>() else { return fail(&t!("morceau invalide", "invalid chunk"), StatusCode::BAD_REQUEST) };
    match st.cdn().write_part(&up, part, body_stream(body)).await {
        Ok(()) => json_ok(json!({ "ok": true })),
        Err(e) => fail(&e.0, StatusCode::BAD_REQUEST),
    }
}

pub async fn uploads_complete(State(st): State<AppState>, headers: HeaderMap, Path(u): Path<String>) -> Response {
    let me = match cdn_user(&st, &headers).await {
        Ok(me) => me,
        Err(r) => return *r,
    };
    let up = match st.cdn().get_upload(&u, &me.discord_id).await {
        Ok(Some(up)) => up,
        Ok(None) => return fail(&t!("upload inconnu", "unknown upload"), StatusCode::NOT_FOUND),
        Err(e) => return fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR),
    };
    match st.cdn().complete_upload(&up).await {
        Ok(f) => json_ok(json!({ "id": f.id, "url": st.cdn().file_url(&f), "share": st.cdn().share_url(&f) })),
        Err(e) => fail(&e.0, StatusCode::BAD_REQUEST),
    }
}

/// Conversion d'une vidéo ou d'une image du CDN en GIF (nouveau fichier, même propriétaire et même expiration)
pub async fn gif(State(st): State<AppState>, headers: HeaderMap, Path(id): Path<String>, body: bytes::Bytes) -> Response {
    let me = match cdn_user(&st, &headers).await {
        Ok(me) => me,
        Err(r) => return *r,
    };
    let f = match st.cdn().get_file(&id).await {
        Ok(Some(f)) if f.owner == me.discord_id || me.is_admin() => f,
        Ok(_) => return fail(&t!("fichier introuvable", "file not found"), StatusCode::NOT_FOUND),
        Err(e) => return fail(&e.0, StatusCode::INTERNAL_SERVER_ERROR),
    };
    let b: serde_json::Map<String, Value> = serde_json::from_slice(&body).unwrap_or_default();
    // Comme `Number(x) || défaut` : absent, invalide ou 0 → valeur par défaut
    let num = |k: &str, d: f64| {
        let v = match b.get(k) {
            Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
            Some(Value::String(s)) => s.trim().parse().unwrap_or(f64::NAN),
            _ => f64::NAN,
        };
        if v.is_nan() || v == 0.0 { d } else { v }
    };
    let o = GifOptions {
        start: num("start", 0.0),
        duration: num("duration", 5.0),
        width: num("width", 480.0),
        fps: num("fps", 15.0),
    };
    match st.cdn().make_gif(&f, o, &f.owner).await {
        Ok(g) => json_ok(json!({
            "id": g.id, "url": st.cdn().file_url(&g), "share": st.cdn().share_url(&g), "size": g.size, "width": g.width, "height": g.height,
        })),
        Err(CdnError(m)) => fail(&m, StatusCode::BAD_REQUEST),
    }
}

fn is_bot(ua: &str) -> bool {
    let ua = ua.to_lowercase();
    ["bot", "crawler", "spider", "preview", "discord", "facebookexternalhit", "slack", "telegram", "whatsapp", "curl", "wget"]
        .iter()
        .any(|b| ua.contains(b))
}

/// Appelé par nginx (sous-requête miroir) à chaque lecture d'un fichier : compte une vue, sauf robots et morceaux
pub async fn hit(State(st): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let secret = &st.cfg.cdn_hit_secret;
    let given = headers.get("x-cdn-secret").and_then(|v| v.to_str().ok()).unwrap_or("");
    if secret.is_empty() || !safe_eq(given, secret) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    // nginx transmet l'URI d'origine : « <id>.<ext> »
    let id = id.split('.').next().unwrap_or_default();
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !is_bot(ua) && range.is_none_or(|r| r.starts_with("bytes=0-")) {
        let _ = st.cdn().add_view(id).await;
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Lien de suppression (ShareX) : {CDN_PUBLIC_URL}/api/delete/<id>/<clé>
pub async fn delete_link(State(st): State<AppState>, Path((id, key)): Path<(String, String)>) -> Response {
    match st.cdn().get_file(&id).await {
        Ok(Some(f)) if safe_eq(&f.delete_key, &key) => match st.cdn().delete_file(&f).await {
            Ok(()) => (
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                t!(
                    "Fichier mis à la corbeille (restaurable 7 jours depuis {}/files).",
                    "File moved to the trash (restorable for 7 days from {}/files).",
                    host_of(&st.cfg.public_url)
                ),
            )
                .into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.0).into_response(),
        },
        _ => (StatusCode::NOT_FOUND, [(header::CONTENT_TYPE, "text/plain;charset=UTF-8")], t!("Introuvable", "Not found"))
            .into_response(),
    }
}

pub fn human_size(n: i64) -> String {
    let (units, comma) = match lang() {
        Lang::Fr => (["o", "Ko", "Mo", "Go"], true),
        Lang::En => (["B", "KB", "MB", "GB"], false),
    };
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    let s = if v >= 100.0 || i == 0 { format!("{v:.0}") } else { format!("{v:.1}") };
    let s = if comma { s.replacen('.', ",", 1) } else { s };
    format!("{s} {}", units[i])
}

fn date_fr(ms: i64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!("{:02}/{:02}/{}", t.day(), u8::from(t.month()), t.year())
}

fn og(st: &AppState, f: &CdnFile, p: Option<&Preview>) -> String {
    let url = st.cdn().file_url(f);
    let title = esc(&f.name);
    let desc = match p.filter(|p| !p.snippet.is_empty()) {
        Some(p) => esc(&p.snippet),
        None => esc(&format!("{} · {}", human_size(f.size), f.mime)),
    };
    let mut tags = vec![
        format!(r#"<meta property="og:site_name" content="{}">"#, esc(st.cfg.cdn_host())),
        format!(r#"<meta property="og:title" content="{title}">"#),
        format!(r#"<meta property="og:description" content="{desc}">"#),
        format!(r#"<meta property="og:url" content="{}">"#, esc(&st.cdn().share_url(f))),
        r##"<meta name="theme-color" content="#6366f1">"##.to_string(),
    ];
    match kind(&f.ext) {
        "image" => {
            tags.extend([
                r#"<meta property="og:type" content="website">"#.to_string(),
                format!(r#"<meta property="og:image" content="{url}">"#),
                format!(r#"<meta property="og:image:type" content="{}">"#, esc(&f.mime)),
                r#"<meta name="twitter:card" content="summary_large_image">"#.to_string(),
                format!(r#"<meta name="twitter:image" content="{url}">"#),
            ]);
            if let (Some(w), Some(h)) = (f.width.filter(|w| *w != 0), f.height.filter(|h| *h != 0)) {
                tags.push(format!(r#"<meta property="og:image:width" content="{w}">"#));
                tags.push(format!(r#"<meta property="og:image:height" content="{h}">"#));
            }
        }
        "video" => {
            let w = f.width.unwrap_or(1280);
            let h = f.height.unwrap_or(720);
            tags.extend([
                r#"<meta property="og:type" content="video.other">"#.to_string(),
                format!(r#"<meta property="og:video" content="{url}">"#),
                format!(r#"<meta property="og:video:url" content="{url}">"#),
                format!(r#"<meta property="og:video:secure_url" content="{url}">"#),
                format!(r#"<meta property="og:video:type" content="{}">"#, esc(&f.mime)),
                format!(r#"<meta property="og:video:width" content="{w}">"#),
                format!(r#"<meta property="og:video:height" content="{h}">"#),
                r#"<meta name="twitter:card" content="player">"#.to_string(),
                format!(r#"<meta name="twitter:player" content="{url}">"#),
                format!(r#"<meta name="twitter:player:width" content="{w}">"#),
                format!(r#"<meta name="twitter:player:height" content="{h}">"#),
            ]);
        }
        "audio" => tags.extend([
            r#"<meta property="og:type" content="music.song">"#.to_string(),
            format!(r#"<meta property="og:audio" content="{url}">"#),
            format!(r#"<meta property="og:audio:type" content="{}">"#, esc(&f.mime)),
            r#"<meta name="twitter:card" content="summary">"#.to_string(),
        ]),
        _ => tags.extend([
            r#"<meta property="og:type" content="website">"#.to_string(),
            r#"<meta name="twitter:card" content="summary">"#.to_string(),
        ]),
    }
    tags.join("\n    ")
}

fn preview(st: &AppState, f: &CdnFile, p: Option<&Preview>) -> String {
    let url = st.cdn().file_url(f);
    match (kind(&f.ext), p) {
        ("image", _) => format!(r#"<img src="{url}" alt="{}">"#, esc(&f.name)),
        ("video", _) => format!(r#"<video src="{url}" controls playsinline preload="metadata"></video>"#),
        ("audio", _) => format!(r#"<audio src="{url}" controls preload="metadata"></audio>"#),
        (_, Some(p)) => p.html.clone(),
        _ => format!(r#"<div class="file">{}</div>"#, esc(&f.ext.to_uppercase())),
    }
}

/// Aperçu des fichiers texte (code, Markdown, CSV, JSON, SVG…) ; les formats inconnus seulement si le contenu est du texte
async fn text_preview(st: &AppState, f: &CdnFile) -> Option<Preview> {
    if kind(&f.ext) != "file" {
        return None;
    }
    let format = preview::format_for(&f.name, &f.ext);
    let (bytes, truncated) = st.cdn().read_head(f, preview::READ_MAX).await.ok()?;
    if !preview::is_text(&bytes) {
        return None;
    }
    let (format, label) = format.unwrap_or((preview::Format::Text, "Texte"));
    let base = st.cdn().public_url().to_string();
    let lang = lang();
    tokio::task::spawn_blocking(move || with_lang(lang, || preview::render(format, label, &bytes, truncated, &base))).await.ok()
}

const SHARE_STYLE: &str = r#"      :root { color-scheme: dark; }
      * { box-sizing: border-box; }
      body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px; background: #0f0f17; color: #ececf1;
             font: 15px/1.4 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; }
      main { width: min(100%, 960px); }
      .media { display: grid; place-items: center; background: #17171f; border: 1px solid #2a2a36; border-radius: 14px; overflow: hidden; }
      .media img, .media video { display: block; max-width: 100%; max-height: 78vh; }
      .media audio { width: 100%; margin: 32px; }
      .file { padding: 72px; font-size: 28px; font-weight: 700; color: #8b8bf5; letter-spacing: .08em; }
      .bar { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; margin-top: 14px; }
      .info { flex: 1; min-width: 0; }
      .name { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .sub { color: #9a9aaa; font-size: 13px; }
      .btn { background: #6366f1; color: #fff; text-decoration: none; padding: 9px 16px; border-radius: 9px; font-weight: 600; }
      .btn:hover { background: #5458e0; }
      .link { color: #9a9aaa; font-size: 13px; }
      .gone { text-align: center; color: #9a9aaa; padding: 64px 16px; }
      main.wide { width: min(100%, 1120px); }
      .media.doc { display: block; max-height: 80vh; overflow: auto; text-align: left; }
      .svg { display: block; max-width: 100%; max-height: 78vh; min-width: 64px; min-height: 64px;
             background: repeating-conic-gradient(#20202b 0 25%, #17171f 0 50%) 0 0 / 16px 16px; }
      .more { position: sticky; bottom: 0; left: 0; padding: 9px 16px; font-size: 13px; color: #9a9aaa; background: #15151d; border-top: 1px solid #2a2a36; }
      .code { margin: 0; padding: 12px 0; width: max-content; min-width: 100%; counter-reset: l; tab-size: 4; color: #d4d4de;
              font: 13px/1.6 ui-monospace, SFMono-Regular, "JetBrains Mono", Menlo, Consolas, monospace; white-space: pre; }
      .code.wrap { width: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
      .code .l { display: block; position: relative; min-height: 1.6em; padding: 0 18px 0 calc(var(--g) * 1ch + 30px); }
      .code .l::before { counter-increment: l; content: counter(l); position: absolute; left: 0; width: calc(var(--g) * 1ch + 14px);
                         text-align: right; color: #4a4a5c; }
      .code.nonum .l { padding-left: 18px; }
      .code.nonum .l::before { content: none; }
      .code .l:hover { background: #1c1c27; }
      .kw { color: #c6a0f6; } .s { color: #a6da95; } .c { color: #6e738d; font-style: italic; } .n { color: #f5a97f; }
      .fn { color: #8aadf4; } .ty { color: #eed49f; } .k { color: #7dc4e4; } .v { color: #f5bde6; }
      .tg { color: #ed8796; } .at { color: #eed49f; }
      .le { color: #ed8796; font-weight: 700; } .lw { color: #eed49f; font-weight: 700; } .li { color: #8aadf4; } .ld { color: #6e738d; }
      .code .da { color: #a6da95; background: #a6da9512; } .code .dd { color: #ed8796; background: #ed879612; }
      .code .dh { color: #8aadf4; font-weight: 600; }
      .md { padding: 26px 30px; line-height: 1.7; color: #dcdce6; overflow-wrap: anywhere; }
      .md > :first-child { margin-top: 0; }
      .md h1, .md h2, .md h3, .md h4, .md h5 { color: #fff; line-height: 1.3; margin: 1.5em 0 .6em; }
      .md h1, .md h2 { padding-bottom: .3em; border-bottom: 1px solid #2a2a36; }
      .md h1 { font-size: 1.85em; } .md h2 { font-size: 1.4em; } .md h3 { font-size: 1.15em; }
      .md a { color: #8b8bf5; }
      .md code { font: .88em ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: #23232f; padding: .15em .4em; border-radius: 5px; }
      .md pre { background: #111118; border: 1px solid #2a2a36; border-radius: 10px; padding: 12px 16px; overflow: auto; line-height: 1.55; }
      .md pre code { background: none; padding: 0; font-size: 13px; }
      .md pre.raw { white-space: pre-wrap; color: #a9a9b8; font: 13px ui-monospace, monospace; }
      .md blockquote { margin: 1em 0; padding: .1em 1em; border-left: 3px solid #6366f1; color: #a9a9b8; }
      .md table { border-collapse: collapse; display: block; overflow: auto; }
      .md th, .md td { border: 1px solid #2a2a36; padding: 6px 12px; } .md th { background: #1d1d28; }
      .md img { max-width: 100%; } .md hr { border: 0; border-top: 1px solid #2a2a36; margin: 2em 0; }
      .md ul, .md ol { padding-left: 1.6em; } .md li + li { margin-top: .25em; }
      .md li:has(> input[type=checkbox]) { list-style: none; margin-left: -1.3em; } .md input[type=checkbox] { margin: 0 .5em 0 0; }
      .table table { border-collapse: collapse; font-size: 13px; width: max-content; min-width: 100%; }
      .table th, .table td { padding: 7px 14px; text-align: left; white-space: nowrap; border-bottom: 1px solid #23232e; }
      .table thead th { position: sticky; top: 0; background: #1f1f2b; color: #fff; font-weight: 600; }
      .table tbody tr:nth-child(even) { background: #1a1a23; } .table tbody tr:hover { background: #20202c; }
      .table td.num { text-align: right; font-variant-numeric: tabular-nums; }"#;

pub fn share_page(st: &AppState, f: Option<&CdnFile>, p: Option<&Preview>) -> String {
    let doc = p.is_some_and(|p| p.doc);
    let body = match f {
        Some(f) => format!(
            r#"<main{}>
    <div class="media{}">{}</div>
    <div class="bar">
      <div class="info"><div class="name">{}</div><div class="sub">{} · {}{}</div></div>
      <a class="btn" href="{}" download="{}">{}</a>
      <a class="link" href="{}">{}</a>
    </div>
  </main>"#,
            if doc { r#" class="wide""# } else { "" },
            if doc { " doc" } else { "" },
            preview(st, f, p),
            esc(&f.name),
            human_size(f.size),
            date_fr(f.created),
            p.map(|p| format!(" · {}", esc(&p.label))).unwrap_or_default(),
            st.cdn().file_url(f),
            esc(&f.name),
            t!("Télécharger", "Download"),
            st.cdn().file_url(f),
            t!("Lien direct", "Direct link"),
        ),
        None => t!(
            r#"<main><div class="gone">Ce fichier n'existe pas ou a expiré.</div></main>"#,
            r#"<main><div class="gone">This file doesn't exist or has expired.</div></main>"#
        ),
    };
    format!(
        r#"<!doctype html>
<html lang="{}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex">
    <title>{} · {}</title>
    {}
    <style>
{SHARE_STYLE}
    </style>
</head>
<body>
  {body}
</body>
</html>"#,
        lang().code(),
        f.map(|f| esc(&f.name)).unwrap_or_else(|| t!("Introuvable", "Not found")),
        esc(st.cfg.cdn_host()),
        f.map(|f| og(st, f, p)).unwrap_or_default(),
    )
}

/// Page de partage {CDN_PUBLIC_URL}/v/<id> : HTML autonome sans script, balises OpenGraph / Twitter
pub async fn share(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let f = st.cdn().get_file(&id).await.ok().flatten();
    let p = match &f {
        Some(f) => text_preview(&st, f).await,
        None => None,
    };
    let status = if f.is_some() { StatusCode::OK } else { StatusCode::NOT_FOUND };
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
            // Langue de la page tirée d'Accept-Language (pas de cookie du hub sur le domaine du CDN)
            (header::VARY, "Accept-Language"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        share_page(&st, f.as_ref(), p.as_ref()),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailles() {
        let sizes = || [512, 1536, 150 * 1024 * 1024].map(human_size);
        assert_eq!(with_lang(Lang::Fr, sizes), ["512 o", "1,5 Ko", "150 Mo"]);
        assert_eq!(with_lang(Lang::En, sizes), ["512 B", "1.5 KB", "150 MB"]);
        assert_eq!(date_fr(1_760_888_041_000), "19/10/2025");
        assert!(is_bot("Mozilla/5.0 (compatible; Discordbot/2.0)") && !is_bot("Mozilla/5.0 Firefox"));
    }
}
