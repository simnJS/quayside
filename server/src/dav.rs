//! Lecteur réseau du CDN (WebDAV) : `{CDN_PUBLIC_URL}/dav`, identifiant libre, mot de passe = jeton `cdn_…`.
//! Pour envoyer et ranger plus vite depuis l'Explorateur (Windows « Connecter un lecteur réseau », Finder, rclone) :
//! - dossiers du lecteur = dossiers du CDN du compte du jeton ;
//! - déposer un fichier le publie (lien public, métadonnées des photos retirées…) ;
//! - renommer / déplacer ne change pas le lien ; supprimer met à la corbeille (restaurable 7 jours) ;
//! - un fichier en ligne ne se modifie pas (liens en cache un an), sauf juste après sa création (l'Explorateur crée
//!   un fichier vide puis écrit le contenu) ;
//! - fichiers système de l'Explorateur / du Finder (desktop.ini, Thumbs.db, .DS_Store…) acceptés puis ignorés.

use crate::cdn::{Cdn, CdnError, CdnFile, Denied, Folder, UploadMeta, clean_name, may_use, now_ms};
use crate::cdn_http::unavailable;
use crate::i18n::Text;
use crate::identity::Identity;
use crate::state::AppState;
use crate::t;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use bytes::{Buf, Bytes};
use dav_server::DavHandler;
use dav_server::davpath::DavPath;
use dav_server::fakels::FakeLs;
use dav_server::fs::{
    DavDirEntry, DavFile, DavMetaData, DavProp, FsError, FsFuture, FsResult, FsStream, GuardedFileSystem, OpenOptions,
    ReadDirMeta,
};
use std::collections::HashSet;
use std::io::SeekFrom;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

/// Préfixe des URL du lecteur (nginx : `{CDN_PUBLIC_URL}/dav`)
pub const PREFIX: &str = "/dav";

/// Requête WebDAV : jeton en mot de passe (Basic, identifiant ignoré) ou en `Bearer` ; OPTIONS sans identifiants
/// (Windows découvre le serveur avant de s'authentifier)
pub async fn handle(State(st): State<AppState>, req: Request) -> Response {
    let owner = match st.cdn().token_owner(dav_token(req.headers()).as_deref(), &st.identity).await {
        Ok(o) => o,
        Err(Denied::Refused) if req.method() == Method::OPTIONS => String::new(),
        Err(Denied::Refused) => {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, format!("Basic realm=\"{}\", charset=\"UTF-8\"", st.cfg.header_name()))],
                t!(
                    "Identifiant libre, mot de passe = jeton cdn_… (hub → Fichiers)",
                    "Any user name, password = a cdn_… token (hub → Files)"
                ),
            )
                .into_response();
        }
        Err(Denied::Unavailable(why)) => return unavailable(&why),
        Err(Denied::Failed(e)) => return (StatusCode::INTERNAL_SERVER_ERROR, e.0).into_response(),
    };
    let fs = CdnFs { cdn: st.cdn().clone(), identity: st.identity.clone(), unchecked: Default::default() };
    let unchecked = fs.unchecked.clone();
    let dav = DavHandler::builder()
        .filesystem(Box::new(fs))
        .locksystem(FakeLs::new())
        .strip_prefix(PREFIX)
        .autoindex(false)
        .build_handler();
    let res = dav.handle_guarded(req, owner.clone(), owner).await.map(Body::new);
    unchecked.get().map_or(res, unavailable)
}

fn dav_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, rest) = v.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(rest.trim().to_string());
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD.decode(rest.trim()).ok()?;
    let (_, password) = String::from_utf8(raw).ok()?.split_once(':').map(|(u, p)| (u.to_string(), p.to_string()))?;
    Some(password)
}

// --- Arborescence --------------------------------------------------------------------------------------------

#[derive(Clone)]
struct CdnFs {
    cdn: Cdn,
    identity: Identity,
    /// Set when the access of the account could not be checked at the end of an upload: `FsError` has no code for it
    unchecked: Arc<OnceLock<Text>>,
}

enum Node {
    Root,
    Folder(Folder),
    File(CdnFile),
}

/// Contenu d'un dossier tel que le lecteur l'affiche (noms uniques, acceptés par Windows)
struct Listing {
    folders: Vec<(String, Folder)>,
    files: Vec<(String, CdnFile)>,
}

impl Listing {
    fn find(&self, name: &str) -> Option<Node> {
        if let Some((_, f)) = self.folders.iter().find(|(n, _)| n == name) {
            return Some(Node::Folder(f.clone()));
        }
        self.files.iter().find(|(n, _)| n == name).map(|(_, f)| Node::File(f.clone()))
    }
}

/// Nom accepté par Windows : sans `<>:"|?*` ni contrôle, sans point ni espace final
fn windows_safe(name: &str) -> String {
    let s: String = name.chars().map(|c| if "<>:\"|?*".contains(c) || c.is_control() { '_' } else { c }).collect();
    s.trim_end_matches(['.', ' ']).to_string()
}

/// « photo.jpg » → « photo (AbCd1234).jpg »
fn with_id(name: &str, id: &str) -> String {
    match name.rsplit_once('.') {
        Some((b, e)) if !b.is_empty() => format!("{b} ({id}).{e}"),
        _ => format!("{name} ({id})"),
    }
}

/// Noms affichés : dossiers d'abord, puis fichiers du plus ancien au plus récent ; un doublon (Windows ignore la
/// casse) prend l'id, l'élément le plus ancien garde son nom (stable quand on en ajoute)
fn display(mut folders: Vec<Folder>, mut files: Vec<CdnFile>) -> Listing {
    let mut taken = HashSet::new();
    let mut unique = |name: String, id: &str| {
        let name = if name.is_empty() { id.to_string() } else { name };
        if taken.insert(name.to_lowercase()) {
            name
        } else {
            let n = with_id(&name, id);
            taken.insert(n.to_lowercase());
            n
        }
    };
    folders.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
    let folders = folders.into_iter().map(|f| (unique(windows_safe(&f.name), &f.id), f)).collect();
    files.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
    let files = files
        .into_iter()
        .map(|f| {
            let base = windows_safe(&f.name);
            let base = if base.is_empty() { format!("{}.{}", f.id, f.ext) } else { base };
            (unique(base, &f.id), f)
        })
        .collect();
    Listing { folders, files }
}

fn segments(path: &DavPath) -> Vec<String> {
    String::from_utf8_lossy(path.as_bytes()).split('/').filter(|s| !s.is_empty()).map(str::to_string).collect()
}

/// Fichiers système des explorateurs : acceptés et ignorés (jamais publiés)
fn junk(name: &str) -> bool {
    let n = name.to_lowercase();
    matches!(n.as_str(), "desktop.ini" | "thumbs.db" | "ehthumbs.db" | ".ds_store" | ".localized" | "folder.jpg")
        || n.starts_with("._")
        || n.starts_with("~$")
}

/// Erreur du CDN reconnue à son texte, dans la langue de la requête (Accept-Language du client WebDAV)
fn fs_err(e: CdnError) -> FsError {
    let m = e.0.as_str();
    let any = |fr: &str, en: &str| m.contains(fr) || m.contains(en);
    if any("introuvable", "not found") {
        FsError::NotFound
    } else if any("existe déjà", "already exists") {
        FsError::Exists
    } else if any("trop gros", "too large") {
        FsError::TooLarge
    } else if ["base CDN", "fichier :", "CDN database:", "file:"].iter().any(|p| m.starts_with(p)) {
        FsError::GeneralFailure
    } else {
        FsError::Forbidden
    }
}

impl CdnFs {
    /// Checked again once the content is received (an upload may last): nothing is published without it
    async fn still_allowed(&self, owner: &str) -> FsResult<()> {
        may_use(&self.identity, owner).await.map_err(|e| match e {
            Denied::Refused => FsError::Forbidden,
            Denied::Unavailable(why) => {
                let _ = self.unchecked.set(why);
                FsError::GeneralFailure
            }
            Denied::Failed(e) => fs_err(e),
        })
    }

    async fn listing(&self, owner: &str, all: &[Folder], dir: Option<&str>) -> FsResult<Listing> {
        let subs = all.iter().filter(|f| f.parent.as_deref() == dir).cloned().collect();
        let files = self.cdn.list_files_in(Some(owner), Some(dir)).await.map_err(fs_err)?;
        Ok(display(subs, files))
    }

    /// Dossier ou fichier désigné par un chemin du lecteur
    async fn resolve(&self, owner: &str, segs: &[String]) -> FsResult<Node> {
        let all = self.cdn.list_folders(owner).await.map_err(fs_err)?;
        let mut cur: Option<Folder> = None;
        for (i, seg) in segs.iter().enumerate() {
            let dir = cur.as_ref().map(|f| f.id.as_str());
            if i + 1 < segs.len() {
                // Dossier intermédiaire : seuls les dossiers comptent
                let subs = all.iter().filter(|f| f.parent.as_deref() == dir).cloned().collect();
                let l = display(subs, Vec::new());
                cur = Some(l.folders.into_iter().find(|(n, _)| n == seg).ok_or(FsError::NotFound)?.1);
            } else {
                return match self.listing(owner, &all, dir).await?.find(seg) {
                    Some(n) => Ok(n),
                    None => Err(FsError::NotFound),
                };
            }
        }
        Ok(cur.map_or(Node::Root, Node::Folder))
    }

    /// Dossier parent d'un chemin (None = racine), qui doit exister
    async fn parent_dir(&self, owner: &str, segs: &[String]) -> FsResult<Option<String>> {
        match self.resolve(owner, &segs[..segs.len().saturating_sub(1)]).await? {
            Node::Root => Ok(None),
            Node::Folder(f) => Ok(Some(f.id)),
            Node::File(_) => Err(FsError::NotFound),
        }
    }
}

fn ms_time(ms: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(ms.max(0) as u64)
}

#[derive(Clone, Debug)]
struct Meta {
    dir: bool,
    len: u64,
    time: i64,
    etag: Option<String>,
}

impl Meta {
    fn of(n: &Node) -> Self {
        match n {
            Node::Root => Meta { dir: true, len: 0, time: now_ms(), etag: None },
            Node::Folder(f) => Meta { dir: true, len: 0, time: f.created, etag: None },
            Node::File(f) => {
                Meta { dir: false, len: f.size.max(0) as u64, time: f.created, etag: Some(format!("{}-{}", f.id, f.size)) }
            }
        }
    }
}

impl DavMetaData for Meta {
    fn len(&self) -> u64 {
        self.len
    }
    fn modified(&self) -> FsResult<SystemTime> {
        Ok(ms_time(self.time))
    }
    fn created(&self) -> FsResult<SystemTime> {
        Ok(ms_time(self.time))
    }
    fn is_dir(&self) -> bool {
        self.dir
    }
    fn etag(&self) -> Option<String> {
        self.etag.clone()
    }
}

struct Entry {
    name: String,
    meta: Meta,
}

impl DavDirEntry for Entry {
    fn name(&self) -> Vec<u8> {
        self.name.as_bytes().to_vec()
    }
    fn metadata(&self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let m = self.meta.clone();
        Box::pin(async move { Ok(Box::new(m) as Box<dyn DavMetaData>) })
    }
}

// --- Fichiers ouverts ----------------------------------------------------------------------------------------

#[derive(Debug)]
struct ReadFile {
    file: tokio::fs::File,
    meta: Meta,
}

impl DavFile for ReadFile {
    fn metadata(&mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let m = self.meta.clone();
        Box::pin(async move { Ok(Box::new(m) as Box<dyn DavMetaData>) })
    }
    fn write_buf(&mut self, _: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        Box::pin(async { Err(FsError::Forbidden) })
    }
    fn write_bytes(&mut self, _: Bytes) -> FsFuture<'_, ()> {
        Box::pin(async { Err(FsError::Forbidden) })
    }
    fn read_bytes(&mut self, count: usize) -> FsFuture<'_, Bytes> {
        Box::pin(async move {
            let mut buf = vec![0u8; count.min(1 << 20)];
            let n = self.file.read(&mut buf).await.map_err(|_| FsError::GeneralFailure)?;
            buf.truncate(n);
            Ok(Bytes::from(buf))
        })
    }
    fn seek(&mut self, pos: SeekFrom) -> FsFuture<'_, u64> {
        Box::pin(async move { self.file.seek(pos).await.map_err(|_| FsError::GeneralFailure) })
    }
    fn flush(&mut self) -> FsFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
}

enum Target {
    /// Nouveau fichier (nouveau lien)
    New { name: String, folder: Option<String> },
    /// Fichier tout juste créé dont on écrit le contenu (même lien)
    Replace(Box<CdnFile>),
    /// Fichier système de l'explorateur : ignoré
    Discard,
}

/// Envoi en cours : écrit dans un fichier temporaire, publié à la fin (flush)
struct WriteFile {
    fs: CdnFs,
    owner: String,
    target: Target,
    tmp: Option<(PathBuf, tokio::fs::File)>,
    written: u64,
    max: u64,
    done: bool,
}

impl std::fmt::Debug for WriteFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteFile").field("written", &self.written).field("done", &self.done).finish()
    }
}

impl Drop for WriteFile {
    fn drop(&mut self) {
        // Envoi interrompu : rien n'est publié
        if let Some((path, _)) = self.tmp.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl WriteFile {
    async fn push(&mut self, data: Bytes) -> FsResult<()> {
        self.written += data.len() as u64;
        if self.written > self.max {
            if let Some((path, _)) = self.tmp.take() {
                let _ = tokio::fs::remove_file(path).await;
            }
            return Err(FsError::TooLarge);
        }
        if let Some((_, file)) = self.tmp.as_mut() {
            file.write_all(&data).await.map_err(|_| FsError::GeneralFailure)?;
        }
        Ok(())
    }

    async fn finish(&mut self) -> FsResult<()> {
        if self.done {
            return Ok(());
        }
        self.done = true;
        let Some((path, mut file)) = self.tmp.take() else { return Ok(()) };
        let r = async {
            file.flush().await.map_err(|_| FsError::GeneralFailure)?;
            drop(file);
            self.fs.still_allowed(&self.owner).await?;
            match std::mem::replace(&mut self.target, Target::Discard) {
                Target::New { name, folder } => {
                    let mime = mime_guess::from_path(&name).first().map(|m| m.essence_str().to_string()).unwrap_or_default();
                    let meta =
                        UploadMeta { name, mime, owner: self.owner.clone(), expires: None, width: None, height: None, folder };
                    self.fs.cdn.publish_tmp(&path, meta).await.map(|_| ()).map_err(fs_err)
                }
                Target::Replace(f) => self.fs.cdn.replace_content(&f, &path).await.map(|_| ()).map_err(fs_err),
                Target::Discard => Ok(()),
            }
        }
        .await;
        let _ = tokio::fs::remove_file(&path).await;
        r
    }
}

impl DavFile for WriteFile {
    fn metadata(&mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let m = Meta { dir: false, len: self.written, time: now_ms(), etag: None };
        Box::pin(async move { Ok(Box::new(m) as Box<dyn DavMetaData>) })
    }
    fn write_buf(&mut self, mut buf: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        let data = buf.copy_to_bytes(buf.remaining());
        Box::pin(self.push(data))
    }
    fn write_bytes(&mut self, buf: Bytes) -> FsFuture<'_, ()> {
        Box::pin(self.push(buf))
    }
    fn read_bytes(&mut self, _: usize) -> FsFuture<'_, Bytes> {
        Box::pin(async { Err(FsError::Forbidden) })
    }
    fn seek(&mut self, _: SeekFrom) -> FsFuture<'_, u64> {
        // Écriture partielle (Content-Range) non gérée
        Box::pin(async { Err(FsError::NotImplemented) })
    }
    fn flush(&mut self) -> FsFuture<'_, ()> {
        Box::pin(self.finish())
    }
}

// --- Système de fichiers -------------------------------------------------------------------------------------

impl GuardedFileSystem<String> for CdnFs {
    fn open<'a>(&'a self, path: &'a DavPath, options: OpenOptions, owner: &'a String) -> FsFuture<'a, Box<dyn DavFile>> {
        Box::pin(async move {
            let segs = segments(path);
            if !options.write {
                return match self.resolve(owner, &segs).await? {
                    Node::File(f) => {
                        let file = tokio::fs::File::open(self.cdn.file_path(&f)).await.map_err(|_| FsError::NotFound)?;
                        Ok(Box::new(ReadFile { file, meta: Meta::of(&Node::File(f)) }) as Box<dyn DavFile>)
                    }
                    _ => Err(FsError::Forbidden),
                };
            }
            let name = segs.last().cloned().ok_or(FsError::Forbidden)?;
            let folder = self.parent_dir(owner, &segs).await?;
            let target = match self.resolve(owner, &segs).await {
                Ok(Node::File(f)) => {
                    if options.create_new {
                        return Err(FsError::Exists);
                    }
                    if !options.truncate || !Cdn::content_replaceable(&f) {
                        return Err(FsError::Forbidden);
                    }
                    Target::Replace(Box::new(f))
                }
                Ok(_) => return Err(FsError::Forbidden),
                Err(FsError::NotFound) if !options.create => return Err(FsError::NotFound),
                Err(FsError::NotFound) if junk(&name) => Target::Discard,
                Err(FsError::NotFound) => Target::New { name: clean_name(&name, 200).ok_or(FsError::Forbidden)?, folder },
                Err(e) => return Err(e),
            };
            let max = self.cdn.max_bytes;
            if options.size.is_some_and(|s| s > max) {
                return Err(FsError::TooLarge);
            }
            let tmp = match target {
                Target::Discard => None,
                _ => {
                    let p = self.cdn.new_tmp("dav");
                    let f = tokio::fs::File::create(&p).await.map_err(|_| FsError::GeneralFailure)?;
                    Some((p, f))
                }
            };
            Ok(Box::new(WriteFile { fs: self.clone(), owner: owner.clone(), target, tmp, written: 0, max, done: false })
                as Box<dyn DavFile>)
        })
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a DavPath,
        _meta: ReadDirMeta,
        owner: &'a String,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        Box::pin(async move {
            let dir = match self.resolve(owner, &segments(path)).await? {
                Node::Root => None,
                Node::Folder(f) => Some(f.id),
                Node::File(_) => return Err(FsError::Forbidden),
            };
            let all = self.cdn.list_folders(owner).await.map_err(fs_err)?;
            let l = self.listing(owner, &all, dir.as_deref()).await?;
            let mut entries: Vec<FsResult<Box<dyn DavDirEntry>>> = Vec::new();
            for (name, f) in l.folders {
                entries.push(Ok(Box::new(Entry { name, meta: Meta::of(&Node::Folder(f)) })));
            }
            for (name, f) in l.files {
                entries.push(Ok(Box::new(Entry { name, meta: Meta::of(&Node::File(f)) })));
            }
            Ok(Box::pin(futures_util::stream::iter(entries)) as FsStream<Box<dyn DavDirEntry>>)
        })
    }

    fn metadata<'a>(&'a self, path: &'a DavPath, owner: &'a String) -> FsFuture<'a, Box<dyn DavMetaData>> {
        Box::pin(async move {
            let n = self.resolve(owner, &segments(path)).await?;
            Ok(Box::new(Meta::of(&n)) as Box<dyn DavMetaData>)
        })
    }

    fn create_dir<'a>(&'a self, path: &'a DavPath, owner: &'a String) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let segs = segments(path);
            let name = segs.last().ok_or(FsError::Exists)?;
            let parent = self.parent_dir(owner, &segs).await?;
            if self.resolve(owner, &segs).await.is_ok() {
                return Err(FsError::Exists);
            }
            self.cdn.create_folder(owner, name, parent.as_deref()).await.map(|_| ()).map_err(fs_err)
        })
    }

    /// Le serveur WebDAV a déjà supprimé le contenu ; s'il en reste, il remonte d'un niveau (rien n'est perdu)
    fn remove_dir<'a>(&'a self, path: &'a DavPath, owner: &'a String) -> FsFuture<'a, ()> {
        Box::pin(async move {
            match self.resolve(owner, &segments(path)).await? {
                Node::Folder(f) => self.cdn.delete_folder(owner, &f.id).await.map(|_| ()).map_err(fs_err),
                _ => Err(FsError::Forbidden),
            }
        })
    }

    /// Mise à la corbeille (restaurable 7 jours depuis le hub)
    fn remove_file<'a>(&'a self, path: &'a DavPath, owner: &'a String) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let segs = segments(path);
            match self.resolve(owner, &segs).await {
                Ok(Node::File(f)) => self.cdn.delete_file(&f).await.map_err(fs_err),
                Err(FsError::NotFound) if segs.last().is_some_and(|n| junk(n)) => Ok(()),
                Ok(_) => Err(FsError::Forbidden),
                Err(e) => Err(e),
            }
        })
    }

    /// Renommer / déplacer : le lien public ne change pas
    fn rename<'a>(&'a self, from: &'a DavPath, to: &'a DavPath, owner: &'a String) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let (src, dst) = (segments(from), segments(to));
            let (Some(old), Some(new)) = (src.last(), dst.last()) else { return Err(FsError::Forbidden) };
            let parent = self.parent_dir(owner, &dst).await?;
            let name = if old == new { None } else { Some(new.as_str()) };
            match self.resolve(owner, &src).await? {
                Node::File(f) => self.cdn.update_file(&f, Some(parent.as_deref()), name).await.map(|_| ()).map_err(fs_err),
                Node::Folder(f) => {
                    self.cdn.update_folder(owner, &f.id, name, Some(parent.as_deref())).await.map(|_| ()).map_err(fs_err)
                }
                Node::Root => Err(FsError::Forbidden),
            }
        })
    }

    /// Copie d'un fichier : nouveau fichier, nouveau lien (les dossiers sont recréés par le serveur WebDAV)
    fn copy<'a>(&'a self, from: &'a DavPath, to: &'a DavPath, owner: &'a String) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let dst = segments(to);
            let name = dst.last().cloned().ok_or(FsError::Forbidden)?;
            let folder = self.parent_dir(owner, &dst).await?;
            match self.resolve(owner, &segments(from)).await? {
                Node::File(f) => {
                    let name = clean_name(&name, 200).ok_or(FsError::Forbidden)?;
                    self.cdn.copy_file(&f, &name, folder).await.map(|_| ()).map_err(fs_err)
                }
                _ => Err(FsError::Forbidden),
            }
        })
    }

    // Dates et propriétés envoyées par l'Explorateur (Win32LastModifiedTime…) : acceptées, non stockées
    fn set_accessed<'a>(&'a self, _: &'a DavPath, _: SystemTime, _: &String) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn set_modified<'a>(&'a self, _: &'a DavPath, _: SystemTime, _: &'a String) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn have_props<'a>(&'a self, _: &'a DavPath, _: &'a String) -> std::pin::Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async { true })
    }
    fn patch_props<'a>(
        &'a self,
        _: &'a DavPath,
        patch: Vec<(bool, DavProp)>,
        _: &'a String,
    ) -> FsFuture<'a, Vec<(StatusCode, DavProp)>> {
        Box::pin(async move { Ok(patch.into_iter().map(|(_, p)| (StatusCode::OK, p)).collect()) })
    }
    fn get_props<'a>(&'a self, _: &'a DavPath, _: bool, _: &'a String) -> FsFuture<'a, Vec<DavProp>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn get_prop<'a>(&'a self, _: &'a DavPath, _: DavProp, _: &'a String) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async { Err(FsError::NotFound) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(id: &str, name: &str, created: i64) -> Folder {
        Folder { id: id.into(), owner: "1".into(), name: name.into(), parent: None, created }
    }
    fn file(id: &str, name: &str, created: i64) -> CdnFile {
        CdnFile {
            id: id.into(),
            ext: "jpg".into(),
            name: name.into(),
            mime: "image/jpeg".into(),
            size: 1,
            owner: "1".into(),
            created,
            expires: None,
            views: 0,
            width: None,
            height: None,
            delete_key: String::new(),
            deleted_at: None,
            folder: None,
        }
    }

    #[test]
    fn noms_affiches() {
        let l = display(
            vec![folder("FFFFFFFFFF", "Photos", 1)],
            vec![
                file("BBBBBBBB", "plage.jpg", 3),
                file("AAAAAAAA", "plage.jpg", 2),
                file("CCCCCCCC", "Plage.JPG", 4),
                file("DDDDDDDD", "a:b?.jpg", 5),
                file("EEEEEEEE", "photos", 6),
                file("GGGGGGGG", "fin. ", 7),
            ],
        );
        let names: Vec<&str> = l.files.iter().map(|(n, _)| n.as_str()).collect();
        // Le plus ancien garde son nom ; Windows ignore la casse ; un fichier ne prend pas le nom d'un dossier
        assert_eq!(names, ["plage.jpg", "plage (BBBBBBBB).jpg", "Plage (CCCCCCCC).JPG", "a_b_.jpg", "photos (EEEEEEEE)", "fin"]);
        assert!(matches!(l.find("plage (BBBBBBBB).jpg"), Some(Node::File(f)) if f.id == "BBBBBBBB"));
        assert!(matches!(l.find("Photos"), Some(Node::Folder(_))));
        assert!(l.find("PLAGE.JPG").is_none(), "correspondance exacte seulement");
        assert!(junk("Thumbs.db") && junk("._photo.jpg") && junk("~$rapport.docx") && !junk("photo.jpg"));
    }

    #[tokio::test]
    async fn erreurs_du_cdn_en_francais_et_en_anglais() {
        let dir = std::env::temp_dir().join(format!("hub-dav-test-{}", crate::cdn::new_id(10)));
        let cdn = Cdn::open_dir(&dir, "https://cdn.test", 1024).unwrap();
        for lang in [crate::i18n::Lang::Fr, crate::i18n::Lang::En] {
            crate::i18n::scope(lang, async {
                cdn.create_folder("1", lang.code(), None).await.unwrap();
                let e = cdn.create_folder("1", lang.code(), None).await.unwrap_err();
                assert_eq!(fs_err(e), FsError::Exists, "{lang:?}");
                let e = cdn.update_folder("1", "absent", Some("x"), None).await.unwrap_err();
                assert_eq!(fs_err(e), FsError::NotFound, "{lang:?}");
            })
            .await;
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn jeton_basic_ou_bearer() {
        let mut h = axum::http::HeaderMap::new();
        let basic = base64::engine::general_purpose::STANDARD.encode("moi:cdn_abc:def");
        h.insert(header::AUTHORIZATION, format!("Basic {basic}").parse().unwrap());
        assert_eq!(dav_token(&h).as_deref(), Some("cdn_abc:def"));
        h.insert(header::AUTHORIZATION, "Bearer cdn_xyz".parse().unwrap());
        assert_eq!(dav_token(&h).as_deref(), Some("cdn_xyz"));
    }
}
