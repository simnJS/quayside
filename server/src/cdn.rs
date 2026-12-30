//! CDN perso : fichiers dans $CDN_DIR/files/<id>.<ext> (servis par nginx sur CDN_PUBLIC_URL), métadonnées SQLite
//! ($CDN_DIR/cdn.db, même schéma que la version Next), morceaux d'upload en cours dans $CDN_DIR/tmp/<upload>/<n>,
//! corbeille dans $CDN_DIR/trash (hors de files/ : nginx ne la sert pas), purgée après TRASH_DAYS jours.

use crate::config::Config;
use crate::i18n::Text;
use crate::identity::Identity;
use crate::t;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use futures_util::{Stream, StreamExt};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

pub const CHUNK: u64 = 50 * 1024 * 1024;
pub const TRASH_DAYS: i64 = 7;
const DAY_MS: i64 = 86_400_000;
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct CdnFile {
    pub id: String,
    pub ext: String,
    pub name: String,
    pub mime: String,
    pub size: i64,
    pub owner: String,
    pub created: i64,
    pub expires: Option<i64>,
    pub views: i64,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub delete_key: String,
    pub deleted_at: Option<i64>,
    /// Dossier de rangement (None = racine) ; n'influe jamais sur le lien public
    pub folder: Option<String>,
}

impl CdnFile {
    fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get("id")?,
            ext: r.get("ext")?,
            name: r.get("name")?,
            mime: r.get("mime")?,
            size: r.get("size")?,
            owner: r.get("owner")?,
            created: r.get("created")?,
            expires: r.get("expires")?,
            views: r.get::<_, Option<i64>>("views")?.unwrap_or(0),
            width: r.get("width")?,
            height: r.get("height")?,
            delete_key: r.get::<_, Option<String>>("delete_key")?.unwrap_or_default(),
            deleted_at: r.get("deleted_at")?,
            folder: r.get("folder")?,
        })
    }

    pub fn file_name(&self) -> String {
        format!("{}.{}", self.id, self.ext)
    }
}

#[derive(Clone, Debug)]
pub struct Upload {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub mime: String,
    pub size: i64,
    pub expires: Option<i64>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub folder: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Token {
    pub hash: String,
    pub label: String,
    pub created: i64,
    pub last_used: Option<i64>,
    pub prefix: String,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct CdnError(pub String);

impl From<rusqlite::Error> for CdnError {
    fn from(e: rusqlite::Error) -> Self {
        tracing::error!("cdn: database: {e}");
        CdnError(t!("base CDN : {e}", "CDN database: {e}"))
    }
}

impl From<std::io::Error> for CdnError {
    fn from(e: std::io::Error) -> Self {
        tracing::error!("cdn: file: {e}");
        CdnError(t!("fichier : {e}", "file: {e}"))
    }
}

/// Why a request on the files of an account does not go through
#[derive(Debug)]
pub enum Denied {
    /// Unknown token, or account without access to the files
    Refused,
    /// The identity server did not answer: nothing is known, to be tried again later
    Unavailable(Text),
    Failed(CdnError),
}

impl From<CdnError> for Denied {
    fn from(e: CdnError) -> Self {
        Self::Failed(e)
    }
}

/// `owner` (stable id of an account) may use the file space now
pub async fn may_use(identity: &Identity, owner: &str) -> Result<(), Denied> {
    match identity.cdn_account(owner).await {
        // A Discord ID may also lead to the account it is linked to, whose files are others
        Ok(Some(u)) if u.discord_id == owner => Ok(()),
        Ok(_) => Err(Denied::Refused),
        Err(e) => Err(Denied::Unavailable(e.0)),
    }
}

type Res<T> = Result<T, CdnError>;

pub fn is_id(id: &str) -> bool {
    id.len() == 8 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_upload_id(id: &str) -> bool {
    id.len() == 20 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn new_id(n: usize) -> String {
    let rng = SystemRandom::new();
    let mut out = String::with_capacity(n);
    while out.len() < n {
        let mut b = [0u8; 1];
        rng.fill(&mut b).expect("aléa");
        // Rejet au-delà du plus grand multiple de 62 : distribution uniforme (comme randomInt)
        if (b[0] as usize) < 248 {
            out.push(ALPHABET[b[0] as usize % 62] as char);
        }
    }
    out
}

fn random_b64(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    SystemRandom::new().fill(&mut buf).expect("aléa");
    B64.encode(buf)
}

pub fn ext_of(name: &str) -> String {
    let lower = name.to_lowercase();
    match lower.rsplit_once('.') {
        Some((_, e)) if (1..=10).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) => {
            if e == "jpeg" { "jpg".into() } else { e.to_string() }
        }
        _ => "bin".into(),
    }
}

pub fn kind(ext: &str) -> &'static str {
    match ext {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "bmp" | "ico" => "image",
        "mp4" | "m4v" | "webm" | "mov" => "video",
        "mp3" | "m4a" | "aac" | "ogg" | "oga" | "opus" | "wav" | "flac" => "audio",
        _ => "file",
    }
}

pub fn mime_of(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "png" => "image/png",
        "jpg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "m4a" | "aac" => "audio/mp4",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "txt" | "log" | "md" => "text/plain",
        _ => return None,
    })
}

fn truncate(s: &str, n: usize) -> String {
    // Comme String.prototype.slice (unités UTF-16) : approximé en caractères
    s.chars().take(n).collect()
}

/// Dimensions d'une image (PNG, GIF, JPEG, WebP) lues dans l'en-tête, pour les balises OpenGraph
pub fn image_size(path: &Path) -> Option<(i64, i64)> {
    use std::io::Read;
    let mut b = vec![0u8; 65536];
    let mut f = std::fs::File::open(path).ok()?;
    let mut n = 0;
    while n < b.len() {
        match f.read(&mut b[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(_) => return None,
        }
    }
    let b = &b[..n];
    let be32 = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as i64;
    let le16 = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]) as i64;
    let be16 = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]) as i64;
    let le24 = |i: usize| (b[i] as i64) | (b[i + 1] as i64) << 8 | (b[i + 2] as i64) << 16;
    if n > 24 && be32(0) == 0x8950_4e47 {
        return Some((be32(16), be32(20)));
    }
    if n > 10 && &b[0..3] == b"GIF" {
        return Some((le16(6), le16(8)));
    }
    if n > 30 && &b[0..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        match &b[12..16] {
            b"VP8X" => return Some((1 + le24(24), 1 + le24(27))),
            b"VP8 " => return Some((le16(26) & 0x3fff, le16(28) & 0x3fff)),
            b"VP8L" => {
                let v = u32::from_le_bytes([b[21], b[22], b[23], b[24]]) as i64;
                return Some(((v & 0x3fff) + 1, ((v >> 14) & 0x3fff) + 1));
            }
            _ => {}
        }
    }
    if n > 4 && b[0] == 0xff && b[1] == 0xd8 {
        let mut i = 2;
        while i + 9 < n {
            if b[i] != 0xff {
                i += 1;
                continue;
            }
            let marker = b[i + 1];
            let len = be16(i + 2) as usize;
            if (0xc0..=0xcf).contains(&marker) && ![0xc4, 0xc8, 0xcc].contains(&marker) {
                let (w, h) = (be16(i + 7), be16(i + 5));
                // Photo tournée par l'EXIF (5 à 8 : quart de tour) : dimensions telles qu'affichées
                return Some(if matches!(jpeg_orientation(b), Some(5..=8)) { (h, w) } else { (w, h) });
            }
            i += 2 + len;
        }
    }
    None
}

/// Orientation EXIF d'un JPEG (1 = droite ; 2 à 8 = miroir et/ou rotation que l'affichage doit appliquer)
pub fn jpeg_orientation(b: &[u8]) -> Option<u16> {
    if b.len() < 4 || b[0] != 0xff || b[1] != 0xd8 {
        return None;
    }
    let mut i = 2;
    while i + 4 <= b.len() {
        if b[i] != 0xff {
            return None;
        }
        let marker = b[i + 1];
        if marker == 0xff {
            i += 1;
            continue;
        }
        // Début des données d'image : plus de métadonnées après
        if marker == 0xda || marker == 0xd9 {
            return None;
        }
        let len = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
        if len < 2 {
            return None;
        }
        let seg = b.get(i + 4..i + 2 + len)?;
        if marker == 0xe1 && seg.starts_with(b"Exif\0\0") {
            return exif_orientation(&seg[6..]);
        }
        i += 2 + len;
    }
    None
}

/// Tag 0x0112 de l'IFD0 d'un bloc TIFF/EXIF
fn exif_orientation(t: &[u8]) -> Option<u16> {
    let le = match t.get(0..2)? {
        [b'I', b'I'] => true,
        [b'M', b'M'] => false,
        _ => return None,
    };
    let u16_at =
        |i: usize| t.get(i..i + 2).map(|s| if le { u16::from_le_bytes([s[0], s[1]]) } else { u16::from_be_bytes([s[0], s[1]]) });
    let u32_at = |i: usize| {
        t.get(i..i + 4).map(|s| {
            let a = [s[0], s[1], s[2], s[3]];
            if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
        })
    };
    let ifd = u32_at(4)? as usize;
    let count = u16_at(ifd)? as usize;
    for k in 0..count.min(512) {
        let e = ifd + 2 + 12 * k;
        if u16_at(e)? == 0x0112 {
            let v = u16_at(e + 8)?;
            return (1..=8).contains(&v).then_some(v);
        }
    }
    None
}

/// JPEG nettoyés au plus (lus en mémoire) : au-delà, ce n'est pas une photo
const STRIP_MAX: u64 = 64 * 1024 * 1024;

/// Retire les métadonnées d'un JPEG sans toucher à l'image (pixels jamais réencodés) : EXIF (GPS, appareil,
/// date…), XMP, IPTC, commentaires, images secondaires (MPF : carte HDR, profondeur) et tout ce qui suit la fin de
/// l'image. Garde JFIF, le profil de couleur ICC et Adobe ; l'orientation est remise dans un EXIF minimal pour que
/// la photo reste droite. None si ce n'est pas un JPEG lisible (fichier laissé tel quel).
pub fn strip_jpeg(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 4 || b[0] != 0xff || b[1] != 0xd8 {
        return None;
    }
    let orientation = jpeg_orientation(b).filter(|&o| o != 1);
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(&[0xff, 0xd8]);
    let mut exif_done = orientation.is_none();
    let mut i = 2;
    loop {
        if i + 4 > b.len() || b[i] != 0xff {
            return None;
        }
        let marker = b[i + 1];
        if marker == 0xff {
            i += 1;
            continue;
        }
        if marker == 0xd8 || marker == 0xd9 {
            return None;
        }
        // Marqueurs sans longueur hors des données d'image : ignorés
        if marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            i += 2;
            continue;
        }
        let len = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
        let end = i + 2 + len;
        if len < 2 || end > b.len() {
            return None;
        }
        // EXIF minimal juste après JFIF (APP0), avant tout le reste
        if marker != 0xe0
            && !exif_done
            && let Some(o) = orientation
        {
            out.extend(minimal_exif(o));
            exif_done = true;
        }
        if marker == 0xda {
            let eoi = image_end(b, end).unwrap_or(b.len());
            out.extend_from_slice(&b[i..eoi]);
            return Some(out);
        }
        if keep_segment(marker, &b[i + 4..end]) {
            out.extend_from_slice(&b[i..end]);
        }
        i = end;
    }
}

/// Segments d'en-tête gardés : JFIF, profil ICC, Adobe, et tout ce qui décrit l'image (tables, SOF, DRI…)
fn keep_segment(marker: u8, payload: &[u8]) -> bool {
    match marker {
        0xe0 => payload.starts_with(b"JFIF\0") || payload.starts_with(b"JFXX\0"),
        0xe2 => payload.starts_with(b"ICC_PROFILE\0"),
        0xee => payload.starts_with(b"Adobe"),
        0xe1 | 0xe3..=0xed | 0xef | 0xfe => false,
        _ => true,
    }
}

/// Position juste après le marqueur de fin d'image, en partant des données du premier balayage : saute les octets
/// bourrés (FF00), les marqueurs de reprise (RSTn) et les segments entre balayages (JPEG progressif)
fn image_end(b: &[u8], mut j: usize) -> Option<usize> {
    loop {
        let k = j + b.get(j..)?.iter().position(|&x| x == 0xff)?;
        match *b.get(k + 1)? {
            0x00 | 0xd0..=0xd7 => j = k + 2,
            0xff => j = k + 1,
            0xd9 => return Some(k + 2),
            _ => {
                let len = u16::from_be_bytes([*b.get(k + 2)?, *b.get(k + 3)?]) as usize;
                if len < 2 {
                    return None;
                }
                j = k + 2 + len;
            }
        }
    }
}

/// Segment APP1 EXIF ne contenant que l'orientation
fn minimal_exif(o: u16) -> Vec<u8> {
    let mut seg = b"Exif\0\0MM\0\x2a\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01".to_vec();
    seg.extend(o.to_be_bytes());
    seg.extend([0, 0, 0, 0, 0, 0]);
    let mut out = vec![0xff, 0xe1];
    out.extend(((seg.len() + 2) as u16).to_be_bytes());
    out.extend(seg);
    out
}

/// Nettoie sur place (écriture atomique) un JPEG publié ; nouvelle taille si le fichier a changé
fn strip_jpeg_file(path: &Path, tmp_dir: &Path) -> std::io::Result<Option<u64>> {
    if std::fs::metadata(path)?.len() > STRIP_MAX {
        return Ok(None);
    }
    let data = std::fs::read(path)?;
    let Some(clean) = strip_jpeg(&data).filter(|c| *c != data) else { return Ok(None) };
    let tmp = tmp_dir.join(format!("strip-{}.jpg", new_id(16)));
    let r = std::fs::write(&tmp, &clean)
        .and_then(|()| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)))
        .and_then(|()| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r.map(|()| Some(clean.len() as u64))
}

/// Filtre ffmpeg qui remet droite une image d'orientation EXIF `o` (2 à 8)
fn upright_filter(o: u16) -> &'static str {
    match o {
        2 => "hflip",
        3 => "hflip,vflip",
        4 => "vflip",
        5 => "transpose=0",
        6 => "transpose=1",
        7 => "transpose=3",
        _ => "transpose=2",
    }
}

#[derive(Clone)]
pub struct Cdn {
    db: Arc<Mutex<Connection>>,
    pub dir: PathBuf,
    pub public_url: String,
    pub max_bytes: u64,
    /// Un seul ffmpeg à la fois pour ménager le CPU
    gif_lock: Arc<tokio::sync::Mutex<()>>,
    /// Chemin absolu de ffmpeg (lancé sans environnement, donc sans PATH)
    ffmpeg: PathBuf,
}

pub struct UploadMeta {
    pub name: String,
    pub mime: String,
    pub owner: String,
    pub expires: Option<i64>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    /// Dossier de destination (doit appartenir à `owner`, sinon racine)
    pub folder: Option<String>,
}

// --- Dossiers (rangement seulement : les liens publics ne changent jamais) ---------------------------------------

/// Dossiers par compte au plus, et niveaux d'imbrication
const FOLDERS_MAX: i64 = 1000;
const FOLDER_DEPTH: usize = 16;

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Folder {
    pub id: String,
    pub owner: String,
    pub name: String,
    /// Dossier parent (None = racine)
    pub parent: Option<String>,
    pub created: i64,
}

impl Folder {
    fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get("id")?,
            owner: r.get("owner")?,
            name: r.get("name")?,
            parent: r.get("parent")?,
            created: r.get("created")?,
        })
    }
}

/// Identifiant de dossier : 10 caractères base62 (les fichiers en ont 8)
pub fn is_folder_id(id: &str) -> bool {
    id.len() == 10 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Nom affiché (dossier ou fichier) : espaces aux bords retirés, 1 à `max` caractères, sans / ni contrôle
pub fn clean_name(name: &str, max: usize) -> Option<String> {
    let n = name.trim();
    let ok = !n.is_empty() && n.chars().count() <= max && !n.chars().any(|c| c.is_control() || c == '/' || c == '\\');
    ok.then(|| n.to_string())
}

/// Dossiers d'un compte, du dossier `id` jusqu'à la racine (lui compris)
fn chain(folders: &[Folder], id: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Some(id.to_string());
    while let Some(c) = cur {
        if out.contains(&c) || out.len() > FOLDER_DEPTH * 2 {
            break;
        }
        cur = folders.iter().find(|f| f.id == c).and_then(|f| f.parent.clone());
        out.push(c);
    }
    out
}

/// Ajoute une colonne absente (bases créées par une version précédente)
fn add_column(db: &Connection, table: &str, column: &str, ty: &str) -> rusqlite::Result<()> {
    let has = db
        .prepare(&format!("PRAGMA table_info({table})"))?
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .any(|c| c == column);
    if !has {
        db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ty}"))?;
    }
    Ok(())
}

fn mb(n: u64) -> u64 {
    ((n as f64) / 1024f64.powi(2)).round() as u64
}

impl Cdn {
    pub fn open(cfg: &Config) -> anyhow::Result<Self> {
        Self::open_dir(&cfg.cdn_dir, &cfg.cdn_public_url, cfg.cdn_max_bytes)
    }

    pub fn open_dir(dir: &Path, public_url: &str, max_bytes: u64) -> anyhow::Result<Self> {
        for d in ["files", "tmp", "trash"] {
            std::fs::create_dir_all(dir.join(d))?;
        }
        let db = Connection::open(dir.join("cdn.db"))?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS files (id TEXT PRIMARY KEY, ext TEXT, name TEXT, mime TEXT, size INTEGER, owner TEXT,
              created INTEGER, expires INTEGER, views INTEGER DEFAULT 0, width INTEGER, height INTEGER, delete_key TEXT);
            CREATE INDEX IF NOT EXISTS files_owner ON files (owner, created);
            CREATE TABLE IF NOT EXISTS tokens (hash TEXT PRIMARY KEY, owner TEXT, label TEXT, created INTEGER, last_used INTEGER, prefix TEXT);
            CREATE TABLE IF NOT EXISTS uploads (id TEXT PRIMARY KEY, owner TEXT, name TEXT, mime TEXT, size INTEGER, expires INTEGER,
              width INTEGER, height INTEGER, created INTEGER);
            CREATE TABLE IF NOT EXISTS folders (id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, parent TEXT,
              created INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS folders_owner ON folders (owner, parent);",
        )?;
        add_column(&db, "files", "deleted_at", "INTEGER")?;
        add_column(&db, "files", "folder", "TEXT")?;
        add_column(&db, "uploads", "folder", "TEXT")?;
        db.execute_batch("CREATE INDEX IF NOT EXISTS files_folder ON files (owner, folder)")?;
        Ok(Self {
            db: Arc::new(Mutex::new(db)),
            dir: dir.to_path_buf(),
            public_url: public_url.trim_end_matches('/').to_string(),
            max_bytes,
            gif_lock: Default::default(),
            ffmpeg: std::env::var_os("FFMPEG").map(PathBuf::from).unwrap_or_else(|| "/usr/local/bin/ffmpeg".into()),
        })
    }

    fn files_dir(&self) -> PathBuf {
        self.dir.join("files")
    }
    fn tmp_dir(&self) -> PathBuf {
        self.dir.join("tmp")
    }
    fn trash_dir(&self) -> PathBuf {
        self.dir.join("trash")
    }

    /// Début d'un fichier en ligne (aperçu) : au plus `max` octets, et s'il en reste au-delà
    pub async fn read_head(&self, f: &CdnFile, max: usize) -> Res<(Vec<u8>, bool)> {
        use tokio::io::AsyncReadExt;
        let file = tokio::fs::File::open(self.files_dir().join(f.file_name())).await?;
        let mut buf = Vec::with_capacity(max.min(usize::try_from(f.size).unwrap_or(0)) + 1);
        file.take(max as u64 + 1).read_to_end(&mut buf).await?;
        let more = buf.len() > max;
        buf.truncate(max);
        Ok((buf, more))
    }
    pub fn public_url(&self) -> &str {
        &self.public_url
    }
    pub fn file_url(&self, f: &CdnFile) -> String {
        format!("{}/{}.{}", self.public_url, f.id, f.ext)
    }
    pub fn share_url(&self, f: &CdnFile) -> String {
        format!("{}/v/{}", self.public_url, f.id)
    }

    /// Requête SQLite hors du runtime async (la connexion est partagée, les requêtes sont courtes)
    async fn with<T: Send + 'static>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static) -> Res<T> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || f(&db.lock().unwrap()))
            .await
            .map_err(|e| CdnError(t!("base CDN : {e}", "CDN database: {e}")))?
            .map_err(CdnError::from)
    }

    pub async fn get_file(&self, id: &str) -> Res<Option<CdnFile>> {
        if !is_id(id) {
            return Ok(None);
        }
        let id = id.to_string();
        let f = self
            .with(move |db| {
                db.query_row("SELECT * FROM files WHERE id = ? AND deleted_at IS NULL", [id], CdnFile::from_row).optional()
            })
            .await?;
        Ok(f.filter(|f| f.expires.is_none_or(|e| e == 0 || e >= now_ms())))
    }

    /// Fichier dans la corbeille (pour le restaurer ou le supprimer définitivement)
    pub async fn get_trashed(&self, id: &str) -> Res<Option<CdnFile>> {
        if !is_id(id) {
            return Ok(None);
        }
        let id = id.to_string();
        self.with(move |db| {
            db.query_row("SELECT * FROM files WHERE id = ? AND deleted_at IS NOT NULL", [id], CdnFile::from_row).optional()
        })
        .await
    }

    /// Fichier en ligne appartenant à `owner` (None s'il n'existe pas, est à la corbeille ou appartient à un autre)
    pub async fn owned_file(&self, owner: &str, id: &str) -> Res<Option<CdnFile>> {
        if !is_id(id) {
            return Ok(None);
        }
        Ok(self.get_file(id).await?.filter(|f| f.owner == owner))
    }

    pub async fn list_files(&self, owner: Option<&str>) -> Res<Vec<CdnFile>> {
        self.list_files_in(owner, None).await
    }

    /// Fichiers en ligne, les plus récents d'abord (500 au plus) ; `folder` : None = partout, Some(None) = racine
    pub async fn list_files_in(&self, owner: Option<&str>, folder: Option<Option<&str>>) -> Res<Vec<CdnFile>> {
        let mut sql = String::from("SELECT * FROM files WHERE deleted_at IS NULL");
        let mut args: Vec<String> = Vec::new();
        if let Some(o) = owner {
            sql.push_str(" AND owner = ?");
            args.push(o.to_string());
        }
        match folder {
            Some(Some(f)) => {
                sql.push_str(" AND folder = ?");
                args.push(f.to_string());
            }
            Some(None) => sql.push_str(" AND folder IS NULL"),
            None => {}
        }
        sql.push_str(" ORDER BY created DESC LIMIT 500");
        self.with(move |db| db.prepare(&sql)?.query_map(rusqlite::params_from_iter(args), CdnFile::from_row)?.collect()).await
    }

    // --- Dossiers ------------------------------------------------------------------------------------------------

    pub async fn list_folders(&self, owner: &str) -> Res<Vec<Folder>> {
        let owner = owner.to_string();
        self.with(move |db| {
            db.prepare("SELECT * FROM folders WHERE owner = ? ORDER BY name COLLATE NOCASE LIMIT 1000")?
                .query_map([owner], Folder::from_row)?
                .collect()
        })
        .await
    }

    /// Nombre de fichiers en ligne par dossier (clé None = racine)
    pub async fn folder_counts(&self, owner: &str) -> Res<HashMap<Option<String>, i64>> {
        let owner = owner.to_string();
        self.with(move |db| {
            db.prepare("SELECT folder, count(*) FROM files WHERE owner = ? AND deleted_at IS NULL GROUP BY folder")?
                .query_map([owner], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?)))?
                .collect()
        })
        .await
    }

    pub async fn get_folder(&self, owner: &str, id: &str) -> Res<Option<Folder>> {
        if !is_folder_id(id) {
            return Ok(None);
        }
        let (owner, id) = (owner.to_string(), id.to_string());
        self.with(move |db| {
            db.query_row("SELECT * FROM folders WHERE id = ? AND owner = ?", [id, owner], Folder::from_row).optional()
        })
        .await
    }

    /// Dossier de destination vérifié (appartient à `owner`) ; None = racine
    async fn folder_target(&self, owner: &str, id: Option<&str>) -> Res<Option<String>> {
        match id {
            None => Ok(None),
            Some(id) => match self.get_folder(owner, id).await? {
                Some(f) => Ok(Some(f.id)),
                None => Err(CdnError(t!("dossier introuvable", "folder not found"))),
            },
        }
    }

    /// Nom libre parmi les dossiers frères (sans tenir compte de la casse), `except` exclu
    async fn sibling_free(&self, owner: &str, parent: Option<&str>, name: &str, except: Option<&str>) -> Res<()> {
        let (o, p, n, x) = (owner.to_string(), parent.map(str::to_string), name.to_string(), except.unwrap_or("").to_string());
        let taken = self
            .with(move |db| {
                db.query_row(
                    "SELECT 1 FROM folders WHERE owner = ? AND parent IS ? AND name = ? COLLATE NOCASE AND id != ?",
                    params![o, p, n, x],
                    |_| Ok(()),
                )
                .optional()
            })
            .await?;
        match taken {
            Some(()) => Err(CdnError(t!("un dossier « {name} » existe déjà ici", "a folder “{name}” already exists here"))),
            None => Ok(()),
        }
    }

    pub async fn create_folder(&self, owner: &str, name: &str, parent: Option<&str>) -> Res<Folder> {
        let name = clean_name(name, 80).ok_or_else(|| {
            CdnError(t!("nom de dossier invalide (1 à 80 caractères, sans /)", "invalid folder name (1 to 80 characters, no /)"))
        })?;
        let parent = self.folder_target(owner, parent).await?;
        let all = self.list_folders(owner).await?;
        if all.len() as i64 >= FOLDERS_MAX {
            return Err(CdnError(t!("{FOLDERS_MAX} dossiers au plus", "{FOLDERS_MAX} folders at most")));
        }
        if parent.as_deref().is_some_and(|p| chain(&all, p).len() >= FOLDER_DEPTH) {
            return Err(CdnError(t!("{FOLDER_DEPTH} niveaux de dossiers au plus", "{FOLDER_DEPTH} folder levels at most")));
        }
        self.sibling_free(owner, parent.as_deref(), &name, None).await?;
        let f = Folder { id: new_id(10), owner: owner.to_string(), name, parent, created: now_ms() };
        let r = f.clone();
        self.with(move |db| {
            db.execute(
                "INSERT INTO folders (id, owner, name, parent, created) VALUES (?, ?, ?, ?, ?)",
                params![r.id, r.owner, r.name, r.parent, r.created],
            )
        })
        .await?;
        Ok(f)
    }

    /// Renomme et/ou déplace un dossier (`parent` : None = inchangé, Some(None) = racine)
    pub async fn update_folder(&self, owner: &str, id: &str, name: Option<&str>, parent: Option<Option<&str>>) -> Res<Folder> {
        let all = self.list_folders(owner).await?;
        let mut f =
            all.iter().find(|f| f.id == id).cloned().ok_or_else(|| CdnError(t!("dossier introuvable", "folder not found")))?;
        if let Some(n) = name {
            f.name = clean_name(n, 80).ok_or_else(|| {
                CdnError(t!(
                    "nom de dossier invalide (1 à 80 caractères, sans /)",
                    "invalid folder name (1 to 80 characters, no /)"
                ))
            })?;
        }
        if let Some(p) = parent {
            f.parent = self.folder_target(owner, p).await?;
            if let Some(p) = &f.parent {
                let up = chain(&all, p);
                if up.contains(&f.id) {
                    return Err(CdnError(t!(
                        "un dossier ne peut pas aller dans lui-même ni dans un de ses sous-dossiers",
                        "a folder can't go inside itself or one of its subfolders"
                    )));
                }
                if up.len() >= FOLDER_DEPTH {
                    return Err(CdnError(t!(
                        "{FOLDER_DEPTH} niveaux de dossiers au plus",
                        "{FOLDER_DEPTH} folder levels at most"
                    )));
                }
            }
        }
        self.sibling_free(owner, f.parent.as_deref(), &f.name, Some(&f.id)).await?;
        let r = f.clone();
        self.with(move |db| {
            db.execute(
                "UPDATE folders SET name = ?, parent = ? WHERE id = ? AND owner = ?",
                params![r.name, r.parent, r.id, r.owner],
            )
        })
        .await?;
        Ok(f)
    }

    /// Supprime un dossier sans rien perdre : ses fichiers (corbeille comprise) et sous-dossiers remontent d'un niveau
    pub async fn delete_folder(&self, owner: &str, id: &str) -> Res<Folder> {
        let f = self.get_folder(owner, id).await?.ok_or_else(|| CdnError(t!("dossier introuvable", "folder not found")))?;
        let r = f.clone();
        self.with(move |db| {
            let tx = db.unchecked_transaction()?;
            tx.execute("UPDATE files SET folder = ? WHERE folder = ? AND owner = ?", params![r.parent, r.id, r.owner])?;
            tx.execute("UPDATE folders SET parent = ? WHERE parent = ? AND owner = ?", params![r.parent, r.id, r.owner])?;
            tx.execute("DELETE FROM folders WHERE id = ? AND owner = ?", params![r.id, r.owner])?;
            tx.commit()
        })
        .await?;
        Ok(f)
    }

    /// Déplace et/ou renomme un fichier (`folder` : None = inchangé, Some(None) = racine) ; le lien ne change pas
    pub async fn update_file(&self, f: &CdnFile, folder: Option<Option<&str>>, name: Option<&str>) -> Res<CdnFile> {
        let mut out = f.clone();
        if let Some(p) = folder {
            out.folder = self.folder_target(&f.owner, p).await?;
        }
        if let Some(n) = name {
            out.name = clean_name(n, 200).ok_or_else(|| {
                CdnError(t!(
                    "nom de fichier invalide (1 à 200 caractères, sans /)",
                    "invalid file name (1 to 200 characters, no /)"
                ))
            })?;
        }
        let r = out.clone();
        self.with(move |db| db.execute("UPDATE files SET folder = ?, name = ? WHERE id = ?", params![r.folder, r.name, r.id]))
            .await?;
        Ok(out)
    }

    pub async fn list_trash(&self, owner: Option<&str>) -> Res<Vec<CdnFile>> {
        let owner = owner.map(str::to_string);
        self.with(move |db| match owner {
            Some(o) => db
                .prepare("SELECT * FROM files WHERE owner = ? AND deleted_at IS NOT NULL ORDER BY deleted_at DESC LIMIT 500")?
                .query_map([o], CdnFile::from_row)?
                .collect(),
            None => db
                .prepare("SELECT * FROM files WHERE deleted_at IS NOT NULL ORDER BY deleted_at DESC LIMIT 500")?
                .query_map([], CdnFile::from_row)?
                .collect(),
        })
        .await
    }

    pub async fn add_view(&self, id: &str) -> Res<()> {
        if is_id(id) {
            let id = id.to_string();
            self.with(move |db| db.execute("UPDATE files SET views = views + 1 WHERE id = ?", [id])).await?;
        }
        Ok(())
    }

    /// Met un fichier à la corbeille : le lien public cesse de marcher tout de suite, restaurable TRASH_DAYS jours
    pub async fn delete_file(&self, f: &CdnFile) -> Res<()> {
        let _ = tokio::fs::rename(self.files_dir().join(f.file_name()), self.trash_dir().join(f.file_name())).await;
        let _ = tokio::fs::remove_file(self.upright_path(&f.id)).await;
        let id = f.id.clone();
        self.with(move |db| db.execute("UPDATE files SET deleted_at = ? WHERE id = ?", params![now_ms(), id])).await?;
        Ok(())
    }

    /// Remet un fichier de la corbeille en ligne, au même lien ; une expiration passée est retirée
    pub async fn restore_file(&self, f: &CdnFile) -> Res<()> {
        tokio::fs::rename(self.trash_dir().join(f.file_name()), self.files_dir().join(f.file_name())).await?;
        let expires = f.expires.filter(|&e| !(e != 0 && e < now_ms()));
        let id = f.id.clone();
        // Dossier supprimé entre-temps : retour à la racine
        self.with(move |db| {
            db.execute(
                "UPDATE files SET deleted_at = NULL, expires = ?,
                   folder = CASE WHEN folder IN (SELECT id FROM folders) THEN folder ELSE NULL END WHERE id = ?",
                params![expires, id],
            )
        })
        .await?;
        if let Err(e) = self.ensure_upright(f).await {
            tracing::warn!("cdn: upright copy of {}: {e}", f.id);
        }
        Ok(())
    }

    /// Suppression définitive (depuis la corbeille, ou par la purge après TRASH_DAYS jours)
    pub async fn purge_file(&self, f: &CdnFile) -> Res<()> {
        let id = f.id.clone();
        self.with(move |db| db.execute("DELETE FROM files WHERE id = ?", [id])).await?;
        let _ = tokio::fs::remove_file(self.trash_dir().join(f.file_name())).await;
        let _ = tokio::fs::remove_file(self.files_dir().join(f.file_name())).await;
        let _ = tokio::fs::remove_file(self.upright_path(&f.id)).await;
        Ok(())
    }

    /// Enregistre un fichier déjà écrit dans tmp sous un nouvel id
    async fn publish(&self, tmp: &Path, meta: UploadMeta) -> Res<CdnFile> {
        let ext = ext_of(&meta.name);
        let id = loop {
            let id = new_id(8);
            let probe = id.clone();
            let taken =
                self.with(move |db| db.query_row("SELECT 1 FROM files WHERE id = ?", [probe], |_| Ok(())).optional()).await?;
            if taken.is_none() {
                break id;
            }
        };
        let dest = self.files_dir().join(format!("{id}.{ext}"));
        tokio::fs::rename(tmp, &dest).await?;
        // Photos : métadonnées retirées (GPS compris) avant que le lien existe
        if ext == "jpg" {
            let (d, t) = (dest.clone(), self.tmp_dir());
            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || strip_jpeg_file(&d, &t)).await {
                tracing::warn!("cdn: metadata of {}: {e}", dest.display());
            }
        }
        let size = tokio::fs::metadata(&dest).await?.len() as i64;
        let dims = if kind(&ext) == "image" {
            let d = dest.clone();
            tokio::task::spawn_blocking(move || image_size(&d)).await.ok().flatten()
        } else {
            None
        };
        // Dossier d'un autre compte ou supprimé entre-temps : racine
        let folder = match meta.folder.as_deref() {
            Some(id) => self.get_folder(&meta.owner, id).await?.map(|f| f.id),
            None => None,
        };
        let mime = mime_of(&ext).map(str::to_string).unwrap_or_else(|| {
            let m = if meta.mime.is_empty() { "application/octet-stream" } else { &meta.mime };
            truncate(m, 100)
        });
        let f = CdnFile {
            id,
            ext,
            name: truncate(&meta.name, 200),
            mime,
            size,
            owner: meta.owner,
            created: now_ms(),
            expires: meta.expires,
            views: 0,
            width: dims.map(|d| d.0).or(meta.width),
            height: dims.map(|d| d.1).or(meta.height),
            delete_key: random_b64(18),
            deleted_at: None,
            folder,
        };
        let r = f.clone();
        self.with(move |db| {
            db.execute(
                "INSERT INTO files (id, ext, name, mime, size, owner, created, expires, views, width, height, delete_key, folder)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)",
                params![
                    r.id,
                    r.ext,
                    r.name,
                    r.mime,
                    r.size,
                    r.owner,
                    r.created,
                    r.expires,
                    r.width,
                    r.height,
                    r.delete_key,
                    r.folder
                ],
            )
        })
        .await?;
        // Avant de rendre le lien : Discord met l'aperçu en cache dès le premier partage
        if let Err(e) = self.ensure_upright(&f).await {
            tracing::warn!("cdn: upright copy of {}: {e}", f.id);
        }
        Ok(f)
    }

    // --- Lecteur réseau (WebDAV, voir dav.rs) --------------------------------------------------------------------

    /// Chemin du fichier en ligne sur le disque
    pub fn file_path(&self, f: &CdnFile) -> PathBuf {
        self.files_dir().join(f.file_name())
    }

    /// Fichier temporaire pour un envoi en cours (même disque que les fichiers : rename atomique)
    pub fn new_tmp(&self, prefix: &str) -> PathBuf {
        self.tmp_dir().join(format!("{prefix}-{}", new_id(16)))
    }

    /// Publie un fichier temporaire déjà écrit (nouvel id, nouveau lien)
    pub async fn publish_tmp(&self, tmp: &Path, meta: UploadMeta) -> Res<CdnFile> {
        self.publish(tmp, meta).await
    }

    /// Un fichier en ligne ne change pas de contenu (liens en cache un an), sauf s'il est vide ou vient d'être créé
    /// et n'a jamais été vu : l'Explorateur Windows crée un fichier vide puis écrit son contenu
    pub fn content_replaceable(f: &CdnFile) -> bool {
        f.size == 0 || (now_ms() - f.created < 10 * 60_000 && f.views == 0)
    }

    /// Remplace le contenu d'un fichier remplaçable (même id, même lien) par un fichier temporaire
    pub async fn replace_content(&self, f: &CdnFile, tmp: &Path) -> Res<CdnFile> {
        if !Self::content_replaceable(f) {
            let _ = tokio::fs::remove_file(tmp).await;
            return Err(CdnError(t!(
                "fichier en ligne : son contenu ne se modifie pas",
                "file is online: its content can't be changed"
            )));
        }
        let dest = self.file_path(f);
        if f.ext == "jpg" {
            let (t, d) = (tmp.to_path_buf(), self.tmp_dir());
            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || strip_jpeg_file(&t, &d)).await {
                tracing::warn!("cdn: metadata of {}: {e}", f.id);
            }
        }
        tokio::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o644)).await?;
        tokio::fs::rename(tmp, &dest).await?;
        let _ = tokio::fs::remove_file(self.upright_path(&f.id)).await;
        let mut out = f.clone();
        out.size = tokio::fs::metadata(&dest).await?.len() as i64;
        if kind(&f.ext) == "image" {
            let d = dest.clone();
            let dims = tokio::task::spawn_blocking(move || image_size(&d)).await.ok().flatten();
            (out.width, out.height) = (dims.map(|d| d.0), dims.map(|d| d.1));
        }
        let r = out.clone();
        self.with(move |db| {
            db.execute("UPDATE files SET size = ?, width = ?, height = ? WHERE id = ?", params![r.size, r.width, r.height, r.id])
        })
        .await?;
        if let Err(e) = self.ensure_upright(&out).await {
            tracing::warn!("cdn: upright copy of {}: {e}", out.id);
        }
        Ok(out)
    }

    /// Copie d'un fichier (nouvel id, nouveau lien), sous un autre nom et/ou dans un autre dossier
    pub async fn copy_file(&self, f: &CdnFile, name: &str, folder: Option<String>) -> Res<CdnFile> {
        let tmp = self.new_tmp("copie");
        tokio::fs::copy(self.file_path(f), &tmp).await?;
        let meta = UploadMeta {
            name: name.to_string(),
            mime: f.mime.clone(),
            owner: f.owner.clone(),
            expires: None,
            width: f.width,
            height: f.height,
            folder,
        };
        let r = self.publish(&tmp, meta).await;
        let _ = tokio::fs::remove_file(&tmp).await;
        r
    }

    // --- Photos tournées par l'EXIF (Discord) ----------------------------------------------------------------

    /// Copie droite d'un JPEG, servie par nginx au seul Discordbot (`files/_d/<id>.jpg`, jamais adressable
    /// directement) : Discord dimensionne l'aperçu sur les pixels bruts mais affiche la photo tournée par
    /// l'EXIF, d'où une image étirée. L'original reste intact pour tout le monde.
    fn upright_path(&self, id: &str) -> PathBuf {
        self.files_dir().join("_d").join(format!("{id}.jpg"))
    }

    /// Crée la copie droite d'un JPEG en ligne s'il porte une orientation EXIF et qu'elle manque ;
    /// renvoie true si une copie a été créée
    pub async fn ensure_upright(&self, f: &CdnFile) -> Res<bool> {
        if f.ext != "jpg" || !is_id(&f.id) || f.deleted_at.is_some() {
            return Ok(false);
        }
        let src = self.files_dir().join(f.file_name());
        let dest = self.upright_path(&f.id);
        if tokio::fs::try_exists(&dest).await.unwrap_or(false) {
            return Ok(false);
        }
        let s = src.clone();
        let orientation = tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let mut head = Vec::with_capacity(256 * 1024);
            std::fs::File::open(&s).ok()?.take(256 * 1024).read_to_end(&mut head).ok()?;
            jpeg_orientation(&head)
        })
        .await
        .ok()
        .flatten();
        let Some(o) = orientation.filter(|&o| o != 1) else { return Ok(false) };
        // Grandes photos décodées à la moitié ou au quart (mémoire bornée) ; Discord les réduit de toute façon
        let side = f.width.unwrap_or(0).max(f.height.unwrap_or(0));
        let lowres = if side > 8000 {
            "2"
        } else if side > 3000 {
            "1"
        } else {
            "0"
        };
        let work = self.ffmpeg_work().await?;
        let tmp = work.join("upright.jpg");
        let args = [
            "-nostdin",
            "-hide_banner",
            "-loglevel",
            "error",
            "-protocol_whitelist",
            "file",
            "-format_whitelist",
            "image2,jpeg_pipe",
            "-threads",
            "2",
            "-lowres",
            lowres,
            "-noautorotate",
            "-i",
            &format!("file:{}", src.display()),
            "-vf",
            upright_filter(o),
            "-frames:v",
            "1",
            "-q:v",
            "3",
            "-map_metadata",
            "-1",
            "-f",
            "image2",
            "-c:v",
            "mjpeg",
            "-update",
            "1",
            &format!("file:{}", tmp.display()),
        ]
        .map(String::from);
        let r = async {
            let _turn = self.gif_lock.lock().await;
            self.run_ffmpeg(&args, &src, &work, Duration::from_secs(60)).await?;
            tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).await?;
            tokio::fs::create_dir_all(self.files_dir().join("_d")).await?;
            tokio::fs::rename(&tmp, &dest).await?;
            Ok(true)
        }
        .await;
        let _ = tokio::fs::remove_dir_all(&work).await;
        r
    }

    /// Rattrapage au démarrage des JPEG en ligne : métadonnées retirées (taille mise à jour), dimensions telles
    /// qu'affichées, copies droites manquantes ; renvoie (photos nettoyées, copies créées)
    pub async fn backfill_photos(&self) -> Res<(usize, usize)> {
        let (mut stripped, mut made) = (0, 0);
        for f in self.list_files(None).await?.into_iter().filter(|f| f.ext == "jpg") {
            let path = self.files_dir().join(f.file_name());
            let (p, t) = (path.clone(), self.tmp_dir());
            match tokio::task::spawn_blocking(move || strip_jpeg_file(&p, &t)).await {
                Ok(Ok(Some(size))) => {
                    stripped += 1;
                    let id = f.id.clone();
                    self.with(move |db| db.execute("UPDATE files SET size = ? WHERE id = ?", params![size as i64, id])).await?;
                }
                Ok(Err(e)) => tracing::warn!("cdn: metadata of {}: {e}", f.id),
                _ => {}
            }
            if let Some((w, h)) = tokio::task::spawn_blocking(move || image_size(&path)).await.ok().flatten()
                && (Some(w), Some(h)) != (f.width, f.height)
            {
                let id = f.id.clone();
                self.with(move |db| db.execute("UPDATE files SET width = ?, height = ? WHERE id = ?", params![w, h, id])).await?;
            }
            match self.ensure_upright(&f).await {
                Ok(true) => made += 1,
                Ok(false) => {}
                Err(e) => tracing::warn!("cdn: upright copy of {}: {e}", f.id),
            }
        }
        Ok((stripped, made))
    }

    /// Dossier de travail neuf d'un ffmpeg (seul endroit où il peut écrire), à supprimer après usage
    async fn ffmpeg_work(&self) -> Res<PathBuf> {
        let work = self.tmp_dir().join(format!("ff-{}", new_id(16)));
        tokio::fs::create_dir_all(&work).await?;
        Ok(work)
    }

    /// ffmpeg lancé sans environnement (aucun secret du hub) et enfermé par Landlock : lit `input`, écrit dans `work`,
    /// rien d'autre (ni la base du serveur d'identité, ni les envois en cours, ni le reste du CDN)
    fn spawn_ffmpeg(&self, args: &[String], input: &Path, work: &Path) -> Res<tokio::process::Child> {
        let mut cmd = tokio::process::Command::new(&self.ffmpeg);
        cmd.args(args)
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let rules =
            crate::sandbox::Rules { exec: vec![self.ffmpeg.clone()], read: vec![input.into()], write_dirs: vec![work.into()] };
        let _ruleset = crate::sandbox::confine(&mut cmd, &rules)
            .map_err(|e| CdnError(t!("ffmpeg : bac à sable : {e}", "ffmpeg: sandbox: {e}")))?;
        cmd.spawn().map_err(|e| CdnError(format!("ffmpeg : {e}")))
    }

    /// Lance ffmpeg (`spawn_ffmpeg`) avec une limite de temps
    async fn run_ffmpeg(&self, args: &[String], input: &Path, work: &Path, limit: Duration) -> Res<()> {
        let child = self.spawn_ffmpeg(args, input, work)?;
        let output = tokio::time::timeout(limit, child.wait_with_output())
            .await
            .map_err(|_| CdnError(t!("ffmpeg : trop long ({} s max)", "ffmpeg: too long ({} s max)", limit.as_secs())))??;
        if output.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&output.stderr);
        let last = err.trim().lines().last().map(str::to_string);
        Err(CdnError(format!("ffmpeg : {}", last.unwrap_or_else(|| format!("code {}", output.status.code().unwrap_or(-1))))))
    }

    /// Écrit un flux dans un fichier en coupant au-delà de `limit` octets (jamais tout en mémoire)
    async fn write_limited<S, E>(&self, mut body: S, path: &Path, limit: u64) -> Res<u64>
    where
        S: Stream<Item = Result<bytes::Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let mut file = tokio::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(path).await?;
        let mut n: u64 = 0;
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| CdnError(t!("envoi interrompu : {e}", "upload interrupted: {e}")))?;
            n += chunk.len() as u64;
            if n > limit {
                drop(file);
                let _ = tokio::fs::remove_file(path).await;
                return Err(CdnError(t!("fichier trop gros (max {} Mo)", "file too large (max {} MB)", mb(limit))));
            }
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        Ok(n)
    }

    /// Upload en une requête (corps brut ou champ multipart) : ShareX, Flameshot, raccourci iOS. `allowed` est vérifié une
    /// fois le corps reçu (un envoi peut durer) : rien n'est publié sans lui
    pub async fn upload_stream<S, E>(
        &self,
        body: S,
        meta: UploadMeta,
        allowed: impl Future<Output = Result<(), Denied>>,
    ) -> Result<CdnFile, Denied>
    where
        S: Stream<Item = Result<bytes::Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let tmp = self.tmp_dir().join(format!("raw-{}", new_id(16)));
        let r = async {
            let n = self.write_limited(body, &tmp, self.max_bytes).await?;
            if n == 0 {
                return Err(CdnError(t!("fichier vide", "empty file")).into());
            }
            allowed.await?;
            Ok(self.publish(&tmp, meta).await?)
        }
        .await;
        let _ = tokio::fs::remove_file(&tmp).await;
        r
    }

    // --- Upload par morceaux (hub, derrière Cloudflare : 100 Mo max par requête) ---------------------------

    pub async fn start_upload(&self, meta: UploadMeta, size: i64) -> Res<(String, u64, u64)> {
        if size <= 0 || size as u64 > self.max_bytes {
            return Err(CdnError(t!("taille invalide (max {} Mo)", "invalid size (max {} MB)", mb(self.max_bytes))));
        }
        let id = new_id(20);
        let row = (id.clone(), meta);
        self.with(move |db| {
            let (id, m) = row;
            db.execute(
                "INSERT INTO uploads (id, owner, name, mime, size, expires, width, height, created, folder)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    id,
                    m.owner,
                    truncate(&m.name, 200),
                    truncate(&m.mime, 100),
                    size,
                    m.expires,
                    m.width,
                    m.height,
                    now_ms(),
                    m.folder
                ],
            )
        })
        .await?;
        tokio::fs::create_dir_all(self.tmp_dir().join(&id)).await?;
        Ok((id, CHUNK, (size as u64).div_ceil(CHUNK)))
    }

    pub async fn get_upload(&self, id: &str, owner: &str) -> Res<Option<Upload>> {
        if !is_upload_id(id) {
            return Ok(None);
        }
        let (id, owner) = (id.to_string(), owner.to_string());
        self.with(move |db| {
            db.query_row("SELECT * FROM uploads WHERE id = ? AND owner = ?", [id, owner], |r| {
                Ok(Upload {
                    id: r.get("id")?,
                    owner: r.get("owner")?,
                    name: r.get("name")?,
                    mime: r.get("mime")?,
                    size: r.get("size")?,
                    expires: r.get("expires")?,
                    width: r.get("width")?,
                    height: r.get("height")?,
                    folder: r.get("folder")?,
                })
            })
            .optional()
        })
        .await
    }

    /// Morceaux déjà reçus (reprise après coupure)
    pub async fn received_parts(&self, u: &Upload) -> Vec<u64> {
        let mut parts = Vec::new();
        if let Ok(mut rd) = tokio::fs::read_dir(self.tmp_dir().join(&u.id)).await {
            while let Ok(Some(e)) = rd.next_entry().await {
                if let Some(n) = e.file_name().to_str().filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
                    parts.extend(n.parse::<u64>().ok());
                }
            }
        }
        parts.sort_unstable();
        parts
    }

    pub async fn write_part<S, E>(&self, u: &Upload, part: u64, body: S) -> Res<()>
    where
        S: Stream<Item = Result<bytes::Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let size = u.size as u64;
        let parts = size.div_ceil(CHUNK);
        if part >= parts {
            return Err(CdnError(t!("morceau invalide", "invalid chunk")));
        }
        let expected = if part == parts - 1 { size - CHUNK * (parts - 1) } else { CHUNK };
        let path = self.tmp_dir().join(&u.id).join(part.to_string());
        // Fichier temporaire propre à cette requête : deux envois simultanés du même morceau ne se mélangent pas
        let partial = path.with_extension(format!("part-{}", new_id(8)));
        let n = self.write_limited(body, &partial, expected).await?;
        if n != expected {
            let _ = tokio::fs::remove_file(&partial).await;
            return Err(CdnError(t!("morceau incomplet ({n}/{expected} octets)", "incomplete chunk ({n}/{expected} bytes)")));
        }
        tokio::fs::rename(&partial, &path).await?;
        Ok(())
    }

    pub async fn complete_upload(&self, u: &Upload) -> Res<CdnFile> {
        let parts = (u.size as u64).div_ceil(CHUNK);
        let got = self.received_parts(u).await;
        if got.len() as u64 != parts {
            return Err(CdnError(t!("il manque {} morceau(x)", "{} chunk(s) missing", parts - got.len() as u64)));
        }
        let dir = self.tmp_dir().join(&u.id);
        let out = dir.join("assembled");
        let mut ws = tokio::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(&out).await?;
        for i in 0..parts {
            let mut rs = tokio::fs::File::open(dir.join(i.to_string())).await?;
            tokio::io::copy(&mut rs, &mut ws).await?;
        }
        ws.flush().await?;
        drop(ws);
        let meta = UploadMeta {
            name: u.name.clone(),
            mime: u.mime.clone(),
            owner: u.owner.clone(),
            expires: u.expires,
            width: u.width,
            height: u.height,
            folder: u.folder.clone(),
        };
        let f = self.publish(&out, meta).await?;
        let id = u.id.clone();
        self.with(move |db| db.execute("DELETE FROM uploads WHERE id = ?", [id])).await?;
        let _ = tokio::fs::remove_dir_all(&dir).await;
        Ok(f)
    }

    // --- Jetons d'API (ShareX…) -----------------------------------------------------------------------------

    pub async fn create_token(&self, owner: &str, label: &str) -> Res<String> {
        let token = format!("cdn_{}", random_b64(24));
        let (h, owner) = (hash(&token), owner.to_string());
        let label = if label.is_empty() { "ShareX".to_string() } else { truncate(label, 60) };
        let prefix: String = token.chars().take(10).collect();
        self.with(move |db| {
            db.execute(
                "INSERT INTO tokens (hash, owner, label, created, last_used, prefix) VALUES (?, ?, ?, ?, NULL, ?)",
                params![h, owner, label, now_ms(), prefix],
            )
        })
        .await?;
        Ok(token)
    }

    pub async fn list_tokens(&self, owner: &str) -> Res<Vec<Token>> {
        let owner = owner.to_string();
        self.with(move |db| {
            db.prepare("SELECT hash, label, created, last_used, prefix FROM tokens WHERE owner = ? ORDER BY created DESC")?
                .query_map([owner], |r| {
                    Ok(Token { hash: r.get(0)?, label: r.get(1)?, created: r.get(2)?, last_used: r.get(3)?, prefix: r.get(4)? })
                })?
                .collect()
        })
        .await
    }

    pub async fn revoke_token(&self, owner: &str, token_hash: &str) -> Res<()> {
        let (owner, h) = (owner.to_string(), token_hash.to_string());
        self.with(move |db| db.execute("DELETE FROM tokens WHERE owner = ? AND hash = ?", [owner, h])).await?;
        Ok(())
    }

    /// Jetons d'un compte qui n'a plus accès aux fichiers
    pub async fn revoke_all_tokens(&self, owner: &str) -> Res<usize> {
        let owner = owner.to_string();
        self.with(move |db| db.execute("DELETE FROM tokens WHERE owner = ?", [owner])).await
    }

    /// Propriétaire d'un jeton (identifiant du compte). Un jeton vaut ce que vaut son compte : même règle que la page
    /// Fichiers, à chaque utilisation (voir `may_use`)
    pub async fn token_owner(&self, token: Option<&str>, identity: &Identity) -> Result<String, Denied> {
        let h = hash(token.filter(|t| t.starts_with("cdn_")).ok_or(Denied::Refused)?);
        let key = h.clone();
        let owner = self
            .with(move |db| db.query_row("SELECT owner FROM tokens WHERE hash = ?", [&key], |r| r.get::<_, String>(0)).optional())
            .await?
            .ok_or(Denied::Refused)?;
        may_use(identity, &owner).await?;
        self.with(move |db| db.execute("UPDATE tokens SET last_used = ? WHERE hash = ?", params![now_ms(), h])).await?;
        Ok(owner)
    }

    // --- Nettoyage (fichiers expirés, uploads abandonnés) -------------------------------------------------------

    pub async fn cleanup(&self) -> Res<usize> {
        let now = now_ms();
        // Expirés → corbeille (restaurables) ; corbeille → purge définitive après TRASH_DAYS jours
        let expired = self
            .with(move |db| {
                db.prepare("SELECT * FROM files WHERE deleted_at IS NULL AND expires IS NOT NULL AND expires < ?")?
                    .query_map([now], CdnFile::from_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .await?;
        // `expires < now` en SQL inclut 0 ; la version Next le traite comme « pas d'expiration » à la lecture
        let expired: Vec<_> = expired.into_iter().filter(|f| f.expires.is_some_and(|e| e != 0)).collect();
        for f in &expired {
            self.delete_file(f).await?;
        }
        let old = self
            .with(move |db| {
                db.prepare("SELECT * FROM files WHERE deleted_at IS NOT NULL AND deleted_at < ?")?
                    .query_map([now - TRASH_DAYS * DAY_MS], CdnFile::from_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .await?;
        for f in &old {
            self.purge_file(f).await?;
        }
        let stale = self
            .with(move |db| {
                db.prepare("SELECT id FROM uploads WHERE created < ?")?
                    .query_map([now - DAY_MS], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .await?;
        for id in stale {
            let i = id.clone();
            self.with(move |db| db.execute("DELETE FROM uploads WHERE id = ?", [i])).await?;
            if is_upload_id(&id) {
                let _ = tokio::fs::remove_dir_all(self.tmp_dir().join(&id)).await;
            }
        }
        if let Ok(mut rd) = tokio::fs::read_dir(self.tmp_dir()).await {
            while let Ok(Some(e)) = rd.next_entry().await {
                let name = e.file_name().to_string_lossy().to_string();
                let old = e
                    .metadata()
                    .await
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .is_some_and(|t| t.elapsed().is_ok_and(|d| d > Duration::from_secs(3600)));
                if name.starts_with("raw-") && old {
                    let _ = tokio::fs::remove_file(e.path()).await;
                }
            }
        }
        Ok(expired.len())
    }

    // --- Conversion en GIF (ffmpeg, palette calculée sur le clip) ---------------------------------------------

    /// Crée un GIF à partir d'une vidéo (extrait) ou d'une image ; un seul ffmpeg à la fois
    pub async fn make_gif(&self, f: &CdnFile, o: GifOptions, owner: &str) -> Res<CdnFile> {
        let _turn = self.gif_lock.lock().await;
        let k = kind(&f.ext);
        if f.ext == "gif" || (k != "video" && k != "image") {
            return Err(CdnError(t!(
                "seules les vidéos et les images se convertissent en GIF",
                "only videos and images can be converted to GIF"
            )));
        }
        let width = o.width.clamp(64.0, 800.0).round() as i64;
        let fps = o.fps.clamp(5.0, 30.0).round() as i64;
        let start = if o.start.is_finite() { o.start.max(0.0) } else { 0.0 };
        let duration = if o.duration.is_finite() && o.duration != 0.0 { o.duration.clamp(0.5, 30.0) } else { 5.0 };
        let work = self.ffmpeg_work().await?;
        let out = work.join("out.gif");
        // Pas d'agrandissement ; palette de 192 couleurs calculée sur le clip, tramage léger
        let palette = "split[a][b];[a]palettegen=max_colors=192:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle";
        let scale = format!("scale=w='min(iw,{width})':h=-1:flags=lanczos");
        // Fichier non fiable : fichiers locaux seulement, et seulement les démultiplexeurs des formats acceptés
        // (pas de playlist HLS/concat ni de format qui lirait d'autres ressources)
        let mut args: Vec<String> = [
            "-nostdin",
            "-hide_banner",
            "-loglevel",
            "error",
            "-protocol_whitelist",
            "file",
            "-format_whitelist",
            GIF_INPUT_FORMATS,
            "-threads",
            "2",
        ]
        .map(String::from)
        .to_vec();
        if k == "video" {
            args.extend(["-ss".into(), js_num(start), "-t".into(), js_num(duration)]);
        }
        let input = self.files_dir().join(f.file_name());
        let vf = if k == "video" { format!("fps={fps},{scale},{palette}") } else { format!("{scale},{palette}") };
        args.extend([
            "-i".into(),
            format!("file:{}", input.display()),
            "-vf".into(),
            vf,
            "-loop".into(),
            "0".into(),
            "-f".into(),
            "gif".into(),
            format!("file:{}", out.display()),
        ]);
        let r = async {
            let child = self.spawn_ffmpeg(&args, &input, &work)?;
            let output = tokio::time::timeout(Duration::from_secs(180), child.wait_with_output())
                .await
                .map_err(|_| CdnError(t!("conversion trop longue (3 min max)", "conversion too long (3 min max)")))??;
            if !output.status.success() {
                let err = String::from_utf8_lossy(&output.stderr);
                let last = err.trim().lines().last().map(str::to_string);
                return Err(CdnError(format!(
                    "ffmpeg : {}",
                    last.unwrap_or_else(|| format!("code {}", output.status.code().unwrap_or(-1)))
                )));
            }
            let base = match f.name.rsplit_once('.') {
                Some((b, e)) if !e.is_empty() && !e.contains('.') => b.to_string(),
                _ => f.name.clone(),
            };
            self.publish(
                &out,
                UploadMeta {
                    name: format!("{base}.gif"),
                    mime: "image/gif".into(),
                    owner: owner.to_string(),
                    expires: f.expires,
                    width: None,
                    height: None,
                    folder: f.folder.clone(),
                },
            )
            .await
        }
        .await;
        let _ = tokio::fs::remove_dir_all(&work).await;
        r
    }
}

/// Démultiplexeurs autorisés pour la conversion en GIF (vidéos MP4/MOV/WebM, images PNG/JPEG/GIF/WebP/AVIF/BMP/ICO)
const GIF_INPUT_FORMATS: &str = "mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,png_pipe,jpeg_pipe,gif,webp_pipe,bmp_pipe,ico,image2";

#[derive(Clone, Copy, Debug, serde::Deserialize)]
pub struct GifOptions {
    #[serde(default)]
    pub start: f64,
    #[serde(default)]
    pub duration: f64,
    #[serde(default)]
    pub width: f64,
    #[serde(default)]
    pub fps: f64,
}

/// Nombre comme `String(n)` en JavaScript (pas de « .0 » pour les entiers)
fn js_num(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 { format!("{}", n as i64) } else { format!("{n}") }
}

pub fn hash(t: &str) -> String {
    digest(&SHA256, t.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Comparaison en temps constant
pub fn safe_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && aws_lc_rs::constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::ready;

    fn cdn() -> (Cdn, PathBuf) {
        let dir = std::env::temp_dir().join(format!("hub-cdn-test-{}", new_id(10)));
        (Cdn::open_dir(&dir, "https://cdn.test", 10 * 1024 * 1024).unwrap(), dir)
    }

    fn body(parts: Vec<&'static [u8]>) -> impl Stream<Item = Result<bytes::Bytes, std::io::Error>> + Unpin {
        futures_util::stream::iter(parts.into_iter().map(|p| Ok(bytes::Bytes::from_static(p))))
    }

    fn meta(name: &str) -> UploadMeta {
        UploadMeta {
            name: name.into(),
            mime: "image/png".into(),
            owner: "1".into(),
            expires: None,
            width: None,
            height: None,
            folder: None,
        }
    }

    #[test]
    fn extensions_ids() {
        assert_eq!(ext_of("Photo.JPEG"), "jpg");
        assert_eq!(ext_of("archive.tar.gz"), "gz");
        assert_eq!(ext_of("sans"), "bin");
        assert_eq!(ext_of("x.toolongextension"), "bin");
        assert_eq!(kind("webm"), "video");
        let id = new_id(8);
        assert!(is_id(&id) && !is_id("abc") && !is_id("abcd/fgh"));
    }

    /// JPEG minimal (en-tête seulement) : APP1 EXIF avec l'orientation `o` (II ou MM), puis SOF0 de w × h
    fn jpeg_with_orientation(o: Option<u16>, little: bool, w: u16, h: u16) -> Vec<u8> {
        let mut b = vec![0xff, 0xd8];
        if let Some(o) = o {
            let p16 = |v: u16| if little { v.to_le_bytes() } else { v.to_be_bytes() };
            let p32 = |v: u32| if little { v.to_le_bytes() } else { v.to_be_bytes() };
            let mut t = if little { b"II".to_vec() } else { b"MM".to_vec() };
            t.extend(p16(42));
            t.extend(p32(8));
            t.extend(p16(2));
            // Une entrée sans intérêt avant l'orientation
            t.extend(p16(0x010f));
            t.extend(p16(2));
            t.extend(p32(4));
            t.extend(b"abc\0");
            t.extend(p16(0x0112));
            t.extend(p16(3));
            t.extend(p32(1));
            t.extend(p16(o));
            t.extend([0, 0]);
            t.extend(p32(0));
            let mut seg = b"Exif\0\0".to_vec();
            seg.extend(t);
            b.extend([0xff, 0xe1]);
            b.extend(((seg.len() + 2) as u16).to_be_bytes());
            b.extend(seg);
        }
        b.extend([0xff, 0xc0, 0x00, 0x11, 0x08]);
        b.extend(h.to_be_bytes());
        b.extend(w.to_be_bytes());
        b.extend([0x03, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        b.extend([0xff, 0xd9]);
        b
    }

    #[test]
    fn orientation_exif() {
        assert_eq!(jpeg_orientation(&jpeg_with_orientation(Some(6), true, 40, 30)), Some(6));
        assert_eq!(jpeg_orientation(&jpeg_with_orientation(Some(8), false, 40, 30)), Some(8));
        assert_eq!(jpeg_orientation(&jpeg_with_orientation(None, true, 40, 30)), None);
        assert_eq!(jpeg_orientation(&jpeg_with_orientation(Some(9), true, 40, 30)), None, "valeur hors norme ignorée");
        let full = jpeg_with_orientation(Some(6), true, 40, 30);
        assert_eq!(jpeg_orientation(&full[..20]), None, "en-tête tronqué");
        assert_eq!(jpeg_orientation(b"\x89PNG\r\n"), None);
        assert_eq!((upright_filter(6), upright_filter(8), upright_filter(3)), ("transpose=1", "transpose=2", "hflip,vflip"));
        // Dimensions telles qu'affichées : quart de tour → largeur et hauteur échangées
        let dir = std::env::temp_dir().join(format!("hub-exif-{}", new_id(8)));
        std::fs::create_dir_all(&dir).unwrap();
        for (o, want) in [(Some(6), (30, 40)), (Some(3), (40, 30)), (None, (40, 30))] {
            let p = dir.join("a.jpg");
            std::fs::write(&p, jpeg_with_orientation(o, false, 40, 30)).unwrap();
            assert_eq!(image_size(&p), Some(want), "orientation {o:?}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn metadonnees_retirees_sans_toucher_l_image() {
        let seg = |m: u8, payload: &[u8]| {
            let mut v = vec![0xff, m];
            v.extend(((payload.len() + 2) as u16).to_be_bytes());
            v.extend(payload);
            v
        };
        // EXIF complet (orientation 6 + champs « GPS ») tel qu'un iPhone l'écrit, puis XMP, ICC, MPF, commentaire
        // Charge utile APP1 du JPEG de test : après SOI + marqueur + longueur, avant SOF0 (19 octets) et EOI
        let full = jpeg_with_orientation(Some(6), false, 1, 1);
        let exif = full[6..full.len() - 21].to_vec();
        assert!(exif.starts_with(b"Exif\0\0"));
        let mut b = vec![0xff, 0xd8];
        b.extend(seg(0xe1, &[&exif[..], b"GPSDATA 45.1N 4.3E"].concat()));
        b.extend(seg(0xe1, b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>gps</x:xmpmeta>"));
        b.extend(seg(0xe2, b"ICC_PROFILE\0\x01\x01PROFIL-P3"));
        b.extend(seg(0xe2, b"MPF\0II*\0secondaire"));
        b.extend(seg(0xfe, b"commentaire secret"));
        b.extend(seg(0xdb, &[0u8; 65]));
        b.extend(seg(0xc2, &[8, 0, 2, 0, 3, 1, 1, 0x11, 0]));
        // Balayages progressifs : octets bourrés, RST, segment DHT entre deux SOS
        let image: Vec<u8> = [
            &seg(0xda, &[1, 1, 0, 0, 63, 0])[..],
            b"\x12\xff\x00\x34\xff\xd0\x56",
            &seg(0xc4, &[0x10, 0xff, 0xd9, 0, 0])[..],
            &seg(0xda, &[1, 1, 0, 0, 63, 0])[..],
            b"\x78\xff\x00\x9a\xff\xd9",
        ]
        .concat();
        b.extend(&image);
        b.extend(b"\xff\xd8\xff\xe1 image secondaire avec GPSDATA");
        let out = strip_jpeg(&b).unwrap();
        let has = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
        for gone in [&b"GPSDATA"[..], b"xmpmeta", b"MPF\0", b"commentaire secret", b"image secondaire"] {
            assert!(!has(&out, gone), "{} encore présent", String::from_utf8_lossy(gone));
        }
        assert!(has(&out, b"ICC_PROFILE\0\x01\x01PROFIL-P3"), "profil de couleur gardé");
        assert_eq!(jpeg_orientation(&out), Some(6), "orientation gardée");
        assert!(out.ends_with(&image), "données d'image identiques, coupées à la fin d'image");
        assert_eq!(strip_jpeg(&out).as_deref(), Some(&out[..]), "idempotent");
        // Sans orientation : plus aucun EXIF
        let mut droite = jpeg_with_orientation(Some(1), true, 40, 30);
        droite.truncate(droite.len() - 2);
        droite.extend([&seg(0xda, &[1, 1, 0, 0, 63, 0])[..], b"\x00\xff\xd9"].concat());
        let plain = strip_jpeg(&droite).unwrap();
        assert!(!has(&plain, b"Exif"));
        assert_eq!(strip_jpeg(b"\x89PNG\r\n\x1a\n"), None);
        assert_eq!(strip_jpeg(b"\xff\xd8\xff\xe1\x00"), None, "en-tête tronqué : fichier laissé tel quel");
    }

    #[tokio::test]
    async fn copie_droite_seulement_si_tournee() {
        let (c, dir) = cdn();
        let png = c.upload_stream(body(vec![b"x"]), meta("a.png"), ready(Ok(()))).await.unwrap();
        let droite = c
            .upload_stream(
                body(vec![Box::leak(jpeg_with_orientation(None, true, 40, 30).into_boxed_slice())]),
                meta("b.jpg"),
                ready(Ok(())),
            )
            .await
            .unwrap();
        assert!(!c.ensure_upright(&png).await.unwrap() && !c.ensure_upright(&droite).await.unwrap());
        assert!(!c.upright_path(&droite.id).exists());
        // Vraie photo 64 × 32 marquée « quart de tour horaire » (Orientation = 6) : affichée en 32 × 64
        let photo: &'static [u8] = include_bytes!("testdata/test-only-rot6.jpg");
        let t = c.upload_stream(body(vec![photo]), meta("c.jpg"), ready(Ok(()))).await.unwrap();
        assert_eq!((t.width, t.height), (Some(32), Some(64)));
        let stored = std::fs::read(c.files_dir().join(t.file_name())).unwrap();
        assert_eq!((t.size, jpeg_orientation(&stored)), (stored.len() as i64, Some(6)));
        assert_eq!(strip_jpeg(&stored).as_deref(), Some(&stored[..]), "déjà nettoyée à l'envoi");
        // Avec un vrai ffmpeg (image du hub, FFMPEG=…) : copie droite sans EXIF, retirée à la mise en corbeille
        if c.ffmpeg.exists() {
            let up = c.upright_path(&t.id);
            assert_eq!(image_size(&up), Some((32, 64)));
            assert_eq!(jpeg_orientation(&std::fs::read(&up).unwrap()), None);
            c.delete_file(&t).await.unwrap();
            assert!(!up.exists(), "copie retirée avec l'original");
            c.restore_file(&t).await.unwrap();
            assert!(up.exists(), "recréée à la restauration");
            // GIF, ffmpeg enfermé (Landlock) : lit la photo, écrit dans son dossier de travail, qui disparaît ensuite
            let o = GifOptions { start: 0.0, duration: 1.0, width: 64.0, fps: 10.0 };
            let gif = c.make_gif(&t, o, "1").await.unwrap();
            assert_eq!((gif.ext.as_str(), gif.owner.as_str()), ("gif", "1"));
            assert_eq!(std::fs::read_dir(c.tmp_dir()).unwrap().count(), 0, "dossiers de travail retirés");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn dossiers() {
        let (c, dir) = cdn();
        // Création : nom nettoyé, unique parmi les frères (sans la casse), parent du même compte
        let photos = c.create_folder("1", "  Photos ", None).await.unwrap();
        assert_eq!((photos.name.as_str(), photos.id.len()), ("Photos", 10));
        assert!(c.create_folder("1", "photos", None).await.is_err(), "doublon");
        assert!(c.create_folder("1", "a/b", None).await.is_err() && c.create_folder("1", " ", None).await.is_err());
        assert!(c.create_folder("2", "x", Some(&photos.id)).await.is_err(), "parent d'un autre compte");
        let ete = c.create_folder("1", "Été", Some(&photos.id)).await.unwrap();
        let plage = c.create_folder("1", "Plage", Some(&ete.id)).await.unwrap();
        assert!(c.create_folder("1", "Été", Some(&ete.id)).await.is_ok(), "même nom ailleurs : permis");
        // Pas de boucle : un dossier ne va ni dans lui-même ni dans un descendant
        assert!(c.update_folder("1", &photos.id, None, Some(Some(&plage.id))).await.is_err());
        assert!(c.update_folder("1", &ete.id, None, Some(Some(&ete.id))).await.is_err());
        let ete = c.update_folder("1", &ete.id, Some("Été 2026"), Some(None)).await.unwrap();
        assert_eq!((ete.name.as_str(), ete.parent.as_deref()), ("Été 2026", None));
        assert!(c.update_folder("2", &ete.id, Some("x"), None).await.is_err(), "dossier d'un autre compte");
        // Fichiers : envoi direct dans un dossier, dossier d'un autre compte ignoré (racine), déplacement, renommage
        let mut m = meta("a.png");
        m.folder = Some(plage.id.clone());
        let a = c.upload_stream(body(vec![b"a"]), m, ready(Ok(()))).await.unwrap();
        assert_eq!(a.folder.as_deref(), Some(plage.id.as_str()));
        let mut m = meta("b.png");
        m.owner = "2".into();
        m.folder = Some(plage.id.clone());
        assert_eq!(c.upload_stream(body(vec![b"b"]), m, ready(Ok(()))).await.unwrap().folder, None);
        let r = c.upload_stream(body(vec![b"r"]), meta("r.png"), ready(Ok(()))).await.unwrap();
        assert_eq!(c.list_files_in(Some("1"), Some(None)).await.unwrap().len(), 1);
        assert_eq!(c.list_files_in(Some("1"), Some(Some(&plage.id))).await.unwrap()[0].id, a.id);
        let r = c.update_file(&r, Some(Some(&photos.id)), Some("  vacances.png ")).await.unwrap();
        assert_eq!((r.folder.as_deref(), r.name.as_str()), (Some(photos.id.as_str()), "vacances.png"));
        assert_eq!(c.get_file(&r.id).await.unwrap().unwrap().name, "vacances.png");
        assert!(c.update_file(&r, None, Some("x/y")).await.is_err());
        let counts = c.folder_counts("1").await.unwrap();
        assert_eq!((counts.get(&Some(plage.id.clone())), counts.get(&None)), (Some(&1), None));
        // Suppression : rien n'est perdu, le contenu remonte d'un niveau (corbeille comprise)
        c.delete_file(&a).await.unwrap();
        c.delete_folder("1", &plage.id).await.unwrap();
        assert!(c.get_folder("1", &plage.id).await.unwrap().is_none());
        c.restore_file(&c.get_trashed(&a.id).await.unwrap().unwrap()).await.unwrap();
        assert_eq!(c.get_file(&a.id).await.unwrap().unwrap().folder, plage.parent, "remonté dans le parent");
        let sous = c.create_folder("1", "Sous", Some(&photos.id)).await.unwrap();
        c.delete_folder("1", &photos.id).await.unwrap();
        assert_eq!(c.get_folder("1", &sous.id).await.unwrap().unwrap().parent, None, "sous-dossier remonté à la racine");
        assert_eq!(c.get_file(&r.id).await.unwrap().unwrap().folder, None);
        // Fichier à la corbeille dont le dossier a disparu : restauré à la racine
        let tmp = c.create_folder("1", "Temp", None).await.unwrap();
        let mut m = meta("t.png");
        m.folder = Some(tmp.id.clone());
        let t = c.upload_stream(body(vec![b"t"]), m, ready(Ok(()))).await.unwrap();
        c.delete_file(&t).await.unwrap();
        c.with({
            let id = tmp.id.clone();
            move |db| db.execute("DELETE FROM folders WHERE id = ?", [id])
        })
        .await
        .unwrap();
        c.restore_file(&c.get_trashed(&t.id).await.unwrap().unwrap()).await.unwrap();
        assert_eq!(c.get_file(&t.id).await.unwrap().unwrap().folder, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn fichier_possede_par_jeton() {
        let (c, dir) = cdn();
        let f = c.upload_stream(body(vec![b"x"]), meta("a.txt"), ready(Ok(()))).await.unwrap();
        assert!(c.owned_file("1", &f.id).await.unwrap().is_some());
        assert!(c.owned_file("2", &f.id).await.unwrap().is_none(), "un autre propriétaire ne voit pas le fichier");
        assert!(c.owned_file("1", "../etc/x").await.unwrap().is_none(), "id invalide refusé");
        c.delete_file(&f).await.unwrap();
        assert!(c.owned_file("1", &f.id).await.unwrap().is_none(), "fichier à la corbeille exclu");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn envoi_corbeille_restauration_purge() {
        let (c, dir) = cdn();
        // PNG 1×1 minimal : dimensions lues dans l'en-tête
        let png: &'static [u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x03\0\0\0\x02\x08\x06\0\0\0\0\0\0\0";
        let f = c.upload_stream(body(vec![png]), meta("a.png"), ready(Ok(()))).await.unwrap();
        assert_eq!((f.width, f.height), (Some(3), Some(2)));
        assert_eq!(f.mime, "image/png");
        assert!(dir.join("files").join(f.file_name()).exists());
        assert_eq!(c.list_files(Some("1")).await.unwrap().len(), 1);
        c.delete_file(&f).await.unwrap();
        assert!(c.get_file(&f.id).await.unwrap().is_none());
        assert!(dir.join("trash").join(f.file_name()).exists());
        let t = c.get_trashed(&f.id).await.unwrap().unwrap();
        c.restore_file(&t).await.unwrap();
        assert!(c.get_file(&f.id).await.unwrap().is_some());
        c.purge_file(&f).await.unwrap();
        assert!(c.get_file(&f.id).await.unwrap().is_none() && !dir.join("files").join(f.file_name()).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn limites() {
        let (c, dir) = cdn();
        assert!(c.upload_stream(body(vec![]), meta("vide.txt"), ready(Ok(()))).await.is_err());
        let small = Cdn::open_dir(&dir, "https://cdn.test", 4).unwrap();
        let e = crate::i18n::scope(
            crate::i18n::Lang::Fr,
            small.upload_stream(body(vec![b"12", b"345"]), meta("gros.txt"), ready(Ok(()))),
        );
        let e = e.await.unwrap_err();
        assert!(matches!(&e, Denied::Failed(e) if e.0.contains("trop gros")), "{e:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn morceaux() {
        let (c, dir) = cdn();
        let (id, chunk, parts) = c.start_upload(meta("t.txt"), 5).await.unwrap();
        assert_eq!((chunk, parts), (CHUNK, 1));
        let u = c.get_upload(&id, "1").await.unwrap().unwrap();
        assert!(c.get_upload(&id, "2").await.unwrap().is_none());
        assert!(c.write_part(&u, 1, body(vec![b"x"])).await.is_err());
        assert!(c.write_part(&u, 0, body(vec![b"abc"])).await.unwrap_err().0.contains("incomplet"));
        c.write_part(&u, 0, body(vec![b"ab", b"cde"])).await.unwrap();
        assert_eq!(c.received_parts(&u).await, vec![0]);
        let f = c.complete_upload(&u).await.unwrap();
        assert_eq!(f.size, 5);
        assert_eq!(std::fs::read(dir.join("files").join(f.file_name())).unwrap(), b"abcde");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn nettoyage() {
        let (c, dir) = cdn();
        let now = now_ms();
        let keep = c.upload_stream(body(vec![b"garde"]), meta("garde.txt"), ready(Ok(()))).await.unwrap();
        let forever = c
            .upload_stream(body(vec![b"zero"]), UploadMeta { expires: Some(0), ..meta("zero.txt") }, ready(Ok(())))
            .await
            .unwrap();
        let expired = c
            .upload_stream(body(vec![b"vieux"]), UploadMeta { expires: Some(now - 1000), ..meta("vieux.txt") }, ready(Ok(())))
            .await
            .unwrap();
        let old = c.upload_stream(body(vec![b"corbeille"]), meta("corbeille.txt"), ready(Ok(()))).await.unwrap();
        c.delete_file(&old).await.unwrap();
        let id = old.id.clone();
        c.with(move |db| db.execute("UPDATE files SET deleted_at = ? WHERE id = ?", params![now - 8 * DAY_MS, id]))
            .await
            .unwrap();
        let (stale, _, _) = c.start_upload(meta("abandon.bin"), 10).await.unwrap();
        let s = stale.clone();
        c.with(move |db| db.execute("UPDATE uploads SET created = ? WHERE id = ?", params![now - 2 * DAY_MS, s])).await.unwrap();
        assert_eq!(c.cleanup().await.unwrap(), 1);
        // Expiré → corbeille ; corbeille de plus de 7 jours → purgé ; upload abandonné → supprimé ; le reste intact
        assert!(c.get_file(&keep.id).await.unwrap().is_some());
        assert!(c.get_file(&forever.id).await.unwrap().is_some());
        assert!(c.get_file(&expired.id).await.unwrap().is_none() && c.get_trashed(&expired.id).await.unwrap().is_some());
        assert!(dir.join("trash").join(expired.file_name()).exists());
        assert!(c.get_trashed(&old.id).await.unwrap().is_none() && !dir.join("trash").join(old.file_name()).exists());
        assert!(c.get_upload(&stale, "1").await.unwrap().is_none() && !dir.join("tmp").join(&stale).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn jetons() {
        let (c, dir) = cdn();
        let idp = crate::e2e::members(&["1"]).await;
        let id = idp.identity();
        let t = c.create_token("1", "").await.unwrap();
        assert!(t.starts_with("cdn_"));
        assert_eq!(c.token_owner(Some(&t), &id).await.unwrap(), "1");
        assert!(matches!(c.token_owner(Some("cdn_faux"), &id).await, Err(Denied::Refused)));
        let list = c.list_tokens("1").await.unwrap();
        assert_eq!(list[0].label, "ShareX");
        assert!(list[0].last_used.is_some());
        c.revoke_token("1", &list[0].hash).await.unwrap();
        assert!(matches!(c.token_owner(Some(&t), &id).await, Err(Denied::Refused)));
        assert!(safe_eq("abc", "abc") && !safe_eq("abc", "abd") && !safe_eq("a", "ab"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
