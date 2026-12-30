//! Outils communs : commandes sans shell (avec délai), propriétaire du dépôt des stacks, commit git, fichiers .env,
//! horodatages au format de l'agent Python.

use crate::config::conf;
use crate::error::{OpError, Res, bail, err};
use crate::py::{partition, py_lstrip, py_strip, splitlines, tail_chars};
use regex::Regex;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// Sortie d'une commande terminée (code, stdout, stderr), sans vérification du code.
pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Une commande sans les réglages de l'agent : le jeton n'arrive pas dans les processus lancés, et `docker compose` ne
/// remplace pas une variable `HUB_AGENT_*` ou `HUB_DEFAULT_LANG` du .env d'une stack par celle de l'agent.
pub fn command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    for (k, _) in
        std::env::vars_os().filter(|(k, _)| k.to_string_lossy().starts_with("HUB_AGENT_") || k == crate::i18n::DEFAULT_VAR)
    {
        cmd.env_remove(k);
    }
    cmd
}

/// Commande présente dans le PATH de l'agent.
pub fn has_command(name: &str) -> bool {
    let exec = |p: PathBuf| std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    std::env::var_os("PATH").is_some_and(|path| std::env::split_paths(&path).any(|d| exec(d.join(name))))
}

/// Lance une commande (jamais de shell), avec entrée standard facultative et délai maximal (processus tué au-delà).
pub async fn exec(args: &[&str], cwd: Option<&Path>, input: Option<&[u8]>, timeout: Duration) -> Res<Output> {
    let mut cmd = command(args[0]);
    cmd.args(&args[1..]).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    cmd.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() });
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    let mut child = cmd.spawn().map_err(|e| err!(command_failed, "{} : {e}", "{}: {e}", args[0]))?;
    if let Some(data) = input {
        let mut stdin = child.stdin.take().expect("stdin");
        let data = data.to_vec();
        tokio::spawn(async move {
            let _ = stdin.write_all(&data).await;
        });
    }
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(out) => {
            let out = out?;
            Ok(Output {
                code: out.status.code(),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            })
        }
        Err(_) => bail!(timeout, "délai dépassé ({} s) : {}", "timed out ({} s): {}", timeout.as_secs(), args.join(" ")),
    }
}

/// Comme `run()` de l'agent Python : stdout si succès, sinon la fin de stderr (ou stdout) en erreur.
pub async fn run(args: &[&str], cwd: Option<&Path>, timeout_s: u64) -> Res<String> {
    run_input(args, cwd, None, timeout_s).await
}

pub async fn run_input(args: &[&str], cwd: Option<&Path>, input: Option<&[u8]>, timeout_s: u64) -> Res<String> {
    let out = exec(args, cwd, input, Duration::from_secs(timeout_s)).await?;
    if out.code != Some(0) {
        let text = if out.stderr.is_empty() { &out.stdout } else { &out.stderr };
        let msg = tail_chars(py_strip(text), 800);
        if msg.is_empty() {
            bail!(command_failed, "échec : {}", "failed: {}", args[0]);
        }
        return Err(OpError::new("command_failed", msg));
    }
    Ok(out.stdout)
}

/// Lecture d'un fichier texte comme `open(path).read()` de Python (« universal newlines » : \r\n et \r → \n).
pub fn read_text(path: &Path) -> Res<String> {
    Ok(universal_newlines(&std::fs::read_to_string(path)?))
}

pub fn universal_newlines(text: &str) -> String {
    if text.contains('\r') { text.replace("\r\n", "\n").replace('\r', "\n") } else { text.to_string() }
}

/// Valeur d'une clé dans un fichier `.env` (première ligne `CLE=`), comme `env_value()` de l'agent Python.
pub fn env_value(path: &Path, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let prefix = format!("{key}=");
    text.split_inclusive('\n').find(|l| l.starts_with(&prefix)).map(|l| py_strip(&l[prefix.len()..]).to_string())
}

/// Compte Unix (nom, uid, gid) d'après /etc/passwd.
#[derive(Debug, Clone)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

fn passwd_lookup(pred: impl Fn(&str, u32) -> bool) -> Option<Account> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        let (uid, gid) = (f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?);
        pred(f[0], uid).then(|| Account { name: f[0].to_string(), uid, gid })
    })
}

/// Propriétaire de la racine des stacks : les commits et les clones se font sous ce compte (pas d'objets git root).
pub fn owner() -> Res<Account> {
    let uid = std::fs::metadata(&conf().root)?.uid();
    passwd_lookup(|_, u| u == uid)
        .ok_or_else(|| err!(unknown_account, "compte uid {uid} introuvable", "no account with uid {uid}"))
}

/// uid et gid à donner aux fichiers créés, même si le propriétaire n'a pas de compte sur cette machine.
pub fn owner_ids() -> Res<(u32, u32)> {
    match owner() {
        Ok(o) => Ok((o.uid, o.gid)),
        Err(_) => std::fs::metadata(&conf().root).map(|m| (m.uid(), m.gid())).map_err(OpError::from),
    }
}

/// Déplace un dossier ; copie puis suppression si la destination est sur un autre système de fichiers.
pub async fn move_dir(from: &Path, to: &Path) -> Res<()> {
    match std::fs::rename(from, to) {
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            run(&["cp", "-a", "--", &from.to_string_lossy(), &to.to_string_lossy()], None, 3600).await?;
            Ok(std::fs::remove_dir_all(from)?)
        }
        r => Ok(r?),
    }
}

/// Donne un dossier et tout son contenu à un compte. Seul ce qui est dans le dossier change de propriétaire : un lien
/// est donné lui-même, jamais sa cible, et `dir` doit être un vrai dossier. Chaque niveau est parcouru par son
/// descripteur ouvert, donc le contenu peut changer pendant le parcours ; une entrée disparue entre-temps est ignorée.
pub fn chown_tree(dir: &Path, uid: u32, gid: u32) -> Res<()> {
    Ok(chown_dir(&open_dir(dir)?, uid, gid)?)
}

fn open_dir(dir: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(dir)
}

fn chown_dir(dir: &File, uid: u32, gid: u32) -> std::io::Result<()> {
    chown_handle(dir, uid, gid)?;
    // Noms lus d'abord : un seul descripteur reste ouvert par niveau
    let names = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?
        .map(|e| Ok(CString::new(e?.file_name().into_vec())?))
        .collect::<std::io::Result<Vec<_>>>()?;
    for name in names {
        match chown_entry(dir, &name, uid, gid) {
            Ok(Some(sub)) => chown_dir(&sub, uid, gid)?,
            Ok(None) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Donne une entrée de `dir`, ou renvoie le sous-dossier ouvert, à parcourir. Un périphérique, ou un fichier qui a
/// aussi un autre nom (lien physique), garde son propriétaire : il n'appartient pas qu'à ce dossier.
fn chown_entry(dir: &File, name: &CStr, uid: u32, gid: u32) -> std::io::Result<Option<File>> {
    let entry = open_at(dir, name, libc::O_PATH | libc::O_NOFOLLOW)?;
    let meta = entry.metadata()?;
    let kind = meta.file_type();
    if kind.is_dir() {
        return open_at(&entry, c".", libc::O_RDONLY | libc::O_DIRECTORY).map(Some);
    }
    if meta.nlink() == 1 && !kind.is_block_device() && !kind.is_char_device() {
        chown_handle(&entry, uid, gid)?;
    }
    Ok(None)
}

fn open_at(dir: &File, name: &CStr, flags: libc::c_int) -> std::io::Result<File> {
    // SAFETY: `dir` is an open descriptor and `name` a NUL-terminated string, both alive during the call
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat just returned this descriptor, nothing else owns it
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// `chown` de l'objet ouvert lui-même (aussi pour un descripteur `O_PATH`, que `fchown` refuse).
fn chown_handle(f: &File, uid: u32, gid: u32) -> std::io::Result<()> {
    // SAFETY: `f` is an open descriptor and the empty path a NUL-terminated string
    match unsafe { libc::fchownat(f.as_raw_fd(), c"".as_ptr(), uid, gid, libc::AT_EMPTY_PATH) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

fn not_regular(path: &Path) -> OpError {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    err!(
        invalid_path,
        "{name} n'est pas un fichier ordinaire : à modifier sur le serveur",
        "{name} is not a regular file: edit it on the server"
    )
}

/// Refuse un chemin occupé par autre chose qu'un fichier ordinaire (lien compris) ; un fichier absent est accepté.
pub fn check_regular(path: &Path) -> Res<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.is_file() => Err(not_regular(path)),
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Ouvre en écriture un fichier ordinaire (créé au besoin), sans suivre de lien et sans rien effacer encore.
fn open_regular(path: &Path, mode: u32) -> Res<File> {
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK; // O_NONBLOCK : pas d'attente sur un tube
    let opened = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(mode).custom_flags(flags).open(path);
    match opened {
        Ok(f) if f.metadata()?.is_file() => Ok(f),
        Ok(_) => Err(not_regular(path)),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENXIO)) => Err(not_regular(path)),
        Err(e) => Err(e.into()),
    }
}

/// Remplace le contenu d'un fichier d'une stack, qui doit être un fichier ordinaire (ou absent).
pub fn write_regular(path: &Path, text: &str) -> Res<()> {
    let mut f = open_regular(path, 0o666)?;
    f.set_len(0)?;
    Ok(f.write_all(text.as_bytes())?)
}

/// Écrit un fichier temporaire toujours neuf : ce qui portait ce nom est retiré, jamais réutilisé.
pub fn write_new(path: &Path, text: &str, mode: u32) -> Res<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path)?;
    Ok(f.write_all(text.as_bytes())?)
}

/// Historique git disponible : la racine des stacks est un dépôt, `git` est installé et le propriétaire a un compte.
/// Sinon les opérations se font sans commit.
pub fn git_ready() -> bool {
    conf().root.join(".git").exists() && has_command("git") && owner().is_ok()
}

/// Préfixe `runuser -u <propriétaire> -- git -C <racine>`.
pub fn git_prefix(owner: &str) -> Vec<String> {
    ["runuser", "-u", owner, "--", "git", "-C", &conf().root.to_string_lossy()].iter().map(|s| s.to_string()).collect()
}

/// `git commit` signé du nom du hub (hôte de son adresse publique).
async fn commit(owner: &str, msg: &str, paths: &[&str]) -> Res<()> {
    let (name, email) = (format!("user.name={}", conf().hub_name), format!("user.email={}", conf().commit_email));
    git(owner, &[&["-c", &name, "-c", &email, "commit", "-q", "-m", msg, "--"], paths].concat()).await?;
    Ok(())
}

/// Chemin relatif à la racine des stacks (`os.path.relpath`).
pub fn rel_root(p: &Path) -> String {
    p.strip_prefix(&conf().root).map(|r| r.to_string_lossy().into_owned()).unwrap_or_else(|_| p.to_string_lossy().into_owned())
}

async fn git(owner: &str, args: &[&str]) -> Res<String> {
    let mut full = git_prefix(owner);
    full.extend(args.iter().map(|s| s.to_string()));
    let refs: Vec<&str> = full.iter().map(String::as_str).collect();
    run(&refs, None, 120).await
}

/// Commit des seuls fichiers donnés, en tant que propriétaire du dépôt (`git_commit()` de l'agent Python).
pub async fn git_commit(paths: &[PathBuf], msg: &str) -> Res<()> {
    if !git_ready() {
        return Ok(());
    }
    let owner = owner()?.name;
    let rel: Vec<String> = paths.iter().map(|p| rel_root(p)).collect();
    let rel: Vec<&str> = rel.iter().map(String::as_str).collect();
    git(&owner, &[&["add", "-A", "--"], rel.as_slice()].concat()).await?;
    let status = git(&owner, &[&["status", "--porcelain", "--"], rel.as_slice()].concat()).await?;
    if !py_strip(&status).is_empty() {
        commit(&owner, msg, &rel).await?;
    }
    Ok(())
}

/// Commit d'un seul fichier déjà connu de git (verrou Discord : `git add` puis `commit -- <fichier>`).
pub async fn git_commit_one(rel: &str, msg: &str) -> Res<()> {
    if !git_ready() {
        return Ok(());
    }
    let owner = owner()?.name;
    git(&owner, &["add", "--", rel]).await?;
    commit(&owner, msg, &[rel]).await
}

/// Retrait de fichiers suivis par git + commit (suppression d'une stack).
pub async fn git_rm_commit(tracked: &[String], msg: &str) -> Res<()> {
    let owner = owner()?.name;
    let t: Vec<&str> = tracked.iter().map(String::as_str).collect();
    git(&owner, &[&["rm", "-q", "--cached", "--"], t.as_slice()].concat()).await?;
    commit(&owner, msg, &t).await
}

/// Fichiers suivis par git (aucun sans dépôt).
pub async fn git_ls_files(rel: &str) -> Res<Vec<String>> {
    if !git_ready() {
        return Ok(Vec::new());
    }
    let owner = owner()?.name;
    Ok(git(&owner, &["ls-files", "--", rel]).await?.split_whitespace().map(str::to_string).collect())
}

static ENV_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").unwrap());

pub fn env_key_ok(k: &str) -> bool {
    ENV_KEY.is_match(k)
}

/// Ligne d'un .env : `(Some(clé), valeur)` ou `(None, ligne brute)` (commentaires et ordre conservés).
pub type EnvLine = (Option<String>, String);

pub fn parse_env(text: &str) -> Vec<EnvLine> {
    splitlines(text)
        .into_iter()
        .map(|line| {
            let (k, sep, v) = partition(line, "=");
            let k = py_strip(k);
            if sep && ENV_KEY.is_match(k) && !py_lstrip(line).starts_with('#') {
                (Some(k.to_string()), v.to_string())
            } else {
                (None, line.to_string())
            }
        })
        .collect()
}

pub fn read_env(path: &Path) -> Res<Vec<EnvLine>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    Ok(parse_env(&std::fs::read_to_string(path)?))
}

pub fn format_env(lines: &[EnvLine]) -> String {
    let body: Vec<String> = lines
        .iter()
        .map(|(k, v)| match k {
            Some(k) => format!("{k}={v}"),
            None => v.clone(),
        })
        .collect();
    body.join("\n") + "\n"
}

/// Écrit un .env en 600 (`write_env()` de l'agent Python), droits posés avant le contenu ; fichier ordinaire seulement.
pub fn write_env(path: &Path, lines: &[EnvLine]) -> Res<()> {
    let mut f = open_regular(path, 0o600)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.set_len(0)?;
    Ok(f.write_all(format_env(lines).as_bytes())?)
}

/// Octets aléatoires du noyau.
pub fn random_bytes(n: usize) -> Vec<u8> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).expect("/dev/urandom");
    buf
}

/// `secrets.token_hex(n)`.
pub fn token_hex(n: usize) -> String {
    random_bytes(n).iter().map(|b| format!("{b:02x}")).collect()
}

/// Secondes depuis l'époque (`time.time()`).
pub fn now_f64() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// `datetime.now().strftime(fmt)` (heure locale).
pub fn local_now(fmt: &str) -> String {
    chrono::Local::now().format(fmt).to_string()
}

/// `datetime.now(timezone.utc).isoformat(timespec="seconds")` → `2026-10-19T17:00:00+00:00`.
pub fn utc_iso_seconds() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{Lang, scope};
    use std::os::unix::fs::symlink;

    /// Compte et groupe du test : se donner ses propres fichiers est permis sans être root.
    fn me(dir: &Path) -> (u32, u32) {
        let m = std::fs::metadata(dir).unwrap();
        (m.uid(), m.gid())
    }

    #[test]
    fn env_comme_python() {
        let text = "# commentaire\nA=1\n B = x=y\n#C=2\n\nbad-key=3\nD=\n";
        let lines = parse_env(text);
        assert_eq!(lines[1], (Some("A".into()), "1".into()));
        assert_eq!(lines[2], (Some("B".into()), " x=y".into()));
        assert_eq!(lines[3], (None, "#C=2".into()));
        assert_eq!(lines[5], (None, "bad-key=3".into()));
        assert_eq!(lines[6], (Some("D".into()), "".into()));
        assert_eq!(format_env(&lines), "# commentaire\nA=1\nB= x=y\n#C=2\n\nbad-key=3\nD=\n");
        assert_eq!(format_env(&[]), "\n");
    }

    #[tokio::test]
    async fn run_message_d_erreur() {
        let e = run(&["sh", "-c", "echo sortie; echo ' erreur ' >&2; exit 3"], None, 5).await.err().unwrap();
        assert_eq!(e.0, "erreur");
        let e = run(&["false"], None, 5).await.err().unwrap();
        assert_eq!(e, OpError::new("command_failed", "failed: false"));
        let e = scope(Lang::Fr, run(&["false"], None, 5)).await.err().unwrap();
        assert_eq!(e.0, "échec : false");
        assert_eq!(run(&["echo", "ok"], None, 5).await.unwrap(), "ok\n");
        let e = run(&["sleep", "5"], None, 1).await.err().unwrap();
        assert!(e.0.starts_with("timed out (1 s): sleep") && e.1 == "timeout", "{e}");
    }

    #[test]
    fn chown_tree_donne_les_liens_eux_memes() {
        let t = tempfile::tempdir().unwrap();
        let (uid, gid) = me(t.path());
        let tree = t.path().join("tree");
        std::fs::create_dir_all(tree.join("a/b")).unwrap();
        std::fs::write(tree.join("a/b/f"), "x").unwrap();
        // Cibles qu'un compte ordinaire ne peut pas donner, ou absentes
        symlink("/etc/passwd", tree.join("a/file")).unwrap();
        symlink("/", tree.join("a/b/dir")).unwrap();
        symlink("missing", tree.join("dangling")).unwrap();
        chown_tree(&tree, uid, gid).unwrap();
        assert_eq!(std::fs::read_link(tree.join("a/file")).unwrap(), Path::new("/etc/passwd"));
    }

    #[test]
    fn chown_tree_demande_un_vrai_dossier() {
        let t = tempfile::tempdir().unwrap();
        let (uid, gid) = me(t.path());
        std::fs::create_dir(t.path().join("real")).unwrap();
        symlink("real", t.path().join("link")).unwrap();
        assert!(chown_tree(&t.path().join("link"), uid, gid).is_err());
        chown_tree(&t.path().join("real"), uid, gid).unwrap();
    }

    /// Le dossier ouvert reste celui qu'on parcourt, quoi que devienne son chemin.
    #[test]
    fn chown_dir_suit_le_descripteur() {
        let t = tempfile::tempdir().unwrap();
        let (uid, gid) = me(t.path());
        let tree = t.path().join("tree");
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        let root = open_dir(&tree).unwrap();
        let sub = chown_entry(&root, c"sub", uid, gid).unwrap().unwrap();
        std::fs::rename(&tree, t.path().join("moved")).unwrap();
        symlink("/", &tree).unwrap();
        std::fs::rename(t.path().join("moved/sub"), t.path().join("moved/old")).unwrap();
        symlink("/", t.path().join("moved/sub")).unwrap();
        chown_dir(&root, uid, gid).unwrap();
        chown_dir(&sub, uid, gid).unwrap();
        // Une entrée devenue un lien n'est plus un dossier à parcourir ; une entrée disparue se voit
        assert!(chown_entry(&root, c"sub", uid, gid).unwrap().is_none());
        assert_eq!(chown_entry(&root, c"gone", uid, gid).unwrap_err().kind(), ErrorKind::NotFound);
    }

    #[test]
    fn chown_entry_laisse_ce_qui_n_est_pas_qu_au_dossier() {
        let t = tempfile::tempdir().unwrap();
        let (uid, gid) = me(t.path());
        std::fs::write(t.path().join("one"), "").unwrap();
        std::fs::write(t.path().join("two"), "").unwrap();
        std::fs::hard_link(t.path().join("two"), t.path().join("again")).unwrap();
        let dir = open_dir(t.path()).unwrap();
        // Un autre compte : refusé par le système sans être root, appliqué si le test est root
        let owner = |n: &str| std::fs::metadata(t.path().join(n)).unwrap().uid();
        assert!(chown_entry(&dir, c"one", uid + 1, gid).is_err() || owner("one") == uid + 1);
        assert!(chown_entry(&dir, c"two", uid + 1, gid).unwrap().is_none());
        assert_eq!(owner("two"), uid);
        // Périphérique
        assert!(chown_entry(&open_dir(Path::new("/dev")).unwrap(), c"null", uid, gid).unwrap().is_none());
    }

    #[test]
    fn ecriture_dans_un_fichier_ordinaire_seulement() {
        let t = tempfile::tempdir().unwrap();
        let p = |n: &str| t.path().join(n);
        let mode = |n: &str| std::fs::metadata(p(n)).unwrap().permissions().mode() & 0o777;
        let env = [(Some("A".to_string()), "1".to_string())];
        std::fs::write(p("target"), "before\n").unwrap();
        std::fs::set_permissions(p("target"), std::fs::Permissions::from_mode(0o640)).unwrap();
        symlink("target", p("link")).unwrap();
        symlink("missing", p("dangling")).unwrap();
        for n in ["link", "dangling"] {
            assert_eq!(check_regular(&p(n)).unwrap_err().1, "invalid_path");
            assert_eq!(write_regular(&p(n), "after").unwrap_err().1, "invalid_path");
            assert_eq!(write_env(&p(n), &env).unwrap_err().1, "invalid_path");
        }
        assert_eq!((read_text(&p("target")).unwrap().as_str(), mode("target")), ("before\n", 0o640));
        assert!(!p("missing").exists());

        // Fichier ordinaire ou absent : remplacé ou créé
        check_regular(&p("target")).unwrap();
        check_regular(&p("new")).unwrap();
        write_regular(&p("target"), "x").unwrap();
        assert_eq!((read_text(&p("target")).unwrap().as_str(), mode("target")), ("x", 0o640));
        for n in ["target", "new"] {
            write_env(&p(n), &env).unwrap();
            assert_eq!((read_text(&p(n)).unwrap().as_str(), mode(n)), ("A=1\n", 0o600));
        }

        // Fichier temporaire : le nom est libéré, la cible d'un lien n'est pas touchée
        write_new(&p("link"), "tmp", 0o600).unwrap();
        assert!(std::fs::symlink_metadata(p("link")).unwrap().is_file());
        assert_eq!((read_text(&p("link")).unwrap().as_str(), mode("link")), ("tmp", 0o600));
        assert_eq!(read_text(&p("target")).unwrap(), "A=1\n");
    }
}
