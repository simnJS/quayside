//! Bac à sable Landlock des processus externes (ffmpeg sur des fichiers envoyés par les utilisateurs).
//!
//! Le processus du hub (uid 1001) détient aussi la base du serveur d'identité (`idp.db`) depuis la fusion : un ffmpeg
//! compromis par un fichier piégé, qui tourne sous le même uid, pourrait y écrire (se donner le groupe `admins`) ou
//! toucher aux envois en cours des autres. Landlock (Linux ≥ 5.13, sans privilège ni dépendance) limite le processus
//! lancé à : exécuter son binaire, lire son entrée, écrire dans son dossier de travail. Tout le reste du système de
//! fichiers lui est fermé (/data, /cdn, /proc…), ainsi que TCP (ABI ≥ 4), les signaux vers le hub et les sockets unix
//! abstraites (ABI ≥ 6). Noyau sans Landlock : le processus tourne sans bac à sable (avertissement unique au journal).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Once;

const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;

const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_REG: u64 = 1 << 8;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;
/// Droits applicables à un fichier (les autres n'ont de sens que sur un dossier)
const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Ce que le processus lancé a le droit de faire
pub struct Rules {
    /// Binaire lancé et, s'il est dynamique, son chargeur et ses bibliothèques (exécution + lecture)
    pub exec: Vec<PathBuf>,
    /// Fichiers lus
    pub read: Vec<PathBuf>,
    /// Dossiers où il crée, écrit et supprime des fichiers (et tout ce qu'ils contiennent)
    pub write_dirs: Vec<PathBuf>,
}

fn abi() -> i64 {
    // SAFETY: appel sans pointeur (attr NULL, taille 0) : renvoie la version de l'ABI ou une erreur
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<RulesetAttr>(), 0usize, CREATE_RULESET_VERSION) }
}

/// Version de Landlock prise en charge par le noyau (0 = absent ou désactivé)
pub fn version() -> i64 {
    abi().max(0)
}

fn ruleset(rules: &Rules) -> io::Result<Option<OwnedFd>> {
    let abi = abi();
    if abi < 1 {
        return Ok(None);
    }
    let mut fs = (1u64 << 13) - 1;
    if abi >= 2 {
        fs |= REFER;
    }
    if abi >= 3 {
        fs |= TRUNCATE;
    }
    if abi >= 5 {
        fs |= IOCTL_DEV;
    }
    let attr = RulesetAttr {
        handled_access_fs: fs,
        handled_access_net: if abi >= 4 { NET_BIND_TCP | NET_CONNECT_TCP } else { 0 },
        scoped: if abi >= 6 { SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL } else { 0 },
    };
    // Taille de la structure selon l'ABI : 8 octets (fichiers), 16 (+ réseau), 24 (+ portées)
    let size = match abi {
        1..=3 => 8,
        4 | 5 => 16,
        _ => std::mem::size_of::<RulesetAttr>(),
    };
    // SAFETY: `attr` vit pendant l'appel et `size` ne dépasse pas sa taille
    let fd = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &attr as *const RulesetAttr, size, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: descripteur neuf renvoyé par le noyau, possédé ici seulement
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let file = READ_FILE;
    let dir = READ_FILE | READ_DIR | WRITE_FILE | MAKE_REG | REMOVE_FILE | TRUNCATE;
    let all = rules
        .exec
        .iter()
        .map(|p| (p.as_path(), EXECUTE | READ_FILE))
        .chain(rules.read.iter().map(|p| (p.as_path(), file)))
        .chain(rules.write_dirs.iter().map(|p| (p.as_path(), dir)));
    for (path, access) in all {
        add_rule(&ruleset, path, access & fs)?;
    }
    Ok(Some(ruleset))
}

fn add_rule(ruleset: &OwnedFd, path: &Path, mut access: u64) -> io::Result<()> {
    let target = std::fs::File::options().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(path)?;
    if !target.metadata()?.is_dir() {
        access &= FILE_RIGHTS;
    }
    let attr = PathBeneathAttr { allowed_access: access, parent_fd: target.as_raw_fd() };
    // SAFETY: `attr` et les deux descripteurs vivent pendant l'appel
    let r = unsafe {
        libc::syscall(libc::SYS_landlock_add_rule, ruleset.as_raw_fd(), RULE_PATH_BENEATH, &attr as *const PathBeneathAttr, 0u32)
    };
    if r < 0 {
        return Err(io::Error::other(format!("landlock : règle {} : {}", path.display(), io::Error::last_os_error())));
    }
    Ok(())
}

/// Enferme `cmd` : à garder jusqu'après `spawn()` (le descripteur doit exister quand l'enfant s'enferme).
pub fn confine(cmd: &mut tokio::process::Command, rules: &Rules) -> io::Result<Option<OwnedFd>> {
    let Some(ruleset) = ruleset(rules)? else {
        static WARN: Once = Once::new();
        WARN.call_once(|| tracing::warn!("landlock unavailable: ffmpeg runs without a sandbox"));
        return Ok(None);
    };
    let fd = ruleset.as_raw_fd();
    // SAFETY: entre fork et exec, seulement deux appels système (async-signal-safe), sans allocation
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::syscall(libc::SYS_landlock_restrict_self, fd, 0u32) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(Some(ruleset))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Commandes internes du shell seulement (`read`, `echo`) : un autre binaire ne serait pas exécutable
    async fn sh(script: &str, rules: &Rules) -> bool {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", script]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        let _guard = confine(&mut cmd, rules).unwrap();
        cmd.status().await.unwrap().success()
    }

    #[tokio::test]
    async fn confined_process_stays_in_its_folder() {
        if version() < 3 {
            eprintln!("landlock unavailable (ABI {}): test skipped", version());
            return;
        }
        let root = std::env::temp_dir().join(format!("hub-sandbox-{}", std::process::id()));
        let (work, uploads, secret, input) = (root.join("work"), root.join("uploads"), root.join("idp.db"), root.join("in.txt"));
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&uploads).unwrap();
        std::fs::write(&secret, "secret").unwrap();
        std::fs::write(&input, "entrée").unwrap();
        // /bin/sh est dynamique : chargeur et bibliothèques système exécutables (ffmpeg, statique, n'en a pas besoin)
        let mut exec = vec![PathBuf::from("/bin/sh")];
        exec.extend(["/lib", "/lib64", "/usr/lib", "/usr/lib64"].iter().map(PathBuf::from).filter(|p| p.exists()));
        let rules = Rules { exec, read: vec![input.clone()], write_dirs: vec![work.clone()] };
        let (w, i, sec, up) = (work.display(), input.display(), secret.display(), uploads.display());
        assert!(sh(&format!("read l < {i}; echo \"$l\" > {w}/out"), &rules).await, "entrée lue, sortie écrite");
        assert_eq!(std::fs::read_to_string(work.join("out")).unwrap().trim(), "entrée");
        assert!(!sh(&format!("read l < {sec}"), &rules).await, "autre fichier illisible");
        assert!(!sh(&format!("echo x >> {sec}"), &rules).await, "autre fichier non modifiable");
        assert!(!sh(&format!("echo x > {up}/part"), &rules).await, "autre dossier fermé");
        assert!(!sh("read l < /proc/self/environ", &rules).await, "/proc fermé");
        assert_eq!(std::fs::read_to_string(&secret).unwrap(), "secret");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
