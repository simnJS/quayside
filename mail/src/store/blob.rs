//! Contenus adressés par leur SHA-256 : `blobs/ab/abcdef…`. Écriture dans un fichier temporaire, `fsync`, puis
//! renommage : un fichier présent est toujours complet. La suppression des fichiers sans référence passe par
//! `Store::gc_blobs` (lignes `blobs` à `refs = 0`, hors envois récents du webmail).

use super::{Store, now};
use anyhow::{Context, Result};
use aws_lc_rs::digest::Context as Digest;
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct BlobStore {
    dir: PathBuf,
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref())
}

/// Contenu en cours d'écriture, dans un fichier temporaire
pub struct Incoming {
    path: PathBuf,
    file: std::fs::File,
    digest: Digest,
    len: usize,
}

impl Incoming {
    pub fn size(&self) -> usize {
        self.len
    }
}

impl Write for Incoming {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let n = self.file.write(data)?;
        self.digest.update(&data[..n]);
        self.len += n;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        // Après `keep`, il ne reste rien à cet endroit
        let _ = std::fs::remove_file(&self.path);
    }
}

fn valid_hash(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl BlobStore {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir.join("tmp")).with_context(|| format!("creating {}", dir.display()))?;
        Ok(Self { dir: dir.to_path_buf() })
    }

    pub fn path(&self, hash: &str) -> Result<PathBuf> {
        anyhow::ensure!(valid_hash(hash), "invalid blob hash");
        Ok(self.dir.join(&hash[..2]).join(hash))
    }

    /// Enregistre un contenu (s'il n'existe pas déjà) et renvoie son empreinte
    pub fn put(&self, data: &[u8]) -> Result<String> {
        let hash = sha256_hex(data);
        if self.path(&hash)?.exists() {
            return Ok(hash);
        }
        let mut f = self.incoming()?;
        f.write_all(data)?;
        self.keep(f)
    }

    /// Contenu à écrire au fil de son arrivée ; effacé s'il est abandonné avant `keep`
    pub fn incoming(&self) -> Result<Incoming> {
        let mut rnd = [0u8; 16];
        aws_lc_rs::rand::fill(&mut rnd).map_err(|_| anyhow::anyhow!("no randomness available"))?;
        let path = self.dir.join("tmp").join(format!("{:032x}", u128::from_le_bytes(rnd)));
        let file = std::fs::File::create(&path)?;
        Ok(Incoming { path, file, digest: Digest::new(&aws_lc_rs::digest::SHA256), len: 0 })
    }

    /// Garde un contenu écrit en entier (s'il n'existe pas déjà) et renvoie son empreinte
    pub fn keep(&self, f: Incoming) -> Result<String> {
        let hash = hex(f.digest.clone().finish().as_ref());
        let path = self.path(&hash)?;
        if path.exists() {
            return Ok(hash);
        }
        f.file.sync_all()?;
        let parent = path.parent().expect("blob directory");
        std::fs::create_dir_all(parent)?;
        std::fs::rename(&f.path, &path)?;
        // Le renommage lui-même doit survivre à une coupure
        if let Ok(d) = std::fs::File::open(parent) {
            let _ = d.sync_all();
        }
        Ok(hash)
    }

    /// Efface les contenus restés inachevés depuis plus d'un jour (arrêt brutal)
    fn clean_incoming(&self) -> Result<()> {
        for f in std::fs::read_dir(self.dir.join("tmp"))? {
            let f = f?;
            let age = f.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
            if age.is_some_and(|a| a.as_secs() > 86_400) {
                let _ = std::fs::remove_file(f.path());
            }
        }
        Ok(())
    }

    pub fn open_file(&self, hash: &str) -> Result<std::fs::File> {
        std::fs::File::open(self.path(hash)?).with_context(|| format!("cannot read blob {hash}"))
    }

    /// Taille d'un contenu, sans le lire
    pub fn size(&self, hash: &str) -> Result<usize> {
        let m = std::fs::metadata(self.path(hash)?).with_context(|| format!("cannot read blob {hash}"))?;
        Ok(m.len() as usize)
    }

    pub fn get(&self, hash: &str) -> Result<Vec<u8>> {
        let p = self.path(hash)?;
        std::fs::read(&p).with_context(|| format!("cannot read blob {hash}"))
    }

    pub fn remove(&self, hash: &str) -> Result<()> {
        match std::fs::remove_file(self.path(hash)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

impl Store {
    /// Enregistre un contenu envoyé par le webmail pour `account_id` (pièce jointe), utilisable 24 h
    pub fn put_upload_sync(&self, account_id: &str, data: Incoming, ctype: &str) -> Result<String> {
        let size = data.size() as i64;
        let hash = self.blobs().keep(data)?;
        let (account_id, ctype) = (account_id.to_string(), ctype.to_string());
        let h = hash.clone();
        self.write_sync(move |tx| {
            tx.execute(
                "INSERT INTO blobs (hash, size, refs, created) VALUES (?1, ?2, 0, ?3) ON CONFLICT (hash) DO NOTHING",
                rusqlite::params![h, size, now()],
            )?;
            tx.execute(
                "INSERT INTO uploads (account_id, hash, type, size, created) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (account_id, hash) DO UPDATE SET created = excluded.created, type = excluded.type",
                rusqlite::params![account_id, h, ctype, size, now()],
            )?;
            Ok(())
        })?;
        Ok(hash)
    }

    /// Supprime les envois de plus de 24 h et les fichiers que plus rien n'utilise. Renvoie le nombre de fichiers.
    pub fn gc_blobs_sync(&self) -> Result<usize> {
        let dead: Vec<String> = self.write_sync(|tx| {
            tx.execute("DELETE FROM uploads WHERE created < ?1", [now() - 86_400])?;
            let mut st = tx.prepare(
                "SELECT hash FROM blobs WHERE refs <= 0 AND created < ?1
                   AND NOT EXISTS (SELECT 1 FROM uploads u WHERE u.hash = blobs.hash)",
            )?;
            let dead: Vec<String> = st.query_map([now() - 3600], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            drop(st);
            for h in &dead {
                tx.execute("DELETE FROM blobs WHERE hash = ?1", [h])?;
            }
            Ok(dead)
        })?;
        // Après la validation : un fichier n'est effacé que si plus aucune ligne n'y renvoie
        for h in &dead {
            self.blobs().remove(h)?;
        }
        self.blobs().clean_incoming()?;
        Ok(dead.len())
    }

    /// Ce contenu est-il un message du compte ? (seul un message a des parties)
    pub fn is_message(c: &rusqlite::Connection, account_id: &str, hash: &str) -> Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM emails WHERE account_id = ?1 AND blob = ?2)";
        Ok(c.query_row(sql, [account_id, hash], |r| r.get(0))?)
    }

    /// Le compte peut-il lire ce contenu ? (message de ce compte, ou envoi du webmail par ce compte)
    pub fn blob_visible(c: &rusqlite::Connection, account_id: &str, hash: &str) -> Result<bool> {
        let n: i64 = c.query_row(
            "SELECT EXISTS (SELECT 1 FROM emails WHERE account_id = ?1 AND blob = ?2)
                 OR EXISTS (SELECT 1 FROM uploads WHERE account_id = ?1 AND hash = ?2)",
            [account_id, hash],
            |r| r.get(0),
        )?;
        Ok(n != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testing::TempDir;

    #[test]
    fn contenu_ecrit_au_fil_de_l_arrivee() {
        let d = TempDir::new("blob");
        let b = BlobStore::open(&d.0).unwrap();
        let tmp = || std::fs::read_dir(d.0.join("tmp")).unwrap().count();
        let mut f = b.incoming().unwrap();
        f.write_all(b"bon").unwrap();
        f.write_all(b"jour").unwrap();
        assert_eq!((f.size(), tmp()), (7, 1));
        let hash = b.keep(f).unwrap();
        assert_eq!(hash, sha256_hex(b"bonjour"));
        assert_eq!((b.get(&hash).unwrap(), b.size(&hash).unwrap(), tmp()), (b"bonjour".to_vec(), 7, 0));
        // Déjà là, ou abandonné : rien ne reste
        assert_eq!(b.put(b"bonjour").unwrap(), hash);
        let mut f = b.incoming().unwrap();
        f.write_all(b"bonjour").unwrap();
        assert_eq!(b.keep(f).unwrap(), hash);
        drop(b.incoming().unwrap());
        assert_eq!(tmp(), 0);
    }
}
