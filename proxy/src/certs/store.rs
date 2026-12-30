//! Stockage `acme.json` au format de Traefik v3, lu aussi par `hub mail certs --from traefik:<acme.json>` :
//!
//! ```json
//! { "<résolveur>": { "Account": {…}, "Certificates": [
//!     { "domain": { "main": "…", "sans": ["…"] }, "certificate": "<base64 du PEM de la chaîne>",
//!       "key": "<base64 du PEM de la clé>", "Store": "default" } ] } }
//! ```
//!
//! Seul le tableau `Certificates` de notre résolveur est modifié ; les autres résolveurs, l'`Account` de Traefik et
//! les champs inconnus restent tels quels. Écriture atomique (fichier temporaire, fsync, renommage), mode 600.
//! Notre compte ACME est dans un fichier à part (`acme-account.json`, à côté), par annuaire.

use super::sni::{self, Cert};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Contenu brut ; fichier absent ou vide = `None`
fn read_json(path: &Path) -> Result<Option<Value>> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let v: Value = serde_json::from_slice(&bytes).with_context(|| format!("{}: invalid JSON", path.display()))?;
    if !v.is_object() {
        bail!("{}: JSON object expected", path.display());
    }
    Ok(Some(v))
}

/// Noms d'une entrée `Certificates` : `domain.main` puis `domain.sans`, en minuscules, sans doublon
fn entry_names(c: &Value) -> Vec<String> {
    let d = &c["domain"];
    let mut names: Vec<String> = Vec::new();
    let all = d["main"].as_str().into_iter().chain(d["sans"].as_array().into_iter().flatten().filter_map(Value::as_str));
    for n in all {
        let n = n.trim().trim_end_matches('.').to_ascii_lowercase();
        if !n.is_empty() && !names.contains(&n) {
            names.push(n);
        }
    }
    names
}

/// Même ensemble de noms, sans tenir compte de l'ordre
pub(crate) fn same_set(a: &[String], b: &[String]) -> bool {
    let mut a: Vec<&String> = a.iter().collect();
    let mut b: Vec<&String> = b.iter().collect();
    a.sort();
    a.dedup();
    b.sort();
    b.dedup();
    a == b
}

/// Tous les certificats de tous les résolveurs ; fichier absent ou vide = aucun. Un certificat illisible est gardé
/// (inutilisable, avec la raison) ; un fichier qui n'est pas du JSON est une erreur.
pub(crate) fn load(path: &Path) -> Result<Vec<Cert>> {
    let Some(root) = read_json(path)? else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    for (resolver, data) in root.as_object().into_iter().flatten() {
        for c in data.get("Certificates").and_then(Value::as_array).into_iter().flatten() {
            let names = entry_names(c);
            let parsed = (|| -> Result<(std::sync::Arc<rustls::sign::CertifiedKey>, i64)> {
                let cert = c["certificate"].as_str().ok_or_else(|| anyhow!("certificate field missing"))?;
                let key = c["key"].as_str().ok_or_else(|| anyhow!("key field missing"))?;
                let chain = B64.decode(cert.trim()).context("certificate: base64")?;
                let key = B64.decode(key.trim()).context("key: base64")?;
                sni::certified(&chain, &key)
            })();
            out.push(match parsed {
                Ok((key, not_after)) => {
                    Cert { resolver: resolver.clone(), names, not_after: Some(not_after), key: Some(key), problem: None }
                }
                Err(e) => {
                    // Fin de validité quand même, si la chaîne se lit (pour le tableau de bord)
                    let not_after = c["certificate"]
                        .as_str()
                        .and_then(|s| B64.decode(s.trim()).ok())
                        .and_then(|pem| {
                            use rustls::pki_types::pem::PemObject;
                            rustls::pki_types::CertificateDer::pem_slice_iter(&pem).next()?.ok()
                        })
                        .and_then(|der| sni::not_after(der.as_ref()).ok());
                    Cert { resolver: resolver.clone(), names, not_after, key: None, problem: Some(format!("{e:#}")) }
                }
            });
        }
    }
    Ok(out)
}

/// Reprise au premier démarrage : copie telle quelle de l'acme.json de Traefik si `store` n'existe pas encore.
/// Renvoie `true` si copié. `import` absent : rien à reprendre ; illisible ou invalide : erreur (mieux vaut ne pas
/// démarrer que recommander d'un coup tous les certificats).
pub(crate) fn import(store: &Path, import: &Path) -> Result<bool> {
    if store.exists() {
        return Ok(false);
    }
    let bytes = match std::fs::read(import) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::warn!("certificates: {} not found, nothing to import", import.display());
            return Ok(false);
        }
        Err(e) => return Err(e).with_context(|| format!("import: reading {}", import.display())),
    };
    read_json(import).context("reprise")?;
    write_atomic(store, &bytes, 0o600).with_context(|| format!("import: writing {}", store.display()))?;
    Ok(true)
}

/// Domaine au format de Traefik : `sans` omis s'il est vide
fn domain_json(names: &[String]) -> Value {
    let mut d = json!({ "main": names[0] });
    if names.len() > 1 {
        d["sans"] = json!(names[1..]);
    }
    d
}

/// Enregistre un certificat dans `resolver` : remplace l'entrée de même ensemble de noms et celles de `replaces`
/// (certificat renouvelé), dans ce résolveur seulement ; tout le reste du fichier est gardé.
pub(crate) fn save(
    path: &Path,
    resolver: &str,
    names: &[String],
    chain_pem: &[u8],
    key_pem: &[u8],
    replaces: Option<&[String]>,
) -> Result<()> {
    if names.is_empty() {
        bail!("certificate without a name");
    }
    let mut root = read_json(path)?.unwrap_or_else(|| json!({}));
    let obj = root.as_object_mut().ok_or_else(|| anyhow!("JSON object expected"))?;
    let r = obj.entry(resolver.to_string()).or_insert_with(|| json!({ "Account": null, "Certificates": [] }));
    let r = r.as_object_mut().ok_or_else(|| anyhow!("resolver {resolver}: JSON object expected"))?;
    let certs = r.entry("Certificates").or_insert_with(|| json!([]));
    if certs.is_null() {
        *certs = json!([]);
    }
    let certs = certs.as_array_mut().ok_or_else(|| anyhow!("resolver {resolver}: Certificates is not an array"))?;
    certs.retain(|c| {
        let n = entry_names(c);
        !(same_set(&n, names) || replaces.is_some_and(|old| same_set(&n, old)))
    });
    certs.push(json!({
        "domain": domain_json(names),
        "certificate": B64.encode(chain_pem),
        "key": B64.encode(key_pem),
        "Store": "default",
    }));
    let mut bytes = serde_json::to_vec_pretty(&root)?;
    bytes.push(b'\n');
    write_atomic(path, &bytes, 0o600)
}

/// Écrit `content` dans `path` : fichier temporaire du même dossier, fsync, renommage, fsync du dossier
pub(crate) fn write_atomic(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(content)?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path).with_context(|| format!("renaming to {}", path.display()))?;
    if let Ok(d) = std::fs::File::open(&dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

// --- Compte ACME --------------------------------------------------------------------------------------------------

/// Fichier du compte ACME, à côté du stockage
pub(crate) fn account_path(store: &Path) -> PathBuf {
    store.with_file_name("acme-account.json")
}

/// Identifiants du compte pour cet annuaire (`{ "<annuaire>": <identifiants instant-acme> }`)
pub(crate) fn load_account(path: &Path, directory: &str) -> Result<Option<instant_acme::AccountCredentials>> {
    let Some(root) = read_json(path)? else { return Ok(None) };
    match root.get(directory) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => Ok(Some(serde_json::from_value(v.clone()).with_context(|| format!("{} is unreadable", path.display()))?)),
    }
}

pub(crate) fn save_account(path: &Path, directory: &str, creds: &instant_acme::AccountCredentials) -> Result<()> {
    let mut root = read_json(path)?.unwrap_or_else(|| json!({}));
    root[directory] = serde_json::to_value(creds)?;
    let mut bytes = serde_json::to_vec_pretty(&root)?;
    bytes.push(b'\n');
    write_atomic(path, &bytes, 0o600)
}
