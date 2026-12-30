//! Listes d'identifiants tenues dans le .env d'une stack (`ADMIN_IDS=1,2,3` : administrateurs d'un site, par exemple),
//! que le hub peut lire et modifier. Elles sont déclarées dans la configuration de l'agent seulement (fichier JSON) :
//! l'appelant ne donne que l'identifiant d'une liste déclarée, jamais une stack, un fichier ou une variable.

use crate::Agent;
use crate::compose::{STACK, stack_dir};
use crate::config::conf;
use crate::error::{OpError, Res, bail, err};
use crate::py::{Kw, py_str, splitlines};
use crate::util::{env_key_ok, run};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::path::Path;
use std::sync::Mutex;

/// Un ID Discord
const DEFAULT_PATTERN: &str = r"\d{15,21}";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declared {
    id: String,
    label: String,
    url: Option<String>,
    stack: String,
    variable: String,
    pattern: Option<String>,
}

#[derive(Debug)]
pub struct EnvList {
    pub id: String,
    pub label: String,
    pub url: Option<String>,
    pub stack: String,
    pub variable: String,
    pattern: Regex,
}

/// Lit et vérifie le fichier des listes ; toute erreur arrête l'agent au démarrage.
pub fn load(path: &Path, critical: &[String]) -> Res<Vec<EnvList>> {
    let at = |e: String| OpError::failed(format!("HUB_AGENT_ENV_LISTS: {}: {e}", path.display()));
    let text = std::fs::read_to_string(path).map_err(|e| at(e.to_string()))?;
    parse(&text, critical).map_err(|e| at(e.0))
}

fn parse(text: &str, critical: &[String]) -> Res<Vec<EnvList>> {
    let mut out: Vec<EnvList> = Vec::new();
    for d in serde_json::from_str::<Vec<Declared>>(text)? {
        let id = d.id;
        if !STACK.is_match(&id) || out.iter().any(|l| l.id == id) {
            bail!("list id '{id}' is invalid or used twice (lowercase letters, digits, dashes)");
        }
        if !STACK.is_match(&d.stack) || critical.contains(&d.stack) {
            bail!("list '{id}': stack '{}' is invalid or critical", d.stack);
        }
        if !env_key_ok(&d.variable) {
            bail!("list '{id}': '{}' is not a variable name", d.variable);
        }
        // Toute la valeur doit correspondre
        let pattern = Regex::new(&format!("^(?:{})$", d.pattern.as_deref().unwrap_or(DEFAULT_PATTERN)))
            .map_err(|e| OpError::failed(format!("list '{id}': invalid pattern: {e}")))?;
        out.push(EnvList { id, label: d.label, url: d.url, stack: d.stack, variable: d.variable, pattern });
    }
    Ok(out)
}

impl EnvList {
    /// Valeur acceptée : conforme au motif et, quel que soit le motif, sans caractère qui a un sens dans un .env
    /// (séparateur, espace, guillemet, interpolation, commentaire) : une seule variable peut changer.
    fn accepts(&self, v: &str) -> bool {
        let special = |c: char| c.is_whitespace() || c.is_control() || ",'\"`$#\\=".contains(c);
        !v.is_empty() && v.len() <= 200 && !v.contains(special) && self.pattern.is_match(v)
    }

    /// Valeurs de la liste et, pour une modification (`add` ou non, valeur), le nouveau contenu du .env.
    fn apply(&self, text: &str, edit: Option<(bool, &str)>) -> Res<(Vec<String>, Option<String>)> {
        let mut lines: Vec<String> = splitlines(text).into_iter().map(str::to_string).collect();
        let prefix = format!("{}=", self.variable);
        let i = lines.iter().position(|l| l.starts_with(&prefix)).ok_or_else(|| {
            err!(unknown_variable, "{} absente du .env de {}", "{} is not in the .env of {}", self.variable, self.stack)
        })?;
        let raw = lines[i][prefix.len()..].trim();
        let quote = ["\"", "'"].into_iter().find(|q| raw.len() >= 2 && raw.starts_with(q) && raw.ends_with(q)).unwrap_or("");
        let inner = &raw[quote.len()..raw.len() - quote.len()];
        let mut ids: Vec<String> = inner.split(',').map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect();
        let Some((add, id)) = edit else { return Ok((ids, None)) };
        if add {
            ids.push(id.to_string());
            ids.sort();
            ids.dedup();
        } else {
            ids.retain(|x| x != id);
        }
        lines[i] = format!("{prefix}{quote}{}{quote}", ids.join(","));
        Ok((ids, Some(lines.join("\n") + "\n")))
    }
}

/// Une modification à la fois : lecture puis écriture du même fichier.
static WRITING: Mutex<()> = Mutex::new(());

pub async fn env_lists(_a: &Agent, args: Map<String, Value>) -> Res<Value> {
    Kw::new("op_env_lists", args, &[])?;
    let read = |l: &EnvList| Ok(l.apply(&std::fs::read_to_string(stack_dir(&l.stack)?.join(".env"))?, None)?.0);
    let lists: Vec<Value> = conf()
        .env_lists
        .iter()
        .map(|l| {
            // Une liste illisible ne cache pas les autres : vide ici, erreur précise à la première modification
            let ids: Vec<String> = read(l).unwrap_or_else(|e: OpError| {
                tracing::warn!("env list '{}' cannot be read: {e}", l.id);
                Vec::new()
            });
            json!({ "id": l.id, "label": l.label, "url": l.url, "ids": ids })
        })
        .collect();
    Ok(json!({ "lists": lists }))
}

pub async fn env_list_edit(_a: &Agent, args: Map<String, Value>) -> Res<Value> {
    let kw = Kw::new("op_env_list_edit", args, &["list", "action", "id"])?;
    let list = kw.req("list")?.as_str().unwrap_or("");
    let Some(l) = conf().env_lists.iter().find(|l| l.id == list) else { bail!(unknown_list, "liste inconnue", "unknown list") };
    let add = match kw.req("action")?.as_str() {
        Some("add") => true,
        Some("remove") => false,
        _ => bail!(unknown_action, "action inconnue", "unknown action"),
    };
    let id = py_str(kw.req("id")?);
    if !l.accepts(&id) {
        bail!(invalid_id, "identifiant invalide", "invalid ID");
    }
    let dir = stack_dir(&l.stack)?;
    let ids = {
        let _g = WRITING.lock().unwrap();
        let path = dir.join(".env");
        let (ids, new) = l.apply(&std::fs::read_to_string(&path)?, Some((add, &id)))?;
        if let Some(text) = new {
            crate::util::write_regular(&path, &text)?;
        }
        ids
    };
    run(&["docker", "compose", "up", "-d"], Some(&dir), 120).await?;
    Ok(json!({ "ids": ids }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{Lang, with_lang};

    const DECL: &str = r#"[{"id":"site-admins","label":"Site","url":"https://www.example.com","stack":"website","variable":"ADMIN_IDS"},
                          {"id":"mails","label":"Mails","stack":"shop","variable":"STAFF","pattern":"[a-z]+@example\\.com|.*x"}]"#;

    fn lists() -> Vec<EnvList> {
        parse(DECL, &["hub".into()]).unwrap()
    }

    #[test]
    fn modification_d_une_liste() {
        let l = &lists()[0];
        let env = "NEXT_X=1\r\nADMIN_IDS=444444444444444444,111111111111111111\nAUTRE=2";
        let (ids, new) = l.apply(env, None).unwrap();
        assert_eq!(ids, ["444444444444444444", "111111111111111111"]);
        assert!(new.is_none());
        let (ids, new) = l.apply(env, Some((true, "222222222222222222"))).unwrap();
        assert_eq!(ids, ["111111111111111111", "222222222222222222", "444444444444444444"]);
        assert_eq!(new.unwrap(), "NEXT_X=1\nADMIN_IDS=111111111111111111,222222222222222222,444444444444444444\nAUTRE=2\n");
        let (ids, _) = l.apply(env, Some((false, "444444444444444444"))).unwrap();
        assert_eq!(ids, ["111111111111111111"]);
        // Guillemets gardés, liste vide possible
        let (ids, new) = l.apply("ADMIN_IDS=\"1, 2\"\n", Some((false, "1"))).unwrap();
        assert_eq!((ids, new.unwrap().as_str()), (vec!["2".to_string()], "ADMIN_IDS=\"2\"\n"));
        assert_eq!(l.apply("ADMIN_IDS=\n", None).unwrap().0, Vec::<String>::new());
        assert_eq!(l.apply("X=1", None).unwrap_err().0, "ADMIN_IDS is not in the .env of website");
        let e = with_lang(Lang::Fr, || l.apply("X=1", None).unwrap_err());
        assert_eq!(e, OpError::new("unknown_variable", "ADMIN_IDS absente du .env de website"));
    }

    #[test]
    fn valeurs_acceptees() {
        let l = lists();
        assert!(l[0].accepts("444444444444444444") && !l[0].accepts("12") && !l[0].accepts("444444444444444444\n"));
        // Motif libre : toute la valeur doit correspondre, et jamais de quoi écrire autre chose qu'une valeur
        assert!(l[1].accepts("ann@example.com") && !l[1].accepts("ann@example.com.evil") && l[1].accepts("abx"));
        for bad in ["a,x", "a\nB=x", "${B}x", "a x", "\"x", "#x", ""] {
            assert!(!l[1].accepts(bad), "{bad:?}");
        }
    }

    #[test]
    fn declarations_refusees() {
        let one = |s: &str| parse(&format!("[{s}]"), &["hub".into()]).unwrap_err().0;
        assert!(one(r#"{"id":"a","label":"A","stack":"hub","variable":"X"}"#).contains("critical"));
        assert!(one(r#"{"id":"a","label":"A","stack":"../x","variable":"X"}"#).contains("invalid"));
        assert!(one(r#"{"id":"a","label":"A","stack":"x","variable":"X=Y"}"#).contains("variable name"));
        assert!(one(r#"{"id":"a","label":"A","stack":"x","variable":"X","pattern":"("}"#).contains("invalid pattern"));
        assert!(one(r#"{"id":"a","label":"A","stack":"x","variable":"X","path":"/etc"}"#).contains("unknown field"));
        let twice = r#"{"id":"a","label":"A","stack":"x","variable":"X"}"#;
        assert!(one(&format!("{twice},{twice}")).contains("used twice"));
    }
}
