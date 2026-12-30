//! Client Stalwart par son API JMAP (plus de conteneur stalwart-cli par appel) : objets de gestion `x:Account`,
//! `x:Domain` (capacité `urn:stalwart:jmap`, comme stalwart-cli) et JMAP mail pour les boîtes. Joint directement le
//! conteneur `stalwart` sur le réseau `proxy` (port 8080). Clé d'API admin `STALWART_API_KEY` relue dans
//! stacks/stalwart/.env : jamais en argument de commande ni dans les journaux. Sans ce conteneur, chaque
//! opération mail répond par une erreur claire.

use crate::config::conf;
use crate::error::{OpError, Res, bail, err};
use crate::i18n::t;
use crate::ojson::{OMap, OValue};
use crate::util::env_value;
use bollard::Docker;
use serde_json::{Value, json};
use std::sync::Mutex;
use std::time::Duration;

const CONTAINER: &str = "stalwart";
pub const MAIL: [&str; 2] = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"];
pub const ADMIN: [&str; 2] = ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"];
/// Taille des pages de requête si la session JMAP ne donne pas `maxObjectsInGet` (comme stalwart-cli)
const PAGE: usize = 500;

pub struct Stalwart {
    http: reqwest::Client,
    docker: Docker,
    max_get: Mutex<Option<usize>>,
    /// Tests : adresse d'un faux serveur JMAP, à la place du conteneur
    #[cfg(test)]
    fake: Option<String>,
}

fn key() -> Res<String> {
    env_value(&conf().stacks.join("stalwart/.env"), "STALWART_API_KEY").filter(|k| !k.is_empty()).ok_or_else(|| {
        err!(
            mail_unavailable,
            "STALWART_API_KEY absente de stacks/stalwart/.env",
            "STALWART_API_KEY is not in stacks/stalwart/.env"
        )
    })
}

/// Erreur JMAP lisible (type, description, propriétés), comme le rendu de stalwart-cli.
fn set_error(e: &OValue) -> String {
    let mut s = match e.get("type").as_str() {
        Some(kind) => t!("Stalwart : {kind}", "Stalwart: {kind}"),
        None => t!("Stalwart : erreur", "Stalwart: error"),
    };
    if let Some(d) = e.get("description").as_str().filter(|d| !d.is_empty()) {
        s.push_str(&format!(" — {d}"));
    }
    if let Some(p) = e.get("properties").as_array().filter(|p| !p.is_empty()) {
        s.push_str(&t!(
            " (propriétés : {})",
            " (properties: {})",
            p.iter().filter_map(OValue::as_str).collect::<Vec<_>>().join(", ")
        ));
    }
    if let Some(v) = e.get("validationErrors").as_array().filter(|v| !v.is_empty()) {
        s.push_str(&format!(" {}", serde_json::to_string(v).unwrap_or_default()));
    }
    s
}

impl Stalwart {
    pub fn new(docker: Docker) -> Self {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(120)).build().expect("client HTTP");
        Stalwart {
            http,
            docker,
            max_get: Mutex::new(None),
            #[cfg(test)]
            fake: None,
        }
    }

    #[cfg(test)]
    pub fn fake(docker: Docker, base: String) -> Self {
        Stalwart { fake: Some(base), ..Self::new(docker) }
    }

    /// Conteneur présent et clé d'API donnée : les opérations mail peuvent marcher.
    pub async fn ready(&self) -> bool {
        key().is_ok() && crate::docker::container_exists(&self.docker, CONTAINER).await
    }

    /// Adresse du conteneur `stalwart`, relue à chaque appel (inspect, ~1,5 ms) : une IP gardée en mémoire pourrait
    /// avoir été réattribuée à un autre conteneur après une recréation, qui recevrait alors la clé admin.
    async fn base(&self) -> Res<String> {
        #[cfg(test)]
        if let Some(base) = &self.fake {
            return Ok(base.clone());
        }
        let ip = crate::docker::container_ip(&self.docker, CONTAINER, "proxy")
            .await
            .map_err(|e| err!(mail_unavailable, "Stalwart indisponible : {e}", "Stalwart unavailable: {e}"))?;
        Ok(format!("http://{ip}:8080"))
    }

    async fn send(&self, path: &str, body: Option<&Value>) -> Res<reqwest::Response> {
        let base = self.base().await?;
        let key = key()?;
        let url = format!("{base}{path}");
        let req = match body {
            Some(b) => self.http.post(&url).json(b),
            None => self.http.get(&url),
        };
        Ok(req.bearer_auth(&key).send().await?)
    }

    /// Requête JMAP : réponses de chaque méthode (dans l'ordre), erreur si l'une d'elles échoue.
    pub async fn jmap(&self, using: &[&str], calls: Vec<(String, Value)>) -> Res<Vec<OValue>> {
        let body = json!({
            "using": using,
            "methodCalls": calls.iter().enumerate().map(|(i, (m, a))| json!([m, a, i.to_string()])).collect::<Vec<_>>(),
        });
        let r = self.send("/jmap/", Some(&body)).await?;
        let status = r.status();
        if !status.is_success() {
            bail!(mail_error, "Stalwart : HTTP {}", "Stalwart: HTTP {}", status.as_u16());
        }
        let res: OValue = serde_json::from_slice(&r.bytes().await?)?;
        let mut out = Vec::new();
        for resp in res.get("methodResponses").as_array().into_iter().flatten() {
            let parts = resp.as_array().cloned().unwrap_or_default();
            let name = parts.first().and_then(OValue::as_str).unwrap_or("");
            let args = parts.get(1).cloned().unwrap_or_default();
            if name == "error" {
                bail!(mail_error, "JMAP : {}", "JMAP: {}", set_error(&args));
            }
            out.push(args);
        }
        if out.len() != calls.len() {
            bail!(mail_error, "JMAP : {} réponses pour {} appels", "JMAP: {} responses for {} calls", out.len(), calls.len());
        }
        Ok(out)
    }

    pub async fn jmap1(&self, using: &[&str], method: &str, args: Value) -> Res<OValue> {
        Ok(self.jmap(using, vec![(method.to_string(), args)]).await?.remove(0))
    }

    /// Téléchargement d'un blob (message .eml).
    pub async fn download(&self, account: &str, blob: &str) -> Res<Vec<u8>> {
        let r = self.send(&format!("/jmap/download/{account}/{blob}/m.eml"), None).await?;
        if !r.status().is_success() {
            bail!(mail_error, "téléchargement {blob} : HTTP {}", "download of {blob}: HTTP {}", r.status().as_u16());
        }
        Ok(r.bytes().await?.to_vec())
    }

    // --- Objets de gestion (équivalents de `stalwart-cli query|get|create|update|delete`) ----------------------

    /// `maxObjectsInGet` de la session JMAP (taille des pages, comme stalwart-cli).
    async fn page(&self) -> usize {
        if let Some(n) = *self.max_get.lock().unwrap() {
            return n;
        }
        let n = match self.send("/jmap/session", None).await {
            Ok(r) if r.status().is_success() => r
                .json::<Value>()
                .await
                .ok()
                .and_then(|s| s.pointer("/capabilities/urn:ietf:params:jmap:core/maxObjectsInGet").and_then(Value::as_u64))
                .map(|n| n.max(1) as usize),
            _ => None,
        };
        let n = n.unwrap_or(PAGE);
        *self.max_get.lock().unwrap() = Some(n);
        n
    }

    /// `query <Objet> --fields … --json` : objets dans l'ordre du serveur, par pages.
    pub async fn query(&self, object: &str, properties: &[&str]) -> Res<Vec<OMap>> {
        let (q, g) = (format!("x:{object}/query"), format!("x:{object}/get"));
        let page = self.page().await;
        let mut args = json!({ "filter": {}, "limit": page, "calculateTotal": true });
        let mut out = Vec::new();
        loop {
            let r = self
                .jmap(
                    &ADMIN,
                    vec![
                        (q.clone(), args.clone()),
                        (g.clone(), json!({ "#ids": { "resultOf": "0", "name": q, "path": "/ids" }, "properties": properties })),
                    ],
                )
                .await?;
            let rows: Vec<OMap> =
                r[1].get("list").as_array().into_iter().flatten().filter_map(|v| v.as_object().cloned()).collect();
            let n = rows.len();
            let last_id = rows.last().and_then(|r| r.get("id")).and_then(OValue::as_str).map(str::to_string);
            out.extend(rows);
            match last_id {
                Some(id) if n >= page => {
                    args = json!({ "filter": {}, "limit": page, "anchor": id, "anchorOffset": 1 });
                }
                _ => return Ok(out),
            }
        }
    }

    /// `get <Objet> <id> --json` : objet complet.
    pub async fn get(&self, object: &str, id: &str) -> Res<OMap> {
        let r = self.jmap1(&ADMIN, &format!("x:{object}/get"), json!({ "ids": [id], "properties": null })).await?;
        match r.get("list").as_array().and_then(|l| l.first()).and_then(OValue::as_object) {
            Some(o) => Ok(o.clone()),
            None => bail!(unknown_mailbox, "{object} {id} not found", "{object} {id} not found"),
        }
    }

    /// `create <Objet>` : id créé.
    pub async fn create(&self, object: &str, obj: &OMap) -> Res<String> {
        let r = self.jmap1(&ADMIN, &format!("x:{object}/set"), json!({ "create": { "n0": obj } })).await?;
        let err = r.get("notCreated").get("n0");
        if !err.is_null() {
            return Err(OpError::new("mail_error", set_error(err)));
        }
        match r.get("created").get("n0").get("id").as_str() {
            Some(id) => Ok(id.to_string()),
            None => bail!(mail_error, "Stalwart : réponse sans id créé", "Stalwart: the response has no created id"),
        }
    }

    /// `update <Objet> <id>` (les propriétés données remplacent les anciennes).
    pub async fn update(&self, object: &str, id: &str, patch: Value) -> Res<()> {
        let r = self.jmap1(&ADMIN, &format!("x:{object}/set"), json!({ "update": { id: patch } })).await?;
        let err = r.get("notUpdated").get(id);
        if !err.is_null() {
            return Err(OpError::new("mail_error", set_error(err)));
        }
        Ok(())
    }

    /// `delete <Objet> --ids <id>`.
    pub async fn destroy(&self, object: &str, id: &str) -> Res<()> {
        let r = self.jmap1(&ADMIN, &format!("x:{object}/set"), json!({ "destroy": [id] })).await?;
        let err = r.get("notDestroyed").get(id);
        if !err.is_null() {
            return Err(OpError::new("mail_error", set_error(err)));
        }
        if !r.get("destroyed").as_array().is_some_and(|d| d.iter().any(|x| x.as_str() == Some(id))) {
            bail!(mail_error, "{id} : suppression non confirmée par Stalwart", "{id}: deletion not confirmed by Stalwart");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{Lang, with_lang};

    #[test]
    fn rendu_des_erreurs() {
        let e: OValue =
            serde_json::from_str(r#"{"type":"invalidProperties","description":"Nom déjà pris","properties":["name"]}"#).unwrap();
        assert_eq!(set_error(&e), "Stalwart: invalidProperties — Nom déjà pris (properties: name)");
        let fr = with_lang(Lang::Fr, || set_error(&e));
        assert_eq!(fr, "Stalwart : invalidProperties — Nom déjà pris (propriétés : name)");
    }
}
