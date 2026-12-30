//! Défi DNS-01 : enregistrements TXT `_acme-challenge.<hôte>` par l'API Cloudflare, propagation vérifiée par DoH
//! (JSON, `accept: application/dns-json`).

use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

/// TTL des TXT de défi (secondes)
const TXT_TTL: u32 = 120;

/// Zone DNS visible par le jeton
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Zone {
    pub id: String,
    pub name: String,
}

/// TXT de défi créé (ou en cours de création : `id` inconnu si la réponse n'est pas arrivée)
#[derive(Clone, Debug)]
pub(crate) struct TxtRecord {
    pub zone_id: String,
    pub name: String,
    pub value: String,
    pub id: Option<String>,
}

/// Zone la plus précise qui contient `host` (`*.` ignoré)
pub(crate) fn zone_for<'a>(zones: &'a [Zone], host: &str) -> Option<&'a Zone> {
    let host = host.strip_prefix("*.").unwrap_or(host);
    zones
        .iter()
        .filter(|z| host == z.name || host.strip_suffix(z.name.as_str()).is_some_and(|p| p.ends_with('.')))
        .max_by_key(|z| z.name.len())
}

pub(crate) struct Cloudflare {
    pub http: reqwest::Client,
    /// `https://api.cloudflare.com/client/v4`
    pub api: String,
    pub token: String,
}

#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    errors: Vec<Value>,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

#[derive(Deserialize)]
struct ResultInfo {
    #[serde(default)]
    total_pages: Option<u32>,
}

impl Cloudflare {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.api.trim_end_matches('/'))
    }

    /// Appel de l'API : enveloppe `{success, errors, result}` vérifiée
    async fn call(&self, req: reqwest::RequestBuilder, what: &str) -> Result<Envelope> {
        let rsp = req.bearer_auth(&self.token).send().await.with_context(|| format!("Cloudflare ({what})"))?;
        let status = rsp.status();
        let body = rsp.bytes().await.with_context(|| format!("Cloudflare ({what})"))?;
        let env: Envelope =
            serde_json::from_slice(&body).map_err(|_| anyhow!("Cloudflare ({what}): unreadable HTTP {status} response"))?;
        if !status.is_success() || !env.success {
            let errs: Vec<String> = env
                .errors
                .iter()
                .map(|e| format!("{} {}", e["code"], e["message"].as_str().unwrap_or("")).trim().to_string())
                .collect();
            bail!("Cloudflare ({what}): HTTP {status} {}", errs.join(" ; "));
        }
        Ok(env)
    }

    /// Zones que voit le jeton (toutes les pages)
    pub async fn zones(&self) -> Result<Vec<Zone>> {
        let mut out = Vec::new();
        let mut page = 1u32;
        loop {
            let req = self.http.get(self.url("/zones")).query(&[("per_page", "50"), ("page", &page.to_string())]);
            let env = self.call(req, "zones").await?;
            for z in env.result.as_array().into_iter().flatten() {
                if let (Some(id), Some(name)) = (z["id"].as_str(), z["name"].as_str()) {
                    out.push(Zone { id: id.to_string(), name: name.trim_end_matches('.').to_ascii_lowercase() });
                }
            }
            let total = env.result_info.and_then(|i| i.total_pages).unwrap_or(1);
            if page >= total || page >= 100 {
                return Ok(out);
            }
            page += 1;
        }
    }

    /// Crée un TXT ; renvoie son identifiant
    pub async fn create_txt(&self, zone_id: &str, name: &str, value: &str) -> Result<String> {
        let req = self
            .http
            .post(self.url(&format!("/zones/{zone_id}/dns_records")))
            .json(&json!({ "type": "TXT", "name": name, "content": value, "ttl": TXT_TTL }));
        let env = self.call(req, &format!("creating TXT {name}")).await?;
        env.result["id"].as_str().map(str::to_string).ok_or_else(|| anyhow!("Cloudflare: TXT {name} created without an id"))
    }

    /// TXT existants de ce nom : (identifiant, contenu)
    async fn find_txt(&self, zone_id: &str, name: &str) -> Result<Vec<(String, String)>> {
        let req = self.http.get(self.url(&format!("/zones/{zone_id}/dns_records"))).query(&[
            ("type", "TXT"),
            ("name", name),
            ("per_page", "100"),
        ]);
        let env = self.call(req, &format!("looking up TXT {name}")).await?;
        Ok(env
            .result
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| Some((r["id"].as_str()?.to_string(), r["content"].as_str().unwrap_or("").to_string())))
            .collect())
    }

    pub async fn delete(&self, zone_id: &str, id: &str) -> Result<()> {
        let req = self.http.delete(self.url(&format!("/zones/{zone_id}/dns_records/{id}")));
        self.call(req, "deleting a TXT").await.map(|_| ())
    }

    /// Supprime un TXT de défi ; sans identifiant (création interrompue), le retrouve par nom et contenu
    pub async fn remove(&self, r: &TxtRecord) -> Result<()> {
        match &r.id {
            Some(id) => self.delete(&r.zone_id, id).await,
            None => {
                for (id, content) in self.find_txt(&r.zone_id, &r.name).await? {
                    if content.trim_matches('"') == r.value {
                        self.delete(&r.zone_id, &id).await?;
                    }
                }
                Ok(())
            }
        }
    }

    /// Supprime tous les TXT ; renvoie ceux dont la suppression a échoué (à réessayer plus tard)
    pub async fn cleanup(&self, records: Vec<TxtRecord>) -> Vec<TxtRecord> {
        let mut left = Vec::new();
        for r in records {
            match self.remove(&r).await {
                Ok(()) => tracing::debug!("TXT {} deleted", r.name),
                Err(e) => {
                    tracing::error!("certificates: TXT {} not deleted: {e:#}", r.name);
                    left.push(r);
                }
            }
        }
        left
    }
}

/// Valeurs TXT de `name` selon le résolveur DoH (format JSON)
pub(crate) async fn doh_txt(http: &reqwest::Client, doh: &str, name: &str) -> Result<Vec<String>> {
    let rsp = http
        .get(doh)
        .query(&[("name", name), ("type", "TXT")])
        .header(reqwest::header::ACCEPT, "application/dns-json")
        .send()
        .await
        .context("DoH")?;
    if !rsp.status().is_success() {
        bail!("DoH: HTTP {}", rsp.status());
    }
    let v: Value = rsp.json().await.context("DoH: unreadable response")?;
    Ok(v["Answer"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a["type"].as_u64() == Some(16))
        .filter_map(|a| a["data"].as_str())
        .map(txt_data)
        .collect())
}

/// Donnée TXT d'une réponse DoH : `"abc"` ou `"ab" "c"` (morceaux) → `abc`
fn txt_data(data: &str) -> String {
    if data.contains('"') { data.split('"').skip(1).step_by(2).collect() } else { data.to_string() }
}

/// Attend que chaque (nom, valeur) soit visible par DoH ; erreur après `timeout`
pub(crate) async fn wait_propagation(
    http: &reqwest::Client,
    doh: &str,
    expected: &[(String, String)],
    poll: Duration,
    timeout: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut pending: Vec<&(String, String)> = expected.iter().collect();
    loop {
        let mut still = Vec::new();
        for e in pending {
            match doh_txt(http, doh, &e.0).await {
                Ok(values) if values.contains(&e.1) => {}
                Ok(_) => still.push(e),
                Err(err) => {
                    tracing::debug!("DoH {}: {err:#}", e.0);
                    still.push(e);
                }
            }
        }
        pending = still;
        if pending.is_empty() {
            return Ok(());
        }
        if tokio::time::Instant::now() + poll > deadline {
            let names: Vec<&str> = pending.iter().map(|e| e.0.as_str()).collect();
            bail!("TXT not visible over DoH after {} s: {}", timeout.as_secs(), names.join(", "));
        }
        tokio::time::sleep(poll).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zones_et_txt() {
        let zones =
            vec![Zone { id: "1".into(), name: "example.com".into() }, Zone { id: "2".into(), name: "sub.example.com".into() }];
        assert_eq!(zone_for(&zones, "example.com").unwrap().id, "1");
        assert_eq!(zone_for(&zones, "a.example.com").unwrap().id, "1");
        assert_eq!(zone_for(&zones, "a.sub.example.com").unwrap().id, "2");
        assert_eq!(zone_for(&zones, "*.sub.example.com").unwrap().id, "2");
        assert!(zone_for(&zones, "notexample.com").is_none());
        assert!(zone_for(&zones, "example.org").is_none());
        assert_eq!(txt_data("\"abc\""), "abc");
        assert_eq!(txt_data("\"ab\" \"c\""), "abc");
        assert_eq!(txt_data("abc"), "abc");
    }
}
