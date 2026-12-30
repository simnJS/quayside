//! Client OAuth2 amont Discord (code + PKCE S256 + state), en appels HTTP directs.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use url::Url;

use crate::config::DiscordConfig;
use crate::crypto::{b64url, random_token, sha256};
use crate::model::DiscordProfile;

pub struct Discord {
    client_id: String,
    /// `Authorization: Basic …` du client (RFC 6749 §2.3.1 : identifiant et secret encodés en formulaire)
    basic_auth: String,
    auth_url: Url,
    token_url: String,
    redirect_uri: String,
    http: reqwest::Client,
    api_url: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct Me {
    id: String,
    username: String,
    global_name: Option<String>,
    avatar: Option<String>,
    discriminator: Option<String>,
    email: Option<String>,
    verified: Option<bool>,
}

/// URL de l'avatar Discord : animé (`a_…`) en GIF, sinon PNG, 256 px ; sans avatar, avatar par défaut de Discord
/// (index `(id >> 22) % 6` pour les nouveaux pseudos, `discriminator % 5` pour les anciens comptes).
pub fn avatar_url(id: &str, avatar: Option<&str>, discriminator: Option<&str>) -> String {
    match avatar.filter(|h| !h.is_empty() && h.len() <= 64 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
        Some(h) => {
            let ext = if h.starts_with("a_") { "gif" } else { "png" };
            format!("https://cdn.discordapp.com/avatars/{id}/{h}.{ext}?size=256")
        }
        None => {
            let index = match discriminator.and_then(|d| d.parse::<u64>().ok()).filter(|d| *d != 0) {
                Some(d) => d % 5,
                None => (id.parse::<u64>().unwrap_or(0) >> 22) % 6,
            };
            format!("https://cdn.discordapp.com/embed/avatars/{index}.png")
        }
    }
}

fn form(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

impl Discord {
    pub fn new(cfg: &DiscordConfig, redirect_uri: String, issuer: &str) -> Result<Self> {
        let http = reqwest::Client::builder()
            // Pas de redirection suivie (évite les SSRF par une réponse de Discord détournée)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .user_agent(format!("DiscordBot ({issuer}, 1.0)"))
            .build()?;
        Ok(Self {
            client_id: cfg.client_id.clone(),
            basic_auth: format!("Basic {}", STANDARD.encode(format!("{}:{}", form(&cfg.client_id), form(&cfg.client_secret)))),
            auth_url: Url::parse(&cfg.auth_url).context("Discord authorization URL")?,
            token_url: Url::parse(&cfg.token_url).context("Discord token URL")?.to_string(),
            redirect_uri,
            http,
            api_url: cfg.api_url.trim_end_matches('/').to_string(),
        })
    }

    /// URL d'autorisation Discord pour ce `state` ; renvoie aussi le vérificateur PKCE à conserver.
    pub fn authorize_url(&self, state: &str) -> (Url, String) {
        let verifier = random_token();
        let mut url = self.auth_url.clone();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("state", state)
            .append_pair("code_challenge", &b64url(&sha256(verifier.as_bytes())))
            .append_pair("code_challenge_method", "S256")
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", "identify email")
            .append_pair("prompt", "none");
        (url, verifier)
    }

    pub async fn profile(&self, code: &str, verifier: String) -> Result<DiscordProfile> {
        let res = self
            .http
            .post(&self.token_url)
            .header(reqwest::header::AUTHORIZATION, &self.basic_auth)
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("code_verifier", &verifier),
                ("redirect_uri", &self.redirect_uri),
            ])
            .send()
            .await
            .context("Discord code exchange")?;
        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            bail!("Discord code exchange: HTTP {status} {}", redact(&body));
        }
        let token: TokenResponse = res.json().await.context("unreadable Discord token response")?;
        let res = self
            .http
            .get(format!("{}/users/@me", self.api_url))
            .bearer_auth(&token.access_token)
            .send()
            .await
            .context("Discord profile")?;
        if !res.status().is_success() {
            bail!("Discord profile: HTTP {}", res.status());
        }
        let me: Me = res.json().await.context("unreadable Discord profile")?;
        if !crate::model::valid_discord_id(&me.id) {
            bail!("unexpected Discord ID");
        }
        let avatar_url = avatar_url(&me.id, me.avatar.as_deref(), me.discriminator.as_deref());
        // E-mail absent (compte sans e-mail) ou non vérifié : géré, jamais une erreur
        let email = me.email.map(|e| e.trim().to_ascii_lowercase()).filter(|e| e.contains('@') && e.len() <= 254);
        Ok(DiscordProfile {
            email_verified: email.is_some() && me.verified == Some(true),
            email,
            id: me.id,
            username: me.username,
            global_name: me.global_name,
            avatar_url,
        })
    }
}

/// Corps d'erreur de Discord : seulement le début (jamais de jeton dans une réponse d'erreur, mais pas de journal fleuve).
fn redact(s: &str) -> String {
    s.chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::avatar_url;

    #[test]
    fn avatar_urls() {
        let id = "100000000000000001";
        assert_eq!(
            avatar_url(id, Some("abc123"), Some("0")),
            format!("https://cdn.discordapp.com/avatars/{id}/abc123.png?size=256")
        );
        assert_eq!(
            avatar_url(id, Some("a_abc123"), None),
            format!("https://cdn.discordapp.com/avatars/{id}/a_abc123.gif?size=256")
        );
        // Sans avatar, nouveau pseudo : (id >> 22) % 6
        let idx = (100000000000000001u64 >> 22) % 6;
        assert_eq!(avatar_url(id, None, Some("0")), format!("https://cdn.discordapp.com/embed/avatars/{idx}.png"));
        assert_eq!(avatar_url(id, None, None), format!("https://cdn.discordapp.com/embed/avatars/{idx}.png"));
        // Sans avatar, ancien compte à discriminator : discriminator % 5
        assert_eq!(avatar_url(id, None, Some("1234")), "https://cdn.discordapp.com/embed/avatars/4.png");
        // Hash invalide : avatar par défaut, jamais injecté dans l'URL
        assert!(avatar_url(id, Some("../x?y"), Some("0")).starts_with("https://cdn.discordapp.com/embed/avatars/"));
    }
}
