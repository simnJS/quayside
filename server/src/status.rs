//! Statut des services de la page d'accueil : joignable = réponse HTTP < 500 (une redirection vers la connexion
//! compte comme « up »), sonde de 5 s, résultat gardé 60 s (périmé : servi tout de suite, sonde en arrière-plan).

use crate::cache::Swr;
use serde::Serialize;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct ServiceStatus {
    pub up: bool,
    pub code: Option<u16>,
    pub ms: Option<u64>,
}

#[derive(Clone)]
pub struct Status {
    http: reqwest::Client,
    cache: Swr<ServiceStatus>,
}

impl Status {
    pub fn new(user_agent: &str) -> Self {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .user_agent(format!("{user_agent} status"))
            .build()
            .expect("client HTTP");
        Self { http, cache: Swr::default() }
    }

    pub async fn check(&self, url: &str) -> ServiceStatus {
        let http = self.http.clone();
        let u = url.to_string();
        self.cache
            .get(url, Duration::from_secs(60), move || {
                let http = http.clone();
                let u = u.clone();
                async move { Ok::<_, ()>(probe(&http, &u).await) }
            })
            .await
            .unwrap_or(ServiceStatus { up: false, code: None, ms: None })
    }
}

async fn probe(http: &reqwest::Client, url: &str) -> ServiceStatus {
    let start = Instant::now();
    match http.get(url).send().await {
        Ok(r) => ServiceStatus {
            up: r.status().as_u16() < 500,
            code: Some(r.status().as_u16()),
            ms: Some(start.elapsed().as_millis() as u64),
        },
        Err(_) => ServiceStatus { up: false, code: None, ms: None },
    }
}
