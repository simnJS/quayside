use crate::agent::Agent;
use crate::cdn::Cdn;
use crate::config::Config;
use crate::identity::Identity;
use crate::jwe::Sealer;
use crate::oidc::Jwks;
use crate::status::Status;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub sealer: Arc<Sealer>,
    pub identity: Identity,
    pub agent: Agent,
    pub http: reqwest::Client,
    pub status: Status,
    pub jwks: Arc<Jwks>,
    /// `None` without `CDN_PUBLIC_URL`: read it with `cdn()`
    cdn: Option<Cdn>,
    pub mail: Arc<crate::mail::Mail>,
    /// Built-in identity server, when it is on: only read to know whether the first admin remains to be created
    pub builtin: Option<idp::web::AppState>,
}

impl AppState {
    pub fn new(cfg: Config) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30)).user_agent(cfg.user_agent()).build()?;
        Ok(Self {
            sealer: Arc::new(Sealer::new(&cfg.session_secret)),
            identity: Identity::new(&cfg, http.clone()),
            agent: Agent::new(cfg.agent_socket.clone(), cfg.agent_token.clone()),
            status: Status::new(&cfg.user_agent()),
            jwks: Arc::new(Jwks::default()),
            cdn: cfg.cdn().then(|| Cdn::open(&cfg)).transpose()?,
            mail: Arc::new(crate::mail::Mail::open(&cfg)),
            builtin: None,
            http,
            cfg: Arc::new(cfg),
        })
    }
    /// Fresh install: no admin yet, the setup page is waiting
    pub fn awaiting_setup(&self) -> bool {
        self.builtin.as_ref().is_some_and(|s| s.setup.pending(&s.db).is_some())
    }
    /// The CDN, for code that only runs when the module is on (its routes, actions and pages do not exist otherwise)
    pub fn cdn(&self) -> &Cdn {
        self.cdn.as_ref().expect("CDN module off: CDN_PUBLIC_URL is not set")
    }
}
