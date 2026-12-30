//! Commande Let's Encrypt (RFC 8555) par instant-acme : compte, commande, défis DNS-01 ou HTTP-01, CSR (clé ECDSA P-256 neuve),
//! chaîne. Le transport HTTP passe par reqwest (racines webpki embarquées : rien à monter dans le conteneur ; HTTP
//! clair accepté pour les tests).

use super::dns::{self, Cloudflare, TxtRecord, Zone};
use super::http01::Tokens;
use super::store;
use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http_body_util::BodyExt;
use instant_acme::{
    Account, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus,
    RetryPolicy,
};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

/// Client HTTP d'instant-acme sur reqwest
pub(crate) struct AcmeHttp(pub reqwest::Client);

impl instant_acme::HttpClient for AcmeHttp {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let other = |e: reqwest::Error| instant_acme::Error::Other(Box::new(e));
            let (parts, body) = req.into_parts();
            let body = match body.collect().await {
                Ok(c) => c.to_bytes(),
                Err(never) => match never {},
            };
            let rsp = client
                .request(parts.method, parts.uri.to_string())
                .headers(parts.headers)
                .body(body)
                .send()
                .await
                .map_err(other)?;
            let mut builder = http::Response::builder().status(rsp.status()).version(rsp.version());
            if let Some(h) = builder.headers_mut() {
                *h = rsp.headers().clone();
            }
            let bytes = rsp.bytes().await.map_err(other)?;
            let (parts, ()) = builder.body(())?.into_parts();
            Ok(BytesResponse { parts, body: Box::new(bytes) })
        })
    }
}

/// Compte ACME : repris d'`acme-account.json` pour cet annuaire, sinon créé (conditions acceptées) et enregistré
pub(crate) async fn account(http: &reqwest::Client, directory: &str, email: &str, path: &Path) -> Result<Account> {
    let builder = || Account::builder_with_http(Box::new(AcmeHttp(http.clone())));
    if let Some(creds) = store::load_account(path, directory)? {
        return builder().from_credentials(creds).await.context("ACME account");
    }
    let contact = format!("mailto:{email}");
    let contacts: Vec<&str> = if email.trim().is_empty() { Vec::new() } else { vec![contact.as_str()] };
    let new = NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false };
    let (account, creds) = builder().create(&new, directory.to_string(), None).await.context("creating the ACME account")?;
    store::save_account(path, directory, &creds).with_context(|| format!("writing {}", path.display()))?;
    tracing::info!("certificates: ACME account created on {directory}");
    Ok(account)
}

/// Délais d'une commande
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timing {
    /// Intervalle entre deux interrogations DoH
    pub dns_poll: Duration,
    /// Attente maximale de la propagation des TXT
    pub dns_timeout: Duration,
    /// Suivi de la commande (validation, puis émission)
    pub retry: RetryPolicy,
}

/// Certificat émis : chaîne et clé, en PEM
pub(crate) struct Issued {
    pub chain_pem: String,
    pub key_pem: String,
}

/// How the challenges of an order are answered
pub(crate) enum Solver<'a> {
    /// TXT records through the Cloudflare API. Each one is added to `records` *before* the API call, so that the
    /// caller deletes them in every case (success, failure, timeout).
    Dns { cf: &'a Cloudflare, doh: &'a str, zones: &'a [Zone], records: &'a mut Vec<TxtRecord> },
    /// Key authorizations served on port 80, only while `issue` runs
    Http(&'a Tokens),
}

impl Solver<'_> {
    fn challenge(&self) -> (ChallengeType, &'static str) {
        match self {
            Self::Dns { .. } => (ChallengeType::Dns01, "dns-01"),
            Self::Http(_) => (ChallengeType::Http01, "http-01"),
        }
    }
}

/// Passe une commande pour `names`
pub(crate) async fn issue(account: &Account, mut solver: Solver<'_>, names: &[String], timing: Timing) -> Result<Issued> {
    let ids: Vec<Identifier> = names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(&ids)).await.context("new order")?;

    // 1. One TXT or one served token per pending authorization
    let (kind, kind_name) = solver.challenge();
    let mut published = Vec::new();
    let mut expected: Vec<(String, String)> = Vec::new();
    let mut authzs = order.authorizations();
    while let Some(a) = authzs.next().await {
        let mut a = a.context("autorisation")?;
        match a.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            s => bail!("authorization for {}: status {s:?}", a.identifier()),
        }
        let ch = a.challenge(kind.clone()).ok_or_else(|| anyhow!("no {kind_name} challenge offered"))?;
        let base = match ch.identifier().identifier {
            Identifier::Dns(d) => d.clone(),
            other => bail!("unexpected identifier: {other:?}"),
        };
        let (cf, zones, records) = match &mut solver {
            Solver::Http(tokens) => {
                published.push(tokens.publish(&ch.token, ch.key_authorization().as_str()));
                continue;
            }
            Solver::Dns { cf, zones, records, .. } => (cf, zones, records),
        };
        let name = format!("_acme-challenge.{base}");
        let value = ch.key_authorization().dns_value();
        let zone = dns::zone_for(zones, &base).ok_or_else(|| anyhow!("{base}: not in a zone the Cloudflare token can see"))?;
        records.push(TxtRecord { zone_id: zone.id.clone(), name: name.clone(), value: value.clone(), id: None });
        let id = cf.create_txt(&zone.id, &name, &value).await?;
        if let Some(r) = records.last_mut() {
            r.id = Some(id);
        }
        expected.push((name, value));
    }

    // 2. Propagation, vue d'un résolveur public
    if let Solver::Dns { cf, doh, .. } = &solver
        && !expected.is_empty()
    {
        dns::wait_propagation(&cf.http, doh, &expected, timing.dns_poll, timing.dns_timeout).await?;
    }

    // 3. Défis prêts (autorisations déjà chargées : pas de nouvelle requête)
    let mut authzs = order.authorizations();
    while let Some(a) = authzs.next().await {
        let mut a = a.context("autorisation")?;
        if a.status != AuthorizationStatus::Pending {
            continue;
        }
        let who = a.identifier().to_string();
        let mut ch = a.challenge(kind.clone()).ok_or_else(|| anyhow!("no {kind_name} challenge offered"))?;
        ch.set_ready().await.with_context(|| format!("{kind_name} challenge for {who}"))?;
    }

    // 4. Validation
    let status = order.poll_ready(&timing.retry).await.context("validation")?;
    if status != OrderStatus::Ready {
        bail!("order {status:?}: {}", invalid_details(&mut order).await);
    }

    // 5. Clé neuve, CSR, chaîne
    let key = rcgen::KeyPair::generate().context("certificate key")?;
    let mut params = rcgen::CertificateParams::new(names.to_vec()).context("CSR")?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params.serialize_request(&key).context("CSR")?;
    order.finalize_csr(csr.der()).await.context("finalisation")?;
    let chain_pem = order.poll_certificate(&timing.retry).await.context("downloading the certificate")?;
    Ok(Issued { chain_pem, key_pem: key.serialize_pem() })
}

/// Raisons d'une commande invalide : erreurs des défis
async fn invalid_details(order: &mut instant_acme::Order) -> String {
    let mut out = Vec::new();
    let mut authzs = order.authorizations();
    while let Some(Ok(mut a)) = authzs.next().await {
        let who = a.identifier().to_string();
        if let Ok(state) = a.refresh().await {
            for c in &state.challenges {
                if let Some(e) = &c.error {
                    out.push(format!("{who}: {e}"));
                }
            }
        }
    }
    if out.is_empty() { "no details".to_string() } else { out.join(" ; ") }
}
