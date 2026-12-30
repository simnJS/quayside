//! HTTP-01 challenge (RFC 8555 §8.3): the key authorizations of the order in progress, answered by the server on port
//! 80 before the redirect to HTTPS and before routing, and the check done before an order that a host really leads here.
//!
//! The check keeps a host whose DNS points elsewhere from costing an order (Let's Encrypt allows 5 failed validations
//! per host and hour): the proxy publishes a random token and asks for it through the public name.

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(crate) const PATH: &str = "/.well-known/acme-challenge/";

/// Time given to each address of a host to answer the check
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Tokens being served: token → key authorization
#[derive(Clone, Default)]
pub(crate) struct Tokens(Arc<Mutex<HashMap<String, String>>>);

impl Tokens {
    /// Serves `body` for `token` until the guard is dropped (order finished, failed, or cancelled)
    pub fn publish(&self, token: &str, body: &str) -> Published {
        super::lock(&self.0).insert(token.to_string(), body.to_string());
        Published { tokens: self.clone(), token: token.to_string() }
    }

    /// Answer to a request on port 80; `None`: not a challenge in progress, the request follows its normal way
    pub fn answer(&self, path: &str) -> Option<String> {
        let token = path.strip_prefix(PATH)?;
        super::lock(&self.0).get(token).cloned()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        super::lock(&self.0).is_empty()
    }
}

pub(crate) struct Published {
    tokens: Tokens,
    token: String,
}

impl Drop for Published {
    fn drop(&mut self) {
        super::lock(&self.tokens.0).remove(&self.token);
    }
}

/// What the check says about a host
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    /// Our answer came back
    Here,
    /// No address, or another server answered: an order would fail
    Elsewhere(String),
    /// No connection. It may still work from the Internet (a router that does not loop back to its own public
    /// address): the order is tried, with the usual wait after a failure
    Unknown(String),
}

/// Where hosts are looked up: the DNS, on port 80 (tests: a fixed table)
#[derive(Clone, Debug, Default)]
pub(crate) enum Lookup {
    #[default]
    Dns,
    #[cfg(test)]
    Table(Arc<Mutex<HashMap<String, SocketAddr>>>),
}

impl Lookup {
    async fn addresses(&self, host: &str) -> Result<Vec<SocketAddr>> {
        match self {
            Self::Dns => Ok(tokio::net::lookup_host((host, 80)).await?.collect()),
            #[cfg(test)]
            Self::Table(t) => Ok(super::lock(t).get(host).copied().into_iter().collect()),
        }
    }
}

/// Does `http://host/` lead to this proxy?
pub(crate) async fn reach(tokens: &Tokens, lookup: &Lookup, host: &str) -> Reach {
    let addresses = match tokio::time::timeout(PROBE_TIMEOUT, lookup.addresses(host)).await {
        Ok(Ok(a)) if !a.is_empty() => a,
        Ok(Err(e)) => return Reach::Elsewhere(format!("{host} has no DNS address ({e})")),
        Ok(Ok(_)) => return Reach::Elsewhere(format!("{host} has no DNS address")),
        Err(_) => return Reach::Elsewhere(format!("{host}: the DNS does not answer")),
    };
    let mut random = [0u8; 32];
    if aws_lc_rs::rand::fill(&mut random).is_err() {
        return Reach::Unknown("no randomness available".into());
    }
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let (token, body) = (format!("check-{}", &hex[..32]), &hex[32..]);
    let _published = tokens.publish(&token, body);
    let mut unknown = String::new();
    for addr in addresses {
        match tokio::time::timeout(PROBE_TIMEOUT, get(addr, host, &format!("{PATH}{token}"))).await {
            Ok(Ok((200, b))) if b == body.as_bytes() => return Reach::Here,
            Ok(Ok((status, _))) => {
                return Reach::Elsewhere(format!(
                    "{host} does not lead to this proxy: another server answers at {addr} (HTTP {status})"
                ));
            }
            Ok(Err(e)) => unknown = format!("{addr}: {e:#}"),
            Err(_) => unknown = format!("{addr}: no answer within {} s", PROBE_TIMEOUT.as_secs()),
        }
    }
    Reach::Unknown(unknown)
}

/// Plain GET without following redirects: (status, start of the body)
async fn get(addr: SocketAddr, host: &str, path: &str) -> Result<(u16, Bytes)> {
    let tcp = tokio::net::TcpStream::connect(addr).await.context("connection")?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp)).await.context("connection")?;
    let conn = tokio::spawn(conn);
    let result = async {
        let req = http::Request::get(path)
            .header(http::header::HOST, host)
            .header(http::header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())?;
        let rsp = sender.send_request(req).await.context("request")?;
        let status = rsp.status().as_u16();
        // Any other status is enough to know: no need for its body
        if status != 200 {
            return Ok((status, Bytes::new()));
        }
        match Limited::new(rsp.into_body(), 4096).collect().await {
            Ok(b) => Ok((status, b.to_bytes())),
            Err(e) if e.is::<http_body_util::LengthLimitError>() => Ok((status, Bytes::new())),
            Err(e) => Err(anyhow!("response: {e}")),
        }
    }
    .await;
    conn.abort();
    result
}
