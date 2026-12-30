//! Client SMTP sortant (mail-send) : une connexion vers un MX, STARTTLS selon l'exigence, MAIL FROM, RCPT TO,
//! DATA. Les réponses 4xx et les pannes réseau sont passagères, les 5xx définitives (par destinataire).

use super::Outcome;
use super::route::Tls;
use crate::i18n::t;
use mail_send::SmtpClient;
use mail_send::smtp::message::Parameters;
use smtp_proto::{EXT_START_TLS, Response};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const CONNECT: Duration = Duration::from_secs(30);
/// Délai par commande (RFC 5321 §4.5.3.2 : 5 min pour la plupart, 10 min pour la fin de DATA)
const COMMAND: Duration = Duration::from_secs(300);
/// Morceau d'un message envoyé
const CHUNK: usize = 64 << 10;

/// Échec d'une connexion entière (avant les destinataires, ou réseau)
#[derive(Debug)]
pub enum Fail {
    Temp(String),
    Perm(String),
    /// Négociation TLS ratée : en mode opportuniste, on réessaie en clair
    Handshake(String),
}

/// Connecteur TLS : vérifié (certificats du système, nom du MX) ou non (opportuniste)
fn connector(verified: bool) -> Result<&'static TlsConnector, String> {
    static VERIFIED: OnceLock<TlsConnector> = OnceLock::new();
    static ANY: OnceLock<TlsConnector> = OnceLock::new();
    let cell = if verified { &VERIFIED } else { &ANY };
    if let Some(c) = cell.get() {
        return Ok(c);
    }
    let c = mail_send::smtp::tls::build_tls_connector(!verified)?;
    Ok(cell.get_or_init(|| c))
}

/// Texte d'une réponse SMTP (`550 5.1.1 …`) préfixé du MX
fn reply(host: &str, r: &Response<String>) -> String {
    let esc = if r.esc[0] > 0 { format!(" {}.{}.{}", r.esc[0], r.esc[1], r.esc[2]) } else { String::new() };
    let msg: String = r.message.split_whitespace().collect::<Vec<_>>().join(" ");
    t!("{host} : {}{esc} {}", "{host}: {}{esc} {}", r.code, msg.chars().take(300).collect::<String>())
}

fn outcome(host: &str, r: &Response<String>) -> Outcome {
    if (500..600).contains(&r.code) { Outcome::Perm(reply(host, r)) } else { Outcome::Temp(reply(host, r)) }
}

fn error(host: &str, e: mail_send::Error) -> Fail {
    match e {
        mail_send::Error::UnexpectedReply(r) if (500..600).contains(&r.code) => Fail::Perm(reply(host, &r)),
        mail_send::Error::UnexpectedReply(r) => Fail::Temp(reply(host, &r)),
        mail_send::Error::Tls(e) => Fail::Handshake(t!("{host} : TLS : {e}", "{host}: TLS: {e}")),
        e => Fail::Temp(t!("{host} : {e}", "{host}: {e}")),
    }
}

/// Livre le message du fichier `content` à `rcpts` par le MX `host` joint en `addr` ; renvoie l'issue de chaque destinataire
pub async fn send(
    helo: &str,
    host: &str,
    addr: SocketAddr,
    tls: Tls,
    mail_from: &str,
    rcpts: &[String],
    content: &Path,
) -> Result<Vec<(String, Outcome)>, Fail> {
    match attempt(helo, host, addr, tls, true, mail_from, rcpts, content).await {
        // Opportuniste : un serveur dont le TLS est cassé reste joignable en clair (comme Postfix)
        Err(Fail::Handshake(e)) if tls == Tls::Opportunistic => {
            tracing::info!("{e}: trying again in clear text");
            attempt(helo, host, addr, tls, false, mail_from, rcpts, content).await
        }
        r => r,
    }
}

#[allow(clippy::too_many_arguments)]
async fn attempt(
    helo: &str,
    host: &str,
    addr: SocketAddr,
    tls: Tls,
    starttls: bool,
    mail_from: &str,
    rcpts: &[String],
    content: &Path,
) -> Result<Vec<(String, Outcome)>, Fail> {
    let stream = match tokio::time::timeout(CONNECT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(Fail::Temp(t!("{host} ({addr}) : connexion impossible : {e}", "{host} ({addr}): cannot connect: {e}")));
        }
        Err(_) => {
            return Err(Fail::Temp(t!("{host} ({addr}) : délai de connexion dépassé", "{host} ({addr}): connection timed out")));
        }
    };
    let mut client = SmtpClient { stream, timeout: COMMAND };
    let greeting = match tokio::time::timeout(COMMAND, client.read()).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(error(host, e)),
        Err(_) => return Err(Fail::Temp(t!("{host} : pas de bannière", "{host}: no greeting"))),
    };
    if greeting.code != 220 {
        // Un refus à la connexion vise la connexion (IP, charge), pas le message : un autre MX peut accepter
        return Err(Fail::Temp(reply(host, &greeting)));
    }
    let ehlo = client.ehlo(helo).await.map_err(|e| error(host, e))?;
    if starttls && ehlo.has_capability(EXT_START_TLS) {
        let r = client.cmd(b"STARTTLS\r\n").await.map_err(|e| error(host, e))?;
        if r.code == 220 {
            let conn = connector(tls == Tls::Required).map_err(|e| Fail::Temp(t!("TLS : {e}", "TLS: {e}")))?;
            let mut client = client.into_tls(conn, host).await.map_err(|e| match error(host, e) {
                Fail::Temp(m) | Fail::Perm(m) => Fail::Handshake(m),
                f => f,
            })?;
            client.ehlo(helo).await.map_err(|e| error(host, e))?;
            return transaction(&mut client, host, mail_from, rcpts, content).await;
        }
        if tls == Tls::Required {
            return Err(Fail::Temp(t!(
                "{host} : STARTTLS refusé alors que MTA-STS l'exige ({})",
                "{host}: STARTTLS refused although MTA-STS requires it ({})",
                reply(host, &r)
            )));
        }
    } else if tls == Tls::Required {
        return Err(Fail::Temp(t!(
            "451 4.7.5 {host} : pas de STARTTLS alors que MTA-STS l'exige",
            "451 4.7.5 {host}: no STARTTLS although MTA-STS requires it"
        )));
    }
    transaction(&mut client, host, mail_from, rcpts, content).await
}

/// DATA : le message est lu par morceaux, jamais gardé en entier
async fn data<T: AsyncRead + AsyncWrite + Unpin>(client: &mut SmtpClient<T>, content: &Path) -> mail_send::Result<()> {
    let mut file = tokio::fs::File::open(content).await?;
    let r = client.cmd(b"DATA\r\n").await?;
    if r.code != 354 {
        return Err(mail_send::Error::UnexpectedReply(r));
    }
    let send = async {
        let mut chunk = vec![0; CHUNK];
        let mut stuffing = Stuffing::new();
        loop {
            // Lecture en panne : la connexion est coupée sans point final, le message n'est pas accepté
            let n = file.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            client.stream.write_all(&stuffing.apply(&chunk[..n])).await?;
        }
        client.stream.write_all(b"\r\n.\r\n").await?;
        client.stream.flush().await?;
        client.read().await
    };
    let r = tokio::time::timeout(COMMAND, send).await.map_err(|_| mail_send::Error::Timeout)??;
    if r.is_positive_completion() { Ok(()) } else { Err(mail_send::Error::UnexpectedReply(r)) }
}

/// Point doublé en début de ligne (RFC 5321 §4.5.2), aussi après un CR ou un LF seul
struct Stuffing {
    line_start: bool,
}

impl Stuffing {
    fn new() -> Self {
        Self { line_start: true }
    }

    fn apply(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(chunk.len() + 16);
        for &b in chunk {
            if b == b'.' && self.line_start {
                out.push(b'.');
            }
            out.push(b);
            self.line_start = matches!(b, b'\r' | b'\n');
        }
        out
    }
}

async fn transaction<T: AsyncRead + AsyncWrite + Unpin>(
    client: &mut SmtpClient<T>,
    host: &str,
    mail_from: &str,
    rcpts: &[String],
    content: &Path,
) -> Result<Vec<(String, Outcome)>, Fail> {
    let none = Parameters::default();
    client.mail_from(mail_from, &none).await.map_err(|e| error(host, e))?;
    let mut out = Vec::with_capacity(rcpts.len());
    let mut accepted = Vec::new();
    for r in rcpts {
        match client.rcpt_to(r, &none).await {
            Ok(()) => accepted.push(r.clone()),
            Err(mail_send::Error::UnexpectedReply(resp)) => out.push((r.clone(), outcome(host, &resp))),
            Err(e) => return Err(error(host, e)),
        }
    }
    if accepted.is_empty() {
        let _ = client.cmd(b"QUIT\r\n").await;
        return Ok(out);
    }
    let result = match data(client, content).await {
        Ok(()) => Outcome::Delivered,
        Err(mail_send::Error::UnexpectedReply(resp)) => outcome(host, &resp),
        // Coupure après le point final : on ne sait pas, on réessaiera (un doublon vaut mieux qu'une perte)
        Err(e) => Outcome::Temp(t!("{host} : {e}", "{host}: {e}")),
    };
    let _ = client.cmd(b"QUIT\r\n").await;
    out.extend(accepted.into_iter().map(|r| (r, result.clone())));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Le point doublé ne dépend pas de l'endroit où les morceaux sont coupés
    #[test]
    fn points_en_debut_de_ligne() {
        let raw = b".a.b\r\n.\r\n..x\n.y\r.z\r\n";
        let expected = b"..a.b\r\n..\r\n...x\n..y\r..z\r\n";
        for size in 1..=raw.len() {
            let mut s = Stuffing::new();
            let out: Vec<u8> = raw.chunks(size).flat_map(|c| s.apply(c)).collect();
            assert_eq!(out, expected, "{size}");
        }
    }
}
