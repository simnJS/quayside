//! Clés de signature RS256 : génération (aws-lc-rs), stockage chiffré en base, JWKS, rotation.

use std::collections::HashMap;
use std::sync::RwLock;

use anyhow::{Context, Result, anyhow};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::KeyPair as _;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, TokenData, Validation};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::config::{KEY_OVERLAP, KEY_ROTATION_AGE};
use crate::crypto::{Sealer, b64url, sha256};
use crate::db::{Db, now};

struct Active {
    kid: String,
    encoding: EncodingKey,
    created_at: i64,
}

struct Keys {
    active: Active,
    decoding: HashMap<String, DecodingKey>,
    jwks: Value,
}

pub struct KeyStore {
    sealer: Sealer,
    keys: RwLock<Keys>,
}

fn pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
        out.push('\n');
    }
    out.push_str("-----END PRIVATE KEY-----\n");
    out
}

/// Génère une paire RSA 3072 bits ; renvoie (kid, PKCS#8 DER, JWK public).
fn generate() -> Result<(String, Vec<u8>, Value)> {
    let kp = KeyPair::generate(KeySize::Rsa3072).map_err(|_| anyhow!("RSA key generation"))?;
    let pkcs8 = kp.as_der().map_err(|_| anyhow!("PKCS#8 export"))?.as_ref().to_vec();
    let public = kp.public_key();
    let n = b64url(public.modulus().big_endian_without_leading_zero());
    let e = b64url(public.exponent().big_endian_without_leading_zero());
    // kid = empreinte JWK (RFC 7638) : membres requis, ordre lexicographique, sans espaces
    let thumbprint = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
    let kid = b64url(&sha256(thumbprint.as_bytes()));
    let jwk = json!({"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": n, "e": e});
    Ok((kid, pkcs8, jwk))
}

struct Row {
    kid: String,
    private_enc: Vec<u8>,
    public_jwk: String,
    created_at: i64,
    retired_at: Option<i64>,
}

impl KeyStore {
    pub async fn load(db: &Db, master: &[u8]) -> Result<Self> {
        let sealer = Sealer::new(master, "signing-keys");
        let keys = Self::read(db, &sealer).await?;
        Ok(Self { sealer, keys: RwLock::new(keys) })
    }

    async fn read(db: &Db, sealer: &Sealer) -> Result<Keys> {
        let t = now();
        let mut rows: Vec<Row> = db
            .conn()
            .prepare(
                "SELECT kid, private_enc, public_jwk, created_at, retired_at FROM signing_keys
                 WHERE unpublish_at IS NULL OR unpublish_at > ? ORDER BY created_at DESC",
            )?
            .query_map([t], |r| {
                Ok(Row {
                    kid: r.get(0)?,
                    private_enc: r.get(1)?,
                    public_jwk: r.get(2)?,
                    created_at: r.get(3)?,
                    retired_at: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        if !rows.iter().any(|r| r.retired_at.is_none()) {
            Self::insert_new(db, sealer).await?;
            return Box::pin(Self::read(db, sealer)).await;
        }
        let mut decoding = HashMap::new();
        let mut jwks = vec![];
        let mut active = None;
        rows.sort_by_key(|r| std::cmp::Reverse(r.created_at));
        for r in rows {
            let jwk: Value = serde_json::from_str(&r.public_jwk)?;
            let (n, e) = (jwk["n"].as_str().unwrap_or_default(), jwk["e"].as_str().unwrap_or_default());
            decoding.insert(r.kid.clone(), DecodingKey::from_rsa_components(n, e).context("invalid JWK")?);
            jwks.push(jwk);
            if r.retired_at.is_none() && active.is_none() {
                let der = sealer
                    .open(r.kid.as_bytes(), &r.private_enc)
                    .context("unreadable signing key (was IDP_SECRET_KEY changed?)")?;
                let encoding = EncodingKey::from_rsa_pem(pem(&der).as_bytes()).context("invalid RSA private key")?;
                active = Some(Active { kid: r.kid, encoding, created_at: r.created_at });
            }
        }
        Ok(Keys { active: active.expect("active key checked"), decoding, jwks: json!({ "keys": jwks }) })
    }

    async fn insert_new(db: &Db, sealer: &Sealer) -> Result<String> {
        let (kid, pkcs8, jwk) = tokio::task::spawn_blocking(generate).await??;
        let enc = sealer.seal(kid.as_bytes(), &pkcs8)?;
        db.conn().execute(
            "INSERT INTO signing_keys (kid, private_enc, public_jwk, created_at) VALUES (?, ?, ?, ?)",
            rusqlite::params![kid, enc, jwk.to_string(), now()],
        )?;
        Ok(kid)
    }

    /// Nouvelle clé active ; l'ancienne reste publiée KEY_OVERLAP (jetons en cours encore vérifiables).
    pub async fn rotate(&self, db: &Db) -> Result<String> {
        let t = now();
        // Nouvelle clé générée d'abord (quelques centaines de ms) : retrait de l'ancienne et ajout dans la même transaction
        let (kid, pkcs8, jwk) = tokio::task::spawn_blocking(generate).await??;
        let enc = self.sealer.seal(kid.as_bytes(), &pkcs8)?;
        {
            let mut c = db.conn();
            let tx = c.transaction()?;
            tx.execute(
                "UPDATE signing_keys SET retired_at = ?, unpublish_at = ? WHERE retired_at IS NULL",
                [t, t + KEY_OVERLAP],
            )?;
            tx.execute(
                "INSERT INTO signing_keys (kid, private_enc, public_jwk, created_at) VALUES (?, ?, ?, ?)",
                rusqlite::params![kid, enc, jwk.to_string(), now()],
            )?;
            tx.commit()?;
        }
        self.reload(db).await?;
        Ok(kid)
    }

    pub async fn reload(&self, db: &Db) -> Result<()> {
        let keys = Self::read(db, &self.sealer).await?;
        *self.keys.write().expect("keys lock") = keys;
        Ok(())
    }

    /// Rotation automatique quand la clé active a plus de KEY_ROTATION_AGE ; retire aussi les clés dépubliées.
    pub async fn maintain(&self, db: &Db) -> Result<Option<String>> {
        let created = self.keys.read().expect("keys lock").active.created_at;
        if now() - created > KEY_ROTATION_AGE {
            return self.rotate(db).await.map(Some);
        }
        self.reload(db).await?;
        Ok(None)
    }

    pub fn jwks(&self) -> Value {
        self.keys.read().expect("keys lock").jwks.clone()
    }

    pub fn sign<T: Serialize>(&self, typ: &str, claims: &T) -> Result<String> {
        let keys = self.keys.read().expect("keys lock");
        let mut header = Header::new(Algorithm::RS256);
        header.typ = Some(typ.to_string());
        header.kid = Some(keys.active.kid.clone());
        jsonwebtoken::encode(&header, claims, &keys.active.encoding).context("JWT signature")
    }

    /// Vérifie signature (RS256 uniquement, clé désignée par `kid`) + règles de `validation`.
    pub fn verify<T: DeserializeOwned>(&self, token: &str, validation: &Validation) -> Result<TokenData<T>> {
        let header = jsonwebtoken::decode_header(token).context("JWT header")?;
        if header.alg != Algorithm::RS256 {
            return Err(anyhow!("algorithm refused"));
        }
        let kid = header.kid.ok_or_else(|| anyhow!("missing kid"))?;
        let keys = self.keys.read().expect("keys lock");
        let key = keys.decoding.get(&kid).ok_or_else(|| anyhow!("unknown kid"))?;
        let mut validation = validation.clone();
        validation.algorithms = vec![Algorithm::RS256];
        Ok(jsonwebtoken::decode::<T>(token, key, &validation)?)
    }

    pub fn header_typ(token: &str) -> Option<String> {
        jsonwebtoken::decode_header(token).ok().and_then(|h| h.typ)
    }
}
