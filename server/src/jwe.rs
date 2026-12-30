//! Cookies chiffrés : JWE compact `dir` + `A256GCM`, clé = SHA-256(SESSION_SECRET).
//! Même format que `jose` (EncryptJWT / jwtDecrypt) dans la version Next : les sessions ouvertes avant la
//! bascule restent valides.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Map, Value};

const HEADER: &str = r#"{"alg":"dir","enc":"A256GCM"}"#;

pub struct Sealer {
    key: LessSafeKey,
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl Sealer {
    pub fn new(secret: &str) -> Self {
        let k = digest(&SHA256, secret.as_bytes());
        Self { key: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, k.as_ref()).expect("clé AES-256")) }
    }

    /// Chiffre `claims` (objet JSON) avec `iat` et `exp` = maintenant + `max_age` secondes.
    pub fn seal(&self, claims: &Value, max_age: i64) -> String {
        let mut obj = claims.as_object().cloned().unwrap_or_else(Map::new);
        let iat = now();
        obj.insert("iat".into(), iat.into());
        obj.insert("exp".into(), (iat + max_age).into());
        let header = B64.encode(HEADER);
        let mut iv = [0u8; 12];
        SystemRandom::new().fill(&mut iv).expect("aléa système");
        let mut data = serde_json::to_vec(&Value::Object(obj)).expect("JSON");
        let tag = self
            .key
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(iv), Aad::from(header.as_bytes()), &mut data)
            .expect("chiffrement");
        format!("{header}..{}.{}.{}", B64.encode(iv), B64.encode(&data), B64.encode(tag.as_ref()))
    }

    /// Déchiffre et vérifie l'expiration ; None si invalide, falsifié ou expiré.
    pub fn unseal(&self, token: &str) -> Option<Map<String, Value>> {
        let parts: Vec<&str> = token.split('.').collect();
        let [header, key, iv, ct, tag] = parts.as_slice() else { return None };
        if !key.is_empty() {
            return None;
        }
        let h: Value = serde_json::from_slice(&B64.decode(header).ok()?).ok()?;
        if h.get("alg")?.as_str()? != "dir" || h.get("enc")?.as_str()? != "A256GCM" {
            return None;
        }
        let iv: [u8; 12] = B64.decode(iv).ok()?.try_into().ok()?;
        let mut buf = B64.decode(ct).ok()?;
        buf.extend_from_slice(&B64.decode(tag).ok()?);
        let plain = self.key.open_in_place(Nonce::assume_unique_for_key(iv), Aad::from(header.as_bytes()), &mut buf).ok()?;
        let claims: Map<String, Value> = serde_json::from_slice(plain).ok()?;
        let t = now();
        if claims.get("exp").and_then(Value::as_i64).is_some_and(|exp| exp <= t) {
            return None;
        }
        if claims.get("nbf").and_then(Value::as_i64).is_some_and(|nbf| nbf > t) {
            return None;
        }
        Some(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn aller_retour() {
        let s = Sealer::new("secret");
        let t = s.seal(&json!({"discordId": "123456789012345678", "idp": "rust"}), 60);
        let c = s.unseal(&t).unwrap();
        assert_eq!(c["discordId"], "123456789012345678");
        assert!(c["exp"].as_i64().unwrap() > now());
    }

    #[test]
    fn refuse_falsifie_expire_autre_cle() {
        let s = Sealer::new("secret");
        let t = s.seal(&json!({"a": 1}), 60);
        let mut bad = t.clone();
        bad.replace_range(bad.len() - 3.., "AAA");
        assert!(s.unseal(&bad).is_none());
        assert!(Sealer::new("autre").unseal(&t).is_none());
        assert!(s.unseal(&s.seal(&json!({"a": 1}), -1)).is_none());
        assert!(s.unseal("a.b.c").is_none());
    }

    /// Jeton produit par `jose` 6 (EncryptJWT, dir/A256GCM, clé sha256("session-secret")), exp en 2100
    #[test]
    fn compatible_jose() {
        let s = Sealer::new("session-secret");
        let t = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..q-_HMtUQao-WM-J_.HUnHs7g18irUL5zPbgS_GKlZNqnCzsOwZ_6sLU5mpMSDolpmxPMIkq53KY7WMZc8lMH__QcTGRgzMt8yWdLL-5uukHenaIEsc6imgf39nI1f.U9uY_yE-ijiL3pC5ixwBuQ";
        let c = s.unseal(t).expect("jeton jose refusé");
        assert_eq!(c["discordId"], "123456789012345678");
        assert_eq!(c["idp"], "rust");
    }
}
