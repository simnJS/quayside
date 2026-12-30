//! Primitives : uniquement aws-lc-rs (aléa, SHA-256, HKDF, AES-256-GCM, comparaison en temps constant).

use anyhow::{Result, anyhow};
use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::{digest, hkdf, rand};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::fill(&mut buf).expect("system random generator unavailable");
    buf
}

/// Jeton opaque : 256 bits d'aléa, base64url sans padding (43 caractères).
pub fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, data).as_ref().to_vec()
}

/// Empreinte stockée en base pour un secret opaque (session, code, jeton…).
pub fn token_hash(token: &str) -> Vec<u8> {
    sha256(token.as_bytes())
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

pub fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// PKCE S256 (RFC 7636) : BASE64URL(SHA256(verifier)) comparé en temps constant au challenge.
pub fn pkce_s256_matches(verifier: &str, challenge: &str) -> bool {
    let computed = b64url(&sha256(verifier.as_bytes()));
    ct_eq(computed.as_bytes(), challenge.as_bytes())
}

/// 43 à 128 caractères non réservés (RFC 7636 §4.1), pour le verifier comme pour le challenge.
pub fn is_pkce_value(v: &str) -> bool {
    (43..=128).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// Sous-clé indépendante dérivée de la clé maîtresse (HKDF-SHA256), une par usage.
pub fn derive_key(master: &[u8], info: &str, len: usize) -> Vec<u8> {
    // DO NOT CHANGE this salt, whatever the product is called: every key derives from it. Another value makes the signing
    // keys and hub credentials in existing databases unreadable (refusal to start) and every session cookie invalid.
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"simnjs-idp").extract(master);
    let info = [info.as_bytes()];
    let okm = prk.expand(&info, Len(len)).expect("valid HKDF length");
    let mut out = vec![0u8; len];
    okm.fill(&mut out).expect("valid HKDF length");
    out
}

/// Chiffrement authentifié (AES-256-GCM, nonce aléatoire) : nonce || chiffré || tag.
pub struct Sealer(RandomizedNonceKey);

impl Sealer {
    pub fn new(master: &[u8], purpose: &str) -> Self {
        let key = derive_key(master, purpose, 32);
        Self(RandomizedNonceKey::new(&AES_256_GCM, &key).expect("valid AES-256 key"))
    }

    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut data = plaintext.to_vec();
        let nonce = self.0.seal_in_place_append_tag(Aad::from(aad), &mut data).map_err(|_| anyhow!("encryption"))?;
        let mut out = nonce.as_ref().to_vec();
        out.extend_from_slice(&data);
        Ok(out)
    }

    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < NONCE_LEN {
            return Err(anyhow!("truncated sealed data"));
        }
        let (nonce, rest) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("nonce"))?;
        let mut data = rest.to_vec();
        let plain = self
            .0
            .open_in_place(nonce, Aad::from(aad), &mut data)
            .map_err(|_| anyhow!("decryption: wrong key or corrupted data"))?;
        Ok(plain.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_rfc7636_vector() {
        // Exemple de l'annexe B de la RFC 7636
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert!(pkce_s256_matches(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
        assert!(!pkce_s256_matches(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN"));
        assert!(is_pkce_value(verifier));
        assert!(!is_pkce_value("trop-court"));
        assert!(!is_pkce_value(&"a".repeat(129)));
        assert!(!is_pkce_value(&format!("{}+", "a".repeat(43))));
    }

    #[test]
    fn tokens_are_unique_and_long() {
        let a = random_token();
        assert_eq!(a.len(), 43);
        assert_ne!(a, random_token());
    }

    #[test]
    fn sealer_roundtrip_and_tamper() {
        let s = Sealer::new(&[7u8; 32], "test");
        let sealed = s.seal(b"kid1", b"secret").unwrap();
        assert_eq!(s.open(b"kid1", &sealed).unwrap(), b"secret");
        assert!(s.open(b"kid2", &sealed).is_err(), "AAD différente refusée");
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(s.open(b"kid1", &bad).is_err(), "tag altéré refusé");
        assert!(Sealer::new(&[8u8; 32], "test").open(b"kid1", &sealed).is_err(), "autre clé refusée");
    }

    /// Value computed before the hub was open-sourced: changing the salt or the derivation breaks every existing install.
    #[test]
    fn key_derivation_is_frozen() {
        let hex: String = derive_key(&[42u8; 48], "signing-keys", 32).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "e2d40d90f67bf40fdfb279c77bff341ea4a42a8eaf7603102308bfd398510096");
    }

    #[test]
    fn derived_keys_differ_by_purpose() {
        assert_ne!(derive_key(&[1u8; 32], "a", 32), derive_key(&[1u8; 32], "b", 32));
    }
}
