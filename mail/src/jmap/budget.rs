//! Poids d'une requête JMAP : tout ce qui est construit pour elle (réponses, valeurs tirées des références arrière)
//! est compté dans un même budget, avant d'être gardé.
//!
//! Le poids majore à la fois la place d'une valeur en mémoire et celle de son texte JSON.

use super::request::MethodError;
use crate::memory::{Claim, Refusal, Working};
use serde_json::Value;
use std::sync::Arc;

/// Budget d'une requête (une conversation de 500 messages de 100 Ko y tient)
pub const MAX_WEIGHT: usize = 64 << 20;

/// Une valeur, ou un élément de tableau
const NODE: usize = size_of::<Value>();
/// Un bloc d'objet : il contient au moins `PER_BLOCK` champs, sauf le dernier
const BLOCK: usize = 640;
const PER_BLOCK: usize = 6;
/// Coût fixe d'une chaîne allouée
const TEXT: usize = 16;

impl From<Refusal> for MethodError {
    fn from(e: Refusal) -> Self {
        let kind = match e {
            Refusal::TooLarge => "requestTooLarge",
            Refusal::Busy => super::request::UNAVAILABLE,
        };
        MethodError::with(kind, e.to_string())
    }
}

/// Poids encore disponible pour une requête. Tout ce qui est pris est aussi compté dans la mémoire commune (`Claim`)
/// et rendu quand le budget est abandonné. Une copie (`clone`) repart de la même limite sans rien tenir : elle compte
/// une construction intermédiaire, le temps qu'elle dure.
pub struct Budget {
    left: usize,
    taken: usize,
    claim: Option<Arc<Claim>>,
}

impl Clone for Budget {
    fn clone(&self) -> Self {
        Self { left: self.left, taken: 0, claim: self.claim.clone() }
    }
}

impl Drop for Budget {
    fn drop(&mut self) {
        if let Some(c) = &self.claim {
            c.give(self.taken);
        }
    }
}

impl Budget {
    /// Budget seul, sans mémoire commune
    #[cfg(test)]
    pub fn new(weight: usize) -> Self {
        Self { left: weight, taken: 0, claim: None }
    }

    pub fn within(weight: usize, claim: &Arc<Claim>) -> Self {
        Self { left: weight, taken: 0, claim: Some(claim.clone()) }
    }

    pub fn is_empty(&self) -> bool {
        self.left == 0
    }

    /// Mémoire de travail (message relu, copie…) : hors du poids de la réponse, mais dans la mémoire commune
    pub fn working(&self, n: usize) -> Result<Working, Refusal> {
        self.claim.as_ref().map_or_else(|| Ok(Working::free()), |c| c.working(n))
    }

    /// Retire `n` ; un refus ne retire rien
    pub fn take(&mut self, n: usize) -> Result<(), Refusal> {
        let left = self.left.checked_sub(n).ok_or(Refusal::TooLarge)?;
        if let Some(c) = &self.claim {
            c.take(n)?;
        }
        self.left = left;
        self.taken += n;
        Ok(())
    }

    /// Retire le poids d'un texte
    pub fn text(&mut self, s: &str) -> Result<(), Refusal> {
        self.take(text(s))
    }

    /// Retire `n` places de tableau
    pub fn nodes(&mut self, n: usize) -> Result<(), Refusal> {
        self.take(n.saturating_mul(NODE))
    }

    /// Retire le poids d'une valeur ; un refus ne retire rien, et arrête la pesée aussitôt
    pub fn charge(&mut self, v: &Value) -> Result<(), Refusal> {
        let mut scale = Scale(self.left);
        scale.weigh(v)?;
        self.take(self.left - scale.0)
    }

    /// Valeur gardée quoi qu'il arrive : le budget est vidé si elle le dépasse
    pub fn charge_always(&mut self, v: &Value) {
        if self.charge(v).is_err() {
            self.left = 0;
        }
    }
}

/// Poids d'une valeur
pub fn weight(v: &Value) -> usize {
    let mut scale = Scale(usize::MAX);
    let _ = scale.weigh(v);
    usize::MAX - scale.0
}

/// Poids d'un texte JSON une fois analysé, sans l'analyser ; refusé au-delà de `max`
pub fn json_weight(raw: &[u8], max: usize) -> Result<usize, Refusal> {
    let mut scale = Scale(max);
    scale.json_text(raw)?;
    Ok(max - scale.0)
}

/// Pesée : ce qui reste avant la limite
struct Scale(usize);

impl Scale {
    fn take(&mut self, n: usize) -> Result<(), Refusal> {
        self.0 = self.0.checked_sub(n).ok_or(Refusal::TooLarge)?;
        Ok(())
    }

    fn weigh(&mut self, v: &Value) -> Result<(), Refusal> {
        self.take(NODE)?;
        match v {
            Value::String(s) => self.take(text(s)),
            Value::Array(a) => {
                self.take(a.len().saturating_mul(NODE))?;
                a.iter().try_for_each(|x| self.weigh(x))
            }
            Value::Object(o) => {
                self.take(o.len().div_ceil(PER_BLOCK) * BLOCK)?;
                o.iter().try_for_each(|(k, x)| {
                    self.take(text(k))?;
                    self.weigh(x)
                })
            }
            _ => Ok(()),
        }
    }

    fn json_text(&mut self, raw: &[u8]) -> Result<(), Refusal> {
        let mut bytes = raw.iter();
        while let Some(b) = bytes.next() {
            match b {
                b'"' => {
                    let mut n = TEXT;
                    while let Some(c) = bytes.next() {
                        match c {
                            b'"' => break,
                            b'\\' => {
                                bytes.next();
                            }
                            _ => {}
                        }
                        n += 1;
                    }
                    self.take(n)?;
                }
                b'{' => self.take(BLOCK)?,
                b'[' => self.take(4 * NODE)?,
                b',' => self.take(BLOCK / PER_BLOCK)?,
                _ => {}
            }
        }
        Ok(())
    }
}

/// Longueur du texte JSON d'une chaîne (échappements compris), plus son coût fixe
fn text(s: &str) -> usize {
    let escaped = |b: u8| match b {
        b'"' | b'\\' | b'\n' | b'\r' | b'\t' => 2,
        0..0x20 => 6,
        _ => 1,
    };
    TEXT + s.bytes().map(escaped).sum::<usize>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn le_poids_majore_le_texte_json() {
        for v in [
            json!(null),
            json!("a\u{1}\"\\\n é"),
            json!([[], [], [0, 1.5, true]]),
            json!({ "a": { "b": [{ "c": "d" }, {}] }, "e\u{2}": null }),
            Value::Object((0..100).map(|i| (i.to_string(), json!(i))).collect()),
        ] {
            assert!(weight(&v) >= v.to_string().len(), "{v}");
        }
    }

    #[test]
    fn un_refus_ne_retire_rien() {
        let v = json!({ "a": ["x".repeat(100), "y"] });
        let w = weight(&v);
        let mut b = Budget::new(w - 1);
        assert_eq!(b.charge(&v), Err(Refusal::TooLarge));
        assert_eq!(b.left, w - 1);
        let mut b = Budget::new(w);
        assert_eq!(b.charge(&v), Ok(()));
        assert!(b.is_empty());
        let mut b = Budget::new(w - 1);
        b.charge_always(&v);
        assert!(b.is_empty());
    }

    #[test]
    fn texte_pese_avant_analyse() {
        let spent = |raw: &str| json_weight(raw.as_bytes(), usize::MAX).unwrap();
        // La ponctuation d'une chaîne n'est que du texte
        assert_eq!(spent(r#""{[,\"{[,""#), TEXT + 7);
        assert_eq!(spent(r#"{"a":[1,2]}"#), BLOCK + TEXT + 1 + 4 * NODE + BLOCK / PER_BLOCK);
        assert_eq!(json_weight(b"[{},{},{}]", BLOCK * 3 - 1), Err(Refusal::TooLarge));
    }

    /// Ce qu'un budget prend est compté dans la mémoire commune, copies comprises, et rendu avec lui
    #[test]
    fn budget_dans_la_memoire_commune() {
        let memory = Arc::new(crate::memory::Allowance::default());
        let claim = memory.claim("a");
        let mut b = Budget::within(MAX_WEIGHT, &claim);
        b.take(1 << 20).unwrap();
        let mut copy = b.clone();
        copy.take(2 << 20).unwrap();
        assert_eq!(memory.used("a").0, 3 << 20);
        drop(copy);
        claim.settle();
        assert_eq!(memory.used("a").0, 1 << 20);
        drop(b);
        claim.settle();
        assert_eq!(memory.used("a").0, 0);
    }
}
