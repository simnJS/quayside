//! Valeur JSON qui garde l'ordre des clés (comme les dict Python) : réponses de Stalwart, dont l'ordre des
//! alias et des partages est repris tel quel dans `mail_list` et réécrit par `mail_alias`.

use indexmap::IndexMap;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use serde_json::{Number, Value};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Default)]
pub enum OValue {
    #[default]
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<OValue>),
    Object(IndexMap<String, OValue>),
}

pub type OMap = IndexMap<String, OValue>;

static NULL: OValue = OValue::Null;

impl OValue {
    pub fn get(&self, key: &str) -> &OValue {
        match self {
            OValue::Object(m) => m.get(key).unwrap_or(&NULL),
            _ => &NULL,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            OValue::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn str_or<'a>(&'a self, default: &'a str) -> &'a str {
        self.as_str().unwrap_or(default)
    }
    pub fn as_object(&self) -> Option<&OMap> {
        match self {
            OValue::Object(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&Vec<OValue>> {
        match self {
            OValue::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            OValue::Number(n) => n.as_i64(),
            _ => None,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, OValue::Null)
    }
    /// Vérité Python (`x or {}`).
    pub fn truthy(&self) -> bool {
        match self {
            OValue::Null => false,
            OValue::Bool(b) => *b,
            OValue::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
            OValue::String(s) => !s.is_empty(),
            OValue::Array(a) => !a.is_empty(),
            OValue::Object(o) => !o.is_empty(),
        }
    }
    /// Objet vide si la valeur n'est pas un objet non vide (`x.get(k) or {}`).
    pub fn obj_or_empty(&self) -> OMap {
        match self {
            OValue::Object(m) => m.clone(),
            _ => OMap::new(),
        }
    }
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

impl From<&Value> for OValue {
    fn from(v: &Value) -> Self {
        match v {
            Value::Null => OValue::Null,
            Value::Bool(b) => OValue::Bool(*b),
            Value::Number(n) => OValue::Number(n.clone()),
            Value::String(s) => OValue::String(s.clone()),
            Value::Array(a) => OValue::Array(a.iter().map(OValue::from).collect()),
            Value::Object(m) => OValue::Object(m.iter().map(|(k, v)| (k.clone(), OValue::from(v))).collect()),
        }
    }
}

impl From<&str> for OValue {
    fn from(s: &str) -> Self {
        OValue::String(s.to_string())
    }
}

impl From<String> for OValue {
    fn from(s: String) -> Self {
        OValue::String(s)
    }
}

impl From<bool> for OValue {
    fn from(b: bool) -> Self {
        OValue::Bool(b)
    }
}

impl From<Vec<OValue>> for OValue {
    fn from(a: Vec<OValue>) -> Self {
        OValue::Array(a)
    }
}

impl From<OMap> for OValue {
    fn from(m: OMap) -> Self {
        OValue::Object(m)
    }
}

impl Serialize for OValue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            OValue::Null => s.serialize_unit(),
            OValue::Bool(b) => s.serialize_bool(*b),
            OValue::Number(n) => n.serialize(s),
            OValue::String(v) => s.serialize_str(v),
            OValue::Array(a) => {
                let mut seq = s.serialize_seq(Some(a.len()))?;
                for v in a {
                    seq.serialize_element(v)?;
                }
                seq.end()
            }
            OValue::Object(m) => {
                let mut map = s.serialize_map(Some(m.len()))?;
                for (k, v) in m {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

struct OVisitor;

impl<'de> Visitor<'de> for OVisitor {
    type Value = OValue;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&crate::i18n::t!("une valeur JSON", "a JSON value"))
    }
    fn visit_bool<E>(self, v: bool) -> Result<OValue, E> {
        Ok(OValue::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<OValue, E> {
        Ok(OValue::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<OValue, E> {
        Ok(OValue::Number(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<OValue, E> {
        Ok(Number::from_f64(v).map(OValue::Number).unwrap_or(OValue::Null))
    }
    fn visit_str<E>(self, v: &str) -> Result<OValue, E> {
        Ok(OValue::String(v.to_string()))
    }
    fn visit_string<E>(self, v: String) -> Result<OValue, E> {
        Ok(OValue::String(v))
    }
    fn visit_none<E>(self) -> Result<OValue, E> {
        Ok(OValue::Null)
    }
    fn visit_unit<E>(self) -> Result<OValue, E> {
        Ok(OValue::Null)
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<OValue, D::Error> {
        Deserialize::deserialize(d)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<OValue, A::Error> {
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(v) = seq.next_element()? {
            out.push(v);
        }
        Ok(OValue::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<OValue, A::Error> {
        let mut out = OMap::with_capacity(map.size_hint().unwrap_or(0));
        while let Some((k, v)) = map.next_entry::<String, OValue>()? {
            out.insert(k, v);
        }
        Ok(OValue::Object(out))
    }
}

impl<'de> Deserialize<'de> for OValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<OValue, D::Error> {
        d.deserialize_any(OVisitor)
    }
}

/// Construit un objet ordonné : `omap! { "a" => x, "b" => y }`.
macro_rules! omap {
    ($($k:expr => $v:expr),* $(,)?) => {{
        #[allow(unused_mut)]
        let mut m = $crate::ojson::OMap::new();
        $( m.insert($k.to_string(), $crate::ojson::OValue::from($v)); )*
        m
    }};
}
pub(crate) use omap;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordre_des_cles_garde() {
        let v: OValue = serde_json::from_str(r#"{"z": 1, "a": {"10": "x", "2": "y"}, "m": [true, null, 1.5]}"#).unwrap();
        assert_eq!(serde_json::to_string(&v).unwrap(), r#"{"z":1,"a":{"10":"x","2":"y"},"m":[true,null,1.5]}"#);
        let keys: Vec<_> = v.get("a").as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, vec!["10", "2"]);
        assert!(v.get("absent").is_null());
    }
}
