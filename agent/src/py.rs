//! Sémantique Python reproduite pour rester identique à l'agent Python : arguments nommés (`**args`),
//! `str()`, `int()`, vérité d'une valeur, `splitlines()`, `strip()`, tranches `[-n:]` en caractères.

use crate::error::{OpError, Res, bail};
use serde_json::{Map, Value};

/// Argument absent, en trop ou du mauvais type : une faute de l'appelant, au texte technique (anglais dans les deux langues)
fn invalid(text: String) -> OpError {
    OpError::new("invalid_arguments", text)
}

/// Arguments d'une opération, comme les `**kwargs` d'une fonction Python à paramètres nommés fixes :
/// un argument inconnu ou un obligatoire manquant est une erreur (TypeError en Python → 400).
pub struct Kw {
    func: &'static str,
    map: Map<String, Value>,
}

impl Kw {
    pub fn new(func: &'static str, args: Map<String, Value>, params: &[&str]) -> Res<Kw> {
        if let Some(k) = args.keys().find(|k| !params.contains(&k.as_str())) {
            return Err(invalid(format!("{func}() got an unexpected keyword argument '{k}'")));
        }
        Ok(Kw { func, map: args })
    }

    /// Argument obligatoire (peut valoir null, comme `None` passé explicitement en Python).
    pub fn req(&self, name: &str) -> Res<&Value> {
        self.map.get(name).ok_or_else(|| invalid(format!("{}() missing 1 required positional argument: '{name}'", self.func)))
    }

    /// Argument de défaut `None` : absent ou null → None.
    pub fn opt(&self, name: &str) -> Option<&Value> {
        self.map.get(name).filter(|v| !v.is_null())
    }

    /// Argument à défaut non nul : absent → défaut ; null explicite → null (Python reçoit `None`, pas le défaut).
    pub fn or(&self, name: &str, default: Value) -> Value {
        self.map.get(name).cloned().unwrap_or(default)
    }
}

/// `str(x)` de Python pour une valeur JSON.
pub fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::String(s) => s.clone(),
        Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => i.to_string(),
            (_, Some(u), _) => u.to_string(),
            (_, _, Some(f)) => py_float(f),
            _ => n.to_string(),
        },
        other => other.to_string(),
    }
}

/// `repr(float)` de Python (cas courants).
pub fn py_float(f: f64) -> String {
    if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e16 {
        format!("{f:.1}")
    } else if f.is_nan() {
        "nan".into()
    } else if f.is_infinite() {
        if f > 0.0 { "inf".into() } else { "-inf".into() }
    } else {
        format!("{f}")
    }
}

fn not_int(kind: &str) -> OpError {
    invalid(format!("int() argument must be a string, a bytes-like object or a real number, not '{kind}'"))
}

/// `int(x)` de Python pour une valeur JSON.
pub fn py_int(v: &Value) -> Res<i64> {
    match v {
        Value::Bool(b) => Ok(*b as i64),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i)
            } else if let Some(f) = n.as_f64().filter(|f| f.is_finite() && f.abs() < 9.2e18) {
                Ok(f.trunc() as i64)
            } else {
                bail!(invalid_arguments, "entier hors limites : {n}", "integer out of range: {n}")
            }
        }
        Value::String(s) => {
            let t = py_strip(s).replace('_', "");
            let t = t.strip_prefix('+').unwrap_or(&t);
            t.parse::<i64>().map_err(|_| invalid(format!("invalid literal for int() with base 10: '{s}'")))
        }
        Value::Null => Err(not_int("NoneType")),
        Value::Array(_) => Err(not_int("list")),
        Value::Object(_) => Err(not_int("dict")),
    }
}

/// Vérité Python (`if x:`).
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// `str.strip()` de Python.
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(py_space)
}

/// `str.lstrip()` de Python.
pub fn py_lstrip(s: &str) -> &str {
    s.trim_start_matches(py_space)
}

/// `str.splitlines()` de Python (tous les séparateurs de ligne, pas d'élément vide final).
pub fn splitlines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let sep = matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if sep {
            out.push(&s[start..i]);
            let mut end = i + c.len_utf8();
            if c == '\r' && chars.peek().is_some_and(|(_, n)| *n == '\n') {
                chars.next();
                end += 1;
            }
            start = end;
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// `s[-n:]` de Python (en caractères, pas en octets).
pub fn tail_chars(s: &str, n: usize) -> &str {
    match s.char_indices().rev().nth(n.saturating_sub(1)) {
        Some((i, _)) if n > 0 => &s[i..],
        _ if n == 0 => "",
        _ => s,
    }
}

/// `s[:n]` de Python (en caractères).
pub fn head_chars(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// `s.partition(sep)` de Python.
pub fn partition<'a>(s: &'a str, sep: &str) -> (&'a str, bool, &'a str) {
    match s.split_once(sep) {
        Some((a, b)) => (a, true, b),
        None => (s, false, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn kwargs_comme_python() {
        let args = json!({"stack": "x", "foo": 1}).as_object().unwrap().clone();
        let e = Kw::new("op_stack_logs", args, &["stack", "service"]).err().unwrap();
        assert_eq!(e.0, "op_stack_logs() got an unexpected keyword argument 'foo'");
        let kw = Kw::new("op_x", json!({"a": null}).as_object().unwrap().clone(), &["a", "b", "c"]).unwrap();
        assert!(kw.opt("a").is_none());
        assert_eq!(kw.or("a", json!("add")), Value::Null);
        assert_eq!(kw.or("c", json!("add")), json!("add"));
        assert_eq!(kw.req("b").err().unwrap().0, "op_x() missing 1 required positional argument: 'b'");
    }

    #[test]
    fn conversions_python() {
        assert_eq!(py_str(&json!(true)), "True");
        assert_eq!(py_str(&json!(12)), "12");
        assert_eq!(py_str(&json!(1.0)), "1.0");
        assert_eq!(py_str(&json!(null)), "None");
        assert_eq!(py_int(&json!(" 300 ")).unwrap(), 300);
        assert_eq!(py_int(&json!(2.9)).unwrap(), 2);
        assert!(py_int(&json!("abc")).is_err());
        assert!(py_int(&json!(null)).is_err());
        assert!(!truthy(&json!("")) && !truthy(&json!(0)) && !truthy(&json!([])) && truthy(&json!("false")));
    }

    #[test]
    fn lignes_et_tranches() {
        assert_eq!(splitlines("a\r\nb\rc\n\nd\n"), vec!["a", "b", "c", "", "d"]);
        assert_eq!(splitlines(""), Vec::<&str>::new());
        assert_eq!(tail_chars("héllo", 3), "llo");
        assert_eq!(tail_chars("hé", 10), "hé");
        assert_eq!(tail_chars("abc", 0), "");
        assert_eq!(head_chars("héllo", 2), "hé");
        assert_eq!(py_strip("\x1c  a b \n"), "a b");
        assert_eq!(partition("k=v=w", "="), ("k", true, "v=w"));
    }
}
