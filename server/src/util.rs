use std::cmp::Ordering;

/// ID Discord : 15 à 21 chiffres
pub fn is_discord_id(s: &str) -> bool {
    (15..=21).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// Stable id of an account (OIDC `sub`): its Discord ID when it was created from Discord, `local-<32 hex>` for a local one
pub fn is_account_id(s: &str) -> bool {
    is_discord_id(s) || is_local_id(s)
}

pub fn is_local_id(s: &str) -> bool {
    s.strip_prefix("local-").is_some_and(|h| h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn fold(c: char) -> char {
    match c {
        'à' | 'â' | 'ä' | 'á' | 'ã' | 'å' | 'À' | 'Â' | 'Ä' | 'Á' | 'Ã' | 'Å' => 'a',
        'ç' | 'Ç' => 'c',
        'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => 'e',
        'î' | 'ï' | 'í' | 'ì' | 'Î' | 'Ï' | 'Í' | 'Ì' => 'i',
        'ô' | 'ö' | 'ó' | 'ò' | 'õ' | 'Ô' | 'Ö' | 'Ó' | 'Ò' | 'Õ' => 'o',
        'ù' | 'û' | 'ü' | 'ú' | 'Ù' | 'Û' | 'Ü' | 'Ú' => 'u',
        'ÿ' | 'Ÿ' => 'y',
        'ñ' | 'Ñ' => 'n',
        c => c.to_lowercase().next().unwrap_or(c),
    }
}

/// Classe de tri ICU : espaces < ponctuation < symboles < chiffres < lettres
fn class(c: char) -> u8 {
    if c.is_whitespace() {
        0
    } else if c.is_alphabetic() {
        4
    } else if c.is_ascii_digit() {
        3
    } else if "`^+<=>|~$".contains(c) {
        2
    } else {
        1
    }
}

/// Tri « à la française » (comme `localeCompare(…, "fr")` pour des noms et adresses) : classe de caractère et
/// lettres de base, puis accents/casse
pub fn cmp_fr(a: &str, b: &str) -> Ordering {
    let key = |s: &str| s.chars().map(|c| (class(c), fold(c))).collect::<Vec<_>>();
    key(a).cmp(&key(b)).then_with(|| {
        // À base égale : minuscules avant majuscules (ordre ICU)
        a.chars().map(|c| (c.is_uppercase(), c)).cmp(b.chars().map(|c| (c.is_uppercase(), c)))
    })
}

/// Échappe un JSON pour l'insérer dans une balise <script> (pas de `</script>`, ni `<!--`, ni U+2028/2029)
pub fn script_json(v: &serde_json::Value) -> String {
    serde_json::to_string(v)
        .unwrap_or_else(|_| "null".into())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert!(is_discord_id("123456789012345678"));
        assert!(!is_discord_id("12345678901"));
        assert!(!is_discord_id("12345678901234567a"));
        assert!(is_account_id("123456789012345678") && is_account_id("local-0123456789abcdef0123456789abcdef"));
        for bad in ["", "local-", "alice", "local-0123456789ABCDEF0123456789abcdef", "local-0123456789abcdef0123456789abcde/"] {
            assert!(!is_account_id(bad), "{bad}");
        }
    }

    #[test]
    fn tri() {
        let mut v = vec!["Élodie", "sandBOX", "Sandro Test", "alice", "Bob"];
        v.sort_by(|a, b| cmp_fr(a, b));
        assert_eq!(v, ["alice", "Bob", "Élodie", "sandBOX", "Sandro Test"]);
        let mut m = vec!["a1@x.fr", "a@x.fr", "contact@x.fr"];
        m.sort_by(|a, b| cmp_fr(a, b));
        assert_eq!(m, ["a@x.fr", "a1@x.fr", "contact@x.fr"]);
    }

    #[test]
    fn json_script() {
        let s = script_json(&serde_json::json!({"x": "</script><!--"}));
        assert!(!s.contains("</") && !s.contains("<!--"));
    }
}
