//! Identifiants JMAP : entiers SQLite écrits en base 32 (minuscules) précédés d'une lettre de type
//! (`m` dossier, `e` message, `t` fil, `i` identité, `s` envoi). Les comptes gardent un identifiant texte
//! (repris de Stalwart à la migration : « p », « bk »…). Blobs : `b` + SHA-256 hexadécimal, `_<partie>` pour
//! une partie MIME d'un message.

const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

pub fn enc(prefix: char, n: i64) -> String {
    let mut n = n as u64;
    let mut out = Vec::with_capacity(14);
    loop {
        out.push(ALPHABET[(n & 31) as usize]);
        n >>= 5;
        if n == 0 {
            break;
        }
    }
    out.push(prefix as u8);
    out.reverse();
    String::from_utf8(out).expect("ascii")
}

pub fn dec(prefix: char, s: &str) -> Option<i64> {
    let rest = s.strip_prefix(prefix)?;
    if rest.is_empty() || rest.len() > 13 {
        return None;
    }
    let mut n: u64 = 0;
    for b in rest.bytes() {
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'v' => b - b'a' + 10,
            _ => return None,
        };
        n = n.checked_mul(32)?.checked_add(v as u64)?;
    }
    i64::try_from(n).ok()
}

pub fn mailbox(n: i64) -> String {
    enc('m', n)
}
pub fn email(n: i64) -> String {
    enc('e', n)
}
pub fn thread(n: i64) -> String {
    enc('t', n)
}
pub fn identity(n: i64) -> String {
    enc('i', n)
}
pub fn submission(n: i64) -> String {
    enc('s', n)
}

/// Blob JMAP d'un contenu entier (message, pièce envoyée)
pub fn blob(hash: &str) -> String {
    format!("b{hash}")
}

/// Blob JMAP d'une partie MIME d'un message (`partId` de mail-parser)
pub fn part_blob(hash: &str, part: u32) -> String {
    format!("b{hash}_{part}")
}

/// (hash, partie éventuelle) d'un identifiant de blob ; refuse tout ce qui n'est pas du hex de 64 caractères
pub fn parse_blob(s: &str) -> Option<(String, Option<u32>)> {
    let rest = s.strip_prefix('b')?;
    let (hash, part) = match rest.split_once('_') {
        Some((h, p)) => (h, Some(p.parse().ok()?)),
        None => (rest, None),
    };
    (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())).then(|| (hash.to_string(), part))
}

/// Identifiant de compte acceptable (lettres minuscules et chiffres, comme Stalwart)
pub fn valid_account(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour() {
        for n in [0, 1, 31, 32, 1023, 123_456_789, i64::MAX] {
            assert_eq!(dec('e', &enc('e', n)), Some(n), "{n}");
        }
        assert_eq!(enc('m', 0), "m0");
        assert_eq!(enc('m', 33), "m11");
        assert_eq!(dec('m', "e1"), None);
        assert_eq!(dec('m', "m"), None);
        assert_eq!(dec('m', "mZ"), None);
        let h = "a".repeat(64);
        assert_eq!(parse_blob(&blob(&h)), Some((h.clone(), None)));
        assert_eq!(parse_blob(&part_blob(&h, 3)), Some((h.clone(), Some(3))));
        assert_eq!(parse_blob("b../etc"), None);
        assert_eq!(parse_blob(&format!("b{}", "A".repeat(64))), None);
        assert!(valid_account("bk") && valid_account("p") && !valid_account("a-b") && !valid_account(""));
    }
}
