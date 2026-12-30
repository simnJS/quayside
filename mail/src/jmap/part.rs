//! Parties MIME d'un message gardé : repérées une fois dans le message, puis décodées depuis le fichier par morceaux.

use mail_parser::Encoding;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

/// Lecture d'un morceau du fichier
const READ: usize = 64 << 10;
/// Au-delà, un texte quoted-printable sans fin de ligne est coupé où il est
const MAX_LINE: usize = 1 << 20;

/// Place d'un contenu dans le fichier d'un message
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Part {
    start: u64,
    /// Taille encodée
    len: u64,
    encoding: Encoding,
    /// Taille décodée
    pub size: usize,
}

impl Part {
    /// Fichier entier, tel quel
    pub fn whole(size: usize) -> Self {
        Self { start: 0, len: size as u64, encoding: Encoding::None, size }
    }
}

/// Repère des parties d'un message, dans l'ordre demandé (`None` = absente)
pub fn locate(raw: &[u8], ids: &[u32]) -> Vec<Option<Part>> {
    let Some(m) = crate::message::parser().parse(raw) else { return vec![None; ids.len()] };
    let place = |p: mail_parser::MessagePart| Part {
        start: u64::from(p.offset_body()),
        len: p.raw_body().len() as u64,
        encoding: p.encoding(),
        size: p.decoded_len(),
    };
    ids.iter().map(|id| m.part(*id).map(place)).collect()
}

/// Contenu décodé d'une partie, par morceaux
pub struct PartReader {
    file: io::Take<File>,
    encoding: Encoding,
    /// Lu, pas encore décodé
    pending: Vec<u8>,
}

impl PartReader {
    pub fn new(mut file: File, part: &Part) -> io::Result<Self> {
        file.seek(SeekFrom::Start(part.start))?;
        Ok(Self { file: file.take(part.len), encoding: part.encoding, pending: Vec::new() })
    }

    /// Morceau suivant, jamais vide ; `None` à la fin
    pub fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            let n = self.file.by_ref().take(READ as u64).read_to_end(&mut self.pending)?;
            let end = n == 0;
            let cut = if end { self.pending.len() } else { boundary(self.encoding, &self.pending) };
            let mut out = Vec::new();
            self.encoding.decode_append(&self.pending[..cut], &mut out);
            self.pending.drain(..cut);
            if !out.is_empty() {
                return Ok(Some(out));
            }
            if end {
                return Ok(None);
            }
        }
    }

    /// Ajoute tout le contenu à `out`
    pub fn read_into(mut self, out: &mut Vec<u8>) -> io::Result<()> {
        while let Some(c) = self.next_chunk()? {
            out.extend_from_slice(&c);
        }
        Ok(())
    }
}

/// Longueur du début de `raw` qui se décode sans la suite
fn boundary(encoding: Encoding, raw: &[u8]) -> usize {
    match encoding {
        Encoding::None => raw.len(),
        // Groupes de quatre symboles ; un `=` ferme le groupe en cours
        Encoding::Base64 => {
            let (mut group, mut cut) = (0, 0);
            for (i, b) in raw.iter().enumerate() {
                match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => group = (group + 1) % 4,
                    b'=' => group = 0,
                    _ => {}
                }
                if group == 0 {
                    cut = i + 1;
                }
            }
            cut
        }
        // Lignes entières : les espaces de fin de ligne et les coupures `=` en dépendent
        Encoding::QuotedPrintable => match raw.iter().rposition(|b| *b == b'\n') {
            Some(i) => i + 1,
            None if raw.len() > MAX_LINE => raw.len(),
            None => 0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testing::TempDir;

    fn read(d: &TempDir, raw: &[u8], part: &Part) -> Vec<u8> {
        let path = d.0.join("message");
        std::fs::write(&path, raw).unwrap();
        let mut out = Vec::new();
        PartReader::new(File::open(path).unwrap(), part).unwrap().read_into(&mut out).unwrap();
        out
    }

    /// Même contenu et même taille que le décodage d'un seul tenant, quel que soit l'endroit des coupures
    #[test]
    fn decode_comme_mail_parser() {
        let d = TempDir::new("part");
        let mut data = vec![0u8; 150_000];
        aws_lc_rs::rand::fill(&mut data).unwrap();
        let b64 = |line: usize, eol: &str| {
            use base64::Engine;
            let s = base64::engine::general_purpose::STANDARD.encode(&data);
            s.as_bytes().chunks(line).map(|l| std::str::from_utf8(l).unwrap()).collect::<Vec<_>>().join(eol)
        };
        let qp: String =
            data.iter().enumerate().map(|(i, b)| if i % 25 == 24 { "= \r\n".into() } else { format!("={b:02X}") }).collect();
        let accents = "Été =C3=A9t=C3=A9  \r\nfin de ligne =\r\nsuite\t\r\n".repeat(5_000);
        for (encoding, body) in [
            ("base64", b64(76, "\r\n")),
            ("base64", b64(75, "\n")),
            ("base64", b64(usize::MAX >> 1, "")),
            // Bourrage au milieu, caractères étrangers, fin tronquée
            ("base64", format!("{}\r\n-- \r\n{}", b64(76, "\r\n"), &b64(76, "\r\n")[..99_999])),
            ("quoted-printable", qp),
            ("quoted-printable", accents.clone()),
            ("8bit", accents),
            ("base64", String::new()),
        ] {
            let raw = format!(
                "Subject: s\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\ntexte\r\n--b\r\n\
                 Content-Type: application/pdf\r\nContent-Transfer-Encoding: {encoding}\r\n\r\n{body}\r\n--b--\r\n"
            );
            let m = crate::message::parser().parse(raw.as_bytes()).unwrap();
            let part = locate(raw.as_bytes(), &[2])[0].unwrap();
            let expected = m.part(2).unwrap().decoded().into_owned();
            assert_eq!(part.size, expected.len(), "{encoding}");
            assert!(read(&d, raw.as_bytes(), &part) == expected, "{encoding}, {} octets", expected.len());
            assert!(read(&d, raw.as_bytes(), &Part::whole(raw.len())) == raw.as_bytes());
        }
        assert_eq!(locate(b"Subject: s\r\n\r\nx", &[9, 0]).iter().map(Option::is_some).collect::<Vec<_>>(), [false, true]);
    }
}
