//! Lecture du contenu après DATA, octet par octet (RFC 5321 §4.1.1.4 et §4.5.2).
//!
//! Protection contre le SMTP smuggling : la fin du message n'est reconnue que sur `<CRLF>.<CRLF>` et tout LF
//! sans CR devant (ou CR sans LF derrière) est une faute qui coupe la session, comme `smtpd_forbid_bare_newline`
//! de Postfix. Un `.\n` ou un `\n.\r\n` glissé par un relais laxiste ne peut donc pas terminer un message pour en
//! commencer un autre. Points de tête retirés (« dot-stuffing »). Au-delà de la limite, la lecture continue
//! jusqu'à la fin sans rien garder (réponse 552 ensuite).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataError {
    /// LF sans CR devant
    BareLf,
    /// CR sans LF derrière
    BareCr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    /// Début de ligne (après CRLF, ou juste après la commande DATA)
    LineStart,
    /// Dans une ligne
    Mid,
    /// CR lu dans une ligne, LF attendu
    Cr,
    /// Ligne commencée par un point (retiré)
    Dot,
    /// `.` puis CR en début de ligne : LF attendu = fin du message
    DotCr,
}

pub struct DataParser {
    st: St,
    limit: usize,
    /// Taille du contenu (même au-delà de la limite)
    size: usize,
    /// Contenu abandonné (budget mémoire commun épuisé) : la lecture continue sans rien garder
    discarded: bool,
    pub out: Vec<u8>,
}

impl DataParser {
    /// Rien n'est alloué d'avance : le tampon grandit avec le contenu reçu
    pub fn new(limit: usize) -> Self {
        Self { st: St::LineStart, limit, size: 0, discarded: false, out: Vec::new() }
    }

    /// Taille au-delà de la limite (le contenu n'est plus gardé)
    pub fn too_big(&self) -> bool {
        self.size > self.limit
    }

    /// Ne garde plus rien de ce message (la fin est toujours cherchée)
    pub fn discard(&mut self) {
        self.discarded = true;
        self.out = Vec::new();
    }

    pub fn discarded(&self) -> bool {
        self.discarded
    }

    #[inline]
    fn push(&mut self, b: &[u8]) {
        self.size += b.len();
        if self.size <= self.limit && !self.discarded {
            // Croissance par quarts (pas de doublement), jamais au-delà de la limite : la mémoire réservée reste
            // proche de la taille réelle
            if self.out.len() + b.len() > self.out.capacity() {
                let more = b.len().max(self.out.capacity() / 4).max(16 * 1024);
                self.out.reserve_exact(more.min(self.limit - self.out.len()));
            }
            self.out.extend_from_slice(b);
        } else if self.out.capacity() > 0 {
            self.out = Vec::new();
        }
    }

    /// Consomme `input` ; `Some(n)` = fin du message trouvée après `n` octets (le reste appartient aux commandes
    /// suivantes), `None` = il en faut d'autres
    pub fn feed(&mut self, input: &[u8]) -> Result<Option<usize>, DataError> {
        let mut run_start = None::<usize>;
        for (i, &b) in input.iter().enumerate() {
            match self.st {
                St::Mid | St::LineStart if b != b'\r' && b != b'\n' && !(self.st == St::LineStart && b == b'.') => {
                    // Octets ordinaires : copiés par tranches
                    if run_start.is_none() {
                        run_start = Some(i);
                    }
                    self.st = St::Mid;
                    continue;
                }
                _ => {}
            }
            if let Some(s) = run_start.take() {
                self.push(&input[s..i]);
            }
            self.st = match (self.st, b) {
                (St::LineStart | St::Mid, b'\r') => St::Cr,
                (St::LineStart | St::Mid | St::Dot, b'\n') => return Err(DataError::BareLf),
                (St::LineStart, b'.') => St::Dot,
                (St::Cr, b'\n') => {
                    self.push(b"\r\n");
                    St::LineStart
                }
                (St::DotCr, b'\n') => return Ok(Some(i + 1)),
                (St::Cr | St::DotCr, _) => return Err(DataError::BareCr),
                (St::Dot, b'\r') => St::DotCr,
                (St::Dot, _) => {
                    self.push(&[b]);
                    St::Mid
                }
                (St::LineStart | St::Mid, _) => unreachable!("ordinary byte handled above"),
            };
        }
        if let Some(s) = run_start {
            self.push(&input[s..]);
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(input: &[u8], limit: usize) -> Result<(Vec<u8>, usize, bool), DataError> {
        let mut p = DataParser::new(limit);
        match p.feed(input)? {
            Some(n) => Ok((p.out.clone(), n, p.too_big())),
            None => panic!("fin non trouvée"),
        }
    }

    #[test]
    fn fin_et_points() {
        let (out, n, _) = all(b"Subject: a\r\n\r\n..point\r\n.\r\nQUIT\r\n", 100).unwrap();
        assert_eq!(out, b"Subject: a\r\n\r\n.point\r\n");
        assert_eq!(n, 26);
        // Message vide
        assert_eq!(all(b".\r\n", 10).unwrap().0, b"");
        // Point seul au milieu d'une ligne : pas une fin
        assert_eq!(all(b"a.b\r\n x.\r\n.\r\n", 100).unwrap().0, b"a.b\r\n x.\r\n");
    }

    #[test]
    fn decoupage_quelconque() {
        let msg = b"From: a@b.c\r\n\r\nligne 1\r\n..deux\r\n.\r\nRSET\r\n";
        for cut in 1..msg.len() {
            let mut p = DataParser::new(1000);
            let first = p.feed(&msg[..cut]).unwrap();
            let end = match first {
                Some(n) => n,
                None => cut + p.feed(&msg[cut..]).unwrap().expect("fin"),
            };
            assert_eq!(p.out, b"From: a@b.c\r\n\r\nligne 1\r\n.deux\r\n", "coupure {cut}");
            assert_eq!(&msg[end..], b"RSET\r\n");
        }
    }

    #[test]
    fn smuggling_refuse() {
        // Les fins « laxistes » des attaques de 2023 : <LF>.<LF>, <LF>.<CRLF>, <CRLF>.<LF>, <CR>.<CR>
        for bad in [&b"a\n.\nMAIL FROM:<x>\r\n"[..], b"a\n.\r\n", b"a\r\n.\nRCPT", b"a\r.\r", b"a\rb\r\n.\r\n", b".\n"] {
            let mut p = DataParser::new(1000);
            assert!(p.feed(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        let mut p = DataParser::new(1000);
        assert_eq!(p.feed(b"x\nyy"), Err(DataError::BareLf));
        let mut p = DataParser::new(1000);
        assert_eq!(p.feed(b"x\r"), Ok(None));
        assert_eq!(p.feed(b"y"), Err(DataError::BareCr));
    }

    #[test]
    fn limite() {
        let (out, _, big) = all(b"0123456789\r\n.\r\n", 5).unwrap();
        assert!(big && out.is_empty());
        let (out, _, big) = all(b"0123\r\n.\r\n", 6).unwrap();
        assert!(!big);
        assert_eq!(out, b"0123\r\n");
        // Abandon en cours de route : la fin est trouvée, rien n'est gardé
        let mut p = DataParser::new(1000);
        assert_eq!(p.out.capacity(), 0, "rien d'alloué avant le contenu");
        assert_eq!(p.feed(b"debut\r\n").unwrap(), None);
        assert!((7..=1000).contains(&p.out.capacity()), "jamais plus que la limite");
        p.discard();
        assert_eq!(p.feed(b"suite\r\n.\r\n").unwrap(), Some(10));
        assert!(p.discarded() && p.out.is_empty() && p.out.capacity() == 0);
    }
}
