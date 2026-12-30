//! Règles de routage de Traefik v3 (`Host(`…`) && PathPrefix(`…`)`) : analyse et évaluation, fidèles à Traefik 3.7
//! (`pkg/rules/parser.go`, `pkg/muxer/http/{mux,matcher}.go`, `github.com/vulcand/predicate`).
//!
//! Syntaxe : Traefik passe la règle à `go/parser` (expression Go) ; on en accepte le même sous-ensemble. Des appels de
//! matchers dont les arguments sont des chaînes Go (`` `brute` `` ou `"interprétée"` avec les échappements Go),
//! combinés par `&&`, `||`, `!` et des parenthèses (`!` avant `&&`, `&&` avant `||`). Un nom de matcher s'écrit comme
//! dans la doc (`PathPrefix`), en minuscules, en majuscules ou avec la seule initiale en majuscule (`Pathprefix`).
//! Commentaires et retours à la ligne suivent Go : un retour à la ligne après `)` ou une chaîne termine la règle.
//!
//! Sémantique (Traefik 3.7 sans `hostResolver`) :
//! - `Host` : insensible à la casse, sans port, point final toléré des deux côtés, `*.exemple.fr` = un niveau de
//!   sous-domaine, `*` = tout hôte ; ASCII seulement (punycode pour un nom accentué).
//! - `HostRegexp` : regex sur l'hôte en minuscules sans port. Vraie aussi pour tout hôte si la regex accepte la
//!   chaîne vide : Traefik la teste en plus sur le nom « aplati » par CNAME, vide sans `hostResolver`.
//! - `Path`, `PathPrefix`, `PathRegexp` : sur le chemin de routage de Traefik (`routing_path`) : chemin brut où chaque
//!   `%XX` est décodé, sauf les caractères réservés (`%2F`, `%3F`, `%25`…, gardés encodés en majuscules) ; sensibles
//!   à la casse. Vérifié sur Traefik 3.7 : `/api/%73end` est pris par ``Path(`/api/send`)``, `/api%2Fsend` ne l'est pas.
//! - `Method` : méthode reçue, telle quelle, égale à l'argument mis en majuscules.
//! - `Header`, `HeaderRegexp` : une des valeurs (une par ligne d'en-tête) égale ou acceptée, sensible à la casse ;
//!   jamais vrai pour `Host` et `Transfer-Encoding`, que Go retire des en-têtes.
//! - `Query`, `QueryRegexp` : paramètres décodés comme `url.ParseQuery` (`&` et `;` séparent, `+` = espace, paire mal
//!   encodée ignorée) ; ``Query(`k`)`` seul = `k` présent avec une valeur vide (`?k` ou `?k=`).
//! - `ClientIP` : une IP ou une plage CIDR ; une IPv4 et sa forme IPv6 `::ffff:a.b.c.d` sont confondues.
//! - Regex : syntaxe Go (RE2), traduite pour la crate `regex` là où elles diffèrent (`\d`, `\w`, `\s`, `\b` en ASCII,
//!   `{` littéral hors répétition, opérateurs de classe propres à Rust neutralisés…), compilées une fois à l'analyse,
//!   non ancrées sauf `^`/`$`.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use http::header::HeaderName;
use http::{HeaderMap, Method};
use regex::Regex;

/// Ce qu'une règle peut regarder d'une requête (déjà normalisée par le serveur)
pub struct ReqView<'a> {
    /// Hôte demandé : minuscules, sans port (en-tête Host ou :authority)
    pub host: &'a str,
    /// Chemin décodé (équivalent de `req.URL.Path` en Go), après nettoyage (`..`, `.`, `//`). Les matchers de chemin
    /// ne s'en servent pas : Traefik route sur le chemin brut partiellement décodé, tiré de `raw_path`.
    pub path: &'a str,
    /// Chemin brut nettoyé, encodages `%2F` etc. conservés (ce qui est transmis à l'app)
    pub raw_path: &'a str,
    /// Query brute, sans `?`
    pub query: Option<&'a str>,
    pub method: &'a Method,
    pub headers: &'a HeaderMap,
    /// IP réelle du client (voir `req::Ctx::client_ip`)
    pub client_ip: IpAddr,
}

/// Règle analysée
#[derive(Debug, Clone)]
pub struct Rule {
    src_len: usize,
    expr: Expr,
}

impl Rule {
    /// Analyse une règle ; erreur lisible (en français) si la syntaxe ou un matcher est invalide
    pub fn parse(src: &str) -> Result<Rule, String> {
        let expr = Parser::new(src).rule()?;
        Ok(Rule { src_len: src.len(), expr })
    }

    /// Priorité implicite de Traefik : longueur de la règle telle qu'écrite, en octets (`len(rule)` en Go)
    pub fn default_priority(&self) -> i64 {
        self.src_len as i64
    }

    /// La requête satisfait-elle la règle ? N'alloue que pour un chemin contenant un `%XX`, ou une query encodée
    pub fn matches(&self, req: &ReqView<'_>) -> bool {
        self.expr.eval(&Ctx { req, routing_path: OnceCell::new() })
    }

    /// Hôtes littéraux des matchers `Host(…)` non niés (minuscules, dans l'ordre, sans doublon), pour les certificats,
    /// comme `ParseDomains` de Traefik : un `!` s'applique par De Morgan (`!(Host(a) || Host(b))` n'en donne aucun),
    /// `HostRegexp` n'en donne aucun. Tels qu'écrits : `*.exemple.fr`, `*`, ou un point final sont possibles (Traefik
    /// retire le point final et refuse `*` au moment de demander le certificat).
    pub fn hosts(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.expr.positive_hosts(&mut out);
        out
    }
}

/// Arbre de la règle. Comme Traefik (`rules.invert`), `!` est poussé jusqu'aux matchers par les lois de De Morgan.
#[derive(Debug, Clone)]
enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Leaf { not: bool, m: Matcher },
}

impl Expr {
    fn join(and: bool, a: Expr, b: Expr) -> Expr {
        let mut v = match a {
            Expr::And(v) if and => v,
            Expr::Or(v) if !and => v,
            a => vec![a],
        };
        match b {
            Expr::And(w) if and => v.extend(w),
            Expr::Or(w) if !and => v.extend(w),
            b => v.push(b),
        }
        if and { Expr::And(v) } else { Expr::Or(v) }
    }

    fn negate(self) -> Expr {
        match self {
            Expr::And(v) => Expr::Or(v.into_iter().map(Expr::negate).collect()),
            Expr::Or(v) => Expr::And(v.into_iter().map(Expr::negate).collect()),
            Expr::Leaf { not, m } => Expr::Leaf { not: !not, m },
        }
    }

    fn eval(&self, cx: &Ctx<'_, '_>) -> bool {
        match self {
            Expr::And(v) => v.iter().all(|e| e.eval(cx)),
            Expr::Or(v) => v.iter().any(|e| e.eval(cx)),
            Expr::Leaf { not, m } => m.matches(cx) != *not,
        }
    }

    fn positive_hosts(&self, out: &mut Vec<String>) {
        match self {
            Expr::And(v) | Expr::Or(v) => v.iter().for_each(|e| e.positive_hosts(out)),
            Expr::Leaf { not: false, m: Matcher::Host(h) } if !out.contains(h) => out.push(h.clone()),
            Expr::Leaf { .. } => {}
        }
    }
}

/// Requête en cours d'évaluation ; le chemin de routage n'est calculé qu'au premier matcher de chemin
struct Ctx<'r, 'a> {
    req: &'r ReqView<'a>,
    routing_path: OnceCell<Cow<'a, [u8]>>,
}

impl Ctx<'_, '_> {
    fn path(&self) -> &[u8] {
        self.routing_path.get_or_init(|| routing_path(self.req.raw_path))
    }
}

#[derive(Debug, Clone)]
enum Matcher {
    /// En minuscules ; `*` = tout hôte, `*.x` = un sous-domaine de `x`
    Host(String),
    /// `empty` : la regex accepte la chaîne vide, donc tout hôte (voir l'en-tête du module)
    HostRegexp {
        re: Regex,
        empty: bool,
    },
    Path(Vec<u8>),
    PathPrefix(Vec<u8>),
    PathRegexp(Regex),
    /// En majuscules
    Method(String),
    /// `name` : `None` si l'en-tête ne peut jamais être vu (nom invalide, `Host`, `Transfer-Encoding`)
    Header {
        name: Option<HeaderName>,
        value: Vec<u8>,
    },
    HeaderRegexp {
        name: Option<HeaderName>,
        re: Regex,
    },
    Query {
        key: Vec<u8>,
        value: Vec<u8>,
    },
    QueryRegexp {
        key: Vec<u8>,
        re: Regex,
    },
    ClientIp(IpNet),
}

/// Matchers de Traefik v3 et nombres d'arguments acceptés
const MATCHERS: [(&str, &[usize]); 11] = [
    ("Host", &[1]),
    ("HostRegexp", &[1]),
    ("Path", &[1]),
    ("PathPrefix", &[1]),
    ("PathRegexp", &[1]),
    ("Method", &[1]),
    ("Header", &[2]),
    ("HeaderRegexp", &[2]),
    ("Query", &[1, 2]),
    ("QueryRegexp", &[1, 2]),
    ("ClientIP", &[1]),
];

impl Matcher {
    /// Construit un matcher comme `addRule` de Traefik : arguments présents et non vides, nombre, puis contrôles propres
    fn build(name: &str, args: Vec<Vec<u8>>) -> Result<Matcher, String> {
        let Some(&(m, counts)) = MATCHERS.iter().find(|(m, _)| {
            let title = format!("{}{}", &m[..1], m[1..].to_ascii_lowercase());
            name == *m || name == m.to_ascii_lowercase() || name == m.to_ascii_uppercase() || name == title
        }) else {
            let known = MATCHERS.map(|(m, _)| m).join(", ");
            let v2 = ["hostheader", "headers", "headersregexp"].contains(&name.to_ascii_lowercase().as_str());
            let hint = if v2 { " (Traefik v2 matcher, not supported)" } else { "" };
            return Err(format!("unknown matcher \"{name}\"{hint}; known: {known}"));
        };
        if args.is_empty() {
            return Err(format!("{m}: no argument"));
        }
        if args.iter().any(Vec::is_empty) {
            return Err(format!("{m}: empty argument"));
        }
        if !counts.contains(&args.len()) {
            let want = counts.iter().map(usize::to_string).collect::<Vec<_>>().join(" or ");
            let n = args.len();
            return Err(format!("{m}: {n} argument{} instead of {want}", if n > 1 { "s" } else { "" }));
        }
        let mut args = args.into_iter();
        let mut arg = || args.next().unwrap_or_default();
        Ok(match m {
            "Host" => {
                let h = arg();
                if !h.is_ascii() {
                    let h = String::from_utf8_lossy(&h);
                    return Err(format!("Host: \"{h}\" is not ASCII (write an internationalised name in punycode, xn--…)"));
                }
                Matcher::Host(String::from_utf8_lossy(&h).to_ascii_lowercase())
            }
            "HostRegexp" => {
                let p = arg();
                if !p.is_ascii() {
                    return Err(format!("HostRegexp: \"{}\" is not ASCII", String::from_utf8_lossy(&p)));
                }
                let re = go_regex(m, &p)?;
                Matcher::HostRegexp { empty: re.is_match(""), re }
            }
            "Path" | "PathPrefix" => {
                let p = arg();
                if !p.starts_with(b"/") {
                    return Err(format!("{m}: path \"{}\" must start with \"/\"", String::from_utf8_lossy(&p)));
                }
                if m == "Path" { Matcher::Path(p) } else { Matcher::PathPrefix(p) }
            }
            "PathRegexp" => Matcher::PathRegexp(go_regex(m, &arg())?),
            "Method" => Matcher::Method(String::from_utf8_lossy(&arg()).to_uppercase()),
            "Header" => Matcher::Header { name: header_name(&arg()), value: arg() },
            "HeaderRegexp" => Matcher::HeaderRegexp { name: header_name(&arg()), re: go_regex(m, &arg())? },
            "Query" => Matcher::Query { key: arg(), value: arg() },
            "QueryRegexp" => {
                let key = arg();
                match args.next() {
                    Some(p) => Matcher::QueryRegexp { key, re: go_regex(m, &p)? },
                    None => Matcher::Query { key, value: Vec::new() },
                }
            }
            _ => {
                let a = String::from_utf8_lossy(&arg()).into_owned();
                Matcher::ClientIp(
                    IpNet::parse(&a).ok_or_else(|| format!("ClientIP: \"{a}\" is neither an IP address nor a CIDR range"))?,
                )
            }
        })
    }

    fn matches(&self, cx: &Ctx<'_, '_>) -> bool {
        let req = cx.req;
        match self {
            Matcher::Host(h) => host_matches(h, req.host),
            Matcher::HostRegexp { re, empty } => *empty || re.is_match(req.host),
            Matcher::Path(p) => cx.path() == p.as_slice(),
            Matcher::PathPrefix(p) => cx.path().starts_with(p),
            Matcher::PathRegexp(re) => re.is_match(&String::from_utf8_lossy(cx.path())),
            Matcher::Method(m) => req.method.as_str() == m,
            Matcher::Header { name, value } => {
                name.as_ref().is_some_and(|n| req.headers.get_all(n).iter().any(|v| v.as_bytes() == value.as_slice()))
            }
            Matcher::HeaderRegexp { name, re } => name
                .as_ref()
                .is_some_and(|n| req.headers.get_all(n).iter().any(|v| re.is_match(&String::from_utf8_lossy(v.as_bytes())))),
            Matcher::Query { key, value } => query_any(req.query, key, |v| v == value.as_slice()),
            Matcher::QueryRegexp { key, re } => query_any(req.query, key, |v| re.is_match(&String::from_utf8_lossy(v))),
            Matcher::ClientIp(net) => net.contains(req.client_ip),
        }
    }
}

/// Nom d'en-tête tel que Go le verrait dans `req.Header` : `None` si invalide, ou si Go le retire des en-têtes
fn header_name(name: &[u8]) -> Option<HeaderName> {
    HeaderName::from_bytes(name).ok().filter(|n| n != http::header::HOST && n != http::header::TRANSFER_ENCODING)
}

/// `Host` de Traefik : `DomainMatchHostExpression`, puis point final de la règle, puis point final de la requête
fn host_matches(expr: &str, host: &str) -> bool {
    if expr == "*" {
        return true;
    }
    if host.is_empty() {
        return false;
    }
    domain_matches(host, expr)
        || expr.strip_suffix('.').is_some_and(|e| domain_matches(host, e))
        || host.strip_suffix('.').is_some_and(|h| domain_matches(h, expr))
}

/// `*.x` : le premier label de l'hôte est remplacé par `*` avant comparaison (comme `DomainMatchHostExpression`)
fn domain_matches(host: &str, expr: &str) -> bool {
    match expr.strip_prefix('*') {
        Some(rest) => rest.eq_ignore_ascii_case(host.find('.').map_or("", |i| &host[i..])),
        None => host.eq_ignore_ascii_case(expr),
    }
}

/// Caractères réservés de la RFC 3986 (et `%`) : `withRoutingPath` de Traefik les laisse encodés
const RESERVED: &[u8] = b":/?#[]@!$&'()*+,;=%";
/// Réservés que Go réencode quand il reconstruit le chemin (`url.EscapedPath` → `escape(Path, encodePath)`)
const GO_ESCAPED_RESERVED: &[u8] = b"?#[]!'()*%";

/// Octet admis tel quel dans un chemin encodé selon Go (`validEncoded(s, encodePath)`)
fn valid_encoded(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"-_.~!$&'()*+,;=:@[]%/".contains(&c)
}

/// Chemin de routage de Traefik (`withRoutingPath`, après `normalizePath` et `sanitizePath`) : chaque `%XX` du chemin
/// brut est décodé, sauf les réservés, gardés encodés en majuscules (`%2f` → `%2F`, `%6D` → `m`). Si le brut contient
/// un octet que Go juge invalide dans un chemin encodé (`"`, espace, non-ASCII…), Go repart du chemin entièrement
/// décodé et le réencode : seuls `? # [ ] ! ' ( ) * %` reviennent alors encodés (`/a%2Fb"` → `/a/b"`, vérifié sur Traefik 3.7).
fn routing_path(raw: &str) -> Cow<'_, [u8]> {
    let b = raw.as_bytes();
    let valid = b.iter().all(|&c| valid_encoded(c));
    if valid && !b.contains(&b'%') {
        return Cow::Borrowed(b);
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let (c, encoded) = match (b[i], b.get(i + 1).and_then(|&c| hex(c)), b.get(i + 2).and_then(|&c| hex(c))) {
            (b'%', Some(h), Some(l)) => {
                i += 3;
                (h << 4 | l, true)
            }
            (c, ..) => {
                i += 1;
                (c, false)
            }
        };
        let keep = if valid { encoded && RESERVED.contains(&c) } else { GO_ESCAPED_RESERVED.contains(&c) };
        if keep {
            out.extend_from_slice(format!("%{c:02X}").as_bytes());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// Une valeur décodée du paramètre `key` satisfait-elle `pred` ? Comme `req.URL.Query()` de Go derrière
/// `http.AllowQuerySemicolons` (défaut de Traefik) : `;` sépare comme `&`, une paire mal encodée est ignorée.
fn query_any(query: Option<&str>, key: &[u8], mut pred: impl FnMut(&[u8]) -> bool) -> bool {
    let Some(query) = query else { return false };
    query.split(['&', ';']).filter(|p| !p.is_empty()).any(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match (query_unescape(k), query_unescape(v)) {
            (Some(k), Some(v)) => *k == *key && pred(&v),
            _ => false,
        }
    })
}

/// `url.QueryUnescape` : `%XX` (sinon erreur), `+` = espace
fn query_unescape(s: &str) -> Option<Cow<'_, [u8]>> {
    let b = s.as_bytes();
    if !b.iter().any(|&c| c == b'%' || c == b'+') {
        return Some(Cow::Borrowed(b));
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                out.push(hex(*b.get(i + 1)?)? << 4 | hex(*b.get(i + 2)?)?);
                i += 3;
            }
            c => {
                out.push(if c == b'+' { b' ' } else { c });
                i += 1;
            }
        }
    }
    Some(Cow::Owned(out))
}

/// IP ou plage de `ClientIP`, forme canonique (une plage `::ffff:a.b.c.d/96+` devient la plage IPv4, comme en Go)
#[derive(Debug, Clone, Copy)]
struct IpNet {
    addr: IpAddr,
    bits: u32,
}

impl IpNet {
    fn parse(s: &str) -> Option<IpNet> {
        if let Ok(ip) = s.parse::<IpAddr>() {
            let ip = ip.to_canonical();
            return Some(IpNet { addr: ip, bits: if ip.is_ipv4() { 32 } else { 128 } });
        }
        let (a, n) = s.split_once('/')?;
        let addr: IpAddr = a.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if n.is_empty() || !n.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let bits = n.parse::<u32>().ok().filter(|&b| b <= max)?;
        Some(match mask(addr, bits) {
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
                IpNet { addr: IpAddr::V4(v6.to_ipv4_mapped()?), bits: bits.saturating_sub(96) }
            }
            net => IpNet { addr: net, bits },
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.addr.is_ipv4() && mask(ip, self.bits) == self.addr
    }
}

fn mask(ip: IpAddr, bits: u32) -> IpAddr {
    match ip {
        IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) & u32::MAX.checked_shl(32 - bits).unwrap_or(0))),
        IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) & u128::MAX.checked_shl(128 - bits).unwrap_or(0))),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Analyse : lexèmes et grammaire d'une expression Go réduite (ce que `predicate` accepte d'un `go/parser.ParseExpr`)
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Str(Vec<u8>),
    LParen,
    RParen,
    Comma,
    And,
    Or,
    Not,
    /// Retour à la ligne après `)`, un nom ou une chaîne : point-virgule implicite de Go, admis seulement en fin de règle
    Newline,
    Eof,
    /// Erreur de lecture (déjà située), signalée seulement si l'analyse arrive jusqu'à ce lexème
    Bad(String),
}

impl Tok {
    fn describe(&self) -> String {
        match self {
            Tok::Bad(e) => e.clone(),
            Tok::Ident(n) => format!("\"{n}\""),
            Tok::Str(_) => "a string".into(),
            Tok::LParen => "\"(\"".into(),
            Tok::RParen => "\")\"".into(),
            Tok::Comma => "\",\"".into(),
            Tok::And => "\"&&\"".into(),
            Tok::Or => "\"||\"".into(),
            Tok::Not => "\"!\"".into(),
            Tok::Newline => "a line break".into(),
            Tok::Eof => "the end of the rule".into(),
        }
    }
}

/// Erreur située : « colonne N : … »
fn at(src: &str, pos: usize, msg: impl std::fmt::Display) -> String {
    format!("column {}: {msg}", src[..pos].chars().count() + 1)
}

struct Lexer<'s> {
    src: &'s str,
    pos: usize,
    /// Le dernier lexème autorise un point-virgule implicite (règle de Go : nom, chaîne ou `)`)
    semi: bool,
}

impl Lexer<'_> {
    /// Lexème suivant et sa position (en octets)
    fn next(&mut self) -> (Tok, usize) {
        self.lex().unwrap_or_else(|e| (Tok::Bad(e), self.pos))
    }

    fn lex(&mut self) -> Result<(Tok, usize), String> {
        let mut newline = false;
        loop {
            let rest = &self.src[self.pos..];
            match rest.as_bytes().first() {
                Some(b' ' | b'\t' | b'\r') => self.pos += 1,
                Some(b'\n') => {
                    newline = true;
                    self.pos += 1;
                }
                Some(b'/') if rest.starts_with("//") => {
                    newline = true;
                    self.pos += rest.find('\n').unwrap_or(rest.len());
                }
                Some(b'/') if rest.starts_with("/*") => {
                    let Some(end) = rest[2..].find("*/") else { return Err(at(self.src, self.pos, "unterminated comment")) };
                    newline |= rest[2..2 + end].contains('\n');
                    self.pos += end + 4;
                }
                _ => break,
            }
        }
        let start = self.pos;
        let rest = &self.src[start..];
        if self.semi && (newline || rest.is_empty()) {
            self.semi = false;
            return Ok((Tok::Newline, start));
        }
        let Some(c) = rest.chars().next() else { return Ok((Tok::Eof, start)) };
        let (tok, len) = match c {
            '(' => (Tok::LParen, 1),
            ')' => (Tok::RParen, 1),
            ',' => (Tok::Comma, 1),
            '!' => (Tok::Not, 1),
            '&' if rest.starts_with("&&") => (Tok::And, 2),
            '|' if rest.starts_with("||") => (Tok::Or, 2),
            '`' => {
                let end = rest[1..].find('`').ok_or_else(|| at(self.src, start, "unterminated `…` string"))?;
                // Go retire les retours chariot d'une chaîne brute
                (Tok::Str(rest[1..1 + end].bytes().filter(|&c| c != b'\r').collect()), end + 2)
            }
            '"' => {
                let (s, len) = go_string(rest).map_err(|(off, e)| at(self.src, start + off, e))?;
                (Tok::Str(s), len)
            }
            c if c.is_alphabetic() || c == '_' => {
                let len = rest.find(|c: char| !(c.is_alphanumeric() || c == '_')).unwrap_or(rest.len());
                (Tok::Ident(rest[..len].to_owned()), len)
            }
            '\'' => return Err(at(self.src, start, "arguments go between ` or \" (not between ')")),
            c => return Err(at(self.src, start, format!("unexpected character \"{c}\""))),
        };
        self.semi = matches!(tok, Tok::Ident(_) | Tok::Str(_) | Tok::RParen);
        self.pos = start + len;
        Ok((tok, start))
    }
}

/// Chaîne Go interprétée (`rest` commence par `"`) : octets et longueur lue ; erreur avec son décalage dans `rest`
fn go_string(rest: &str) -> Result<(Vec<u8>, usize), (usize, String)> {
    let b = rest.as_bytes();
    let mut out = Vec::new();
    let mut i = 1;
    loop {
        match b.get(i) {
            None | Some(b'\n') => return Err((0, "unterminated \"…\" string".into())),
            Some(b'"') => return Ok((out, i + 1)),
            Some(b'\\') => {
                let invalid = |i: usize| (i, format!("invalid escape \"{}\" in a \"…\" string", &rest[i..i + 2]));
                let Some(&e) = b.get(i + 1) else { return Err((0, "unterminated \"…\" string".into())) };
                if !e.is_ascii() {
                    return Err((i, "invalid escape in a \"…\" string".into()));
                }
                let digits = |n: usize, radix: u32| -> Option<u32> {
                    let d = rest.get(i + 2..i + 2 + n)?;
                    d.chars().all(|c| c.is_digit(radix)).then(|| u32::from_str_radix(d, radix).ok())?
                };
                let n = match e {
                    b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v' | b'\\' | b'"' => {
                        out.push(match e {
                            b'a' => 0x07,
                            b'b' => 0x08,
                            b'f' => 0x0C,
                            b'n' => b'\n',
                            b'r' => b'\r',
                            b't' => b'\t',
                            b'v' => 0x0B,
                            c => c,
                        });
                        2
                    }
                    b'0'..=b'7' => {
                        let v = rest.get(i + 1..i + 4).filter(|d| d.bytes().all(|c| (b'0'..=b'7').contains(&c)));
                        let v = v.and_then(|d| u8::from_str_radix(d, 8).ok()).ok_or_else(|| invalid(i))?;
                        out.push(v);
                        4
                    }
                    b'x' => {
                        out.push(digits(2, 16).ok_or_else(|| invalid(i))? as u8);
                        4
                    }
                    b'u' | b'U' => {
                        let n = if e == b'u' { 4 } else { 8 };
                        let c = digits(n, 16).and_then(char::from_u32).ok_or_else(|| invalid(i))?;
                        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                        n + 2
                    }
                    _ => return Err(invalid(i)),
                };
                i += n;
            }
            Some(&c) => {
                out.push(c);
                i += 1;
            }
        }
    }
}

struct Parser<'s> {
    lex: Lexer<'s>,
    tok: Tok,
    pos: usize,
}

impl<'s> Parser<'s> {
    fn new(src: &'s str) -> Self {
        let mut lex = Lexer { src, pos: 0, semi: false };
        let (tok, pos) = lex.next();
        Parser { lex, tok, pos }
    }

    /// Passe au lexème suivant ; rend le courant et sa position
    fn bump(&mut self) -> (Tok, usize) {
        let (tok, pos) = self.lex.next();
        (std::mem::replace(&mut self.tok, tok), std::mem::replace(&mut self.pos, pos))
    }

    fn unexpected(&self, tok: &Tok, pos: usize, want: &str) -> String {
        match tok {
            Tok::Bad(e) => e.clone(),
            // Point-virgule implicite d'un vrai retour à la ligne (pas celui de la fin de la règle)
            Tok::Newline if pos < self.lex.src.len() => at(
                self.lex.src,
                pos,
                "unexpected line break: as in Go, it ends the rule after \")\" or a string (put \"&&\" or \"||\" at the end of the line)",
            ),
            Tok::Newline => at(self.lex.src, pos, format!("{want} expected, found: the end of the rule")),
            _ => at(self.lex.src, pos, format!("{want} expected, found: {}", tok.describe())),
        }
    }

    fn rule(mut self) -> Result<Expr, String> {
        if self.tok == Tok::Eof {
            return Err("empty rule".into());
        }
        let e = self.or()?;
        match self.bump() {
            (Tok::Eof, _) => Ok(e),
            (Tok::Newline, _) if self.tok == Tok::Eof => Ok(e),
            (tok, pos) => Err(self.unexpected(&tok, pos, "\"&&\", \"||\" or the end of the rule")),
        }
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut e = self.and()?;
        while self.tok == Tok::Or {
            self.bump();
            e = Expr::join(false, e, self.and()?);
        }
        Ok(e)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut e = self.unary()?;
        while self.tok == Tok::And {
            self.bump();
            e = Expr::join(true, e, self.unary()?);
        }
        Ok(e)
    }

    fn unary(&mut self) -> Result<Expr, String> {
        if self.tok == Tok::Not {
            self.bump();
            return Ok(self.unary()?.negate());
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, String> {
        match self.bump() {
            (Tok::LParen, _) => {
                let e = self.or()?;
                match self.bump() {
                    (Tok::RParen, _) => Ok(e),
                    (tok, pos) => Err(self.unexpected(&tok, pos, "\")\"")),
                }
            }
            (Tok::Ident(name), name_pos) => {
                if let Tok::Bad(e) = &self.tok {
                    return Err(e.clone());
                }
                if self.tok != Tok::LParen {
                    let msg = format!("\"{name}\" must be followed by its arguments in parentheses, e.g. {name}(`…`)");
                    return Err(at(self.lex.src, name_pos, msg));
                }
                self.bump();
                let mut args = Vec::new();
                loop {
                    match self.bump() {
                        (Tok::RParen, _) => break,
                        (Tok::Str(s), _) => {
                            args.push(s);
                            match self.bump() {
                                (Tok::Comma, _) => {}
                                (Tok::RParen, _) => break,
                                (tok, pos) => return Err(self.unexpected(&tok, pos, "\",\" or \")\"")),
                            }
                        }
                        (tok, pos) => return Err(self.unexpected(&tok, pos, "a string between ` or \"")),
                    }
                }
                let m = Matcher::build(&name, args).map_err(|e| at(self.lex.src, name_pos, e))?;
                Ok(Expr::Leaf { not: false, m })
            }
            (tok, pos) => Err(self.unexpected(&tok, pos, "a matcher (e.g. Host(`…`)), \"!\" or \"(\"")),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Regex Go (RE2, `regexp.Compile`) traduites pour la crate `regex`
// ---------------------------------------------------------------------------------------------------------------------

/// Compile l'argument regex d'un matcher, avec la syntaxe et la sémantique de Go
fn go_regex(matcher: &str, arg: &[u8]) -> Result<Regex, String> {
    let pat = std::str::from_utf8(arg).map_err(|_| format!("{matcher}: regular expression is not valid UTF-8"))?;
    let invalid = |e: String| format!("{matcher}: invalid regular expression \"{pat}\": {e}");
    let rust = translate_regex(pat).map_err(invalid)?;
    Regex::new(&rust).map_err(|e| {
        invalid(match e {
            regex::Error::Syntax(s) => s.lines().last().unwrap_or_default().trim_start_matches("error: ").to_owned(),
            _ => "expression too large".to_owned(),
        })
    })
}

/// Classes POSIX de Go (et de la crate `regex`)
const POSIX: [&str; 14] = [
    "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "word", "xdigit",
];

/// Réécrit une regex Go dans la syntaxe de la crate `regex`, en suivant `regexp/syntax` (options `Perl`) :
/// échappements décodés et réémis en `\x{…}` ; `\d`, `\s`, `\w`, `\b` en ASCII comme en Go ; `{` et `}` littéraux
/// hors répétition valide ; classes réémises élément par élément (ni `&&`, `--`, `~~` ni `[` imbriqué au sens de Rust) ;
/// `\Q…\E` ; `\p{^X}` ; drapeaux de groupe dédoublonnés. Les erreurs de Go absentes de Rust sont reproduites
/// (`\1`, `(?x)`, répétition au-delà de 1000…).
fn translate_regex(pat: &str) -> Result<String, String> {
    let mut out = String::with_capacity(pat.len() + 16);
    let mut s = pat;
    while let Some(c) = s.chars().next() {
        s = match c {
            '\\' => re_escape(s, &mut out)?,
            '[' => re_class(s, &mut out)?,
            '(' => re_group(s, &mut out)?,
            '{' => match re_repeat(s)? {
                Some(n) => {
                    out.push_str(&s[..n]);
                    &s[n..]
                }
                None => {
                    out.push_str(r"\{");
                    &s[1..]
                }
            },
            '}' | ']' => {
                out.push('\\');
                out.push(c);
                &s[1..]
            }
            c => {
                out.push(c);
                &s[c.len_utf8()..]
            }
        };
    }
    Ok(out)
}

/// Littéral : alphanumérique ASCII tel quel, tout autre caractère en `\x{…}`
fn push_lit(out: &mut String, c: char) {
    if c.is_ascii_alphanumeric() {
        out.push(c);
    } else {
        let _ = write!(out, "\\x{{{:X}}}", c as u32);
    }
}

/// Contenu ASCII des classes Perl de Go (`\d`, `\s`, `\w`), à mettre entre crochets
fn perl_class(c: char) -> &'static str {
    match c.to_ascii_lowercase() {
        'd' => "0-9",
        's' => r"\x{9}\x{A}\x{C}\x{D}\x{20}",
        _ => "0-9A-Za-z_",
    }
}

/// `\…` hors classe (`s` commence par `\`) ; rend la suite du motif
fn re_escape<'p>(s: &'p str, out: &mut String) -> Result<&'p str, String> {
    let after = move |c: char| &s[1 + c.len_utf8()..];
    match s[1..].chars().next() {
        Some(c @ ('A' | 'z')) => {
            out.push('\\');
            out.push(c);
            Ok(after(c))
        }
        Some(c @ ('b' | 'B')) => {
            let _ = write!(out, r"(?-u:\{c})");
            Ok(after(c))
        }
        Some('C') => Err(r"`\C` is not supported".into()),
        Some('Q') => {
            let (lit, rest) = after('Q').split_once(r"\E").unwrap_or((after('Q'), ""));
            lit.chars().for_each(|c| push_lit(out, c));
            Ok(rest)
        }
        Some('p' | 'P') => re_unicode_class(s, out),
        Some(c @ ('d' | 'D' | 's' | 'S' | 'w' | 'W')) => {
            let neg = if c.is_ascii_uppercase() { "^" } else { "" };
            let _ = write!(out, "[{neg}{}]", perl_class(c));
            Ok(after(c))
        }
        _ => {
            let (c, rest) = go_escape(s)?;
            push_lit(out, c);
            Ok(rest)
        }
    }
}

/// Échappement simple de Go (`parseEscape`, `s` commence par `\`) : le caractère et la suite du motif
fn go_escape(s: &str) -> Result<(char, &str), String> {
    let c = s[1..].chars().next().ok_or_else(|| r"trailing `\`".to_string())?;
    let mut rest = &s[1 + c.len_utf8()..];
    let invalid = || format!(r"invalid escape `\{c}`");
    let ch = match c {
        c if c.is_ascii() && !c.is_ascii_alphanumeric() => c,
        '0'..='7' => {
            // Octal (jusqu'à 3 chiffres) ; un seul chiffre non nul serait une référence arrière, que Go refuse
            let n = rest.bytes().take(2).take_while(|b| (b'0'..=b'7').contains(b)).count();
            if c != '0' && n == 0 {
                return Err(format!(r"back-reference `\{c}` is not supported"));
            }
            let v = rest[..n].bytes().fold(c as u32 - '0' as u32, |v, d| v * 8 + u32::from(d - b'0'));
            rest = &rest[n..];
            char::from_u32(v).ok_or_else(invalid)?
        }
        'x' => {
            let (hex, r) = match rest.strip_prefix('{') {
                Some(r) => r.split_once('}').ok_or_else(invalid)?,
                None => (rest.get(..2).ok_or_else(invalid)?, &rest[2..]),
            };
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            rest = r;
            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32).ok_or_else(invalid)?
        }
        'a' => '\x07',
        'f' => '\x0C',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'v' => '\x0B',
        _ => return Err(invalid()),
    };
    Ok((ch, rest))
}

/// `\pX`, `\p{Nom}`, `\P…`, `\p{^Nom}` (`s` commence par `\p` ou `\P`)
fn re_unicode_class<'p>(s: &'p str, out: &mut String) -> Result<&'p str, String> {
    let t = &s[2..];
    let (name, rest) = match t.strip_prefix('{') {
        Some(r) => r.split_once('}').ok_or_else(|| r"`\p{` without `}`".to_string())?,
        None => {
            let c = t.chars().next().ok_or_else(|| r"`\p` without a class name".to_string())?;
            t.split_at(c.len_utf8())
        }
    };
    let (neg, name) = match name.strip_prefix('^') {
        Some(n) => (s.as_bytes()[1] == b'p', n),
        None => (s.as_bytes()[1] == b'P', name),
    };
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(format!("invalid Unicode class \"{}\"", &s[..s.len() - rest.len()]));
    }
    let _ = write!(out, "\\{}{{{name}}}", if neg { 'P' } else { 'p' });
    Ok(rest)
}

/// Classe `[…]` (`s` commence par `[`), comme `parseClass` de Go ; rend la suite du motif
fn re_class<'p>(s: &'p str, out: &mut String) -> Result<&'p str, String> {
    let mut t = &s[1..];
    out.push('[');
    if let Some(r) = t.strip_prefix('^') {
        out.push('^');
        t = r;
    }
    let mut first = true;
    loop {
        if t.is_empty() {
            return Err("\"[\" without \"]\"".into());
        }
        if !first && let Some(r) = t.strip_prefix(']') {
            out.push(']');
            return Ok(r);
        }
        first = false;
        if let Some(r) = t.strip_prefix("[:")
            && let Some((name, r)) = r.split_once(":]")
        {
            if !POSIX.contains(&name.strip_prefix('^').unwrap_or(name)) {
                return Err(format!("unknown POSIX class \"[:{name}:]\""));
            }
            let _ = write!(out, "[:{name}:]");
            t = r;
            continue;
        }
        if t.starts_with(r"\p") || t.starts_with(r"\P") {
            t = re_unicode_class(t, out)?;
            continue;
        }
        if let Some(c) = t.strip_prefix('\\').and_then(|r| r.chars().next()).filter(|c| "dDsSwW".contains(*c)) {
            if c.is_ascii_uppercase() {
                let _ = write!(out, "[^{}]", perl_class(c));
            } else {
                out.push_str(perl_class(c));
            }
            t = &t[2..];
            continue;
        }
        let (lo, r) = class_char(t)?;
        t = r;
        push_lit(out, lo);
        if t.len() >= 2 && t.starts_with('-') && !t[1..].starts_with(']') {
            let (hi, r) = class_char(&t[1..])?;
            if hi < lo {
                return Err(format!("invalid range \"{lo}-{hi}\""));
            }
            out.push('-');
            push_lit(out, hi);
            t = r;
        }
    }
}

fn class_char(t: &str) -> Result<(char, &str), String> {
    if t.starts_with('\\') {
        return go_escape(t);
    }
    let c = t.chars().next().ok_or_else(|| "\"[\" without \"]\"".to_string())?;
    Ok((c, &t[c.len_utf8()..]))
}

/// Groupe (`s` commence par `(`) : capture, nommée ou non, ou drapeaux `(?imsU-imsU)` / `(?imsU-imsU:…)` de Go
fn re_group<'p>(s: &'p str, out: &mut String) -> Result<&'p str, String> {
    let Some(t) = s.strip_prefix("(?") else {
        out.push('(');
        return Ok(&s[1..]);
    };
    if let Some(r) = t.strip_prefix("P<").or_else(|| t.strip_prefix('<')) {
        // Le nom ne sert à rien pour savoir si la regex accepte : capture anonyme
        let (name, r) = r.split_once('>').ok_or_else(|| "group name without \">\"".to_string())?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(format!("invalid group name \"{name}\""));
        }
        out.push('(');
        return Ok(r);
    }
    let (mut on, mut off) = (String::new(), String::new());
    let (mut neg, mut saw) = (false, false);
    for (i, c) in t.char_indices() {
        match c {
            'i' | 'm' | 's' | 'U' => {
                saw = true;
                let (set, other) = if neg { (&mut off, &mut on) } else { (&mut on, &mut off) };
                other.retain(|f| f != c);
                if !set.contains(c) {
                    set.push(c);
                }
            }
            '-' if !neg => (neg, saw) = (true, false),
            ':' | ')' if !neg || saw => {
                if c == ':' || !on.is_empty() || !off.is_empty() {
                    let off = if off.is_empty() { off } else { format!("-{off}") };
                    let _ = write!(out, "(?{on}{off}{c}");
                }
                return Ok(&t[i + 1..]);
            }
            _ => break,
        }
    }
    Err("\"(?\" syntax is invalid or not supported (assertions, back-references…)".into())
}

/// Répétition `{n}`, `{n,}`, `{n,m}` valide pour Go en tête de `s` : sa longueur ; `None` si `{` est un littéral
fn re_repeat(s: &str) -> Result<Option<usize>, String> {
    let b = s.as_bytes();
    // Entier sans zéro initial superflu (sinon `{` est un littéral) ; valeur plafonnée (trop grand = invalide)
    let int = |i: &mut usize| -> Option<u64> {
        let start = *i;
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        let d = &s[start..*i];
        if d.is_empty() || (d.len() > 1 && d.starts_with('0')) {
            return None;
        }
        Some(d.bytes().fold(0u64, |n, c| (n * 10 + u64::from(c - b'0')).min(1 << 40)))
    };
    let mut i = 1;
    let Some(min) = int(&mut i) else { return Ok(None) };
    let max = match b.get(i) {
        Some(b',') if b.get(i + 1) == Some(&b'}') => {
            i += 1;
            None
        }
        Some(b',') => {
            i += 1;
            match int(&mut i) {
                Some(m) => Some(m),
                None => return Ok(None),
            }
        }
        _ => Some(min),
    };
    if b.get(i) != Some(&b'}') {
        return Ok(None);
    }
    if min > 1000 || max.is_some_and(|m| m > 1000 || m < min) {
        return Err(format!("invalid repetition \"{}\" (bounds from 0 to 1000, min ≤ max)", &s[..=i]));
    }
    Ok(Some(i + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Requête de test, normalisée comme par le serveur (hôte en minuscules sans port)
    struct Req {
        host: String,
        raw_path: String,
        query: Option<String>,
        method: Method,
        headers: HeaderMap,
        ip: IpAddr,
    }

    impl Req {
        /// `hôte/chemin?query`
        fn get(url: &str) -> Req {
            let (host, rest) = url.find('/').map_or((url, ""), |i| url.split_at(i));
            let (path, query) = match rest.split_once('?') {
                Some((p, q)) => (p, Some(q.to_owned())),
                None => (rest, None),
            };
            let host = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|c| c.is_ascii_digit())).map_or(host, |(h, _)| h);
            Req {
                host: host.to_ascii_lowercase(),
                raw_path: path.to_owned(),
                query,
                method: Method::GET,
                headers: HeaderMap::new(),
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
            }
        }

        fn header(mut self, name: &'static str, value: &'static str) -> Req {
            self.headers.append(name, http::HeaderValue::from_static(value));
            self
        }

        fn view(&self) -> ReqView<'_> {
            ReqView {
                host: &self.host,
                path: &self.raw_path,
                raw_path: &self.raw_path,
                query: self.query.as_deref(),
                method: &self.method,
                headers: &self.headers,
                client_ip: self.ip,
            }
        }
    }

    fn rule(src: &str) -> Rule {
        Rule::parse(src).unwrap_or_else(|e| panic!("{src} : {e}"))
    }

    /// Vérifie, pour chaque URL, que la règle la prend (`true`) ou non
    fn check(src: &str, cases: &[(&str, bool)]) {
        let r = rule(src);
        for &(url, want) in cases {
            assert_eq!(r.matches(&Req::get(url).view()), want, "{src} sur {url}");
        }
    }

    fn err(src: &str) -> String {
        match Rule::parse(src) {
            Ok(r) => panic!("{src} accepté : {r:?}"),
            Err(e) => e,
        }
    }

    // --- Règles typiques ---------------------------------------------------------------------------------------

    #[test]
    fn real_hub() {
        check(
            "Host(`hub.example.com`)",
            &[
                ("hub.example.com/", true),
                ("hub.example.com/admin/stacks?x=1", true),
                ("HUB.example.com:443/", true),
                ("hub.example.com./", true),
                ("example.com/", false),
                ("xhub.example.com/", false),
                ("hub.example.com.evil.com/", false),
                ("/", false),
            ],
        );
        assert_eq!(rule("Host(`hub.example.com`)").hosts(), ["hub.example.com"]);
    }

    #[test]
    fn real_retour_identite() {
        // Faits vérifiés sur Traefik 3.7 : `%5F` décodé, `%2F`/`%2f` gardés, sauf si le chemin
        // contient un octet invalide (`"`) : Go repart alors du chemin décodé
        let r = "PathPrefix(`/_id/`)";
        check(
            r,
            &[
                ("board.example.com/_id/x", true),
                ("n-importe-quoi.fr/_id/callback?code=1", true),
                ("board.example.com/%5Fid/x", true),
                ("board.example.com/_id%2Fx", false),
                ("board.example.com/_id%2fx", false),
                ("board.example.com/_id%2Fx\"", true),
                ("board.example.com/_id", false),
                ("board.example.com/_ID/x", false),
                ("board.example.com/x/_id/", false),
            ],
        );
        assert!(rule(r).hosts().is_empty());
        assert_eq!(rule(r).default_priority(), 19);
    }

    #[test]
    fn real_cdn_math() {
        check(
            "Host(`cdn.example.org`) && PathRegexp(`(/|%2[fF])math(/|%2[fF]|$)`)",
            &[
                ("cdn.example.org/math", true),
                ("cdn.example.org/math/", true),
                ("cdn.example.org/slots/jeu/math/livre.json", true),
                ("cdn.example.org/%6Dath/x", true),
                ("cdn.example.org/slots%2Fjeu%2Fmath%2Fx", true),
                ("cdn.example.org/slots%2fjeu%2fmath", true),
                ("cdn.example.org/slots/%6D%61th", true),
                ("cdn.example.org/mathx", false),
                ("cdn.example.org/xmath/", false),
                ("cdn.example.org/Math/", false),
                ("cdn.example.org/", false),
                ("cdn.example.com/math/", false),
            ],
        );
    }

    #[test]
    fn real_site() {
        let r = "Host(`example.org`) || Host(`www.example.org`)";
        check(r, &[("example.org/", true), ("www.example.org/slots", true), ("cdn.example.org/", false), ("example.or/", false)]);
        assert_eq!(rule(r).hosts(), ["example.org", "www.example.org"]);
    }

    #[test]
    fn real_mail() {
        check(
            "Host(`mail.example.com`) && PathPrefix(`/admin`)",
            &[
                ("mail.example.com/admin", true),
                ("mail.example.com/admin/x", true),
                ("mail.example.com/administrateur", true),
                ("mail.example.com/Admin", false),
                ("mail.example.com/", false),
                ("mail.example.org/admin", false),
            ],
        );
        let jmap = "(Host(`mail.example.com`) || Host(`mail.example.org`)) && (PathPrefix(`/jmap`) || Path(`/.well-known/jmap`))";
        check(
            jmap,
            &[
                ("mail.example.com/jmap", true),
                ("mail.example.org/jmap/session", true),
                ("mail.example.com/.well-known/jmap", true),
                ("mail.example.com/.well-known/jmap/", false),
                ("mail.example.com/.well-known/jmapx", false),
                ("mail.example.com/", false),
                ("hub.example.com/jmap", false),
            ],
        );
        assert_eq!(rule(jmap).hosts(), ["mail.example.com", "mail.example.org"]);

        let hosts = [
            "mail.example.com",
            "mail.example.org",
            "autoconfig.example.com",
            "autodiscover.example.com",
            "mta-sts.example.com",
            "autoconfig.example.org",
            "autodiscover.example.org",
            "mta-sts.example.org",
            "autoconfig.example.net",
            "autodiscover.example.net",
            "mta-sts.example.net",
        ];
        let all = hosts.map(|h| format!("Host(`{h}`)")).join(" || ");
        let r = rule(&all);
        for h in hosts {
            assert!(r.matches(&Req::get(&format!("{h}/x")).view()), "{h}");
        }
        assert!(!r.matches(&Req::get("webmail.example.com/").view()));
        assert_eq!(r.hosts(), hosts);
        assert_eq!(r.default_priority(), all.len() as i64);
    }

    #[test]
    fn real_game_mcp() {
        check(
            "Host(`game.example.org`) && (Path(`/api/mcp`) || Path(`/api/mcp/`))",
            &[
                ("game.example.org/api/mcp", true),
                ("game.example.org/api/mcp/", true),
                ("game.example.org/api/%6Dcp", true),
                ("game.example.org/api/mcp?x=1", true),
                ("game.example.org/api%2Fmcp", false),
                ("game.example.org/api/mcp/x", false),
                ("game.example.org/API/mcp", false),
                ("game.example.org/", false),
                ("analytics.example.org/api/mcp", false),
            ],
        );
    }

    #[test]
    fn real_umami() {
        // Faits vérifiés sur Traefik 3.7
        check(
            "Host(`analytics.example.org`) && (Path(`/script.js`) || Path(`/api/send`) || Path(`/api/batch`))",
            &[
                ("analytics.example.org/script.js", true),
                ("analytics.example.org/script%2Ejs", true),
                ("analytics.example.org/api/send", true),
                ("analytics.example.org/api/%73end", true),
                ("analytics.example.org/api/batch", true),
                ("analytics.example.org/api%2Fsend", false),
                ("analytics.example.org/api%2fsend", false),
                ("analytics.example.org/API/send", false),
                ("analytics.example.org/api/sendx", false),
                ("analytics.example.org/", false),
            ],
        );
    }

    #[test]
    fn real_agent_du_hub() {
        let r = "(Host(`a.example.com`)) && (PathPrefix(`/api/public`) || PathPrefix(`/health`))";
        check(
            r,
            &[
                ("a.example.com/api/public", true),
                ("a.example.com/api/public/x", true),
                ("a.example.com/healthz", true),
                ("a.example.com/api/private", false),
                ("a.example.com/", false),
                ("b.example.com/health", false),
            ],
        );
        assert_eq!(rule(r).hosts(), ["a.example.com"]);
    }

    // --- Syntaxe -----------------------------------------------------------------------------------------------------

    #[test]
    fn precedence_et_parentheses() {
        // `&&` avant `||` (tests de Traefik)
        let cases = [
            ("example.com/css", true),
            ("example.com/js", true),
            ("example.org/css", true),
            ("example.org/js", false),
            ("example.eu/css", false),
        ];
        check(r#"Host("example.com") || Host("example.org") && Path("/css")"#, &cases);
        check(r#"Host("example.com") || (Host("example.org") && Path("/css"))"#, &cases);
        check(
            r#"(Host("example.com") || Host("example.org")) && Path("/css")"#,
            &[("example.com/css", true), ("example.com/js", false), ("example.org/css", true), ("example.eu/css", false)],
        );
        check(
            r#"(Host("example.com") && Path("/js")) || ((Host("example.org")) && Path("/css"))"#,
            &[("example.com/css", false), ("example.com/js", true), ("example.org/css", true), ("example.org/js", false)],
        );
        check("((((Path(`/a`)))))", &[("x/a", true), ("x/b", false)]);
    }

    #[test]
    fn negation() {
        check(r#"!Host("example.com")"#, &[("example.org/", true), ("example.com/", false)]);
        check(
            r#"!(Host("example.com") || Host("example.org"))"#,
            &[("example.eu/js", true), ("example.com/css", false), ("example.org/js", false)],
        );
        check(
            r#"!(Host("example.com") && !Path("/css"))"#,
            &[("example.com/css", true), ("example.org/css", true), ("example.com/js", false)],
        );
        check(
            r#"!Host("example.com") || !Path("/css")"#,
            &[("example.com/js", true), ("example.org/css", true), ("example.com/css", false)],
        );
        check(
            r#"!(!(Host("example.com") && Pathprefix("/css")))"#,
            &[("example.com/css", true), ("example.com/js", false), ("example.org/css", false)],
        );
        check(
            r#"!Host("example.com") && Pathprefix("/css")"#,
            &[("example.org/css", true), ("example.org/js", false), ("example.com/css", false)],
        );
        check("!!Path(`/a`)", &[("x/a", true), ("x/b", false)]);
        check("! Path(`/a`) && ! Path(`/b`)", &[("x/a", false), ("x/b", false), ("x/c", true)]);
    }

    #[test]
    fn hotes_pour_les_certificats() {
        // `ParseDomains` de Traefik : hôtes des `Host` non niés, après De Morgan
        let cas: [(&str, &[&str]); 9] = [
            ("Path(`/test`)", &[]),
            ("Host(`foo.bar`) && Path(`/test`)", &["foo.bar"]),
            ("Host(`Foo.Bar`) || Host(`bar.buz`) && Path(`/test`)", &["foo.bar", "bar.buz"]),
            ("!Host(`foo.bar`)", &[]),
            ("Host(`foo.bar`) && !Host(`bar.buz`)", &["foo.bar"]),
            ("Host(`foo.bar`) && !(Host(`bar.buz`) || Host(`buz.bar`))", &["foo.bar"]),
            ("!(!Host(`a.fr`) && Path(`/`))", &["a.fr"]),
            ("HostRegexp(`^a\\.fr$`) || host(`B.fr`) || Host(`b.fr`)", &["b.fr"]),
            ("Host(`*.a.fr`) || Host(`*`) || Host(`a.fr.`)", &["*.a.fr", "*", "a.fr."]),
        ];
        for (src, want) in cas {
            assert_eq!(rule(src).hosts(), want, "{src}");
        }
    }

    #[test]
    fn noms_des_matchers() {
        for src in [r#"PathPrefix("/css")"#, r#"pathprefix("/css")"#, r#"PATHPREFIX("/css")"#, r#"Pathprefix("/css")"#] {
            check(src, &[("x/css", true), ("x/js", false)]);
        }
        assert!(Rule::parse("clientip(`10.0.0.1`)").is_ok());
        assert!(Rule::parse("Clientip(`10.0.0.1`)").is_ok());
        assert!(err("PathPREFIX(`/css`)").contains("unknown matcher \"PathPREFIX\""));
        assert!(err("ClientIp(`10.0.0.1`)").contains("unknown matcher"));
        assert!(err("HostHeader(`a.fr`)").contains("Traefik v2 matcher"));
    }

    #[test]
    fn chaines() {
        // Échappements de Go dans les chaînes "…" ; aucun dans les chaînes brutes, dont Go retire les `\r`
        check(r#"Path("/a\x2Fb")"#, &[("x/a/b", true), ("x/a%2Fb", false)]);
        check(r#"Path("/caf\u00e9")"#, &[("x/caf%C3%A9", true), ("x/cafe", false)]);
        check(r#"Path("/caf\303\251")"#, &[("x/caf%C3%A9", true)]);
        check(r#"Path("/a\"b")"#, &[("x/a\"b", true)]);
        check(r#"Path("/a\\b")"#, &[("x/a\\b", true)]);
        check("Path(`/a\\x`)", &[("x/a\\x", true)]);
        assert!(matches!(&rule("Path(`/a\r\nb`)").expr, Expr::Leaf { m: Matcher::Path(p), .. } if p == b"/a\nb"));
        // Virgule finale admise (Go)
        check("Path(`/a`,)", &[("x/a", true)]);
        for bad in [r#"Path("/a\q")"#, r#"Path("/a\'")"#, r#"Path("/a\x4")"#, r#"Path("/a\400")"#, r#"Path("/\uD800")"#] {
            assert!(err(bad).contains("invalid escape"), "{bad}");
        }
        assert!(err("Path(\"/a\nb\")").contains("unterminated"));
        assert!(err("Path(`/a)").contains("unterminated"));
        assert!(err("Host('a.fr')").contains("not between '"));
    }

    #[test]
    fn retours_a_la_ligne_et_commentaires() {
        // Comme Go : un retour à la ligne après `)` ou une chaîne termine la règle
        check("Host(`a.fr`) &&\n  Path(`/x`)\n", &[("a.fr/x", true), ("a.fr/y", false)]);
        check("Host(`a.fr`) /* c */ && Path(`/x`) // fin", &[("a.fr/x", true)]);
        check("Host(\n`a.fr`,\n)", &[("a.fr/", true)]);
        check("\n Host(`a.fr`) \n\n ", &[("a.fr/", true)]);
        assert!(err("Host(`a.fr`)\n&& Path(`/x`)").contains("unexpected line break"));
        assert!(err("(Host(`a.fr`)\n)").contains("line break"));
        assert!(err("Host(`a.fr`\n)").contains("line break"));
        assert!(err("Host(`a.fr`) /* ").contains("comment"));
    }

    #[test]
    fn erreurs() {
        let cas = [
            ("", "empty rule"),
            ("  ", "empty rule"),
            ("rulewithnotmatcher", "must be followed by its arguments"),
            ("Host(example.com)", "a string between ` or \" expected, found: \"example\""),
            ("Host()", "Host: no argument"),
            ("Host(``)", "Host: empty argument"),
            ("Host(`a.fr`, `b.fr`)", "Host: 2 arguments instead of 1"),
            ("Query(`q`, `a`, `b`)", "Query: 3 arguments instead of 1 or 2"),
            ("Query(`q`, ``)", "Query: empty argument"),
            ("Header(`X-A`)", "Header: 1 argument instead of 2"),
            ("Method(`GET`, `POST`)", "instead of 1"),
            ("Path(`css`)", "\"css\" must start with \"/\""),
            ("PathPrefix(`css`)", "must start with \"/\""),
            ("Host(`🦭.com`)", "is not ASCII"),
            ("HostRegexp(`🦭.com`)", "is not ASCII"),
            ("HostRegexp(`(example.com`)", "invalid regular expression \"(example.com\""),
            ("PathRegexp(`/(css`)", "invalid regular expression"),
            ("HeaderRegexp(`X`, `(a`)", "invalid regular expression"),
            ("QueryRegexp(`q`, `(a`)", "invalid regular expression"),
            ("ClientIP(`1`)", "neither an IP address nor a CIDR range"),
            ("ClientIP(`10.0.0.0/33`)", "neither an IP"),
            ("Foo(`x`)", "unknown matcher \"Foo\""),
            ("Host(`a`) &&", "a matcher (e.g. Host(`…`)), \"!\" or \"(\" expected, found: the end of the rule"),
            ("Host(`a`) ||", "expected"),
            ("Host(`a`))", "\"&&\", \"||\" or the end of the rule expected, found: \")\""),
            ("(Host(`a`)", "\")\" expected"),
            ("Host(`a`) & Path(`/`)", "unexpected character \"&\""),
            ("Host(`a`) | Path(`/`)", "unexpected character \"|\""),
            ("Host(`a`) Path(`/`)", "found: \"Path\""),
            ("Host(`a`);", "unexpected character \";\""),
            ("Host(`a` `b`)", "\",\" or \")\" expected"),
            ("Host(,)", "a string"),
            ("Host(`a`)(`b`)", "found: \"(\""),
            ("\"a.fr\"", "a matcher"),
            ("Host(1)", "unexpected character \"1\""),
            ("Host.X(`a`)", "unexpected character \".\""),
            ("Host(`a`) == Host(`b`)", "unexpected character \"=\""),
        ];
        for (src, want) in cas {
            let e = err(src);
            assert!(e.contains(want), "{src:?}: {e:?} does not contain {want:?}");
        }
        assert_eq!(
            err("Path(`/a`) && Foo(`x`)"),
            "column 15: unknown matcher \"Foo\"; known: Host, HostRegexp, Path, PathPrefix, PathRegexp, Method, \
             Header, HeaderRegexp, Query, QueryRegexp, ClientIP"
        );
        assert!(err("Path(`/é`) && Foo(`x`)").starts_with("column 15:"), "colonne en caractères");
    }

    #[test]
    fn priorite_implicite() {
        assert_eq!(rule("Host(`example.org`)").default_priority(), 19);
        // `len` de Go : en octets
        assert_eq!(rule("Path(`/é`)").default_priority(), 11);
        assert_eq!(rule("  Path(`/a`)  ").default_priority(), 14);
    }

    // --- Matchers ----------------------------------------------------------------------------------------------------

    #[test]
    fn host() {
        let ok = [("example.com/", true), ("example.com:8080/", true), ("EXAMPLE.COM/path", true), ("example.org/", false)];
        check("Host(`example.com`)", &ok);
        check("Host(`EXAMPLE.COM`)", &ok);
        check(
            "Host(`example.com.`)",
            &[("example.com/", true), ("example.com./", true), ("example.org./", false), ("example.org/", false)],
        );
        check("Host(`example.com`)", &[("example.com./path", true), ("example.org./", false)]);
        check(
            "Host(`*.example.com`)",
            &[
                ("test.example.com/", true),
                ("other.example.com/", true),
                ("a.b.example.com/", false),
                ("example.com/", false),
                ("test.otherexample.com/", false),
            ],
        );
        check("Host(`*`)", &[("example.com/", true), ("localhost/", true), ("/", true)]);
        check("Host(`xn--9t9h.com`)", &[("xn--9t9h.com/", true), ("example.com/", false)]);
        check("Host(`127.0.0.1`)", &[("127.0.0.1/foo", true), ("127.0.0.2/foo", false)]);
        // Un port dans la règle ne peut jamais correspondre (l'hôte de la requête n'en a pas)
        check("Host(`example.com:8080`)", &[("example.com:8080/", false)]);
        // Hôte absent : jamais (sauf `*`)
        check("Host(`a.fr`) || !Host(`b.fr`)", &[("/", true)]);
        check("Host(`a.fr`)", &[("/", false)]);
    }

    #[test]
    fn host_regexp() {
        check(
            r"HostRegexp(`^[a-zA-Z-]+\.com$`)",
            &[("example.com/", true), ("example.com:8080/", true), ("example.org/", false)],
        );
        // L'hôte est en minuscules : une regex en majuscules ne prend rien
        check(r"HostRegexp(`^[A-Z]+\.com$`)", &[("example.com/", false), ("EXAMPLE.com/", false)]);
        // Syntaxe v2 : accolades littérales en Go
        check(r"HostRegexp(`{domain:[a-zA-Z-]+\.com}`)", &[("example.com/", false)]);
        check("HostRegexp(`example`)", &[("example.com/", true), ("www.example.org/", true), ("exampl.com/", false)]);
        // Une regex qui accepte la chaîne vide prend tout hôte (nom aplati par CNAME vide dans Traefik)
        check("HostRegexp(`^[a-z]*$`)", &[("a.fr/", true), ("/", true)]);
        check("HostRegexp(`^$`)", &[("a.fr/", true)]);
        assert!(rule("HostRegexp(`.*`)").hosts().is_empty());
    }

    #[test]
    fn chemins() {
        check("Path(`/css`)", &[("x/", false), ("x/html", false), ("x/css", true), ("x/css/", false), ("x/css/main.css", false)]);
        check(
            "PathPrefix(`/css`)",
            &[("x/", false), ("x/html", false), ("x/css", true), ("x/css/", true), ("x/css/main.css", true)],
        );
        check(
            "PathRegexp(`^/(css|js)`)",
            &[("x/", false), ("x/html", false), ("x/CSS", false), ("x/css/main.css", true), ("x/js", true)],
        );
        // Syntaxe v2 : accolades littérales
        check(
            r#"PathRegexp("/{path:(css|js)}")"#,
            &[("x/css", false), ("x/{path:css}", true), ("x/%7Bpath:css%7D/", true), ("x/%7Bpath:js%7D", true)],
        );
        // Espace encodé décodé, `%25` gardé
        check("Path(`/foo bar`)", &[("x/foo%20bar", true)]);
        check("Path(`/100%25`)", &[("x/100%25", true)]);
        check("Path(`/100%`)", &[("x/100%25", false)]);
        // Non-UTF-8 décodé : comparaison d'octets, regex sur la forme corrigée
        check(r#"Path("/\xff")"#, &[("x/%FF", true), ("x/%ff", true)]);
        check("PathRegexp(`^/.$`)", &[("x/%FF", true), ("x/%C3%A9", true), ("x/%C3", true)]);
    }

    #[test]
    fn chemin_de_routage() {
        // Tests de Traefik (`TestRoutingPath`), et `normalizePath` (majuscules, non réservés décodés)
        let cas = [
            ("/foo%20bar", "/foo bar"),
            ("/foo%2Fbar", "/foo%2Fbar"),
            ("/foo%20bar%2Fbaz%23qux", "/foo bar%2Fbaz%23qux"),
            ("/a%2fb%3a%40", "/a%2Fb%3A%40"),
            ("/%41%62%2D%2E%5F%7E", "/Ab-._~"),
            ("/a:b@c!$&'()*+,;=d", "/a:b@c!$&'()*+,;=d"),
            ("/plain", "/plain"),
            ("", ""),
            // Octet invalide pour Go : chemin décodé réencodé par Go
            ("/a%2Fb\"", "/a/b\""),
            ("/(x)%2F%3F\"", "/%28x%29/%3F\""),
            ("/caf\u{e9}%2F", "/caf\u{e9}/"),
        ];
        for (raw, want) in cas {
            assert_eq!(routing_path(raw), want.as_bytes(), "{raw}");
        }
        assert!(matches!(routing_path("/a/b-c"), Cow::Borrowed(_)));
    }

    #[test]
    fn methode() {
        for src in ["Method(`GET`)", "Method(`get`)"] {
            let r = rule(src);
            let mut req = Req::get("x/");
            assert!(r.matches(&req.view()));
            req.method = Method::POST;
            assert!(!r.matches(&req.view()));
            req.method = Method::from_bytes(b"get").unwrap();
            assert!(!r.matches(&req.view()), "méthode reçue telle quelle");
        }
        let mut req = Req::get("x/");
        req.method = Method::from_bytes(b"PURGE").unwrap();
        assert!(rule("Method(`purge`)").matches(&req.view()));
    }

    #[test]
    fn en_tetes() {
        for src in ["Header(`X-Forwarded-Proto`, `https`)", "Header(`x-forwarded-proto`, `https`)"] {
            let r = rule(src);
            let ok = |req: Req| r.matches(&req.view());
            assert!(ok(Req::get("x/").header("x-forwarded-proto", "https")));
            assert!(ok(Req::get("x/").header("x-forwarded-proto", "http").header("x-forwarded-proto", "https")));
            assert!(!ok(Req::get("x/").header("x-forwarded-proto", "HTTPS")));
            assert!(!ok(Req::get("x/").header("x-forwarded-proto", "http, https")));
            assert!(!ok(Req::get("x/").header("x-forwarded-host", "https")));
            assert!(!ok(Req::get("x/")));
        }
        let r = rule("HeaderRegexp(`X-Forwarded-Proto`, `^https?$`)");
        let ok = |req: Req| r.matches(&req.view());
        assert!(ok(Req::get("x/").header("x-forwarded-proto", "http")));
        assert!(ok(Req::get("x/").header("x-forwarded-proto", "ws").header("x-forwarded-proto", "https")));
        assert!(!ok(Req::get("x/").header("x-forwarded-proto", "HTTPS")));
        let r = rule("HeaderRegexp(`X-Forwarded-Proto`, `http{secure:s?}`)");
        assert!(r.matches(&Req::get("x/").header("x-forwarded-proto", "http{secure:s}").view()));
        assert!(!r.matches(&Req::get("x/").header("x-forwarded-proto", "https").view()));
        // Go retire `Host` et `Transfer-Encoding` des en-têtes : jamais vus
        assert!(!rule("Header(`Host`, `a.fr`)").matches(&Req::get("a.fr/").header("host", "a.fr").view()));
        assert!(
            !rule("HeaderRegexp(`Transfer-Encoding`, `.`)")
                .matches(&Req::get("x/").header("transfer-encoding", "chunked").view())
        );
        // Nom invalide : jamais
        assert!(!rule("Header(`X A`, `b`)").matches(&Req::get("x/").view()));
    }

    #[test]
    fn query() {
        check(
            "Query(`q`, `traefik`)",
            &[
                ("x/", false),
                ("x/?q=traefik", true),
                ("x/?rel=ddg&q=traefik", true),
                ("x/?q=traefik&q=proxy", true),
                ("x/?q=awesome&q=traefik", true),
                ("x/?q=nginx", false),
                ("x/?q=TRAEFIK", false),
                ("x/?Q=traefik", false),
                ("x/?rel=traefik", false),
                // `;` sépare (AllowQuerySemicolons), décodage de la clé et de la valeur
                ("x/?a=1;q=traefik", true),
                ("x/?%71=tra%65fik", true),
                // Paire mal encodée ignorée
                ("x/?q=traefik%zz", false),
                ("x/?q=traefik&bad=%", true),
            ],
        );
        check("Query(`mobile`)", &[("x/", false), ("x/?mobile", true), ("x/?mobile=", true), ("x/?mobile=true", false)]);
        check("QueryRegexp(`mobile`)", &[("x/?mobile", true), ("x/?mobile=1", false)]);
        check("Query(`q`, `a b`)", &[("x/?q=a+b", true), ("x/?q=a%20b", true), ("x/?q=a%2Bb", false)]);
        check(
            "QueryRegexp(`q`, `^(traefik|nginx)$`)",
            &[("x/?q=traefik", true), ("x/?rel=ddg&q=nginx", true), ("x/?q=NGINX", false), ("x/?q=haproxy", false)],
        );
        check("QueryRegexp(`q`, `^.*$`)", &[("x/", false), ("x/?q=", true), ("x/?Q=x", false)]);
        check("QueryRegexp(`q`, `{value:(traefik|nginx)}`)", &[("x/?q=traefik", false), ("x/?q={value:traefik}", true)]);
    }

    #[test]
    fn client_ip() {
        let ip = |src: &str, addr: &str| {
            let mut req = Req::get("x/");
            req.ip = addr.parse().unwrap();
            rule(src).matches(&req.view())
        };
        assert!(ip("ClientIP(`127.0.0.1`)", "127.0.0.1"));
        assert!(!ip("ClientIP(`127.0.0.1`)", "192.168.1.1"));
        assert!(ip("ClientIP(`192.168.1.0/24`)", "192.168.1.100"));
        assert!(!ip("ClientIP(`192.168.1.0/24`)", "192.168.2.1"));
        // IPv4 et IPv4 dans IPv6 confondues
        assert!(ip("ClientIP(`192.168.1.0/24`)", "::ffff:192.168.1.1"));
        assert!(ip("ClientIP(`::ffff:192.168.1.1`)", "192.168.1.1"));
        assert!(ip("ClientIP(`::ffff:192.168.0.0/112`)", "192.168.3.4"));
        assert!(!ip("ClientIP(`::/0`)", "192.168.3.4"));
        assert!(ip("ClientIP(`::/0`)", "2001:db8::1"));
        assert!(ip("ClientIP(`2001:db8::/32`)", "2001:db8:1::1"));
        assert!(!ip("ClientIP(`2001:db8::/32`)", "2001:db9::1"));
        assert!(ip("ClientIP(`0.0.0.0/0`)", "8.8.8.8"));
        assert!(ip("ClientIP(`10.1.2.3/8`)", "10.200.0.1"));
        for bad in [
            "ClientIP(`1`)",
            "ClientIP(`10.0.0.0/`)",
            "ClientIP(`10.0.0.0/-1`)",
            "ClientIP(`fe80::1%eth0`)",
            "ClientIP(`::/129`)",
        ] {
            assert!(Rule::parse(bad).is_err(), "{bad}");
        }
    }

    // --- Regex Go → crate regex ---------------------------------------------------------------------------------

    fn re(pat: &str) -> Regex {
        go_regex("PathRegexp", pat.as_bytes()).unwrap_or_else(|e| panic!("{pat} : {e}"))
    }

    #[test]
    fn regex_semantique_de_go() {
        // Classes Perl et \b en ASCII
        assert!(re(r"^\d+$").is_match("2026"));
        assert!(!re(r"^\d+$").is_match("٢٠٢٦"));
        assert!(re(r"^\D$").is_match("٢"));
        assert!(!re(r"^\w+$").is_match("café"));
        assert!(re(r"^\W$").is_match("é"));
        assert!(!re(r"^\s$").is_match("\u{a0}"));
        assert!(!re(r"^\s$").is_match("\x0B"));
        assert!(re(r"^[\d.]+$").is_match("1.2"));
        assert!(!re(r"^[\d]$").is_match("٢"));
        assert!(re(r"^[^\D]$").is_match("5"));
        assert!(!re(r"^[^\D]$").is_match("٢"));
        assert!(re(r"\bx\b").is_match("éxé"));
        // `{` littéral hors répétition valide
        assert!(re("a{,5}").is_match("a{,5}"));
        assert!(re("a{01}").is_match("a{01}"));
        assert!(re("{x}").is_match("{x}"));
        assert!(re("^a{2}$").is_match("aa"));
        assert!(re("^a{2,}$").is_match("aaaa"));
        assert!(re("^a{1,2}?$").is_match("aa"));
        assert!(re("a}").is_match("a}") && re("a]").is_match("a]"));
        // Classes : pas d'opérateurs de Rust, `]` en tête, `-` littéral
        assert!(re("^[a&&b]+$").is_match("a&&b"));
        assert!(re("^[!--]+$").is_match("!-+"));
        assert!(re("^[--a]+$").is_match("-0a"));
        assert!(re("^[~~]$").is_match("~"));
        assert!(re("^[[a]+$").is_match("[a["));
        assert!(re("^[]a]+$").is_match("]a"));
        assert!(re("^[^]a]$").is_match("b"));
        assert!(re("^[a-]+$").is_match("-a"));
        assert!(re(r"^[\]\\]+$").is_match(r"]\"));
        assert!(re("^[[:alpha:]]+$").is_match("abc") && !re("^[[:^alpha:]]$").is_match("a"));
        // Échappements de Go
        assert!(re(r"^\Q.*+\E$").is_match(".*+"));
        assert!(re(r"^\Qa.b").is_match("a.b") && !re(r"^\Qa.b").is_match("axb"));
        assert!(re(r"^\101\x42\x{43}\0$").is_match("ABC\0"));
        assert!(re(r"^\.\/\-\_$").is_match("./-_"));
        assert!(re(r"^\p{Greek}+\PL$").is_match("αβ1") && re(r"^\p{^Greek}$").is_match("a") && re(r"^\P{^L}$").is_match("a"));
        // Groupes et drapeaux
        assert!(re("(?i)^ABC$").is_match("abc"));
        assert!(re("(?ii)^a$").is_match("A"));
        assert!(!re("(?i-i)^a$").is_match("A"));
        assert!(re("^(?)a$").is_match("a"));
        assert!(re("^(?i:a)b$").is_match("Ab") && !re("^(?i:a)b$").is_match("AB"));
        assert!(re("^(?P<x>a)(?<y>b)(?P<1>c)$").is_match("abc"));
        assert!(re("(?s)^a.b$").is_match("a\nb") && !re("^a.b$").is_match("a\nb"));
        assert!(re("(?m)^b$").is_match("a\nb"));
    }

    #[test]
    fn regex_erreurs_de_go() {
        for bad in [
            "x{1001}",
            "x{2,1}",
            r"(a)\1",
            r"\e",
            r"\C",
            r"\8",
            r"\x{}",
            r"\xZZ",
            "(?x)a",
            "(?=a)",
            "(?i-)a",
            "(?-)a",
            "(?P<>a)",
            "(?P<a-b>a)",
            "[a",
            "[]",
            "[z-a]",
            "[a--b]",
            "[[:foo:]]",
            r"\p{}",
            r"\p{Foo}",
            "a\\",
            "(a",
            "a)",
            "*a",
        ] {
            assert!(go_regex("PathRegexp", bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
