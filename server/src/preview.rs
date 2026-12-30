//! Aperçu des fichiers non média sur la page de partage (/v/<id>), rendu côté serveur et sans script (la page
//! garde sa CSP stricte) : texte, code coloré avec numéros de ligne, journaux, diff, Markdown, CSV/TSV en tableau,
//! JSON réindenté (ordre des clés conservé), SVG en image (`data:` dans un `<img>`, donc jamais exécuté).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use pulldown_cmark::{CodeBlockKind, CowStr, Event, Options, Parser, Tag, TagEnd, html};
use regex::Regex;
use std::fmt::Write as _;
use std::sync::LazyLock;

use crate::i18n::{Lang, lang};
use crate::t;

/// Octets lus au plus pour un aperçu
pub const READ_MAX: usize = 512 * 1024;
const LINES_MAX: usize = 5000;
const CSV_ROWS: usize = 1000;
const CSV_COLS: usize = 60;
const SNIPPET: usize = 280;

pub struct Syntax {
    line: &'static [&'static str],
    block: &'static [(&'static str, &'static str)],
    quotes: &'static str,
    /// Guillemets autorisés sur plusieurs lignes (` en JS/Go, triples en Python)
    multiline: &'static str,
    triple: bool,
    /// ' délimite un caractère (Rust, C, Java…) : chaîne seulement s'il se referme tout de suite (pas les lifetimes)
    char_quote: bool,
    keywords: &'static [&'static str],
    /// Mots-clés insensibles à la casse (SQL)
    ci: bool,
    /// Clés de configuration en début de ligne (YAML, TOML, INI, .env) et sections [x]
    keys: bool,
    /// Chaîne suivie de « : » = clé (JSON)
    str_keys: bool,
    /// $variables (shell, PHP, Perl, PowerShell)
    vars: bool,
    /// Heuristiques : ident( = fonction, Majuscule = type, MAJUSCULES = constante
    idents: bool,
}

const C_KW: &[&str] = &[
    "abstract",
    "as",
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "crate",
    "default",
    "defer",
    "delete",
    "do",
    "dyn",
    "else",
    "enum",
    "export",
    "extends",
    "extern",
    "false",
    "final",
    "finally",
    "fn",
    "for",
    "func",
    "function",
    "go",
    "goto",
    "if",
    "impl",
    "implements",
    "import",
    "in",
    "instanceof",
    "interface",
    "internal",
    "is",
    "let",
    "loop",
    "match",
    "mod",
    "module",
    "move",
    "mut",
    "namespace",
    "new",
    "nil",
    "null",
    "object",
    "of",
    "open",
    "operator",
    "override",
    "package",
    "private",
    "protected",
    "pub",
    "public",
    "readonly",
    "ref",
    "return",
    "sealed",
    "select",
    "self",
    "static",
    "struct",
    "super",
    "switch",
    "this",
    "throw",
    "throws",
    "trait",
    "true",
    "try",
    "type",
    "typeof",
    "undefined",
    "union",
    "unsafe",
    "use",
    "using",
    "val",
    "var",
    "virtual",
    "void",
    "volatile",
    "when",
    "where",
    "while",
    "with",
    "yield",
    "chan",
    "range",
    "fun",
    "echo",
    "require",
    "include",
    "declare",
    "keyof",
    "satisfies",
    "from",
    "get",
    "set",
    "sizeof",
    "inline",
    "typedef",
    "template",
    "typename",
    "bool",
    "char",
    "int",
    "float",
    "double",
    "long",
    "short",
    "unsigned",
    "signed",
    "byte",
    "string",
    "str",
    "i8",
    "i16",
    "i32",
    "i64",
    "i128",
    "isize",
    "u8",
    "u16",
    "u32",
    "u64",
    "u128",
    "usize",
    "f32",
    "f64",
];
const HASH_KW: &[&str] = &[
    "and",
    "as",
    "assert",
    "async",
    "await",
    "begin",
    "break",
    "case",
    "class",
    "continue",
    "def",
    "del",
    "do",
    "done",
    "elif",
    "else",
    "elsif",
    "end",
    "ensure",
    "esac",
    "except",
    "exit",
    "export",
    "False",
    "fi",
    "finally",
    "for",
    "from",
    "function",
    "global",
    "if",
    "import",
    "in",
    "is",
    "lambda",
    "local",
    "match",
    "module",
    "next",
    "nil",
    "None",
    "nonlocal",
    "not",
    "or",
    "pass",
    "raise",
    "readonly",
    "redo",
    "require",
    "rescue",
    "retry",
    "return",
    "self",
    "source",
    "then",
    "True",
    "true",
    "false",
    "unless",
    "until",
    "when",
    "while",
    "with",
    "yield",
    "defmodule",
    "defp",
    "fn",
    "use",
    "alias",
    "param",
    "foreach",
    "elseif",
    "my",
    "our",
    "sub",
    "print",
    "echo",
    "cd",
    "set",
];
const SQL_KW: &[&str] = &[
    "select",
    "from",
    "where",
    "insert",
    "into",
    "values",
    "update",
    "set",
    "delete",
    "create",
    "table",
    "index",
    "view",
    "drop",
    "alter",
    "add",
    "column",
    "primary",
    "key",
    "foreign",
    "references",
    "join",
    "left",
    "right",
    "inner",
    "outer",
    "full",
    "cross",
    "on",
    "group",
    "by",
    "order",
    "having",
    "limit",
    "offset",
    "as",
    "and",
    "or",
    "not",
    "null",
    "is",
    "in",
    "exists",
    "between",
    "like",
    "distinct",
    "union",
    "all",
    "case",
    "when",
    "then",
    "else",
    "end",
    "begin",
    "commit",
    "rollback",
    "transaction",
    "default",
    "unique",
    "constraint",
    "if",
    "returning",
    "with",
    "recursive",
    "cascade",
    "grant",
    "revoke",
    "asc",
    "desc",
    "true",
    "false",
    "integer",
    "text",
    "varchar",
    "boolean",
    "local",
    "function",
    "elseif",
    "nil",
    "return",
    "repeat",
    "until",
    "for",
    "do",
    "while",
    "break",
    "let",
    "data",
    "type",
    "class",
    "instance",
    "module",
    "import",
    "deriving",
    "of",
    "where",
];
const CONF_KW: &[&str] = &["true", "false", "null", "yes", "no", "on", "off", "True", "False", "None"];
const DOCKER_KW: &[&str] = &[
    "FROM",
    "RUN",
    "CMD",
    "COPY",
    "ADD",
    "ENV",
    "ARG",
    "WORKDIR",
    "EXPOSE",
    "ENTRYPOINT",
    "USER",
    "VOLUME",
    "LABEL",
    "HEALTHCHECK",
    "SHELL",
    "STOPSIGNAL",
    "ONBUILD",
    "AS",
];

const BASE: Syntax = Syntax {
    line: &[],
    block: &[],
    quotes: "\"'",
    multiline: "",
    triple: false,
    char_quote: false,
    keywords: &[],
    ci: false,
    keys: false,
    str_keys: false,
    vars: false,
    idents: true,
};
static C: Syntax = Syntax { line: &["//"], block: &[("/*", "*/")], quotes: "\"'`", multiline: "`", keywords: C_KW, ..BASE };
static C_CHAR: Syntax = Syntax { char_quote: true, ..Syntax { line: &["//"], block: &[("/*", "*/")], keywords: C_KW, ..BASE } };
static GO: Syntax = Syntax {
    quotes: "\"'`",
    multiline: "`",
    ..Syntax { line: &["//"], block: &[("/*", "*/")], char_quote: true, keywords: C_KW, ..BASE }
};
static PHP: Syntax = Syntax { line: &["//", "#"], block: &[("/*", "*/")], keywords: C_KW, vars: true, ..BASE };
static CSS: Syntax = Syntax { block: &[("/*", "*/")], idents: false, ..BASE };
static SCSS: Syntax = Syntax { line: &["//"], block: &[("/*", "*/")], vars: true, idents: false, ..BASE };
static PYTHON: Syntax = Syntax { line: &["#"], triple: true, multiline: "\"'", keywords: HASH_KW, ..BASE };
static HASH: Syntax = Syntax { line: &["#"], keywords: HASH_KW, ..BASE };
static SHELL: Syntax = Syntax { line: &["#"], quotes: "\"'`", keywords: HASH_KW, vars: true, idents: false, ..BASE };
static PWSH: Syntax = Syntax { line: &["#"], block: &[("<#", "#>")], keywords: HASH_KW, vars: true, ci: true, ..BASE };
static DOCKER: Syntax = Syntax { line: &["#"], keywords: DOCKER_KW, vars: true, idents: false, ..BASE };
static NIX: Syntax = Syntax { line: &["#"], block: &[("/*", "*/")], keywords: HASH_KW, ..BASE };
static HCL: Syntax = Syntax { line: &["#", "//"], block: &[("/*", "*/")], keywords: CONF_KW, keys: true, ..BASE };
static YAML: Syntax = Syntax { line: &["#"], keywords: CONF_KW, keys: true, idents: false, ..BASE };
static INI: Syntax = Syntax { line: &["#", ";"], keywords: CONF_KW, keys: true, idents: false, ..BASE };
static JSON: Syntax = Syntax { quotes: "\"", keywords: CONF_KW, str_keys: true, idents: false, ..BASE };
static SQL: Syntax = Syntax { line: &["--"], block: &[("/*", "*/")], keywords: SQL_KW, ci: true, ..BASE };
static BATCH: Syntax = Syntax { line: &["::", "REM ", "rem ", "@REM ", "@rem "], quotes: "\"", idents: false, ..BASE };
static SEMI: Syntax = Syntax { line: &[";"], quotes: "\"", idents: false, ..BASE };
static PERCENT: Syntax = Syntax { line: &["%"], quotes: "\"", idents: false, ..BASE };

#[derive(Clone, Copy)]
pub enum Format {
    Text,
    Log,
    Diff,
    Markdown,
    /// Séparateur (0 : `,` ou `;` selon la première ligne)
    Csv(u8),
    Json,
    Svg,
    Markup,
    Code(&'static Syntax),
}

/// Format d'aperçu d'un fichier d'après son extension (ou son nom pour Dockerfile, Makefile…) et son libellé
pub fn format_for(name: &str, ext: &str) -> Option<(Format, &'static str)> {
    use Format::*;
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name).to_ascii_lowercase();
    let by_name = match base.split('.').next().unwrap_or("") {
        "dockerfile" | "containerfile" => Some((Code(&DOCKER), "Dockerfile")),
        "makefile" | "gnumakefile" => Some((Code(&SHELL), "Makefile")),
        "caddyfile" | "procfile" | "gemfile" | "vagrantfile" | "jenkinsfile" => Some((Code(&HASH), "Config")),
        _ => None,
    };
    if by_name.is_some() && (ext == "bin" || base.starts_with("dockerfile")) {
        return by_name;
    }
    Some(match ext {
        "txt" | "text" | "nfo" | "srt" | "vtt" | "ass" | "asc" | "me" => (Text, "Texte"),
        "log" | "out" => (Log, "Journal"),
        "diff" | "patch" => (Diff, "Diff"),
        "md" | "markdown" | "mdx" => (Markdown, "Markdown"),
        "csv" => (Csv(0), "CSV"),
        "tsv" | "tab" => (Csv(b'\t'), "TSV"),
        "json" | "jsonc" | "json5" | "geojson" | "webmanifest" | "har" => (Json, "JSON"),
        "jsonl" | "ndjson" => (Code(&JSON), "JSON Lines"),
        "svg" => (Svg, "SVG"),
        "html" | "htm" | "xhtml" => (Markup, "HTML"),
        "xml" | "xsl" | "xslt" | "plist" | "csproj" | "fsproj" | "xaml" | "rss" | "atom" | "gpx" | "kml" | "pom" => {
            (Markup, "XML")
        }
        "vue" => (Markup, "Vue"),
        "svelte" => (Markup, "Svelte"),
        "astro" => (Markup, "Astro"),
        "rs" => (Code(&C_CHAR), "Rust"),
        "js" | "mjs" | "cjs" => (Code(&C), "JavaScript"),
        "jsx" => (Code(&C), "JSX"),
        "ts" | "mts" | "cts" => (Code(&C), "TypeScript"),
        "tsx" => (Code(&C), "TSX"),
        "java" => (Code(&C_CHAR), "Java"),
        "c" | "h" => (Code(&C_CHAR), "C"),
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" | "ino" => (Code(&C_CHAR), "C++"),
        "cs" => (Code(&C_CHAR), "C#"),
        "go" => (Code(&GO), "Go"),
        "kt" | "kts" => (Code(&C_CHAR), "Kotlin"),
        "scala" | "sc" => (Code(&C_CHAR), "Scala"),
        "swift" => (Code(&C), "Swift"),
        "dart" => (Code(&C), "Dart"),
        "groovy" | "gradle" => (Code(&C), "Groovy"),
        "zig" => (Code(&C_CHAR), "Zig"),
        "sol" => (Code(&C), "Solidity"),
        "proto" => (Code(&C), "Protobuf"),
        "glsl" | "hlsl" | "wgsl" | "vert" | "frag" | "shader" => (Code(&C_CHAR), "Shader"),
        "php" => (Code(&PHP), "PHP"),
        "css" => (Code(&CSS), "CSS"),
        "scss" | "sass" | "less" => (Code(&SCSS), "SCSS"),
        "py" | "pyw" | "pyi" => (Code(&PYTHON), "Python"),
        "rb" | "rake" | "gemspec" => (Code(&HASH), "Ruby"),
        "sh" | "bash" | "zsh" | "ksh" | "fish" => (Code(&SHELL), "Shell"),
        "ps1" | "psm1" | "psd1" => (Code(&PWSH), "PowerShell"),
        "pl" | "pm" => (Code(&SHELL), "Perl"),
        "r" => (Code(&HASH), "R"),
        "ex" | "exs" => (Code(&HASH), "Elixir"),
        "jl" => (Code(&HASH), "Julia"),
        "nim" | "cr" | "coffee" | "tcl" | "awk" | "cmake" => (Code(&HASH), "Code"),
        "mk" => (Code(&SHELL), "Makefile"),
        "dockerfile" => (Code(&DOCKER), "Dockerfile"),
        "nix" => (Code(&NIX), "Nix"),
        "tf" | "tfvars" | "hcl" => (Code(&HCL), "HCL"),
        "yaml" | "yml" => (Code(&YAML), "YAML"),
        "toml" => (Code(&INI), "TOML"),
        "ini" | "cfg" | "conf" | "properties" | "env" | "editorconfig" | "gitconfig" | "service" | "timer" => {
            (Code(&INI), "Config")
        }
        "gitignore" | "dockerignore" | "gitattributes" | "npmrc" => (Code(&INI), "Config"),
        "sql" => (Code(&SQL), "SQL"),
        "lua" => (Code(&SQL), "Lua"),
        "hs" | "elm" => (Code(&SQL), "Haskell"),
        "bat" | "cmd" => (Code(&BATCH), "Batch"),
        "asm" | "s" | "clj" | "cljs" | "edn" | "el" | "lisp" | "scm" | "rkt" => (Code(&SEMI), "Code"),
        "erl" | "hrl" | "tex" | "sty" | "bib" => (Code(&PERCENT), "Code"),
        _ => return by_name,
    })
}

/// Langage d'un bloc de code Markdown (```rust, ```bash…)
fn fence_syntax(lang: &str) -> Option<Format> {
    let ext = match lang {
        "rust" => "rs",
        "javascript" | "node" => "js",
        "typescript" => "ts",
        "python" | "python3" | "py3" => "py",
        "shell" | "console" | "shellsession" | "terminal" => "sh",
        "golang" => "go",
        "csharp" | "c#" => "cs",
        "c++" => "cpp",
        "kotlin" => "kt",
        "ruby" => "rb",
        "powershell" | "pwsh" => "ps1",
        "docker" => "dockerfile",
        "jsonc" | "json5" => "json",
        "terraform" => "tf",
        "haskell" => "hs",
        "batch" => "bat",
        "markup" => "html",
        other => other,
    };
    match format_for("", ext)? {
        (Format::Json, _) => Some(Format::Code(&JSON)),
        (f @ (Format::Code(_) | Format::Markup | Format::Diff | Format::Log), _) => Some(f),
        _ => None,
    }
}

/// Le contenu ressemble-t-il à du texte (UTF-8 sans octet nul ni caractère de contrôle en nombre) ?
pub fn is_text(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(8192)];
    if head.contains(&0) {
        return false;
    }
    let valid = match std::str::from_utf8(head) {
        Ok(_) => true,
        // Coupé au milieu d'un caractère à la fin de l'échantillon : accepté
        Err(e) => e.error_len().is_none() && head.len() - e.valid_up_to() < 4,
    };
    let ctrl = head.iter().filter(|&&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b)).count();
    valid && ctrl * 200 <= head.len()
}

/// Octets lus pour la vignette de la page Fichiers (un SVG jusqu'à TILE_SVG_MAX y est montré en image)
pub const TILE_READ: usize = 4096;
pub const TILE_SVG_MAX: usize = 48 * 1024;
const TILE_LINES: usize = 14;
const TILE_COLS: usize = 90;

/// Extensions sûrement binaires : rien à lire pour la vignette
pub fn is_binary_ext(ext: &str) -> bool {
    matches!(
        ext,
        "zip"
            | "rar"
            | "7z"
            | "gz"
            | "tgz"
            | "bz2"
            | "xz"
            | "zst"
            | "tar"
            | "pdf"
            | "exe"
            | "msi"
            | "dll"
            | "so"
            | "dmg"
            | "iso"
            | "img"
            | "apk"
            | "ipa"
            | "jar"
            | "class"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
            | "odt"
            | "ods"
            | "odp"
            | "psd"
            | "ai"
            | "fig"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "eot"
            | "heic"
            | "heif"
            | "tif"
            | "tiff"
            | "cr2"
            | "nef"
            | "mkv"
            | "avi"
            | "wmv"
            | "flv"
            | "wasm"
            | "sqlite"
            | "db"
            | "blend"
            | "fbx"
            | "glb"
            | "mcworld"
            | "mcpack"
            | "pak"
            | "sav"
            | "unitypackage"
    )
}

/// Vignette d'un fichier dans la page Fichiers du hub
pub enum Tile {
    /// Premières lignes (JSON réindenté) et format (« Rust », « Markdown »…)
    Text { text: String, label: &'static str },
    /// Petit SVG en `data:` (affiché dans un `<img>`, donc jamais exécuté)
    Svg(String),
}

/// Vignette d'après le début du fichier (`truncated` : le fichier continue au-delà de `head`)
pub fn tile(name: &str, ext: &str, head: &[u8], truncated: bool) -> Option<Tile> {
    if !is_text(head) {
        return None;
    }
    let (format, label) = format_for(name, ext).unwrap_or((Format::Text, "Texte"));
    let mut text = decode(head, truncated);
    if matches!(format, Format::Svg) && !truncated {
        return Some(Tile::Svg(format!("data:image/svg+xml;base64,{}", B64.encode(text.as_bytes()))));
    }
    if matches!(format, Format::Json) && !truncated && serde_json::from_str::<serde::de::IgnoredAny>(&text).is_ok() {
        text = json_pretty(&text);
    }
    let lines: Vec<String> = text
        .trim_start_matches('\n')
        .lines()
        .take(TILE_LINES)
        .map(|l| l.replace('\t', "    ").chars().take(TILE_COLS).collect())
        .collect();
    let text = lines.join("\n").trim_end().to_string();
    (!text.trim().is_empty()).then_some(Tile::Text { text, label })
}

pub struct Preview {
    pub html: String,
    /// Format et nombre de lignes (« Rust · 120 lignes »)
    pub label: String,
    /// Début du texte pour la description OpenGraph
    pub snippet: String,
    /// Aperçu en bloc de document (texte), sinon centré (SVG)
    pub doc: bool,
}

/// Aperçu HTML du début d'un fichier (`truncated` : le fichier continue au-delà de `bytes`)
pub fn render(format: Format, label: &str, bytes: &[u8], truncated: bool, cdn_base: &str) -> Preview {
    let mut text = decode(bytes, truncated);
    let mut total = text.lines().count();
    let mut cut = truncated;
    let mut doc = true;
    let snippet = snippet(&text);
    let html = match format {
        Format::Svg if !truncated => {
            doc = false;
            format!(r#"<img class="svg" src="data:image/svg+xml;base64,{}" alt="">"#, B64.encode(text.as_bytes()))
        }
        Format::Markdown => format!(r#"<article class="md">{}</article>"#, markdown(&text, cdn_base)),
        Format::Csv(sep) => {
            let (table, more) = csv_table(&text, sep);
            cut |= more;
            table
        }
        _ => {
            if matches!(format, Format::Json) && !truncated && serde_json::from_str::<serde::de::IgnoredAny>(&text).is_ok() {
                text = json_pretty(&text);
                total = text.lines().count();
            }
            let mut lines = Lines::default();
            let limited = limit_lines(&text);
            cut |= limited.len() < text.len();
            match format {
                Format::Text => lines.push(None, limited),
                Format::Log => log(limited, &mut lines),
                Format::Diff => diff(limited, &mut lines),
                Format::Markup | Format::Svg => markup(limited, &mut lines),
                Format::Json => highlight(&JSON, limited, &mut lines),
                Format::Code(syn) => highlight(syn, limited, &mut lines),
                Format::Markdown | Format::Csv(_) => unreachable!(),
            }
            let wrap = matches!(format, Format::Text | Format::Log);
            lines.numbered(if wrap { "code wrap" } else { "code" }, !matches!(format, Format::Text))
        }
    };
    let more = if cut {
        t!(
            r#"<div class="more">Aperçu limité au début du fichier : télécharge-le pour tout voir.</div>"#,
            r#"<div class="more">Preview limited to the start of the file: download it to see everything.</div>"#
        )
    } else {
        String::new()
    };
    let count = if matches!(format, Format::Markdown | Format::Svg) {
        String::new()
    } else {
        let (n, plus, s) = (int(total), if truncated { "+" } else { "" }, if total > 1 { "s" } else { "" });
        t!(" · {n}{plus} ligne{s}", " · {n}{plus} line{s}")
    };
    Preview { html: format!("{html}{more}"), label: format!("{}{count}", localized(label)), snippet, doc }
}

/// Libellé de format dans la langue de la requête (« Texte », « Journal » ; les autres sont des noms de format)
pub fn localized(label: &str) -> String {
    match label {
        "Texte" => t!("Texte", "Text"),
        "Journal" => t!("Journal", "Log"),
        l => l.to_string(),
    }
}

/// UTF-8 avec remplacement, sans BOM, fins de ligne LF ; un caractère coupé en fin d'extrait est retiré
fn decode(bytes: &[u8], truncated: bool) -> String {
    let mut b = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if truncated
        && let Err(e) = std::str::from_utf8(b)
        && e.error_len().is_none()
    {
        b = &b[..e.valid_up_to()];
    }
    let s = String::from_utf8_lossy(b);
    if s.contains('\r') { s.replace("\r\n", "\n").replace('\r', "\n") } else { s.into_owned() }
}

fn limit_lines(text: &str) -> &str {
    match text.match_indices('\n').nth(LINES_MAX - 1) {
        Some((i, _)) => &text[..i],
        None => text,
    }
}

fn snippet(text: &str) -> String {
    let mut out = String::new();
    for word in text.split_whitespace() {
        if out.len() + word.len() > SNIPPET {
            out.push('…');
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// Entier groupé par milliers : « 12 345 » (espace fine insécable), « 12,345 » en anglais
fn int(n: usize) -> String {
    let sep = if lang() == Lang::En { ',' } else { '\u{202f}' };
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

fn push_esc(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
}

/// Lignes HTML colorées : chaque ligne devient un bloc (numéro en CSS), les spans ne chevauchent jamais une fin de ligne
#[derive(Default)]
struct Lines {
    done: Vec<(Option<&'static str>, String)>,
    cur: String,
    cur_class: Option<&'static str>,
}

impl Lines {
    fn push(&mut self, class: Option<&'static str>, text: &str) {
        for (i, part) in text.split('\n').enumerate() {
            if i > 0 {
                self.end_line();
            }
            if part.is_empty() {
                continue;
            }
            match class {
                Some(c) => {
                    let _ = write!(self.cur, r#"<span class="{c}">"#);
                    push_esc(&mut self.cur, part);
                    self.cur.push_str("</span>");
                }
                None => push_esc(&mut self.cur, part),
            }
        }
    }

    /// Classe de toute la ligne en cours (diff)
    fn mark(&mut self, class: &'static str) {
        self.cur_class = Some(class);
    }

    fn end_line(&mut self) {
        self.done.push((self.cur_class.take(), std::mem::take(&mut self.cur)));
    }

    fn into_lines(mut self) -> Vec<(Option<&'static str>, String)> {
        if !self.cur.is_empty() || self.cur_class.is_some() {
            self.end_line();
        }
        self.done
    }

    fn numbered(self, class: &str, numbers: bool) -> String {
        let lines = self.into_lines();
        let digits = lines.len().max(1).to_string().len();
        let mut out = format!(r#"<pre class="{class}{}" style="--g:{digits}">"#, if numbers { "" } else { " nonum" });
        for (cls, html) in lines {
            match cls {
                Some(c) => {
                    let _ = write!(out, r#"<span class="l {c}">"#);
                }
                None => out.push_str(r#"<span class="l">"#),
            }
            out.push_str(&html);
            out.push_str("\n</span>");
        }
        out.push_str("</pre>");
        out
    }

    /// Spans seuls, lignes séparées par \n (blocs de code Markdown)
    fn bare(self) -> String {
        self.into_lines().into_iter().map(|(_, l)| l).collect::<Vec<_>>().join("\n")
    }
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Coloration lexicale simple (commentaires, chaînes, nombres, mots-clés, fonctions, types)
fn highlight(syn: &Syntax, src: &str, out: &mut Lines) {
    let b = src.as_bytes();
    let n = b.len();
    let (mut i, mut plain) = (0usize, 0usize);
    let mut line_start = true;
    let emit = |out: &mut Lines, plain: &mut usize, start: usize, end: usize, class: &'static str| {
        if *plain < start {
            out.push(None, &src[*plain..start]);
        }
        out.push(Some(class), &src[start..end]);
        *plain = end;
    };
    'scan: while i < n {
        let c = b[i];
        if c == b'\n' {
            line_start = true;
            i += 1;
            continue;
        }
        if c == b' ' || c == b'\t' {
            i += 1;
            continue;
        }
        let rest = &src[i..];
        let at_line = line_start;
        line_start = false;
        if syn.keys && at_line {
            if c == b'[' {
                let end = rest.find('\n').map_or(n, |e| i + e);
                if src[i..end].trim_end().ends_with(']') {
                    emit(out, &mut plain, i, end, "kw");
                    i = end;
                    continue;
                }
            }
            let mut j = i + if rest.starts_with("- ") { 2 } else { 0 };
            let key_start = j;
            let quoted = j < n && (b[j] == b'"' || b[j] == b'\'');
            if quoted {
                j += 1;
            }
            while j < n && (is_ident(b[j]) || matches!(b[j], b'.' | b'-' | b'$' | b'@' | b'/')) {
                j += 1;
            }
            if quoted && j < n && b[j] == b[key_start] {
                j += 1;
            }
            let mut k = j;
            while k < n && (b[k] == b' ' || b[k] == b'\t') {
                k += 1;
            }
            let sep_ok =
                k < n && (b[k] == b'=' || (b[k] == b':' && (k + 1 == n || matches!(b[k + 1], b' ' | b'\t' | b'\n' | b'\r'))));
            if j > key_start + usize::from(quoted) && sep_ok {
                emit(out, &mut plain, key_start, j, "k");
                i = j;
                continue;
            }
        }
        for (open, close) in syn.block {
            if let Some(body) = rest.strip_prefix(open) {
                let end = body.find(close).map_or(n, |e| i + open.len() + e + close.len());
                emit(out, &mut plain, i, end, "c");
                i = end;
                continue 'scan;
            }
        }
        for m in syn.line {
            let needs_space = matches!(*m, "#" | ";" | "%");
            if rest.starts_with(m) && (!needs_space || at_line || matches!(b[i - 1], b' ' | b'\t')) {
                let end = rest.find('\n').map_or(n, |e| i + e);
                emit(out, &mut plain, i, end, "c");
                i = end;
                continue 'scan;
            }
        }
        if syn.quotes.as_bytes().contains(&c) {
            let end = if syn.triple && rest.len() >= 6 && b[i + 1] == c && b[i + 2] == c {
                rest[3..].find(&rest[..3]).map_or(n, |e| i + 3 + e + 3)
            } else if c == b'\'' && syn.char_quote {
                // 'x', '\n', '\u{1F600}' : un seul caractère ou un échappement, sinon lifetime / label ('a, 'outer)
                let found = if i + 1 < n && b[i + 1] == b'\\' {
                    rest[2..].bytes().take(12).position(|x| x == b'\'').map(|e| i + 2 + e + 1)
                } else {
                    let len = rest[1..].chars().next().map_or(0, char::len_utf8);
                    (len > 0 && b.get(i + 1 + len) == Some(&b'\'')).then_some(i + 2 + len)
                };
                match found {
                    Some(e) => e,
                    None => {
                        i += 1;
                        continue;
                    }
                }
            } else {
                let multi = syn.multiline.as_bytes().contains(&c);
                let mut j = i + 1;
                loop {
                    if j >= n {
                        break n;
                    }
                    match b[j] {
                        b'\\' => j += 2,
                        x if x == c => break j + 1,
                        b'\n' if !multi => break j,
                        _ => j += 1,
                    }
                }
            };
            let end = end.min(n);
            let mut k = end;
            while k < n && (b[k] == b' ' || b[k] == b'\t') {
                k += 1;
            }
            let class = if syn.str_keys && k < n && b[k] == b':' { "k" } else { "s" };
            emit(out, &mut plain, i, end, class);
            i = end;
            continue;
        }
        if c.is_ascii_digit() && (i == 0 || !is_ident(b[i - 1])) {
            let mut j = i;
            while j < n && (is_ident(b[j]) || (b[j] == b'.' && j + 1 < n && b[j + 1].is_ascii_digit())) {
                j += 1;
            }
            emit(out, &mut plain, i, j, "n");
            i = j;
            continue;
        }
        if syn.vars && c == b'$' && i + 1 < n && (is_ident(b[i + 1]) || b[i + 1] == b'{') {
            let end = if b[i + 1] == b'{' {
                rest.find('}').map_or(n, |e| i + e + 1)
            } else {
                let mut j = i + 1;
                while j < n && is_ident(b[j]) {
                    j += 1;
                }
                j
            };
            emit(out, &mut plain, i, end, "v");
            i = end;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let mut j = i;
            while j < n && is_ident(b[j]) {
                j += 1;
            }
            let word = &src[i..j];
            let kw =
                if syn.ci { syn.keywords.iter().any(|k| k.eq_ignore_ascii_case(word)) } else { syn.keywords.contains(&word) };
            let class = if kw {
                Some("kw")
            } else if syn.idents {
                let mut k = j;
                while k < n && b[k] == b' ' {
                    k += 1;
                }
                let upper = word.as_bytes()[0].is_ascii_uppercase();
                // f(…) et macros Rust f!(…), f![…], f!{…}
                let macro_call = k + 1 < n && b[k] == b'!' && matches!(b[k + 1], b'(' | b'[' | b'{');
                if k < n && (b[k] == b'(' || macro_call) {
                    Some("fn")
                } else if upper && word.len() > 1 && word.bytes().any(|x| x.is_ascii_lowercase()) {
                    Some("ty")
                } else if upper && word.len() > 1 && !word.bytes().any(|x| x.is_ascii_lowercase()) {
                    Some("n")
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(class) = class {
                emit(out, &mut plain, i, j, class);
            }
            i = j;
            continue;
        }
        i += rest.chars().next().map_or(1, char::len_utf8);
    }
    if plain < n {
        out.push(None, &src[plain..]);
    }
}

/// HTML / XML : balises, attributs, valeurs, commentaires
fn markup(src: &str, out: &mut Lines) {
    let b = src.as_bytes();
    let n = b.len();
    let (mut i, mut plain) = (0usize, 0usize);
    let flush = |out: &mut Lines, plain: usize, to: usize| {
        if plain < to {
            out.push(None, &src[plain..to]);
        }
    };
    while i < n {
        let rest = &src[i..];
        if let Some(body) = rest.strip_prefix("<!--") {
            let end = body.find("-->").map_or(n, |e| i + 4 + e + 3);
            flush(out, plain, i);
            out.push(Some("c"), &src[i..end]);
            (i, plain) = (end, end);
            continue;
        }
        if b[i] == b'<' && i + 1 < n && (b[i + 1].is_ascii_alphabetic() || matches!(b[i + 1], b'/' | b'!' | b'?')) {
            flush(out, plain, i);
            let mut j = i + 1;
            while j < n && matches!(b[j], b'/' | b'!' | b'?') {
                j += 1;
            }
            while j < n && (is_ident(b[j]) || matches!(b[j], b'-' | b':' | b'.')) {
                j += 1;
            }
            out.push(Some("tg"), &src[i..j]);
            // Attributs jusqu'au > de fermeture
            while j < n && b[j] != b'>' {
                let c = b[j];
                if c == b'"' || c == b'\'' {
                    let end = src[j + 1..].find(c as char).map_or(n, |e| j + 1 + e + 1);
                    out.push(Some("s"), &src[j..end]);
                    j = end;
                } else if is_ident(c) || c == b'-' || c == b':' || c == b'@' {
                    let s = j;
                    while j < n && (is_ident(b[j]) || matches!(b[j], b'-' | b':' | b'.' | b'@')) {
                        j += 1;
                    }
                    out.push(Some("at"), &src[s..j]);
                } else {
                    let len = src[j..].chars().next().map_or(1, char::len_utf8);
                    out.push(None, &src[j..j + len]);
                    j += len;
                }
            }
            let end = (j + 1).min(n);
            if j < n {
                out.push(Some("tg"), &src[j..end]);
            }
            (i, plain) = (end, end);
            continue;
        }
        i += rest.chars().next().map_or(1, char::len_utf8);
    }
    flush(out, plain, n);
}

static LOG_TIME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?([.,]\d+)?(Z|[+-]\d{2}:?\d{2})?|\d{2}:\d{2}:\d{2}([.,]\d+)?|[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2})\]?",
    )
    .expect("regex")
});
static LOG_LEVEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(fatal|panic|critical|crit|error|err|severe|warn|warning|info|notice|debug|trace)\b").expect("regex")
});

fn log(src: &str, out: &mut Lines) {
    for (n, line) in src.split('\n').enumerate() {
        if n > 0 {
            out.end_line();
        }
        let mut pos = 0;
        if let Some(m) = LOG_TIME.find(line) {
            out.push(Some("c"), m.as_str());
            pos = m.end();
        }
        let base = pos;
        for m in LOG_LEVEL.find_iter(&line[base..]) {
            let class = match m.as_str().to_ascii_lowercase().as_str() {
                "warn" | "warning" => "lw",
                "info" | "notice" => "li",
                "debug" | "trace" => "ld",
                _ => "le",
            };
            out.push(None, &line[pos..base + m.start()]);
            out.push(Some(class), m.as_str());
            pos = base + m.end();
        }
        out.push(None, &line[pos..]);
    }
}

fn diff(src: &str, out: &mut Lines) {
    for (n, line) in src.split('\n').enumerate() {
        if n > 0 {
            out.end_line();
        }
        let class = if line.starts_with("+++") || line.starts_with("---") || line.starts_with("@@") {
            Some("dh")
        } else if line.starts_with('+') {
            Some("da")
        } else if line.starts_with('-') {
            Some("dd")
        } else if line.starts_with("diff ") || line.starts_with("index ") {
            Some("c")
        } else {
            None
        };
        if let Some(c) = class {
            out.mark(c);
        }
        out.push(None, line);
    }
}

/// Liens et images : seulement http(s), mailto, ancres et chemins relatifs
fn safe_url(u: CowStr<'_>) -> CowStr<'_> {
    let l = u.trim().to_ascii_lowercase();
    match l.split_once(':').map(|(s, _)| s).filter(|s| !s.contains(['/', '?', '#'])) {
        None | Some("http" | "https" | "mailto") => u,
        _ => "#".into(),
    }
}

/// Markdown (GFM : tableaux, listes de tâches, barré, notes) : HTML brut affiché comme texte, blocs de code colorés,
/// images hors du CDN transformées en liens (la CSP ne charge que les images du CDN)
fn markdown(text: &str, cdn_base: &str) -> String {
    let opts = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS | Options::ENABLE_FOOTNOTES;
    let mut code: Option<(String, String)> = None;
    let mut images: Vec<bool> = Vec::new();
    let self_prefix = format!("{}/", cdn_base.trim_end_matches('/'));
    let events = Parser::new_ext(text, opts).filter_map(|ev| match ev {
        Event::Start(Tag::CodeBlock(kind)) => {
            let lang = match kind {
                CodeBlockKind::Fenced(l) => l.split([' ', ',', '{']).next().unwrap_or("").to_ascii_lowercase(),
                CodeBlockKind::Indented => String::new(),
            };
            code = Some((lang, String::new()));
            None
        }
        Event::Text(t) if code.is_some() => {
            if let Some((_, src)) = code.as_mut() {
                src.push_str(&t);
            }
            None
        }
        Event::End(TagEnd::CodeBlock) => {
            let (lang, src) = code.take()?;
            let src = src.strip_suffix('\n').unwrap_or(&src);
            let mut lines = Lines::default();
            match fence_syntax(&lang) {
                Some(Format::Code(syn)) => highlight(syn, src, &mut lines),
                Some(Format::Markup) => markup(src, &mut lines),
                Some(Format::Diff) => diff(src, &mut lines),
                Some(Format::Log) => log(src, &mut lines),
                _ => lines.push(None, src),
            }
            Some(Event::Html(format!("<pre><code>{}</code></pre>\n", lines.bare()).into()))
        }
        Event::Start(Tag::HtmlBlock) => Some(Event::Html(r#"<pre class="raw">"#.into())),
        Event::End(TagEnd::HtmlBlock) => Some(Event::Html("</pre>\n".into())),
        Event::Html(h) | Event::InlineHtml(h) => Some(Event::Text(h)),
        Event::Start(Tag::Link { link_type, dest_url, title, id }) => {
            Some(Event::Start(Tag::Link { link_type, dest_url: safe_url(dest_url), title, id }))
        }
        Event::Start(Tag::Image { link_type, dest_url, title, id }) => {
            let local = dest_url.starts_with(&self_prefix);
            images.push(local);
            let dest_url = safe_url(dest_url);
            Some(Event::Start(if local {
                Tag::Image { link_type, dest_url, title, id }
            } else {
                Tag::Link { link_type, dest_url, title, id }
            }))
        }
        Event::End(TagEnd::Image) => Some(Event::End(if images.pop() == Some(true) { TagEnd::Image } else { TagEnd::Link })),
        e => Some(e),
    });
    let mut out = String::new();
    html::push_html(&mut out, events);
    out
}

/// CSV / TSV en tableau (première ligne = en-têtes) ; renvoie aussi « il reste des lignes ou colonnes »
fn csv_table(text: &str, sep: u8) -> (String, bool) {
    let sep = if sep != 0 {
        sep as char
    } else {
        let first = text.lines().next().unwrap_or("");
        let best = [',', ';', '\t', '|'].into_iter().map(|s| (first.matches(s).count(), s)).max_by_key(|(n, _)| *n);
        best.filter(|(n, _)| *n > 0).map_or(',', |(_, s)| s)
    };
    let mut rows: Vec<Vec<String>> = Vec::new();
    let (mut row, mut cell) = (Vec::new(), String::new());
    let (mut quoted, mut more) = (false, false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cell.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                cell.push(c);
            }
        } else if c == '"' && cell.is_empty() {
            quoted = true;
        } else if c == sep {
            row.push(std::mem::take(&mut cell));
        } else if c == '\n' {
            row.push(std::mem::take(&mut cell));
            rows.push(std::mem::take(&mut row));
            if rows.len() > CSV_ROWS {
                more = true;
                break;
            }
        } else {
            cell.push(c);
        }
    }
    if !more && (!cell.is_empty() || !row.is_empty()) {
        row.push(cell);
        rows.push(row);
    }
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    more |= cols > CSV_COLS;
    let cols = cols.min(CSV_COLS);
    let is_num = |s: &str| {
        let t = s.trim().replace([' ', '\u{a0}', '\u{202f}'], "").replace(',', ".");
        !t.is_empty() && t.trim_end_matches('%').parse::<f64>().is_ok()
    };
    let mut out = String::from(r#"<div class="table"><table>"#);
    for (r, row) in rows.iter().take(CSV_ROWS + 1).enumerate() {
        if r == 0 {
            out.push_str("<thead>");
        } else if r == 1 {
            out.push_str("<tbody>");
        }
        out.push_str("<tr>");
        for k in 0..cols {
            let v = row.get(k).map(String::as_str).unwrap_or("");
            let tag = if r == 0 { "th" } else { "td" };
            if r > 0 && is_num(v) {
                let _ = write!(out, r#"<{tag} class="num">"#);
            } else {
                let _ = write!(out, "<{tag}>");
            }
            push_esc(&mut out, v);
            let _ = write!(out, "</{tag}>");
        }
        out.push_str("</tr>");
        if r == 0 {
            out.push_str("</thead>");
        }
    }
    if rows.len() > 1 {
        out.push_str("</tbody>");
    }
    out.push_str("</table></div>");
    (out, more)
}

/// Réindente un JSON valide sur 2 espaces, sans réordonner les clés
fn json_pretty(src: &str) -> String {
    let mut out = String::with_capacity(src.len() * 2);
    let (mut depth, mut in_str, mut escaped) = (0usize, false, false);
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        out.extend(std::iter::repeat_n(' ', depth * 2));
    };
    let mut it = src.chars().peekable();
    while let Some(c) = it.next() {
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '{' | '[' => {
                while it.peek().is_some_and(|c| c.is_whitespace()) {
                    it.next();
                }
                out.push(c);
                if matches!(it.peek(), Some('}' | ']')) {
                    out.extend(it.next());
                } else {
                    depth += 1;
                    newline(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(',');
                newline(&mut out, depth);
            }
            ':' => out.push_str(": "),
            c if c.is_whitespace() => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::with_lang;

    fn code(name: &str, src: &str) -> String {
        let ext = crate::cdn::ext_of(name);
        let (f, label) = format_for(name, &ext).expect("format");
        render(f, label, src.as_bytes(), false, "https://cdn.test").html
    }

    #[test]
    fn formats() {
        assert!(matches!(format_for("main.rs", "rs"), Some((Format::Code(_), "Rust"))));
        assert!(matches!(format_for("Dockerfile", "bin"), Some((Format::Code(_), "Dockerfile"))));
        assert!(matches!(format_for("notes.md", "md"), Some((Format::Markdown, _))));
        assert!(matches!(format_for("a.tsv", "tsv"), Some((Format::Csv(b'\t'), _))));
        assert!(format_for("archive.zip", "zip").is_none());
        assert!(is_text("bonjour é\n\tà tous".as_bytes()));
        assert!(is_text(&"é".as_bytes()[..1]), "caractère coupé en fin d'extrait accepté");
        assert!(!is_text(b"PK\x03\x04\x00\x00binaire"));
        assert!(!is_text(&[0x01, 0x02, 0x03, 0x04, 0x05, b'a']));
    }

    #[test]
    fn texte_echappe_et_limite() {
        let html = code("a.txt", "<script>alert(1)</script>\nligne 2");
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && !html.contains("<script>"));
        assert!(html.contains(r#"class="code wrap nonum""#));
        let long = "x\n".repeat(LINES_MAX + 10);
        let p = render(Format::Text, "Texte", long.as_bytes(), false, "");
        assert_eq!(p.html.matches(r#"<span class="l">"#).count(), LINES_MAX);
        assert!(p.html.contains(r#"class="more""#));
        let render = |f, l, b: &[u8], more| with_lang(Lang::Fr, || render(f, l, b, more, ""));
        let p = render(Format::Text, "Texte", "abc\ndef".as_bytes(), true);
        assert!(p.label.ends_with("2+ lignes") && p.html.contains(r#"class="more""#), "{}", p.label);
        assert_eq!(render(Format::Text, "Texte", b"a\r\nb", false).label, "Texte · 2 lignes");
    }

    #[test]
    fn coloration() {
        let html = code("a.rs", "fn f<'a>(x: &'a str) -> String { let c = 'x'; \"salut\" // fin\n}");
        assert!(html.contains(r#"<span class="kw">fn</span>"#));
        assert!(html.contains(r#"<span class="s">&#39;x&#39;</span>"#) || html.contains(r#"<span class="s">'x'</span>"#));
        assert_eq!(html.matches(r#"class="s""#).count(), 2, "les lifetimes ne sont pas des chaînes : {html}");
        assert!(html.contains(r#"<span class="ty">String</span>"#) && html.contains(r#"<span class="c">// fin</span>"#));
        assert!(code("m.rs", "println!(\"x\"); vec![1]").contains(r#"<span class="fn">println</span>!"#));
        // Chaîne Python sur plusieurs lignes : colorée ligne par ligne, chaque span refermé
        let html = code("a.py", "x = \"\"\"un\ndeux\"\"\"\ndef f(): pass");
        assert!(
            html.contains(r#"<span class="s">&quot;&quot;&quot;un</span>"#)
                && html.contains(r#"<span class="s">deux&quot;&quot;&quot;</span>"#)
        );
        assert_eq!(html.matches("<span").count(), html.matches("</span>").count());
        // Shell : # précédé d'un caractère n'est pas un commentaire
        let html = code("a.sh", "echo $# ${HOME} # commentaire");
        assert!(html.contains(r#"<span class="v">${HOME}</span>"#) && html.contains(r#"<span class="c"># commentaire</span>"#));
        let html = code("c.yml", "services:\n  - name: \"web\" # x\n  url: http://a");
        assert!(html.contains(r#"<span class="k">services</span>"#) && html.contains(r#"<span class="k">name</span>"#));
        assert!(!html.contains(r#"<span class="k">http</span>"#));
        let html = code("a.html", r#"<!-- c --><a href="/x" data-y=1>t</a>"#);
        assert!(html.contains(r#"<span class="c">&lt;!-- c --&gt;</span>"#) && html.contains(r#"<span class="at">href</span>"#));
        let html = code("a.log", "2026-10-20 12:00:01 ERROR boom\n[12:00:02] warn: lent");
        assert!(html.contains(r#"<span class="le">ERROR</span>"#) && html.contains(r#"<span class="lw">warn</span>"#));
        assert!(html.contains(r#"<span class="c">2026-10-20 12:00:01</span>"#));
        let html = code("a.diff", "--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y");
        assert!(html.contains(r#"<span class="l dd">-x"#) && html.contains(r#"<span class="l da">+y"#));
    }

    #[test]
    fn json_reindente_sans_reordonner() {
        assert_eq!(
            json_pretty(r#"{"b":1,"a":[1, "x,{"],"c":{},"d":[ ]}"#),
            "{\n  \"b\": 1,\n  \"a\": [\n    1,\n    \"x,{\"\n  ],\n  \"c\": {},\n  \"d\": []\n}"
        );
        let html = code("a.json", r#"{"z":true,"a":null}"#);
        assert!(html.find("z").unwrap() < html.find("&quot;a&quot;").unwrap());
        assert!(html.contains(r#"<span class="k">&quot;z&quot;</span>"#) && html.contains(r#"<span class="kw">true</span>"#));
        let label = with_lang(Lang::Fr, || render(Format::Json, "JSON", br#"{"a":1,"b":2}"#, false, "").label);
        assert_eq!(label, "JSON · 4 lignes");
        // JSON invalide ou tronqué : affiché tel quel
        assert!(code("b.json", "{\"a\":").contains("&quot;a&quot;"));
    }

    #[test]
    fn markdown_sur() {
        let md = "# Titre\n\n<script>alert(1)</script>\n\n[x](javascript:alert(1)) [ok](https://a.b)\n\n\
                  ![ext](https://evil.test/p.png) ![cdn](https://cdn.test/abcdefgh.png)\n\n```rust\nfn main() {}\n```\n\n| a | b |\n|---|---|\n| 1 | 2 |";
        let html = code("r.md", md);
        assert!(html.contains("<h1>Titre</h1>"));
        assert!(!html.contains("<script>") && html.contains("&lt;script&gt;"));
        assert!(html.contains(r##"<a href="#">x</a>"##) && html.contains(r#"<a href="https://a.b">ok</a>"#));
        assert!(html.contains(r#"<a href="https://evil.test/p.png">ext</a>"#), "{html}");
        assert!(html.contains(r#"<img src="https://cdn.test/abcdefgh.png" alt="cdn""#));
        assert!(html.contains(r#"<span class="kw">fn</span> <span class="fn">main</span>"#));
        assert!(html.contains("<table>") && html.contains("<td>1</td>"));
    }

    #[test]
    fn csv_en_tableau() {
        let (html, more) = csv_table("nom;prix\n\"Dupont; Jean\";12,5\n\"a \"\"b\"\"\nc\";3\n", 0);
        assert!(!more);
        assert!(html.contains("<th>nom</th><th>prix</th>"));
        assert!(html.contains("<td>Dupont; Jean</td><td class=\"num\">12,5</td>"));
        assert!(html.contains("<td>a &quot;b&quot;\nc</td>"));
        let big = "a\n".repeat(CSV_ROWS + 5);
        let (html, more) = csv_table(&big, b',');
        assert!(more && html.matches("<tr>").count() == CSV_ROWS + 1);
    }

    #[test]
    fn vignettes() {
        let Some(Tile::Text { text, label }) = tile("a.rs", "rs", b"\n\nfn main() {\n\tlet x = 1;\n}\n", false) else { panic!() };
        assert_eq!((text.as_str(), label), ("fn main() {\n    let x = 1;\n}", "Rust"));
        let Some(Tile::Text { text, .. }) = tile("a.json", "json", br#"{"a":1}"#, false) else { panic!() };
        assert_eq!(text, "{\n  \"a\": 1\n}");
        let long = "x".repeat(500) + &"\nligne".repeat(50);
        let Some(Tile::Text { text, label }) = tile("notes", "bin", long.as_bytes(), true) else { panic!() };
        assert_eq!((text.lines().count(), text.lines().next().unwrap().len(), label), (TILE_LINES, TILE_COLS, "Texte"));
        assert!(
            matches!(tile("l.svg", "svg", b"<svg/>", false), Some(Tile::Svg(s)) if s.starts_with("data:image/svg+xml;base64,"))
        );
        assert!(matches!(tile("l.svg", "svg", b"<svg>", true), Some(Tile::Text { label: "SVG", .. })));
        assert!(tile("a.zip", "zip", b"PK\x03\x04\x00", false).is_none());
        assert!(tile("vide.txt", "txt", b"\n \n", false).is_none());
        assert!(is_binary_ext("pdf") && !is_binary_ext("txt") && !is_binary_ext("bin"));
    }

    #[test]
    fn svg_en_image() {
        let p = render(Format::Svg, "SVG", br#"<svg xmlns="http://www.w3.org/2000/svg"><script>x</script></svg>"#, false, "");
        assert!(p.html.starts_with(r#"<img class="svg" src="data:image/svg+xml;base64,"#) && !p.doc);
        // Tronqué : montré comme du code
        let p = render(Format::Svg, "SVG", b"<svg><rect/>", true, "");
        assert!(p.html.contains(r#"<span class="tg">&lt;svg</span>"#) && p.doc);
    }
}
