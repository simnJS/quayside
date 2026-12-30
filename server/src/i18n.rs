//! Langue de l'interface : anglais ou français. Le cookie `lang` (posé par le sélecteur de l'en-tête) décide ;
//! sans lui, `Accept-Language` à la première visite, puis `HUB_DEFAULT_LANG`. Fixée pour toute la requête par `layer` (task-local), elle choisit
//! les textes envoyés par le serveur : `t!("Non connecté", "Not signed in")`, `t!("{name} supprimé", "{name} deleted")`.

use crate::session::cookie;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::Response;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lang {
    Fr,
    #[default]
    En,
}

/// `HUB_DEFAULT_LANG`
impl std::str::FromStr for Lang {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "fr" => Ok(Lang::Fr),
            "en" => Ok(Lang::En),
            _ => Err("must be en or fr"),
        }
    }
}

pub const LANG_COOKIE: &str = "lang";

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::Fr => "fr",
            Lang::En => "en",
        }
    }

    fn parse(tag: &str) -> Option<Lang> {
        let primary = tag.trim().split(['-', '_']).next()?;
        if primary.eq_ignore_ascii_case("fr") {
            Some(Lang::Fr)
        } else if primary.eq_ignore_ascii_case("en") {
            Some(Lang::En)
        } else {
            None
        }
    }

    /// Cookie `lang`, sinon la première langue connue d'Accept-Language par ordre de préférence (`q`), sinon
    /// `default` (`HUB_DEFAULT_LANG`)
    pub fn from_headers(headers: &HeaderMap, default: Lang) -> Lang {
        if let Some(l) = cookie(headers, LANG_COOKIE).and_then(Lang::parse) {
            return l;
        }
        let accept = headers.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()).unwrap_or("");
        let mut prefs: Vec<(f32, Lang)> = accept
            .split(',')
            .filter_map(|item| {
                let mut parts = item.split(';');
                let lang = Lang::parse(parts.next()?)?;
                let q = parts.find_map(|p| p.trim().strip_prefix("q=")).map_or(Some(1.0), |q| q.trim().parse::<f32>().ok())?;
                (q > 0.0).then_some((q, lang))
            })
            .collect();
        // Tri stable : à `q` égal, l'ordre de l'en-tête
        prefs.sort_by(|a, b| b.0.total_cmp(&a.0));
        prefs.first().map_or(default, |p| p.1)
    }
}

tokio::task_local! {
    static LANG: Lang;
}

/// Langue de la requête en cours (anglais hors requête : tâches de fond, dont les textes vont au journal)
pub fn lang() -> Lang {
    LANG.try_with(|l| *l).unwrap_or_default()
}

/// Travail sorti de la requête (`spawn_blocking`) : avec la langue de la requête
pub fn with_lang<R>(lang: Lang, f: impl FnOnce() -> R) -> R {
    LANG.sync_scope(lang, f)
}

/// Travail asynchrone dans une langue donnée, hors requête
#[cfg(test)]
pub async fn scope<F: std::future::Future>(lang: Lang, f: F) -> F::Output {
    LANG.scope(lang, f).await
}

/// Middleware : fixe la langue pour le traitement de la requête
pub async fn layer(State(default): State<Lang>, req: Request, next: Next) -> Response {
    let lang = Lang::from_headers(req.headers(), default);
    LANG.scope(lang, next.run(req)).await
}

/// Texte dans la langue de la requête (`String`) : français puis anglais, avec les arguments de `format!`
#[macro_export]
macro_rules! t {
    ($fr:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        match $crate::i18n::lang() {
            $crate::i18n::Lang::Fr => ::std::fmt::format(format_args!($fr $(, $arg)*)),
            $crate::i18n::Lang::En => ::std::fmt::format(format_args!($en $(, $arg)*)),
        }
    };
}

/// A technical failure: `shown` in the language of the request, `log` always in English (server logs)
#[derive(Clone, Debug)]
pub struct Text {
    pub shown: String,
    pub log: String,
}

/// Text already written by someone else (host agent, identity server, library): the same on both sides
impl From<String> for Text {
    fn from(s: String) -> Self {
        Self { shown: s.clone(), log: s }
    }
}

/// Like `t!`, but keeps the English version for the logs (`Text`)
#[macro_export]
macro_rules! tl {
    ($fr:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        $crate::i18n::Text {
            shown: $crate::t!($fr, $en $(, $arg)*),
            log: ::std::fmt::format(format_args!($en $(, $arg)*)),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(pairs: &[(header::HeaderName, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn choix_de_la_langue() {
        let al = |v| Lang::from_headers(&headers(&[(header::ACCEPT_LANGUAGE, v)]), Lang::Fr);
        for default in [Lang::Fr, Lang::En] {
            assert_eq!(Lang::from_headers(&HeaderMap::new(), default), default);
            assert_eq!(Lang::from_headers(&headers(&[(header::ACCEPT_LANGUAGE, "de-DE,es")]), default), default);
        }
        assert_eq!(al("en-US,en;q=0.9"), Lang::En);
        assert_eq!(al("fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7"), Lang::Fr);
        assert_eq!(al("de-DE,de;q=0.9,en;q=0.8,fr;q=0.5"), Lang::En);
        assert_eq!(al("fr;q=0.4, en;q=0.6"), Lang::En);
        assert_eq!(al("en;q=0,fr"), Lang::Fr);
        // Le cookie du sélecteur l'emporte sur le navigateur
        let h = headers(&[(header::COOKIE, "hub_session=x; lang=fr"), (header::ACCEPT_LANGUAGE, "en-US")]);
        assert_eq!(Lang::from_headers(&h, Lang::En), Lang::Fr);
        let h = headers(&[(header::COOKIE, "lang=en"), (header::ACCEPT_LANGUAGE, "fr-FR")]);
        assert_eq!(Lang::from_headers(&h, Lang::Fr), Lang::En);
    }

    #[tokio::test]
    async fn texte_de_la_requete() {
        let name = "a.png";
        assert_eq!(t!("{name} supprimé", "{name} deleted"), "a.png deleted");
        let fr = LANG.scope(Lang::Fr, async { t!("{} supprimé", "{} deleted", name) }).await;
        assert_eq!(fr, "a.png supprimé");
    }
}
