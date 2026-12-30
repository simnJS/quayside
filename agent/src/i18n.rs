//! Langue des textes lisibles : celle de la requête (`Accept-Language: en|fr`, envoyé par le hub ; sans cet en-tête,
//! un hub plus ancien : français), sinon, hors requête (alertes du monitoring), le réglage `HUB_DEFAULT_LANG`.
//! Les deux langues s'écrivent côte à côte : `t!("stack inconnue", "unknown stack")`.
//!
//! Une tâche lancée à part (`tokio::spawn`) n'hérite pas de la langue : la lui redonner avec `scope(lang(), …)`.

use axum::http::{HeaderMap, header};
use std::sync::OnceLock;

/// Réglage commun à l'agent et au serveur mail
pub const DEFAULT_VAR: &str = "HUB_DEFAULT_LANG";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Fr,
    En,
}

impl Lang {
    pub fn parse(tag: &str) -> Option<Lang> {
        let primary = tag.trim().split(['-', '_']).next()?;
        if primary.eq_ignore_ascii_case("fr") {
            Some(Lang::Fr)
        } else if primary.eq_ignore_ascii_case("en") {
            Some(Lang::En)
        } else {
            None
        }
    }

    /// Première langue connue de l'en-tête ; français sans en-tête, le réglage si aucune n'est connue
    pub fn from_headers(headers: &HeaderMap) -> Lang {
        let Some(v) = headers.get(header::ACCEPT_LANGUAGE) else { return Lang::Fr };
        let tags = v.to_str().unwrap_or("").split(',').map(|t| t.split(';').next().unwrap_or(""));
        tags.filter_map(Lang::parse).next().unwrap_or_else(default_lang)
    }
}

static DEFAULT: OnceLock<Lang> = OnceLock::new();

/// Fixe la langue par défaut (une seule fois, au démarrage).
pub fn init(lang: Lang) {
    let _ = DEFAULT.set(lang);
}

pub fn default_lang() -> Lang {
    DEFAULT.get().copied().unwrap_or(Lang::En)
}

tokio::task_local! {
    static LANG: Lang;
}

/// Langue de la requête en cours, sinon la langue par défaut
pub fn lang() -> Lang {
    LANG.try_with(|l| *l).unwrap_or_else(|_| default_lang())
}

/// Exécute `f` dans une langue donnée
pub async fn scope<F: std::future::Future>(lang: Lang, f: F) -> F::Output {
    LANG.scope(lang, f).await
}

#[cfg(test)]
pub fn with_lang<R>(lang: Lang, f: impl FnOnce() -> R) -> R {
    LANG.sync_scope(lang, f)
}

/// Texte dans la langue en cours (`String`) : français puis anglais, avec les arguments de `format!`
macro_rules! t {
    ($fr:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        match $crate::i18n::lang() {
            $crate::i18n::Lang::Fr => ::std::fmt::format(format_args!($fr $(, $arg)*)),
            $crate::i18n::Lang::En => ::std::fmt::format(format_args!($en $(, $arg)*)),
        }
    };
}
pub(crate) use t;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn langue_de_la_requete_puis_reglage() {
        let from = |v: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(v) = v {
                h.insert(header::ACCEPT_LANGUAGE, v.parse().unwrap());
            }
            Lang::from_headers(&h)
        };
        assert_eq!((from(None), from(Some("fr")), from(Some("en"))), (Lang::Fr, Lang::Fr, Lang::En));
        assert_eq!((from(Some("fr-FR,en;q=0.8")), from(Some("de, en-US")), from(Some("de"))), (Lang::Fr, Lang::En, Lang::En));
        let name = "web";
        assert_eq!(t!("{name} : absente", "{name}: missing"), "web: missing");
        assert_eq!(scope(Lang::Fr, async { t!("{} : absente", "{}: missing", name) }).await, "web : absente");
    }
}
