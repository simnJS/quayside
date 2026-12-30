//! Langue des pages de l'identité : `HUB_DEFAULT_LANG` (anglais par défaut), l'autre au choix. Le sélecteur EN/FR des pages pose le
//! cookie `__Host-idp_lang` (un an), par un simple lien, sans JavaScript.
//!
//! Même principe que le module i18n du hub (dictionnaire typé, une valeur par langue ; cookie `lang` côté hub), avec un
//! cookie à part : ces pages s'affichent aussi sur les hôtes protégés, dont l'app peut avoir son propre cookie `lang`.

use std::sync::Arc;

use axum::http::HeaderMap;

pub const LANG_COOKIE: &str = "__Host-idp_lang";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lang {
    #[default]
    En,
    Fr,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Fr => "fr",
        }
    }

    pub fn parse(v: &str) -> Option<Lang> {
        match v.trim().to_ascii_lowercase().as_str() {
            "en" => Some(Lang::En),
            "fr" => Some(Lang::Fr),
            _ => None,
        }
    }

    /// Cookie `__Host-idp_lang`: the visitor's choice, if any
    pub fn from_headers(headers: &HeaderMap) -> Option<Lang> {
        headers
            .get_all(axum::http::header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|c| c.trim().split_once('='))
            .find(|(k, _)| *k == LANG_COOKIE)
            .and_then(|(_, v)| Lang::parse(v))
    }

    pub fn t(self) -> &'static Texts {
        match self {
            Lang::En => &EN,
            Lang::Fr => &FR,
        }
    }
}

/// Contexte des pages pour la requête en cours (posé par `web::page_context`).
#[derive(Clone, Debug)]
pub struct PageCtx {
    pub lang: Lang,
    /// https://id.example.com : ressources (CSS, police, icône) toujours servies par l'émetteur, y compris pour une page
    /// affichée sur un hôte protégé (réponse de /fa/check relayée par Traefik)
    pub issuer: Arc<str>,
    pub home: Arc<str>,
    /// Name of the instance (SITE_NAME)
    pub site: Arc<str>,
    /// Qui contacter pour obtenir un accès (`IDP_CONTACT`), sinon « un administrateur »
    pub contact: Option<Arc<str>>,
    /// Page affichée sur l'émetteur (sinon sur un hôte protégé : liens en `/_id/…`)
    pub on_issuer: bool,
    /// Chemin de la page en cours, pour y revenir après le changement de langue
    pub here: String,
}

impl Default for PageCtx {
    fn default() -> Self {
        Self {
            lang: Lang::En,
            issuer: "".into(),
            home: "/".into(),
            site: "Hub".into(),
            contact: None,
            on_issuer: true,
            here: "/".into(),
        }
    }
}

impl PageCtx {
    pub fn t(&self) -> &'static Texts {
        self.lang.t()
    }

    /// Lien du sélecteur de langue vers `lang`, qui revient sur la page en cours
    pub fn lang_href(&self, lang: Lang) -> String {
        let base = if self.on_issuer { "/lang" } else { "/_id/lang" };
        let next: String = url::form_urlencoded::byte_serialize(self.here.as_bytes()).collect();
        format!("{base}?l={}&next={next}", lang.code())
    }

    /// Déconnexion depuis la page en cours
    pub fn logout_href(&self) -> &'static str {
        if self.on_issuer { "/logout" } else { "/_id/logout" }
    }

    pub fn contact(&self) -> &str {
        self.contact.as_deref().unwrap_or(self.t().default_contact)
    }
}

tokio::task_local! {
    static CTX: PageCtx;
}

/// Contexte de la requête en cours (valeurs par défaut hors requête, ex. tests unitaires)
pub fn ctx() -> PageCtx {
    CTX.try_with(Clone::clone).unwrap_or_default()
}

pub async fn scope<F: std::future::Future>(ctx: PageCtx, f: F) -> F::Output {
    CTX.scope(ctx, f).await
}

/// `{}` remplacé par `arg` (une seule occurrence par gabarit)
pub fn fill(template: &str, arg: &str) -> String {
    template.replacen("{}", arg, 1)
}

/// Textes des pages. Ajouter un champ oblige à le traduire dans les deux langues (le compilateur le vérifie).
pub struct Texts {
    pub lang_label: &'static str,
    pub footer: &'static str,
    // Connexion
    pub login_title: &'static str,
    pub login_lead: &'static str,
    pub private_eyebrow: &'static str,
    pub private_title: &'static str,
    pub private_lead: &'static str,
    pub continue_discord: &'static str,
    pub no_access_hint: &'static str,
    // Accès refusé
    pub denied_eyebrow: &'static str,
    pub denied_title: &'static str,
    pub denied_lead: &'static str,
    pub signed_in_as: &'static str,
    pub ask_contact: &'static str,
    pub default_contact: &'static str,
    pub back_hub: &'static str,
    pub sign_out: &'static str,
    pub unknown_title: &'static str,
    pub unknown_lead: &'static str,
    pub try_again: &'static str,
    // Fermé temporairement
    pub closed_eyebrow: &'static str,
    pub closed_title: &'static str,
    pub closed_lead: &'static str,
    pub closed_message_label: &'static str,
    pub admin_sign_in: &'static str,
    // Erreurs et messages
    pub error_eyebrow: &'static str,
    pub login_failed: &'static str,
    pub login_expired: &'static str,
    pub login_other_browser: &'static str,
    pub discord_cancelled: &'static str,
    pub discord_incomplete: &'static str,
    pub discord_failed: &'static str,
    pub not_found_title: &'static str,
    pub not_found_text: &'static str,
    pub internal_title: &'static str,
    pub internal_text: &'static str,
    pub refused_title: &'static str,
    pub invalid_path: &'static str,
    pub not_configured_title: &'static str,
    pub not_configured_text: &'static str,
    pub invalid_destination: &'static str,
    pub unknown_destination: &'static str,
    pub incomplete_link_title: &'static str,
    pub incomplete_link_text: &'static str,
    pub reload: &'static str,
    pub link_expired_title: &'static str,
    pub link_expired_text: &'static str,
    pub invalid_authorize: &'static str,
    pub invalid_return: &'static str,
    pub unknown_app: &'static str,
    pub return_not_allowed: &'static str,
    pub signed_out_title: &'static str,
    pub signed_out_text: &'static str,
    pub too_many: &'static str,
    // Local accounts, first launch, account page
    pub no_access_hint_local: &'static str,
    pub ask_contact_username: &'static str,
    pub or: &'static str,
    pub username: &'static str,
    pub password: &'static str,
    pub sign_in: &'static str,
    pub bad_credentials: &'static str,
    pub form_expired: &'static str,
    pub continue_title: &'static str,
    pub continue_lead: &'static str,
    pub continue_button: &'static str,
    pub new_password: &'static str,
    pub confirm_password: &'static str,
    pub current_password: &'static str,
    pub password_rule: &'static str,
    pub password_too_short: &'static str,
    pub password_too_long: &'static str,
    pub password_too_simple: &'static str,
    pub password_mismatch: &'static str,
    pub password_unchanged: &'static str,
    pub wrong_current_password: &'static str,
    pub change_title: &'static str,
    pub change_lead: &'static str,
    pub change_button: &'static str,
    pub setup_eyebrow: &'static str,
    pub setup_title: &'static str,
    pub setup_lead: &'static str,
    pub setup_token: &'static str,
    pub setup_name: &'static str,
    pub setup_discord_id: &'static str,
    pub setup_button: &'static str,
    pub setup_wrong_token: &'static str,
    pub username_invalid: &'static str,
    pub username_taken: &'static str,
    pub discord_id_invalid: &'static str,
    pub account_title: &'static str,
    pub account_lead: &'static str,
    pub change_password: &'static str,
    pub change_password_note: &'static str,
    pub password_changed: &'static str,
    pub discord_label: &'static str,
    pub discord_link_note: &'static str,
    pub discord_link_button: &'static str,
    pub discord_linked_as: &'static str,
    pub discord_own: &'static str,
    pub discord_unlink_button: &'static str,
    pub discord_linked: &'static str,
    pub discord_unlinked: &'static str,
    pub discord_link_failed: &'static str,
    pub discord_taken: &'static str,
    pub discord_already_linked: &'static str,
    pub discord_cannot_unlink: &'static str,
}

pub const EN: Texts = Texts {
    lang_label: "Language",
    footer: "Access is granted per account.",
    login_title: "Sign in",
    login_lead: "Sign in to access {}.",
    private_eyebrow: "Private service",
    private_title: "{} is private",
    private_lead: "Sign in to continue. Only accounts that have been given access can open it.",
    continue_discord: "Continue with Discord",
    no_access_hint: "No access yet? Ask an administrator to add your Discord ID.",
    denied_eyebrow: "Error 403",
    denied_title: "Access denied",
    denied_lead: "Your account doesn't have access to {}.",
    signed_in_as: "Signed in as",
    ask_contact: "To get access, contact {} and send them this Discord ID:",
    default_contact: "an administrator",
    back_hub: "Back to the hub",
    sign_out: "Sign out",
    unknown_title: "Account not registered",
    unknown_lead: "The Discord account “{}” isn't registered here.",
    try_again: "Try again",
    closed_eyebrow: "Temporarily closed",
    closed_title: "{} is temporarily closed",
    closed_lead: "This service is unavailable for now. Please come back a little later.",
    closed_message_label: "Message from the team",
    admin_sign_in: "Administrator? Sign in",
    error_eyebrow: "Something's off",
    login_failed: "Sign-in failed",
    login_expired: "The sign-in request has expired. Please start again.",
    login_other_browser: "This sign-in request doesn't belong to this browser. Please start again.",
    discord_cancelled: "Discord sign-in was cancelled.",
    discord_incomplete: "Discord's response was incomplete.",
    discord_failed: "Discord didn't confirm the sign-in. Please try again.",
    not_found_title: "Page not found",
    not_found_text: "This address doesn't exist.",
    internal_title: "Something went wrong",
    internal_text: "An error occurred. Please try again in a moment.",
    refused_title: "Request refused",
    invalid_path: "Invalid path.",
    not_configured_title: "Service not configured",
    not_configured_text: "This service isn't declared in the identity server.",
    invalid_destination: "Invalid destination.",
    unknown_destination: "Unknown destination.",
    incomplete_link_title: "Incomplete link",
    incomplete_link_text: "Reload the service's page.",
    reload: "Reload",
    link_expired_title: "Link expired",
    link_expired_text: "This sign-in link has expired or has already been used.",
    invalid_authorize: "Invalid authorization request (duplicate or malformed parameter).",
    invalid_return: "Invalid return address.",
    unknown_app: "Unknown application.",
    return_not_allowed: "This return address isn't allowed for this application.",
    signed_out_title: "Signed out",
    signed_out_text: "You're signed out of every service.",
    too_many: "Too many requests, try again in a minute.",
    no_access_hint_local: "No account yet? Ask an administrator to create one.",
    ask_contact_username: "To get access, contact {} and give them your username:",
    or: "or",
    username: "Username",
    password: "Password",
    sign_in: "Sign in",
    bad_credentials: "Wrong username or password.",
    form_expired: "This form has expired. Please try again.",
    continue_title: "Signing you in…",
    continue_lead: "If nothing happens, use the button below.",
    continue_button: "Continue",
    new_password: "New password",
    confirm_password: "New password, again",
    current_password: "Current password",
    password_rule: "At least 12 characters. A few random words work well.",
    password_too_short: "Password too short: at least 12 characters.",
    password_too_long: "Password too long.",
    password_too_simple: "Password too simple: use more varied characters, and not your username.",
    password_mismatch: "The two passwords are different.",
    password_unchanged: "Choose a password different from the current one.",
    wrong_current_password: "Wrong current password.",
    change_title: "Choose your password",
    change_lead: "You signed in with a temporary password. Replace it to continue.",
    change_button: "Save and continue",
    setup_eyebrow: "First launch",
    setup_title: "Create the admin account",
    setup_lead: "The setup token is in the logs of the hub's container, unless you chose one (IDP_SETUP_TOKEN).",
    setup_token: "Setup token",
    setup_name: "Display name (optional)",
    setup_discord_id: "Your Discord ID",
    setup_button: "Create the account",
    setup_wrong_token: "Wrong setup token.",
    username_invalid: "Invalid username: 2 to 32 characters among a-z, 0-9, dot, dash and underscore, with at least one letter.",
    username_taken: "This username is already taken.",
    discord_id_invalid: "Invalid Discord ID: 15 to 21 digits.",
    account_title: "Your account",
    account_lead: "How you sign in to {}.",
    change_password: "Change password",
    change_password_note: "Every other session will be signed out.",
    password_changed: "Password changed. Your other sessions are signed out.",
    discord_label: "Discord",
    discord_link_note: "Link your Discord account to sign in with it too.",
    discord_link_button: "Link Discord",
    discord_linked_as: "Linked to {}.",
    discord_own: "This account was created with Discord: it stays its way to sign in.",
    discord_unlink_button: "Unlink Discord",
    discord_linked: "Discord linked.",
    discord_unlinked: "Discord unlinked. Your other sessions are signed out.",
    discord_link_failed: "Discord not linked",
    discord_taken: "This Discord account already has an account here: it cannot be linked to yours.",
    discord_already_linked: "A Discord account is already linked.",
    discord_cannot_unlink: "Discord is your only way to sign in: it cannot be unlinked.",
};

pub const FR: Texts = Texts {
    lang_label: "Langue",
    footer: "L'accès est donné par compte.",
    login_title: "Connexion",
    login_lead: "Connecte-toi pour accéder à {}.",
    private_eyebrow: "Service privé",
    private_title: "{} est privé",
    private_lead: "Connecte-toi pour continuer. Seuls les comptes autorisés peuvent l'ouvrir.",
    continue_discord: "Continuer avec Discord",
    no_access_hint: "Pas encore d'accès ? Demande à un administrateur d'ajouter ton ID Discord.",
    denied_eyebrow: "Erreur 403",
    denied_title: "Accès refusé",
    denied_lead: "Ton compte n'a pas accès à {}.",
    signed_in_as: "Connecté en tant que",
    ask_contact: "Pour obtenir l'accès, contacte {} en lui envoyant cet ID Discord :",
    default_contact: "un administrateur",
    back_hub: "Revenir au hub",
    sign_out: "Se déconnecter",
    unknown_title: "Compte non enregistré",
    unknown_lead: "Le compte Discord « {} » n'est pas enregistré ici.",
    try_again: "Réessayer",
    closed_eyebrow: "Fermé temporairement",
    closed_title: "{} est temporairement fermé",
    closed_lead: "Le service est indisponible pour le moment. Reviens un peu plus tard.",
    closed_message_label: "Message de l'équipe",
    admin_sign_in: "Administrateur ? Se connecter",
    error_eyebrow: "Un souci",
    login_failed: "Connexion impossible",
    login_expired: "La demande de connexion a expiré. Recommence.",
    login_other_browser: "La demande de connexion ne correspond pas à ce navigateur. Recommence.",
    discord_cancelled: "Connexion Discord annulée.",
    discord_incomplete: "Réponse de Discord incomplète.",
    discord_failed: "Discord n'a pas confirmé la connexion. Réessaie.",
    not_found_title: "Page introuvable",
    not_found_text: "Cette adresse n'existe pas.",
    internal_title: "Erreur interne",
    internal_text: "Une erreur est survenue. Réessaie dans un instant.",
    refused_title: "Requête refusée",
    invalid_path: "Chemin invalide.",
    not_configured_title: "Service non configuré",
    not_configured_text: "Ce service n'est pas déclaré dans le serveur d'identité.",
    invalid_destination: "Destination invalide.",
    unknown_destination: "Destination inconnue.",
    incomplete_link_title: "Lien incomplet",
    incomplete_link_text: "Recharge la page du service.",
    reload: "Recharger",
    link_expired_title: "Lien expiré",
    link_expired_text: "Ce lien de connexion a expiré ou a déjà servi.",
    invalid_authorize: "Requête d'autorisation invalide (paramètre en double ou mal formé).",
    invalid_return: "Adresse de retour invalide.",
    unknown_app: "Application inconnue.",
    return_not_allowed: "Adresse de retour non autorisée pour cette application.",
    signed_out_title: "Déconnecté",
    signed_out_text: "Tu es déconnecté de tous les services.",
    too_many: "Trop de requêtes, réessaie dans une minute.",
    no_access_hint_local: "Pas encore de compte ? Demande à un administrateur d'en créer un.",
    ask_contact_username: "Pour obtenir l'accès, contacte {} en lui donnant ton identifiant :",
    or: "ou",
    username: "Identifiant",
    password: "Mot de passe",
    sign_in: "Se connecter",
    bad_credentials: "Identifiant ou mot de passe incorrect.",
    form_expired: "Ce formulaire a expiré. Recommence.",
    continue_title: "Connexion en cours…",
    continue_lead: "Si rien ne se passe, utilise le bouton ci-dessous.",
    continue_button: "Continuer",
    new_password: "Nouveau mot de passe",
    confirm_password: "Nouveau mot de passe, encore",
    current_password: "Mot de passe actuel",
    password_rule: "Au moins 12 caractères. Quelques mots au hasard font l'affaire.",
    password_too_short: "Mot de passe trop court : au moins 12 caractères.",
    password_too_long: "Mot de passe trop long.",
    password_too_simple: "Mot de passe trop simple : varie les caractères, et n'utilise pas ton identifiant.",
    password_mismatch: "Les deux mots de passe sont différents.",
    password_unchanged: "Choisis un mot de passe différent de l'actuel.",
    wrong_current_password: "Mot de passe actuel incorrect.",
    change_title: "Choisis ton mot de passe",
    change_lead: "Tu t'es connecté avec un mot de passe temporaire. Remplace-le pour continuer.",
    change_button: "Enregistrer et continuer",
    setup_eyebrow: "Premier lancement",
    setup_title: "Crée le compte administrateur",
    setup_lead: "Le jeton d'installation est dans les journaux du conteneur du hub, sauf si tu en as choisi un (IDP_SETUP_TOKEN).",
    setup_token: "Jeton d'installation",
    setup_name: "Nom affiché (facultatif)",
    setup_discord_id: "Ton ID Discord",
    setup_button: "Créer le compte",
    setup_wrong_token: "Jeton d'installation incorrect.",
    username_invalid: "Identifiant invalide : 2 à 32 caractères parmi a-z, 0-9, point, tiret et tiret bas, avec au moins une lettre.",
    username_taken: "Cet identifiant est déjà pris.",
    discord_id_invalid: "ID Discord invalide : 15 à 21 chiffres.",
    account_title: "Ton compte",
    account_lead: "Comment tu te connectes à {}.",
    change_password: "Changer le mot de passe",
    change_password_note: "Toutes les autres sessions seront déconnectées.",
    password_changed: "Mot de passe changé. Tes autres sessions sont déconnectées.",
    discord_label: "Discord",
    discord_link_note: "Lie ton compte Discord pour te connecter aussi avec lui.",
    discord_link_button: "Lier Discord",
    discord_linked_as: "Lié à {}.",
    discord_own: "Ce compte a été créé avec Discord : il reste son moyen de connexion.",
    discord_unlink_button: "Délier Discord",
    discord_linked: "Discord lié.",
    discord_unlinked: "Discord délié. Tes autres sessions sont déconnectées.",
    discord_link_failed: "Discord non lié",
    discord_taken: "Ce compte Discord a déjà un compte ici : il ne peut pas être lié au tien.",
    discord_already_linked: "Un compte Discord est déjà lié.",
    discord_cannot_unlink: "Discord est ton seul moyen de connexion : il ne peut pas être délié.",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_is_the_visitors_choice() {
        let mut h = HeaderMap::new();
        assert_eq!(Lang::from_headers(&h), None, "no choice: HUB_DEFAULT_LANG applies");
        h.insert(axum::http::header::COOKIE, "lang=fr; __Host-idp_lang=fr".parse().unwrap());
        assert_eq!(Lang::from_headers(&h), Some(Lang::Fr));
        h.insert(axum::http::header::COOKIE, "lang=fr; __Host-idp_lang=xx".parse().unwrap());
        assert_eq!(Lang::from_headers(&h), None, "valeur inconnue : langue par défaut ; le cookie `lang` d'une app n'est pas lu");
    }

    #[test]
    fn lang_links_come_back_here() {
        let c = PageCtx { here: "/fa/start?rd=https://a.fr/x&s=1".into(), ..Default::default() };
        assert_eq!(c.lang_href(Lang::Fr), "/lang?l=fr&next=%2Ffa%2Fstart%3Frd%3Dhttps%3A%2F%2Fa.fr%2Fx%26s%3D1");
        let c = PageCtx { on_issuer: false, here: "/admin".into(), ..Default::default() };
        assert_eq!(c.lang_href(Lang::En), "/_id/lang?l=en&next=%2Fadmin");
        assert_eq!(c.logout_href(), "/_id/logout");
    }

    #[test]
    fn password_rule_matches_the_policy() {
        let min = crate::password::MIN_CHARS.to_string();
        for t in [&EN, &FR] {
            assert!(t.password_rule.contains(&min) && t.password_too_short.contains(&min));
        }
    }

    #[test]
    fn templates_have_one_placeholder() {
        for t in [&EN, &FR] {
            for s in [
                t.login_lead,
                t.private_title,
                t.denied_lead,
                t.ask_contact,
                t.ask_contact_username,
                t.unknown_lead,
                t.closed_title,
                t.account_lead,
                t.discord_linked_as,
            ] {
                assert_eq!(s.matches("{}").count(), 1, "{s}");
            }
        }
    }
}
