//! Pages HTML de l'identité : connexion (« service privé »), compte, premier lancement, accès refusé, compte inconnu, fermé temporairement,
//! erreurs. Gabarits en Rust, tout texte échappé, anglais par défaut avec un sélecteur EN/FR (`crate::i18n`), style du
//! hub (`static/pages.css`), aucun JavaScript.
//!
//! Ces pages s'affichent aussi sur les hôtes protégés (réponse de /fa/check relayée par Traefik) : CSS, police et icône
//! sont donc chargées depuis l'émetteur, et chaque page porte elle-même ses en-têtes de sécurité (le port interne n'en
//! pose pas).

use std::sync::LazyLock;

use axum::http::StatusCode;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::response::{Html, IntoResponse, Response};

use super::no_store;
use crate::i18n::{self, Lang, PageCtx, Texts, fill};
use crate::model::User;
use crate::password::MAX_BYTES;

/// Échappement HTML (texte et valeurs d'attributs entre guillemets doubles).
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

const CSS: &str = include_str!("../../static/pages.css");
const ICON: &str = include_str!("../../static/icon.svg");
const FONT: &[u8] = include_bytes!("../../static/geist.woff2");

/// Version des ressources dans leurs URL (cache d'un jour, renouvelé dès que la feuille de style change)
static ASSET_VERSION: LazyLock<String> =
    LazyLock::new(|| crate::crypto::b64url(&crate::crypto::sha256(CSS.as_bytes()))[..10].to_string());

/// Icônes (lucide, ISC) : cadenas, bouclier barré, horloge, alerte, compte barré, flèche, sortie ; logo Discord
mod icon {
    pub const LOCK: &str = r#"<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>"#;
    pub const SHIELD_X: &str = r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m14.5 9.5-5 5"/><path d="m9.5 9.5 5 5"/>"#;
    pub const CLOCK: &str = r#"<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>"#;
    pub const ALERT: &str = r#"<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>"#;
    pub const USER_X: &str = r#"<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="m17 8 5 5"/><path d="m22 8-5 5"/>"#;
    pub const ARROW_LEFT: &str = r#"<path d="m12 19-7-7 7-7"/><path d="M19 12H5"/>"#;
    pub const LOG_OUT: &str =
        r#"<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>"#;
    pub const DISCORD: &str = r#"<svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><path fill="currentColor" d="M20.32 4.37A19.8 19.8 0 0 0 15.4 2.85a.07.07 0 0 0-.08.04c-.21.38-.45.87-.61 1.25a18.3 18.3 0 0 0-5.49 0 12.6 12.6 0 0 0-.62-1.25.08.08 0 0 0-.08-.04 19.7 19.7 0 0 0-4.92 1.52.07.07 0 0 0-.03.03C.53 9.05-.32 13.58.1 18.06a.08.08 0 0 0 .03.05 19.9 19.9 0 0 0 6 3.03.08.08 0 0 0 .08-.03c.46-.63.87-1.3 1.23-2a.08.08 0 0 0-.04-.1 13.1 13.1 0 0 1-1.87-.9.08.08 0 0 1 0-.13l.37-.29a.07.07 0 0 1 .08-.01c3.93 1.8 8.18 1.8 12.07 0a.07.07 0 0 1 .08 0l.37.3a.08.08 0 0 1 0 .13c-.6.35-1.22.65-1.88.9a.08.08 0 0 0-.04.1c.36.7.78 1.36 1.23 2a.08.08 0 0 0 .08.03 19.8 19.8 0 0 0 6-3.03.08.08 0 0 0 .04-.05c.5-5.18-.84-9.67-3.55-13.66a.06.06 0 0 0-.03-.03ZM8.02 15.33c-1.18 0-2.16-1.09-2.16-2.42 0-1.33.96-2.42 2.16-2.42 1.21 0 2.18 1.1 2.16 2.42 0 1.33-.96 2.42-2.16 2.42Zm7.97 0c-1.18 0-2.15-1.09-2.15-2.42 0-1.33.95-2.42 2.15-2.42 1.21 0 2.18 1.1 2.16 2.42 0 1.33-.95 2.42-2.16 2.42Z"/></svg>"#;

    pub fn svg(paths: &str) -> String {
        format!(
            r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{paths}</svg>"#
        )
    }
}

#[derive(Clone, Copy)]
enum Tone {
    Brand,
    Denied,
    Closed,
    Error,
}

impl Tone {
    fn class(self) -> &'static str {
        match self {
            Tone::Brand => "tone-brand",
            Tone::Denied => "tone-denied",
            Tone::Closed => "tone-closed",
            Tone::Error => "tone-error",
        }
    }
}

enum Btn<'a> {
    Discord(&'a str, &'a str),
    Primary(&'a str, &'a str, &'static str),
    Outline(&'a str, &'a str),
    Ghost(&'a str, &'a str, &'static str),
}

impl Btn<'_> {
    fn html(&self) -> String {
        let (class, href, label, icon) = match *self {
            Btn::Discord(h, l) => ("btn btn-discord", h, l, icon::DISCORD.to_string()),
            Btn::Primary(h, l, i) => ("btn btn-primary", h, l, icon::svg(i)),
            Btn::Outline(h, l) => ("btn btn-outline", h, l, String::new()),
            Btn::Ghost(h, l, i) => ("btn btn-ghost", h, l, icon::svg(i)),
        };
        format!(r#"<a class="{class}" href="{}">{icon}{}</a>"#, esc(href), esc(label))
    }
}

/// Page complète. `mark` : icône sur une pastille de couleur, sinon logo du hub ; `panels` et `hint` sont du HTML déjà
/// échappé par l'appelant.
struct Page<'a> {
    status: StatusCode,
    tone: Tone,
    mark: Option<&'static str>,
    /// Without `mark`: the logo above the title, and no second one in the corner. Off: only the one in the corner.
    logo: bool,
    eyebrow: Option<&'a str>,
    title: &'a str,
    lead: &'a str,
    panels: String,
    actions: Vec<Btn<'a>>,
    hint: String,
    /// Has a form: the CSP lets it post to the issuer (nowhere else)
    forms: bool,
    /// Goes on by itself to this address
    refresh: Option<&'a str>,
}

impl Default for Page<'_> {
    fn default() -> Self {
        Self {
            status: StatusCode::OK,
            tone: Tone::Brand,
            mark: None,
            logo: true,
            eyebrow: None,
            title: "",
            lead: "",
            panels: String::new(),
            actions: vec![],
            hint: String::new(),
            forms: false,
            refresh: None,
        }
    }
}

impl Page<'_> {
    fn render(self, c: &PageCtx) -> Response {
        let t = c.t();
        let assets = format!("{}/static", c.issuer);
        let v = &*ASSET_VERSION;
        let mark = match self.mark {
            Some(paths) => format!(r#"<div class="mark">{}</div>"#, icon::svg(paths)),
            None if self.logo => format!(r#"<img class="logo" src="{assets}/icon.svg?v={v}" alt="" width="48" height="48">"#),
            None => String::new(),
        };
        let brand = if self.mark.is_some() || !self.logo {
            format!(
                r#"<a class="brand" href="{}"><img src="{assets}/icon.svg?v={v}" alt="" width="28" height="28">{}</a>"#,
                esc(&c.home),
                esc(&c.site)
            )
        } else {
            String::new()
        };
        let eyebrow = self.eyebrow.map(|e| format!(r#"<p class="eyebrow">{}</p>"#, esc(e))).unwrap_or_default();
        let actions = if self.actions.is_empty() {
            String::new()
        } else {
            format!(r#"<div class="actions">{}</div>"#, self.actions.iter().map(Btn::html).collect::<String>())
        };
        let hint = if self.hint.is_empty() { String::new() } else { format!(r#"<p class="hint">{}</p>"#, self.hint) };
        let refresh =
            self.refresh.map(|u| format!("\n<meta http-equiv=\"refresh\" content=\"0;url={}\">", esc(u))).unwrap_or_default();
        let lang_link = |l: Lang, label: &str| {
            let current = if l == c.lang { r#" aria-current="true""# } else { "" };
            format!(r#"<a href="{}" hreflang="{code}" lang="{code}"{current}>{label}</a>"#, esc(&c.lang_href(l)), code = l.code())
        };
        let html = format!(
            r#"<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta name="color-scheme" content="light dark">
<title>{title} · {site}</title>{refresh}
<link rel="icon" href="{assets}/icon.svg?v={v}" type="image/svg+xml">
<link rel="stylesheet" href="{assets}/pages.css?v={v}">
</head>
<body class="{tone}">
<header class="top">{brand}
<nav class="lang" aria-label="{lang_label}">{en}{fr}</nav>
</header>
<main>
<div class="card">
{mark}
{eyebrow}<h1>{title}</h1>
<p class="lead">{lead}</p>
{panels}{actions}{hint}
</div>
</main>
</body>
</html>
"#,
            lang = c.lang.code(),
            title = esc(self.title),
            tone = self.tone.class(),
            site = esc(&c.site),
            refresh = refresh,
            lang_label = esc(t.lang_label),
            en = lang_link(Lang::En, "EN"),
            fr = lang_link(Lang::Fr, "FR"),
            lead = esc(self.lead),
            panels = self.panels,
        );
        let mut r = no_store((self.status, Html(html)).into_response());
        let issuer = if c.issuer.is_empty() { String::new() } else { format!(" {}", c.issuer) };
        let form = if self.forms { "'self'" } else { "'none'" };
        let csp = format!(
            "default-src 'none'; style-src 'self'{issuer}; font-src 'self'{issuer}; img-src 'self'{issuer} https://cdn.discordapp.com; \
             form-action {form}; frame-ancestors 'none'; base-uri 'none'"
        );
        let h = r.headers_mut();
        if let Ok(v) = HeaderValue::from_str(&csp) {
            h.insert(header::CONTENT_SECURITY_POLICY, v);
        }
        h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        h.insert(header::CONTENT_LANGUAGE, HeaderValue::from_static(c.lang.code()));
        r
    }
}

/// Bloc « qui contacter » + ce qu'il faut lui envoyer (sélectionnable d'un clic) : ID Discord, sinon identifiant
fn contact_panel(c: &PageCtx, discord_id: Option<&str>, login: &str) -> String {
    let (template, id) = match discord_id {
        Some(d) => (c.t().ask_contact, d),
        None => (c.t().ask_contact_username, login),
    };
    format!(
        r#"<div class="panel"><p class="text">{}</p><code class="id">{}</code></div>"#,
        esc(&fill(template, c.contact())),
        esc(id)
    )
}

fn hidden(name: &str, value: &str) -> String {
    format!(r#"<input type="hidden" name="{name}" value="{}">"#, esc(value))
}

/// Labelled text field; `attrs` is fixed HTML
fn field(label: &str, name: &str, value: &str, attrs: &str) -> String {
    format!(r#"<label class="field"><span>{}</span><input name="{name}" value="{}" {attrs}></label>"#, esc(label), esc(value))
}

/// Password field, never filled in by the server; `complete`: `current-password` or `new-password`
fn secret(label: &str, name: &str, complete: &str) -> String {
    format!(
        r#"<label class="field"><span>{}</span><input type="password" name="{name}" autocomplete="{complete}" maxlength="{MAX_BYTES}" required></label>"#,
        esc(label)
    )
}

fn submit(label: &str, class: &str) -> String {
    format!(r#"<button class="btn {class}" type="submit">{}</button>"#, esc(label))
}

const USERNAME_ATTRS: &str =
    r#"autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" maxlength="64" required"#;

fn new_password_fields(t: &Texts) -> String {
    format!(
        r#"{}<p class="rule">{}</p>{}"#,
        secret(t.new_password, "new", "new-password"),
        esc(t.password_rule),
        secret(t.confirm_password, "confirm", "new-password"),
    )
}

fn alert(text: Option<&str>) -> String {
    text.map(|e| format!(r#"<p class="alert" role="alert">{}</p>"#, esc(e))).unwrap_or_default()
}

pub struct LoginForm<'a> {
    pub csrf: &'a str,
    pub next: &'a str,
    pub force: bool,
    pub username: &'a str,
}

/// Écran de connexion. `app` : nom du service privé qui a demandé la connexion (sinon connexion générale). `discord` and
/// `form`: the ways to sign in that this instance offers.
pub fn login(
    status: StatusCode,
    discord: Option<&str>,
    form: Option<LoginForm<'_>>,
    app: Option<&str>,
    error: Option<&str>,
) -> Response {
    let c = i18n::ctx();
    let t = c.t();
    let private_title = app.map(|a| fill(t.private_title, a));
    let login_lead = fill(t.login_lead, &c.site);
    let forms = form.is_some();
    let mut panels = alert(error);
    if let Some(f) = form {
        let force = if f.force { hidden("force", "1") } else { String::new() };
        panels.push_str(&format!(
            r#"<form class="form" method="post" action="/login/password">{}{}{force}{}{}{}</form>"#,
            hidden("csrf", f.csrf),
            hidden("next", f.next),
            field(t.username, "username", f.username, USERNAME_ATTRS),
            secret(t.password, "password", "current-password"),
            submit(t.sign_in, "btn-primary"),
        ));
        if discord.is_some() {
            panels.push_str(&format!(r#"<p class="or"><span>{}</span></p>"#, esc(t.or)));
        }
    }
    Page {
        status,
        mark: app.map(|_| icon::LOCK),
        eyebrow: app.map(|_| t.private_eyebrow),
        title: private_title.as_deref().unwrap_or(t.login_title),
        lead: if app.is_some() { t.private_lead } else { &login_lead },
        panels,
        actions: discord.map(|href| vec![Btn::Discord(href, t.continue_discord)]).unwrap_or_default(),
        hint: esc(if discord.is_some() { t.no_access_hint } else { t.no_access_hint_local }),
        forms,
        ..Default::default()
    }
    .render(&c)
}

/// After a form: goes on by itself to `url` (see `web::account`), with a button if the browser does not.
pub fn continue_to(url: &str) -> Response {
    let c = i18n::ctx();
    let t = c.t();
    Page {
        title: t.continue_title,
        lead: t.continue_lead,
        actions: vec![Btn::Outline(url, t.continue_button)],
        refresh: Some(url),
        ..Default::default()
    }
    .render(&c)
}

/// Choice of a password after signing in with a temporary one
pub fn change_password(status: StatusCode, csrf: &str, next: &str, error: Option<&str>) -> Response {
    let c = i18n::ctx();
    let t = c.t();
    let panels = format!(
        r#"{}<form class="form" method="post" action="/login/password/change">{}{}{}{}</form>"#,
        alert(error),
        hidden("csrf", csrf),
        hidden("next", next),
        new_password_fields(t),
        submit(t.change_button, "btn-primary"),
    );
    Page { status, mark: Some(icon::LOCK), title: t.change_title, lead: t.change_lead, panels, forms: true, ..Default::default() }
        .render(&c)
}

pub struct SetupForm<'a> {
    pub csrf: &'a str,
    pub next: &'a str,
    pub username: &'a str,
    pub name: &'a str,
    pub discord_id: &'a str,
    /// Password sign-in on; otherwise the first admin is designated by their Discord ID
    pub password: bool,
}

/// First launch: creation of the first admin. The token typed is never sent back.
pub fn setup(status: StatusCode, f: &SetupForm<'_>, error: Option<&str>) -> Response {
    let c = i18n::ctx();
    let t = c.t();
    let who = if f.password {
        format!(
            "{}{}{}",
            field(t.username, "username", f.username, USERNAME_ATTRS),
            field(t.setup_name, "name", f.name, r#"autocomplete="name" maxlength="100""#),
            new_password_fields(t)
        )
    } else {
        field(t.setup_discord_id, "discord_id", f.discord_id, r#"inputmode="numeric" autocomplete="off" maxlength="21" required"#)
    };
    let panels = format!(
        r#"{}<form class="form" method="post" action="/setup">{}{}{}{who}{}</form>"#,
        alert(error),
        hidden("csrf", f.csrf),
        hidden("next", f.next),
        secret(t.setup_token, "token", "off"),
        submit(t.setup_button, "btn-primary"),
    );
    Page {
        status,
        eyebrow: Some(t.setup_eyebrow),
        title: t.setup_title,
        lead: t.setup_lead,
        panels,
        forms: true,
        ..Default::default()
    }
    .render(&c)
}

pub struct AccountView<'a> {
    pub csrf: &'a str,
    pub user: &'a User,
    pub change_password: bool,
    pub discord_on: bool,
    /// Local account with a password: may link or unlink Discord
    pub can_link: bool,
    pub error: Option<&'a str>,
    pub done: Option<&'a str>,
}

/// Account page: who is signed in, change of password, Discord link
pub fn account(status: StatusCode, v: &AccountView<'_>) -> Response {
    let c = i18n::ctx();
    let t = c.t();
    let u = v.user;
    let mut panels = alert(v.error);
    if let Some(d) = v.done {
        panels.push_str(&format!(r#"<p class="alert ok" role="status">{}</p>"#, esc(d)));
    }
    let who = Who::of(u);
    panels.push_str(&format!(r#"<div class="panel"><p class="label">{}</p>{}</div>"#, esc(t.signed_in_as), who.html(true)));
    let csrf = hidden("csrf", v.csrf);
    let current = secret(t.current_password, "current", "current-password");
    if v.change_password {
        panels.push_str(&format!(
            r#"<div class="panel"><h2>{}</h2><form class="form" method="post" action="/account/password">{csrf}{current}{}<p class="rule">{}</p>{}</form></div>"#,
            esc(t.change_password),
            new_password_fields(t),
            esc(t.change_password_note),
            submit(t.change_password, "btn-primary"),
        ));
    }
    if v.discord_on && (v.can_link || u.discord().is_some()) {
        let named = |id: &str| u.discord_username.as_ref().map(|n| format!("@{n} ({id})")).unwrap_or_else(|| id.to_string());
        let (note, form) = match (&u.linked_discord, u.discord()) {
            (Some(id), _) => (fill(t.discord_linked_as, &named(id)), Some(("unlink", t.discord_unlink_button, "btn-outline"))),
            (None, Some(_)) => (t.discord_own.to_string(), None),
            (None, None) => (t.discord_link_note.to_string(), Some(("link", t.discord_link_button, "btn-discord"))),
        };
        let form = form.filter(|_| v.can_link).map(|(op, label, class)| {
            format!(
                r#"<form class="form" method="post" action="/account/discord/{op}">{csrf}{current}{}</form>"#,
                submit(label, class)
            )
        });
        panels.push_str(&format!(
            r#"<div class="panel"><h2>{}</h2><p class="text">{}</p>{}</div>"#,
            esc(t.discord_label),
            esc(&note),
            form.unwrap_or_default()
        ));
    }
    let lead = fill(t.account_lead, &c.site);
    let mut actions = vec![];
    // Without PUBLIC_URL nor IDP_HOME_URL, home is this very page
    if *c.home != format!("{}/account", c.issuer) {
        actions.push(Btn::Outline(&c.home, t.back_hub));
    }
    actions.push(Btn::Ghost(c.logout_href(), t.sign_out, icon::LOG_OUT));
    Page { status, logo: false, title: t.account_title, lead: &lead, panels, actions, forms: true, ..Default::default() }
        .render(&c)
}

/// Compte connecté, affiché sur les pages « accès refusé » et « ton compte »
pub struct Who<'a> {
    pub name: &'a str,
    /// Discord username
    pub username: Option<&'a str>,
    pub avatar: Option<&'a str>,
    pub discord_id: Option<&'a str>,
    /// Username in the hub
    pub login: &'a str,
}

impl<'a> Who<'a> {
    pub fn of(u: &'a User) -> Self {
        Self {
            name: &u.name,
            username: u.discord_username.as_deref(),
            avatar: u.avatar.as_deref(),
            discord_id: u.discord(),
            login: &u.username,
        }
    }

    /// Avatar, name, and the username: the hub's (`login`) or Discord's
    fn html(&self, login: bool) -> String {
        let avatar = self
            .avatar
            .filter(|a| a.starts_with("https://cdn.discordapp.com/"))
            .map(|a| format!(r#"<img src="{}" alt="" width="36" height="36">"#, esc(a)))
            // Sans avatar Discord : initiales du premier et du dernier mot, comme dans le hub
            .unwrap_or_else(|| {
                let mut words = self.name.split_whitespace();
                let initials: String = [words.next(), words.next_back()]
                    .into_iter()
                    .flatten()
                    .filter_map(|w| w.chars().next())
                    .flat_map(char::to_uppercase)
                    .collect();
                format!(r#"<span class="initial" aria-hidden="true">{}</span>"#, esc(&initials))
            });
        let username = match (login, self.username) {
            (false, Some(u)) => format!("<span>@{}</span>", esc(u)),
            _ => format!("<span>{}</span>", esc(self.login)),
        };
        format!(r#"<div class="who">{avatar}<div><strong>{}</strong>{username}</div></div>"#, esc(self.name))
    }
}

/// Compte connecté sans droit sur l'app (403) : qui il est, qui contacter, retour au hub, déconnexion
pub fn denied(app: &str, who: &Who<'_>) -> Response {
    let c = i18n::ctx();
    let t = c.t();
    let panels = format!(
        r#"<div class="panel"><p class="label">{}</p>{}</div>{}"#,
        esc(t.signed_in_as),
        who.html(false),
        contact_panel(&c, who.discord_id, who.login)
    );
    let lead = fill(t.denied_lead, app);
    Page {
        status: StatusCode::FORBIDDEN,
        tone: Tone::Denied,
        mark: Some(icon::SHIELD_X),
        eyebrow: Some(t.denied_eyebrow),
        title: t.denied_title,
        lead: &lead,
        panels,
        actions: vec![
            Btn::Primary(&c.home, t.back_hub, icon::ARROW_LEFT),
            Btn::Ghost(c.logout_href(), t.sign_out, icon::LOG_OUT),
        ],
        ..Default::default()
    }
    .render(&c)
}

/// Compte Discord inconnu ou désactivé à la connexion (403) : rien d'autre à faire que demander l'accès
pub fn unknown_account(username: &str, discord_id: &str, retry: &str) -> Response {
    let c = i18n::ctx();
    let t = c.t();
    let lead = fill(t.unknown_lead, username);
    Page {
        status: StatusCode::FORBIDDEN,
        tone: Tone::Denied,
        mark: Some(icon::USER_X),
        eyebrow: Some(t.denied_eyebrow),
        title: t.unknown_title,
        lead: &lead,
        panels: contact_panel(&c, Some(discord_id), username),
        actions: vec![Btn::Outline(retry, t.try_again)],
        ..Default::default()
    }
    .render(&c)
}

/// Service fermé temporairement (503). `admin_login` : lien de connexion pour un visiteur anonyme (seuls les admins
/// passent) ; absent pour un compte déjà connecté.
pub fn closed(app: &str, message: Option<&str>, admin_login: Option<&str>) -> Response {
    let c = i18n::ctx();
    let t = c.t();
    let panels = message
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(|m| {
            format!(
                r#"<div class="panel message"><p class="label">{}</p><p class="note">{}</p></div>"#,
                esc(t.closed_message_label),
                esc(m)
            )
        })
        .unwrap_or_default();
    let hint = admin_login.map(|href| format!(r#"<a href="{}">{}</a>"#, esc(href), esc(t.admin_sign_in))).unwrap_or_default();
    let title = fill(t.closed_title, app);
    let mut r = Page {
        status: StatusCode::SERVICE_UNAVAILABLE,
        tone: Tone::Closed,
        mark: Some(icon::CLOCK),
        title: &title,
        lead: t.closed_lead,
        panels,
        actions: vec![],
        hint,
        ..Default::default()
    }
    .render(&c);
    r.headers_mut().insert(HeaderName::from_static("retry-after"), HeaderValue::from_static("600"));
    r
}

/// Page d'erreur ou d'information, avec un lien facultatif
pub fn message(status: StatusCode, title: &str, text: &str, link: Option<(&str, &str)>) -> Response {
    let c = i18n::ctx();
    let ok = status.is_success();
    let eyebrow = fill(c.t().error_eyebrow, status.as_str());
    Page {
        status,
        tone: if ok { Tone::Brand } else { Tone::Error },
        mark: Some(if ok { icon::LOG_OUT } else { icon::ALERT }),
        eyebrow: (!ok).then_some(eyebrow.as_str()),
        title,
        lead: text,
        panels: String::new(),
        actions: link.map(|(href, label)| vec![Btn::Outline(href, label)]).unwrap_or_default(),
        ..Default::default()
    }
    .render(&c)
}

pub fn not_found() -> Response {
    let t = i18n::ctx().t();
    message(StatusCode::NOT_FOUND, t.not_found_title, t.not_found_text, None)
}

/// Erreur de connexion ou de requête (400)
pub fn error(text: &str) -> Response {
    message(StatusCode::BAD_REQUEST, i18n::ctx().t().login_failed, text, None)
}

pub fn internal() -> Response {
    let t = i18n::ctx().t();
    message(StatusCode::INTERNAL_SERVER_ERROR, t.internal_title, t.internal_text, None)
}

fn asset(content_type: &'static str, body: impl IntoResponse) -> Response {
    let mut r = ([(header::CONTENT_TYPE, content_type), (header::CACHE_CONTROL, "public, max-age=86400")], body).into_response();
    // Pages affichées sur les hôtes protégés : police chargée depuis l'émetteur (CORS obligatoire pour une police)
    r.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    r
}

pub async fn css() -> Response {
    asset("text/css; charset=utf-8", CSS)
}

pub async fn font() -> Response {
    asset("font/woff2", FONT)
}

pub async fn icon() -> Response {
    asset("image/svg+xml", ICON)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn body(r: Response) -> String {
        String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
    }

    fn ctx(lang: Lang) -> PageCtx {
        PageCtx { lang, issuer: "https://id.test".into(), home: "https://hub.test".into(), ..Default::default() }
    }

    fn discord_login(href: &str, app: Option<&str>) -> Response {
        login(StatusCode::OK, Some(href), None, app, None)
    }

    fn form() -> LoginForm<'static> {
        LoginForm { csrf: "c", next: "", force: false, username: "" }
    }

    fn both(app: Option<&str>, error: Option<&str>) -> Response {
        login(StatusCode::OK, Some("/login/discord"), Some(form()), app, error)
    }

    fn local_user() -> User {
        User {
            id: 1,
            discord_id: "local-00000000000000000000000000000001".into(),
            username: "alice".into(),
            name: "Alice".into(),
            email: None,
            email_verified: false,
            avatar: None,
            discord_username: None,
            is_active: true,
            attributes: "{}".into(),
            created_at: 0,
            updated_at: 0,
            last_login: None,
            linked_discord: None,
            has_password: true,
            must_change_password: false,
            sessions_ended_at: None,
        }
    }

    /// Forms may only post to the issuer; pages without a form (shown on protected hosts too) to nobody.
    #[tokio::test]
    async fn only_pages_with_a_form_may_post() {
        let csp = |r: &Response| r.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap().to_string();
        assert!(csp(&both(None, None)).contains("form-action 'self';"));
        assert!(csp(&discord_login("/x", None)).contains("form-action 'none';"));
        assert!(csp(&not_found()).contains("form-action 'none';"));
    }

    #[tokio::test]
    async fn everything_is_escaped() {
        let r = i18n::scope(ctx(Lang::En), async { message(StatusCode::OK, "<t>", "a\"b'c&d", Some(("/x?a=1&b=\"2\"", "<l>"))) })
            .await;
        let html = body(r).await;
        assert!(html.contains("<title>&lt;t&gt; · Hub</title>") && html.contains("<h1>&lt;t&gt;</h1>"));
        assert!(html.contains("a&#34;b&#39;c&amp;d"));
        assert!(html.contains(r#"href="/x?a=1&amp;b=&#34;2&#34;">&lt;l&gt;</a>"#));
        let html = body(login(
            StatusCode::OK,
            Some("/login/discord?next=%2Fa\"><script>"),
            Some(LoginForm { csrf: "\"><script>", next: "/a\"><script>", force: false, username: "\"><script>" }),
            Some("<b>App</b>"),
            Some("<script>"),
        ))
        .await;
        assert!(!html.contains("<script>") && !html.contains("<b>"));
        let who = Who {
            name: "<img src=x>",
            username: Some("<u>"),
            avatar: Some("javascript:alert(1)"),
            discord_id: Some("<1>"),
            login: "<l>",
        };
        let html = body(denied("<a>", &who)).await;
        assert!(!html.contains("<img src=x") && !html.contains("javascript:") && !html.contains("<1>") && !html.contains("<u>"));
        let html = body(closed("<a>", Some("</p><script>"), Some("/fa/start?rd=\"x"))).await;
        assert!(!html.contains("<script>") && html.contains("&lt;/p&gt;&lt;script&gt;") && html.contains("rd=&#34;x"));
    }

    #[tokio::test]
    async fn english_by_default_french_on_demand() {
        let r = discord_login("/login/discord", None);
        assert_eq!(r.headers()[header::CONTENT_LANGUAGE], "en");
        let html = body(r).await;
        assert!(
            html.contains(r#"<html lang="en">"#) && html.contains("Continue with Discord") && html.contains("<h1>Sign in</h1>")
        );
        let html = body(i18n::scope(ctx(Lang::Fr), async { discord_login("/login/discord", Some("Roblox")) }).await).await;
        assert!(
            html.contains(r#"<html lang="fr">"#)
                && html.contains("<h1>Roblox est privé</h1>")
                && html.contains("Continuer avec Discord")
        );
        assert!(html.contains(r#"href="/lang?l=en&amp;next=%2F" hreflang="en""#), "sélecteur vers l'anglais");
        assert!(html.contains(r#"lang="fr" aria-current="true">FR</a>"#));
    }

    /// Aperçu des pages pour les relire à l'œil : `APERCU_DIR=/tmp/x APERCU_ISSUER=http://127.0.0.1:8000 cargo test -p idp
    /// apercu -- --ignored` écrit `<page>-<langue>.html` (ressources attendues sous `$APERCU_ISSUER/static/`).
    #[tokio::test]
    #[ignore = "outil : écrit des fichiers HTML"]
    async fn apercu() {
        let dir = std::path::PathBuf::from(std::env::var("APERCU_DIR").expect("APERCU_DIR"));
        let issuer = std::env::var("APERCU_ISSUER").unwrap_or_default();
        for lang in [Lang::En, Lang::Fr] {
            let c =
                PageCtx { lang, issuer: issuer.as_str().into(), home: "https://hub.example.com".into(), ..Default::default() };
            let user = local_user();
            let setup_form = SetupForm { csrf: "c", next: "", username: "", name: "", discord_id: "", password: true };
            let view = AccountView {
                csrf: "c",
                user: &user,
                change_password: true,
                discord_on: true,
                can_link: true,
                error: None,
                done: Some(c.t().password_changed),
            };
            let who = Who {
                name: "Alice",
                username: Some("alice"),
                avatar: None,
                discord_id: Some("100000000000000001"),
                login: "alice",
            };
            let pages = i18n::scope(c.clone(), async {
                [
                    ("login", both(None, None)),
                    ("login-erreur", both(None, Some(c.t().bad_credentials))),
                    ("prive", both(Some("Roblox Dashboard"), None)),
                    ("discord-seul", discord_login("/login/discord", None)),
                    ("mdp-seul", login(StatusCode::OK, None, Some(form()), None, None)),
                    ("nouveau-mdp", change_password(StatusCode::OK, "c", "/", None)),
                    ("installation", setup(StatusCode::OK, &setup_form, None)),
                    ("compte", account(StatusCode::OK, &view)),
                    ("suite", continue_to("#")),
                    ("refuse", denied("Roblox Dashboard", &who)),
                    ("inconnu", unknown_account("someone", "999999999999999999", "/login")),
                    ("ferme", closed("Roblox Dashboard", Some("Mise à jour en cours, retour vers 18 h."), Some("/fa/start"))),
                    (
                        "erreur",
                        message(
                            StatusCode::BAD_REQUEST,
                            c.t().link_expired_title,
                            c.t().link_expired_text,
                            Some(("/", c.t().try_again)),
                        ),
                    ),
                ]
            })
            .await;
            for (name, r) in pages {
                std::fs::write(dir.join(format!("{name}-{}.html", lang.code())), body(r).await).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn distinct_pages_status_and_assets() {
        let who =
            Who { name: "Alice", username: Some("alice"), avatar: None, discord_id: Some("100000000000000001"), login: "alice" };
        let (denied, closed, private) = i18n::scope(ctx(Lang::En), async {
            (
                denied("Roblox", &who),
                closed("Roblox", Some("Maintenance"), Some("/fa/start?rd=x")),
                discord_login("/x", Some("Roblox")),
            )
        })
        .await;
        assert_eq!(
            (denied.status(), closed.status(), private.status()),
            (StatusCode::FORBIDDEN, StatusCode::SERVICE_UNAVAILABLE, StatusCode::OK)
        );
        assert_eq!(closed.headers()["retry-after"], "600");
        let csp = denied.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap().to_string();
        assert!(csp.contains("style-src 'self' https://id.test") && csp.contains("frame-ancestors 'none'"));
        let (d, cl, p) = (body(denied).await, body(closed).await, body(private).await);
        assert!(
            d.contains("Access denied")
                && d.contains("100000000000000001")
                && d.contains("an administrator")
                && d.contains("tone-denied")
        );
        assert!(
            cl.contains("Roblox is temporarily closed") && cl.contains("Maintenance") && cl.contains("Administrator? Sign in")
        );
        assert!(p.contains("Roblox is private") && p.contains("Private service"));
        // Ressources depuis l'émetteur (page affichée sur un hôte protégé), version dans l'URL
        assert!(d.contains(&format!(r#"href="https://id.test/static/pages.css?v={}""#, *ASSET_VERSION)));
        for html in [&d, &cl, &p] {
            assert!(!html.contains("<script"), "aucun JavaScript");
        }
    }
}
