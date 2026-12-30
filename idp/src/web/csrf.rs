//! CSRF protection of the forms: a random token in an encrypted `__Host-` cookie, repeated in a hidden field. Another
//! site can neither read it nor (thanks to `__Host-`, even from a subdomain) plant a cookie of its own.
//! `Sec-Fetch-Site`, when the browser sends it, must also say same-origin. `Origin` is not usable: with
//! `Referrer-Policy: no-referrer`, browsers send `Origin: null` for our own forms too.

use axum::http::HeaderMap;
use axum_extra::extract::cookie::PrivateCookieJar;

use super::host_cookie;
use crate::crypto::{ct_eq, random_token};

pub const CSRF_COOKIE: &str = "__Host-idp_csrf";
const TTL: i64 = 12 * 3600;

/// Token for the form about to be shown; the browser's current one is kept (several tabs).
pub fn issue(jar: PrivateCookieJar) -> (PrivateCookieJar, String) {
    let token = jar.get(CSRF_COOKIE).map(|c| c.value().to_string()).filter(|t| t.len() == 43).unwrap_or_else(random_token);
    (jar.add(host_cookie(CSRF_COOKIE, token.clone(), TTL)), token)
}

pub fn valid(headers: &HeaderMap, jar: &PrivateCookieJar, submitted: &str) -> bool {
    let same_origin = headers.get("sec-fetch-site").is_none_or(|v| v == "same-origin");
    let expected = jar.get(CSRF_COOKIE).map(|c| c.value().to_string()).filter(|t| t.len() == 43);
    same_origin && expected.is_some_and(|t| ct_eq(t.as_bytes(), submitted.as_bytes()))
}
