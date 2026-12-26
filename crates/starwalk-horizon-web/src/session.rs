//! Sessions (contract C7 7.2): 256 random bits in a `__Host-` cookie, kept on the server as their SHA-256, and
//! bound to the certificate that opened them. Every form carries a token: the session's own once there is one,
//! and before that one that only this process can make for this certificate, so that another site's page cannot
//! send a form to Horizon with the browser's certificate.

use aws_lc_rs::{constant_time, digest, hmac};
use hyper::Method;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use sw_store::{People, Session};

use crate::door::Client;
use crate::state::App;

pub(crate) const COOKIE: &str = "__Host-swh_session";

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, bytes).as_ref());
    out
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing into a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// 64 lowercase hex characters as 32 bytes.
pub(crate) fn unhex32(text: &str) -> Option<[u8; 32]> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if pairs.len() != 32 || !rest.is_empty() {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (slot, &[high, low]) in out.iter_mut().zip(pairs) {
        *slot = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(out)
}

/// A session that a request came in on.
#[derive(Debug)]
pub(crate) struct Signed {
    /// The SHA-256 of the cookie's value.
    pub token: [u8; 32],
    pub session: Session,
}

impl Signed {
    pub(crate) fn csrf(&self) -> String {
        hex(&self.session.csrf)
    }
}

/// What the request's cookie says.
#[derive(Debug)]
pub(crate) enum Found {
    Signed(Box<Signed>),
    /// A cookie whose session is over, or was never there, or belongs to another certificate.
    Ended,
    None,
}

fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value)
}

/// Whether a page asks again by itself, which is no use of the session (C7 7.2).
fn looks_again(method: &Method, headers: &HeaderMap) -> bool {
    let by_a_person = headers
        .get(HeaderName::from_static("sec-fetch-user"))
        .is_some_and(|value| value.as_bytes() == b"?1");
    let anew = headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|line| line.split(','))
        .any(|part| part.trim().eq_ignore_ascii_case("max-age=0"));
    *method == Method::GET && anew && !by_a_person
}

/// A session, and whether it holds now for this certificate.
fn look(
    people: &People,
    client: &Client,
    token: &[u8; 32],
    now: u64,
) -> Result<Option<(Session, bool)>, sw_store::Error> {
    let Some(session) = people.session(token)? else {
        return Ok(None);
    };
    let (used, made) = people.session_rule()?.ended_at(now);
    let holds = session.serial == client.serial
        && session.digest == client.digest
        && session.person == client.person
        && session.used > used
        && session.created > made;
    Ok(Some((session, holds)))
}

/// Whether the session of a page that is kept open still holds. This is no use of it.
pub(crate) fn still(app: &App, client: &Client, token: &[u8; 32]) -> bool {
    let found = look(&app.people(), client, token, app.now());
    match found {
        Ok(found) => found.is_some_and(|(_, holds)| holds),
        Err(why) => {
            (app.log)(&format!("the people: {why}"));
            false
        }
    }
}

/// The session of a request, checked against the certificate it came in on (C7 7.2). A session that no longer
/// holds is removed.
pub(crate) fn find(app: &App, client: &Client, method: &Method, headers: &HeaderMap) -> Found {
    let Some(value) = cookie(headers) else {
        return Found::None;
    };
    let Some(value) = unhex32(value) else {
        return Found::Ended;
    };
    let token = sha256(&value);
    let now = app.now();
    let mut people = app.people();
    let (session, holds) = match look(&people, client, &token, now) {
        Ok(Some(found)) => found,
        Ok(None) => return Found::Ended,
        Err(why) => {
            (app.log)(&format!("the people: {why}"));
            return Found::Ended;
        }
    };
    if !holds {
        if let Err(why) = people.end_session(&token) {
            (app.log)(&format!("the people: {why}"));
        }
        return Found::Ended;
    }
    if !looks_again(method, headers)
        && let Err(why) = people.used(&token, now)
    {
        (app.log)(&format!("the people: {why}"));
    }
    Found::Signed(Box::new(Signed { token, session }))
}

/// Opens a session for this certificate and gives the cookie that holds it.
pub(crate) fn open(app: &App, client: &Client) -> Result<HeaderValue, String> {
    let mut value = [0u8; 32];
    let mut csrf = [0u8; 32];
    aws_lc_rs::rand::fill(&mut value).map_err(|_| "no random bytes".to_owned())?;
    aws_lc_rs::rand::fill(&mut csrf).map_err(|_| "no random bytes".to_owned())?;
    let now = app.now();
    let session = Session {
        person: client.person.clone(),
        serial: client.serial.clone(),
        digest: client.digest,
        csrf,
        created: now,
        used: now,
    };
    app.people()
        .open_session(&sha256(&value), &session)
        .map_err(|e| format!("the people: {e}"))?;
    let cookie = format!(
        "{COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Strict",
        hex(&value)
    );
    HeaderValue::from_str(&cookie).map_err(|_| "a cookie that is no header".to_owned())
}

/// The cookie that takes the session out of the browser.
pub(crate) fn cleared() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-swh_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    )
}

/// The token of a form shown before there is a session, for this certificate only.
pub(crate) fn form_token(app: &App, client: &Client) -> String {
    hex(hmac::sign(&app.forms, &client.digest).as_ref())
}

pub(crate) fn form_token_holds(app: &App, client: &Client, given: &str) -> bool {
    unhex32(given).is_some_and(|tag| hmac::verify(&app.forms, &client.digest, &tag).is_ok())
}

/// Whether a form carries the session's token.
pub(crate) fn csrf_holds(signed: &Signed, given: &str) -> bool {
    unhex32(given).is_some_and(|given| {
        constant_time::verify_slices_are_equal(&given, &signed.session.csrf).is_ok()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use hyper::header::{self, HeaderMap, HeaderValue};

    use hyper::Method;

    use super::{cookie, hex, looks_again, unhex32};

    #[test]
    fn a_page_that_looks_again_is_told_from_a_person() {
        let with = |lines: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in lines {
                headers.append(*name, HeaderValue::from_static(value));
            }
            headers
        };
        let again = with(&[("cache-control", "max-age=0")]);
        assert!(looks_again(&Method::GET, &again));
        assert!(!looks_again(&Method::POST, &again));
        assert!(looks_again(
            &Method::GET,
            &with(&[("cache-control", "no-transform, Max-Age=0")])
        ));
        assert!(!looks_again(
            &Method::GET,
            &with(&[("cache-control", "max-age=0"), ("sec-fetch-user", "?1")])
        ));
        for other in ["no-cache", "max-age=05", "max-age=60"] {
            assert!(!looks_again(
                &Method::GET,
                &with(&[("cache-control", other)])
            ));
        }
        assert!(!looks_again(&Method::GET, &with(&[])));
    }

    #[test]
    fn the_session_cookie_is_found_among_others() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; __Host-swh_session=abc ; b=2"),
        );
        assert_eq!(cookie(&headers), Some("abc"));
        let mut other = HeaderMap::new();
        other.insert(header::COOKIE, HeaderValue::from_static("swh_session=abc"));
        assert_eq!(cookie(&other), None);
        assert_eq!(unhex32(&hex(&[0xab; 32])), Some([0xab; 32]));
        assert_eq!(unhex32(&"AB".repeat(32)), None);
        assert_eq!(unhex32("ab"), None);
    }
}
