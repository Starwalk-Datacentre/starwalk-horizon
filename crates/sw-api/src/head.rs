//! What a request must carry before anything looks at who sent it (C8 3): a route, a length no one can lie
//! about, the one `Content-Type` its body has, and a token of the right shape. The HTTP parser is hyper's.
//! These are the checks it does not make.

use crate::{Body, Call, Fail, MOST_LINE, PARTS, TEXT, route};

/// A request that passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head<'a> {
    /// What it asks for.
    pub call: Call<'a>,
    /// The token, if the request had an `Authorization` header. A call that needs one and has none is refused.
    pub token: Option<&'a str>,
    /// The length of the body that follows, which is 0 for a call with no body.
    pub length: usize,
}

fn is_digits(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit)
}

/// A `Content-Length`: digits only, no leading zero, no sign, at most what the call takes.
fn length(value: &[u8], most: usize) -> Result<usize, Fail> {
    if !is_digits(value) || value.len() > 10 || (value.len() > 1 && value.first() == Some(&b'0')) {
        return Err(Fail::BadFormat);
    }
    let n: usize = std::str::from_utf8(value)
        .map_err(|_| Fail::BadFormat)?
        .parse()
        .map_err(|_| Fail::BadFormat)?;
    if n > most {
        return Err(Fail::TooLarge);
    }
    Ok(n)
}

/// The token of `Bearer <token>`, a 26 character `id`.
fn bearer(value: &[u8]) -> Result<&str, Fail> {
    let text = std::str::from_utf8(value).map_err(|_| Fail::Unauthorized)?;
    let token = text.strip_prefix("Bearer ").ok_or(Fail::Unauthorized)?;
    sw_text::Scalar::Id
        .parse(token)
        .map_err(|_| Fail::Unauthorized)?;
    Ok(token)
}

/// Checks a request's method, target and headers.
///
/// `headers` is every header, in order, with a name as the parser gave it. A header that may come once and
/// comes twice is refused, because two readers could take different ones.
///
/// # Errors
/// [`Fail::NotFound`] or [`Fail::BadFormat`] from the route, [`Fail::BadFormat`] for a header that the API
/// does not take (`Transfer-Encoding`, `Content-Encoding`), a length or a type that does not suit the call,
/// [`Fail::TooLarge`] past 1 MiB, or 4 MiB for the call that sends approvals, and [`Fail::Unauthorized`] for a call that needs a token and has none that
/// has the form of one.
pub fn check<'a>(
    method: &str,
    target: &'a str,
    headers: &[(&str, &'a [u8])],
) -> Result<Head<'a>, Fail> {
    if target.len() > MOST_LINE {
        return Err(Fail::TooLarge);
    }
    let call = route(method, target)?;
    let mut declared: Option<usize> = None;
    let mut kind: Option<&[u8]> = None;
    let mut token: Option<&str> = None;
    let mut bad_token = false;
    let mut has_authorization = false;
    for (name, value) in headers {
        if value.len() > MOST_LINE {
            return Err(Fail::TooLarge);
        }
        match name.to_ascii_lowercase().as_str() {
            "transfer-encoding" | "content-encoding" => return Err(Fail::BadFormat),
            "content-length" => {
                if declared.replace(length(value, call.most())?).is_some() {
                    return Err(Fail::BadFormat);
                }
            }
            "content-type" => {
                if kind.replace(value).is_some() {
                    return Err(Fail::BadFormat);
                }
            }
            "authorization" => {
                if has_authorization {
                    return Err(Fail::BadFormat);
                }
                has_authorization = true;
                match bearer(value) {
                    Ok(found) => token = Some(found),
                    Err(_) => bad_token = true,
                }
            }
            _ => {}
        }
    }
    let wants = |expected: &str| kind == Some(expected.as_bytes());
    match call.takes() {
        Body::None => {
            if kind.is_some() || declared.is_some_and(|n| n != 0) {
                return Err(Fail::BadFormat);
            }
            // A request that changes something says so with a length, even a length of nothing.
            if call.method() != "GET" && declared.is_none() {
                return Err(Fail::BadFormat);
            }
        }
        Body::Text => {
            if !wants(TEXT) || declared.is_none_or(|n| n == 0) {
                return Err(Fail::BadFormat);
            }
        }
        Body::Parts => {
            if !wants(PARTS) || declared.is_none_or(|n| n == 0) {
                return Err(Fail::BadFormat);
            }
        }
    }
    if call.needs_token() && (bad_token || token.is_none()) {
        return Err(Fail::Unauthorized);
    }
    Ok(Head {
        call,
        token,
        length: declared.unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::check;
    use crate::{Call, Fail, MOST_REQUEST, PARTS, TEXT};

    const TOKEN: &str = "2m9x4k7c1v8b3n6q0r5s9t2w4y";

    fn bearer() -> Vec<u8> {
        format!("Bearer {TOKEN}").into_bytes()
    }

    #[test]
    fn a_good_request_of_each_shape_passes() {
        let b = bearer();
        let none = check("GET", "/api/v1/proposals", &[("Authorization", &b)]).expect("passes");
        assert_eq!(
            (none.call, none.token, none.length),
            (Call::Proposals, Some(TOKEN), 0)
        );
        let login = check("POST", "/api/v1/login", &[("Content-Length", b"0")]).expect("passes");
        assert_eq!((login.call, login.token), (Call::Login, None));
        let keys = check(
            "PUT",
            "/api/v1/keys",
            &[
                ("content-type", TEXT.as_bytes()),
                ("content-length", b"120"),
                ("authorization", &b),
            ],
        )
        .expect("passes");
        assert_eq!((keys.call, keys.length), (Call::PutKeys, 120));
        let parts = check(
            "POST",
            "/api/v1/login/answer",
            &[("Content-Type", PARTS.as_bytes()), ("Content-Length", b"9")],
        )
        .expect("passes");
        assert_eq!(parts.call, Call::LoginAnswer);
    }

    #[test]
    fn a_header_that_breaks_a_rule_is_refused() {
        let b = bearer();
        let auth = ("Authorization", b.as_slice());
        let put = |extra: &[(&str, &[u8])]| {
            let mut headers = vec![
                ("Content-Type", TEXT.as_bytes()),
                ("Content-Length", b"5".as_slice()),
                auth,
            ];
            headers.extend_from_slice(extra);
            check("PUT", "/api/v1/keys", &headers).map(|_| ())
        };
        assert!(put(&[]).is_ok());
        assert_eq!(
            put(&[("Transfer-Encoding", b"chunked")]),
            Err(Fail::BadFormat)
        );
        assert_eq!(put(&[("Content-Encoding", b"gzip")]), Err(Fail::BadFormat));
        assert_eq!(
            put(&[("Content-Length", b"5")]),
            Err(Fail::BadFormat),
            "twice"
        );
        assert_eq!(
            put(&[("Content-Type", TEXT.as_bytes())]),
            Err(Fail::BadFormat),
            "twice"
        );
        assert_eq!(put(&[("Authorization", &b)]), Err(Fail::BadFormat), "twice");
        // The wrong type for the call, and a missing or empty body for a call that takes one.
        let wrong = [
            ("Content-Type", PARTS.as_bytes()),
            ("Content-Length", b"5".as_slice()),
            auth,
        ];
        assert_eq!(
            check("PUT", "/api/v1/keys", &wrong).map(|_| ()),
            Err(Fail::BadFormat)
        );
        let none = [("Content-Type", TEXT.as_bytes()), auth];
        assert_eq!(
            check("PUT", "/api/v1/keys", &none).map(|_| ()),
            Err(Fail::BadFormat)
        );
        let empty = [
            ("Content-Type", TEXT.as_bytes()),
            ("Content-Length", b"0".as_slice()),
            auth,
        ];
        assert_eq!(
            check("PUT", "/api/v1/keys", &empty).map(|_| ()),
            Err(Fail::BadFormat)
        );
    }

    #[test]
    fn a_length_is_digits_and_not_over_the_limit() {
        let b = bearer();
        let with = |length: &[u8]| {
            check(
                "PUT",
                "/api/v1/keys",
                &[
                    ("Content-Type", TEXT.as_bytes()),
                    ("Content-Length", length),
                    ("Authorization", &b),
                ],
            )
            .map(|_| ())
        };
        assert!(with(b"1").is_ok());
        assert!(with(MOST_REQUEST.to_string().as_bytes()).is_ok());
        assert_eq!(
            with((MOST_REQUEST + 1).to_string().as_bytes()),
            Err(Fail::TooLarge)
        );
        // Only the call that sends approvals with their files takes more.
        let sends = |length: usize| {
            let length = length.to_string();
            let headers = [
                ("Content-Type", PARTS.as_bytes()),
                ("Content-Length", length.as_bytes()),
                ("Authorization", b.as_slice()),
            ];
            check("POST", "/api/v1/proposals", &headers).map(|_| ())
        };
        assert!(sends(4 * 1024 * 1024).is_ok());
        assert_eq!(sends(4 * 1024 * 1024 + 1), Err(Fail::TooLarge));
        for bad in [
            &b""[..],
            b"+5",
            b"-5",
            b"05",
            b"5 ",
            b"0x5",
            b"5.0",
            b"99999999999",
        ] {
            assert_eq!(with(bad), Err(Fail::BadFormat), "{bad:?}");
        }
    }

    #[test]
    fn a_call_that_needs_a_token_has_one_of_the_right_shape() {
        let get = |value: Option<&[u8]>| {
            let headers: Vec<(&str, &[u8])> =
                value.map(|v| ("Authorization", v)).into_iter().collect();
            check("GET", "/api/v1/proposals", &headers).map(|_| ())
        };
        assert!(get(Some(&bearer())).is_ok());
        assert_eq!(get(None), Err(Fail::Unauthorized));
        assert_eq!(get(Some(b"Bearer short")), Err(Fail::Unauthorized));
        assert_eq!(
            get(Some(b"bearer 2m9x4k7c1v8b3n6q0r5s9t2w4y")),
            Err(Fail::Unauthorized)
        );
        assert_eq!(
            get(Some(b"Basic 2m9x4k7c1v8b3n6q0r5s9t2w4y")),
            Err(Fail::Unauthorized)
        );
        // A body on a call that takes none, or a type with no body.
        let b = bearer();
        assert_eq!(
            check(
                "GET",
                "/api/v1/proposals",
                &[("Content-Length", b"3"), ("Authorization", &b)]
            )
            .map(|_| ()),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            check("POST", "/api/v1/login", &[]).map(|_| ()),
            Err(Fail::BadFormat),
            "a post with no length"
        );
    }
}
