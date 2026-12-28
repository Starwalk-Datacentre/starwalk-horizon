//! What `sw` says and hears (C8 3): one request on one connection, and a response that is read strictly.
//!
//! The response comes from Horizon, which `sw` does not trust: the head is bounded, a length is required, a
//! chunked body, a compressed one, a redirect and anything of the 1xx kind are refused, and the body is read to
//! exactly its length and no further.

use std::io::{self, Read};

use crate::{Fail, MOST_LINE, MOST_RESPONSE, PARTS, TEXT};

/// The most header lines of a response.
const MOST_HEADERS: usize = 64;
/// The most bytes of a response head, the status line and every header.
const MOST_HEAD: usize = 32 * 1024;

/// What a response says its body is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One StarWalk document.
    Text,
    /// A list of parts.
    Parts,
    /// Something else, or nothing: a body of no bytes.
    Other,
}

/// A response that passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status, 200 to 299 or 400 to 599.
    pub status: u16,
    /// What its body is.
    pub kind: Kind,
    /// The body, at most 4 MiB.
    pub body: Vec<u8>,
}

impl Response {
    /// The refusal of an answer that is not a success: the `starwalk-error` it carries, or `internal` when
    /// Horizon sent a failure in another form.
    #[must_use]
    pub fn refusal(&self) -> Fail {
        Fail::from_document(&self.body).unwrap_or(Fail::Internal)
    }
}

/// The bytes of a request. A call with a body gives its type and bytes. `Connection: close` ends the exchange
/// after one answer.
///
/// # Errors
/// [`Fail::BadFormat`] for a target, a host or a token that holds a byte that does not belong in a header line,
/// and [`Fail::TooLarge`] for a body past what a request may hold.
pub fn request(
    method: &str,
    target: &str,
    host: &str,
    token: Option<&str>,
    body: Option<(&str, &[u8])>,
) -> Result<Vec<u8>, Fail> {
    let plain = |s: &str| s.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if !plain(target) || !plain(host) || token.is_some_and(|t| !plain(t)) || !plain(method) {
        return Err(Fail::BadFormat);
    }
    let mut out = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if let Some(token) = token {
        out.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    match body {
        Some((kind, bytes)) => {
            let most = crate::route(method, target).map_or(crate::MOST_REQUEST, |call| call.most());
            if bytes.len() > most {
                return Err(Fail::TooLarge);
            }
            if kind != TEXT && kind != PARTS {
                return Err(Fail::BadFormat);
            }
            out.push_str(&format!(
                "Content-Type: {kind}\r\nContent-Length: {}\r\n\r\n",
                bytes.len()
            ));
            let mut bytes_out = out.into_bytes();
            bytes_out.extend_from_slice(bytes);
            Ok(bytes_out)
        }
        None if method == "GET" => Ok(format!("{out}\r\n").into_bytes()),
        None => Ok(format!("{out}Content-Length: 0\r\n\r\n").into_bytes()),
    }
}

fn find_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Reads one response from `from`, which a TLS stream or a buffer can be.
///
/// # Errors
/// [`Fail::BadFormat`] for anything that is not the form above, [`Fail::TooLarge`] for a head or a body past
/// its limit, and [`Fail::Timeout`] when the stream ends before the response does.
pub fn read<R: Read>(from: &mut R) -> Result<Response, Fail> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(end) = find_end(&buffer) {
            break end;
        }
        if buffer.len() > MOST_HEAD {
            return Err(Fail::TooLarge);
        }
        let n = match from.read(&mut chunk) {
            Ok(0) => return Err(Fail::Timeout),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Fail::Timeout),
        };
        buffer.extend_from_slice(chunk.get(..n).ok_or(Fail::Internal)?);
    };
    let head = buffer.get(..end).ok_or(Fail::Internal)?;
    let (status, kind, length) = head_of(head)?;
    let mut body: Vec<u8> = buffer.get(end + 4..).ok_or(Fail::Internal)?.to_vec();
    if body.len() > length {
        return Err(Fail::BadFormat);
    }
    while body.len() < length {
        let want = (length - body.len()).min(chunk.len());
        let slot = chunk.get_mut(..want).ok_or(Fail::Internal)?;
        match from.read(slot) {
            Ok(0) => return Err(Fail::Timeout),
            Ok(n) => body.extend_from_slice(slot.get(..n).ok_or(Fail::Internal)?),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Fail::Timeout),
        }
    }
    // Nothing may follow: `Connection: close` says one answer.
    let mut extra = [0u8; 1];
    if matches!(from.read(&mut extra), Ok(n) if n > 0) {
        return Err(Fail::BadFormat);
    }
    Ok(Response { status, kind, body })
}

fn head_of(head: &[u8]) -> Result<(u16, Kind, usize), Fail> {
    let text = std::str::from_utf8(head).map_err(|_| Fail::BadFormat)?;
    // Lines end with CRLF and with nothing else: a bare LF or CR inside the head is not one.
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or(Fail::BadFormat)?;
    let status = status_of(status_line)?;
    let mut length: Option<usize> = None;
    let mut kind: Option<Kind> = None;
    for (count, line) in lines.enumerate() {
        if count >= MOST_HEADERS || line.len() > MOST_LINE {
            return Err(Fail::TooLarge);
        }
        if line
            .bytes()
            .any(|b| b == b'\n' || b == b'\r' || (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(Fail::BadFormat);
        }
        let (name, value) = line.split_once(':').ok_or(Fail::BadFormat)?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(Fail::BadFormat);
        }
        let value = value.trim_matches([' ', '\t']);
        match name.to_ascii_lowercase().as_str() {
            "transfer-encoding" | "content-encoding" => return Err(Fail::BadFormat),
            "content-length" => {
                let digits = !value.is_empty()
                    && value.len() <= 10
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && (value.len() == 1 || !value.starts_with('0'));
                let n: usize = if digits {
                    value.parse().map_err(|_| Fail::BadFormat)?
                } else {
                    return Err(Fail::BadFormat);
                };
                if n > MOST_RESPONSE {
                    return Err(Fail::TooLarge);
                }
                if length.replace(n).is_some() {
                    return Err(Fail::BadFormat);
                }
            }
            "content-type" => {
                let found = match value {
                    TEXT => Kind::Text,
                    PARTS => Kind::Parts,
                    _ => Kind::Other,
                };
                if kind.replace(found).is_some() {
                    return Err(Fail::BadFormat);
                }
            }
            _ => {}
        }
    }
    Ok((
        status,
        kind.unwrap_or(Kind::Other),
        length.ok_or(Fail::BadFormat)?,
    ))
}

/// `HTTP/1.1 200 OK`: the version, three digits, and a reason that may be empty. 200 to 299 and 400 to 599 only.
fn status_of(line: &str) -> Result<u16, Fail> {
    if !line.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(Fail::BadFormat);
    }
    let rest = line.strip_prefix("HTTP/1.1 ").ok_or(Fail::BadFormat)?;
    let digits = rest.get(..3).ok_or(Fail::BadFormat)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Fail::BadFormat);
    }
    match rest.get(3..) {
        Some("") => {}
        Some(reason) if reason.starts_with(' ') => {}
        _ => return Err(Fail::BadFormat),
    }
    let status: u16 = digits.parse().map_err(|_| Fail::BadFormat)?;
    // No 1xx, and no redirect: a 3xx is Horizon sending `sw` somewhere else, which C8 3 never does.
    if (200..300).contains(&status) || (400..600).contains(&status) {
        Ok(status)
    } else {
        Err(Fail::BadFormat)
    }
}

#[cfg(test)]
mod tests {
    use super::{Kind, read, request};
    use crate::{Fail, MOST_RESPONSE, PARTS, TEXT};

    fn answer(head: &str, body: &[u8]) -> Vec<u8> {
        let mut bytes = head.replace('\n', "\r\n").into_bytes();
        bytes.extend_from_slice(b"\r\n\r\n");
        bytes.extend_from_slice(body);
        bytes
    }

    #[test]
    fn a_response_is_read_to_its_length() {
        let bytes = answer(
            &format!(
                "HTTP/1.1 200 OK\ncontent-type: {TEXT}\nContent-Length: 5\nx-frame-options: DENY"
            ),
            b"hello",
        );
        let response = read(&mut bytes.as_slice()).expect("read");
        assert_eq!(
            (response.status, response.kind, response.body.as_slice()),
            (200, Kind::Text, &b"hello"[..])
        );
        let parts = answer(
            &format!("HTTP/1.1 200\nContent-Type: {PARTS}\nContent-Length: 2"),
            b"ab",
        );
        assert_eq!(read(&mut parts.as_slice()).map(|r| r.kind), Ok(Kind::Parts));
        let empty = answer("HTTP/1.1 200 OK\nContent-Length: 0", b"");
        assert_eq!(
            read(&mut empty.as_slice()).map(|r| (r.kind, r.body.len())),
            Ok((Kind::Other, 0))
        );
    }

    #[test]
    fn a_response_that_breaks_a_rule_is_refused() {
        let refused = |head: &str, body: &[u8]| read(&mut answer(head, body).as_slice());
        assert_eq!(
            refused("HTTP/1.1 200 OK", b""),
            Err(Fail::BadFormat),
            "no length"
        );
        assert_eq!(
            refused(
                "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\nContent-Length: 1",
                b"x"
            ),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            refused(
                "HTTP/1.1 200 OK\nContent-Encoding: gzip\nContent-Length: 1",
                b"x"
            ),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            refused("HTTP/1.1 302 Found\nContent-Length: 0", b""),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            refused("HTTP/1.1 100 Continue\nContent-Length: 0", b""),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            refused("HTTP/1.0 200 OK\nContent-Length: 0", b""),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            refused("HTTP/1.1 2000 OK\nContent-Length: 0", b""),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            refused(
                "HTTP/1.1 200 OK\nContent-Length: 2\nContent-Length: 2",
                b"ab"
            ),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            refused("HTTP/1.1 200 OK\nContent-Length: 02", b"ab"),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            refused("HTTP/1.1 200 OK\nContent-Length: 1", b"too long"),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            refused("HTTP/1.1 200 OK\nContent-Length: 9", b"short"),
            Err(Fail::Timeout)
        );
        assert_eq!(
            refused(
                &format!("HTTP/1.1 200 OK\nContent-Length: {}", MOST_RESPONSE + 1),
                b""
            ),
            Err(Fail::TooLarge)
        );
        let bare = b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n".to_vec();
        assert_eq!(
            read(&mut bare.as_slice()),
            Err(Fail::BadFormat),
            "a bare LF is no line end"
        );
        let many: String = (0..70).map(|i| format!("x-{i}: 1\n")).collect();
        assert_eq!(
            refused(&format!("HTTP/1.1 200 OK\n{many}Content-Length: 0"), b""),
            Err(Fail::TooLarge)
        );
    }

    #[test]
    fn a_refusal_comes_out_of_its_document() {
        let body = Fail::Rate(60).document();
        let bytes = answer(
            &format!(
                "HTTP/1.1 429 Too Many Requests\nContent-Type: {TEXT}\nContent-Length: {}",
                body.len()
            ),
            &body,
        );
        let response = read(&mut bytes.as_slice()).expect("read");
        assert_eq!(response.status, 429);
        assert_eq!(response.refusal(), Fail::Rate(60));
    }

    #[test]
    fn a_request_is_written_the_way_the_server_reads_it() {
        let text = request(
            "GET",
            "/api/v1/proposals",
            "10.0.0.5:8443",
            Some("2m9x4k7c1v8b3n6q0r5s9t2w4y"),
            None,
        )
        .expect("written");
        assert_eq!(
            String::from_utf8(text).expect("text"),
            "GET /api/v1/proposals HTTP/1.1\r\nHost: 10.0.0.5:8443\r\nConnection: close\r\nAuthorization: Bearer 2m9x4k7c1v8b3n6q0r5s9t2w4y\r\n\r\n"
        );
        let post = request("POST", "/api/v1/login", "h", None, None).expect("written");
        assert!(
            String::from_utf8(post)
                .expect("text")
                .ends_with("Content-Length: 0\r\n\r\n")
        );
        let put = request("PUT", "/api/v1/keys", "h", None, Some((TEXT, b"abc"))).expect("written");
        assert!(
            String::from_utf8(put)
                .expect("text")
                .ends_with("Content-Length: 3\r\n\r\nabc")
        );
        assert_eq!(
            request("GET", "/a b", "h", None, None),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            request("GET", "/a", "h", Some("t\r\nX: y"), None),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            request("PUT", "/a", "h", None, Some(("text/plain", b"x"))),
            Err(Fail::BadFormat)
        );
    }
}
