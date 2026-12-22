//! The entry points of the fuzz targets `http_parse` and `parts_parse`, and of the tests that share them. Not
//! part of the readers.

use crate::{Body, Fail, MOST_LINE, MOST_REQUEST, MOST_RESPONSE, check, parts, reply};

/// An invariant that broke. The fuzz target turns it into a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A list of parts that was read did not write back to the bytes it came from.
    Repack,
    /// A request that passed holds something the rules forbid.
    Request,
    /// A response that passed holds something the rules forbid.
    Response,
}

/// C8 `parts_parse`: arbitrary bytes into the reader of a list of parts. What it accepts it writes back
/// byte for byte, because the layout has one form.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn parts_parse(data: &[u8]) -> Result<(), Fault> {
    if let Ok(list) = parts::parse(data) {
        if list.is_empty() || list.len() > parts::MOST_PARTS || list.iter().any(|p| p.is_empty()) {
            return Err(Fault::Repack);
        }
        match parts::write(&list) {
            Ok(bytes) if bytes == data => {}
            _ => return Err(Fault::Repack),
        }
    }
    Ok(())
}

/// A request as `http_parse` reads the bytes: a method, a target and the header lines.
type Lines = (String, String, Vec<(String, Vec<u8>)>);

/// What `http_parse` makes of the bytes as a request: a method and a target on the first line, then header
/// lines, as far as they split that way.
fn as_request(data: &[u8]) -> Option<Lines> {
    let mut lines = data.split(|b| *b == b'\n');
    let first = lines.next()?;
    let first = std::str::from_utf8(first).ok()?;
    let (method, target) = first.split_once(' ')?;
    let mut headers = Vec::new();
    for line in lines {
        let colon = line.iter().position(|b| *b == b':')?;
        let (name, value) = line.split_at(colon);
        let name = std::str::from_utf8(name).ok()?;
        let value = value.get(1..)?;
        let value = value.strip_prefix(b" ").unwrap_or(value);
        headers.push((name.to_owned(), value.to_vec()));
    }
    Some((method.to_owned(), target.to_owned(), headers))
}

/// C8 `http_parse`: arbitrary bytes into the readers of the API's HTTP, in both directions. As a request, the
/// bytes are read as a method, a target and header lines, and the rules of [`check`] decide. As a response, the
/// bytes go to the strict reader `sw` uses. What passes must meet the limits.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn http_parse(data: &[u8]) -> Result<(), Fault> {
    if let Some((method, target, headers)) = as_request(data) {
        let pairs: Vec<(&str, &[u8])> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect();
        if let Ok(head) = check(&method, &target, &pairs) {
            let body_ok = match head.call.takes() {
                Body::None => head.length == 0,
                Body::Text | Body::Parts => (1..=MOST_REQUEST).contains(&head.length),
            };
            let token_ok =
                head.call.needs_token() == head.token.is_some() || !head.call.needs_token();
            if !body_ok || !token_ok || target.len() > MOST_LINE || head.call.method() != method {
                return Err(Fault::Request);
            }
        }
    }
    let mut stream = data;
    match reply::read(&mut stream) {
        Ok(response) => {
            let status_ok =
                (200..300).contains(&response.status) || (400..600).contains(&response.status);
            if !status_ok || response.body.len() > MOST_RESPONSE {
                return Err(Fault::Response);
            }
        }
        Err(Fail::Internal) => return Err(Fault::Response),
        Err(_) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{http_parse, parts_parse};

    #[test]
    fn the_entry_points_hold_on_odd_bytes() {
        let cases: [&[u8]; 8] = [
            b"",
            b"\0",
            b"GET /api/v1/proposals HTTP/1.1\nAuthorization: Bearer 2m9x4k7c1v8b3n6q0r5s9t2w4y",
            b"POST /api/v1/login\nContent-Length: 0",
            b"PUT /api/v1/keys\nContent-Length: 4\nContent-Type: application/vnd.starwalk.text\nAuthorization: Bearer 2m9x4k7c1v8b3n6q0r5s9t2w4y",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            &[1, 0, 0, 0, 1, 65],
            &[255; 64],
        ];
        for data in cases {
            assert_eq!(http_parse(data), Ok(()));
            assert_eq!(parts_parse(data), Ok(()));
        }
    }
}
