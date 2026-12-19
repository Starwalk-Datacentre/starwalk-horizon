//! The rules behind the types of C1 section 3.4: pure checks on text.
//!
//! Everything here is ASCII only. A byte above 0x7E fails every rule.

use crate::base64;
use crate::types::{Health, Image};

/// A key or a section kind: `[a-z][a-z0-9_]{0,31}`.
pub(crate) fn is_key(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// `name`: `[a-z0-9][a-z0-9-]{0,39}`.
pub(crate) fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=40).contains(&b.len())
        && b.first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// A character of the lowercase Crockford base32 alphabet `0123456789abcdefghjkmnpqrstvwxyz`.
fn is_crockford(c: u8) -> bool {
    matches!(c, b'0'..=b'9' | b'a'..=b'h' | b'j' | b'k' | b'm' | b'n' | b'p'..=b't' | b'v'..=b'z')
}

/// `id`: 26 Crockford characters, the first from `0` to `7` (128 bits and no more).
pub(crate) fn is_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 26
        && b.first().is_some_and(|c| (b'0'..=b'7').contains(c))
        && b.iter().all(|c| is_crockford(*c))
}

/// `code`: `[a-z][a-z_]{0,31}`.
pub(crate) fn is_code(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter().all(|c| c.is_ascii_lowercase() || *c == b'_')
}

/// `text`: 1 to 200 characters from 0x20 to 0x7E, with no space at either end.
pub(crate) fn is_text(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=200).contains(&b.len())
        && b.iter().all(|c| (0x20..=0x7e).contains(c))
        && b.first() != Some(&b' ')
        && b.last() != Some(&b' ')
}

/// `uint`: `0`, or 1 to 10 digits with no leading zero, at most 4294967295.
pub(crate) fn parse_uint(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 10 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.len() > 1 && b.first() == Some(&b'0') {
        return None;
    }
    s.parse::<u32>().ok()
}

/// `time`: 1 to 11 digits with no leading zero.
///
/// Stricter reading of C1 3.4: a lone `0` is refused, because `uint` says "`0`, or" and `time`
/// does not. No contract needs a time of 0.
pub(crate) fn parse_time(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 11 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.first() == Some(&b'0') {
        return None;
    }
    s.parse::<u64>().ok()
}

/// `port`: a `uint` from 1 to 65535.
pub(crate) fn parse_port(s: &str) -> Option<u16> {
    let n = u16::try_from(parse_uint(s)?).ok()?;
    (n >= 1).then_some(n)
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// 64 lowercase hex characters as 32 bytes.
fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if pairs.len() != 32 || !rest.is_empty() {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, &[hi, lo]) in out.iter_mut().zip(pairs) {
        *slot = (nibble(hi)? << 4) | nibble(lo)?;
    }
    Some(out)
}

/// 32 bytes as 64 lowercase hex characters.
pub(crate) fn hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for byte in bytes {
        // Writing to a String does not fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `digest`: `sha256:` and 64 lowercase hex characters.
pub(crate) fn parse_digest(s: &str) -> Option<[u8; 32]> {
    parse_hex32(s.strip_prefix("sha256:")?)
}

/// `keyfp`: `SHA256:` and 43 base64 characters, the unpadded base64 of 32 bytes.
///
/// Stricter reading of C1 3.4: the last character must be one whose two low bits are zero, so
/// that one fingerprint has one spelling.
pub(crate) fn parse_keyfp(s: &str) -> Option<[u8; 32]> {
    let rest = s.strip_prefix("SHA256:")?;
    if rest.len() != 43 {
        return None;
    }
    let bytes = base64::decode(format!("{rest}=").as_bytes())?;
    bytes.try_into().ok()
}

/// The text of a fingerprint: `SHA256:` and the unpadded base64 of the 32 bytes.
pub(crate) fn keyfp_text(bytes: &[u8; 32]) -> String {
    format!("SHA256:{}", base64::encode(bytes).trim_end_matches('='))
}

/// A DNS name in lowercase: labels of 1 to 63 characters from `a-z0-9-` that start and end with a
/// letter or digit, at most 253 characters in all. The last label is not all digits, so that a
/// name never looks like an address.
pub(crate) fn is_dns_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let mut last_all_digits = false;
    for label in s.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return false;
        }
        if !b.first().is_some_and(alnum) || !b.last().is_some_and(alnum) {
            return false;
        }
        if !b.iter().all(|c| alnum(c) || *c == b'-') {
            return false;
        }
        last_all_digits = b.iter().all(u8::is_ascii_digit);
    }
    !last_all_digits
}

/// An IPv4 address in dotted form, with no leading zeros.
pub(crate) fn is_ipv4(s: &str) -> bool {
    let mut parts = 0usize;
    for part in s.split('.') {
        parts += 1;
        let b = part.as_bytes();
        if b.is_empty() || b.len() > 3 || !b.iter().all(u8::is_ascii_digit) {
            return false;
        }
        if b.len() > 1 && b.first() == Some(&b'0') {
            return false;
        }
        if !part.parse::<u16>().is_ok_and(|n| n <= 255) {
            return false;
        }
    }
    parts == 4
}

/// `host`: a lowercase DNS name or an IPv4 address, at most 253 characters.
pub(crate) fn is_host(s: &str) -> bool {
    s.len() <= 253 && (is_ipv4(s) || is_dns_name(s))
}

/// `registry`: a lowercase DNS name with an optional `:port`, at most 255 characters.
///
/// Stricter reading of C1 3.4: "host name" means a DNS name, so an address is not a registry.
pub(crate) fn is_registry(s: &str) -> bool {
    if s.len() > 255 {
        return false;
    }
    match s.split_once(':') {
        None => is_dns_name(s),
        Some((host, port)) => is_dns_name(host) && parse_port(port).is_some(),
    }
}

/// One segment of an image path: runs of letters and digits, joined by a single `.`, `_` or `-`.
///
/// Stricter reading of C1 3.4: a segment such as `.`, `-a`, `a..b` or `a__b` is refused.
fn is_path_segment(s: &str) -> bool {
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    s.split(['.', '_', '-'])
        .all(|run| !run.is_empty() && run.bytes().all(alnum))
}

/// `image`: `<registry>/<path>@sha256:<64 hex>`, at most 255 characters, with no tag.
pub(crate) fn parse_image(s: &str) -> Option<Image> {
    if s.len() > 255 {
        return None;
    }
    let (registry, rest) = s.split_once('/')?;
    if !is_registry(registry) {
        return None;
    }
    let (path, digest) = rest.split_once('@')?;
    let digest = parse_digest(digest)?;
    if path.is_empty() || !path.split('/').all(is_path_segment) {
        return None;
    }
    Some(Image {
        registry: registry.to_owned(),
        path: path.to_owned(),
        digest,
    })
}

fn version_part(s: &str) -> Option<u16> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 4 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.len() > 1 && b.first() == Some(&b'0') {
        return None;
    }
    s.parse().ok()
}

/// `version`: three numbers of 1 to 4 digits joined by `.`, with no leading zeros.
pub(crate) fn parse_version(s: &str) -> Option<(u16, u16, u16)> {
    let mut parts = s.split('.');
    let a = version_part(parts.next()?)?;
    let b = version_part(parts.next()?)?;
    let c = version_part(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((a, b, c))
}

/// `health`: `tcp`, or `http:` and a path. The path is `/` and up to 127 characters from
/// `A-Za-z0-9._~/-`. There is no query.
pub(crate) fn parse_health(s: &str) -> Option<Health> {
    if s == "tcp" {
        return Some(Health::Tcp);
    }
    let path = s.strip_prefix("http:")?;
    let after_slash = path.strip_prefix('/')?;
    let allowed =
        |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'/' | b'-');
    if after_slash.len() > 127 || !after_slash.bytes().all(|c| allowed(&c)) {
        return None;
    }
    Some(Health::Http(path.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyfp_last_character_must_be_canonical() {
        let ok = "SHA256:O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c";
        let bytes = parse_keyfp(ok);
        assert_eq!(bytes.map(|b| keyfp_text(&b)).as_deref(), Some(ok));
        // The last character `d` has a non-zero low bit pair: the same bytes as `c`.
        assert_eq!(
            parse_keyfp("SHA256:O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5d"),
            None
        );
    }

    #[test]
    fn dns_names_do_not_look_like_addresses() {
        assert!(is_dns_name("registry.example.com"));
        assert!(!is_dns_name("1.2.3.4"));
        assert!(!is_dns_name("a.123"));
        assert!(is_host("1.2.3.4"));
        assert!(!is_host("1.2.3.04"));
    }
}
