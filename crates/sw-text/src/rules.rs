//! The rules behind the types of C1 section 3.4: pure checks on text.
//!
//! Everything here is ASCII only. A byte above 0x7E fails every rule.

use crate::base64;
use crate::types::{Health, Image, InnerPort, Source, Subnet};
use std::net::{Ipv4Addr, SocketAddrV4};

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
/// C1 3.4: `0` is not a time. No contract needs one.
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

/// `moment`: a `time`, a dot and three digits.
pub(crate) fn parse_moment(s: &str) -> Option<(u64, u16)> {
    let (seconds, thousandths) = s.split_once('.')?;
    if thousandths.len() != 3 || !thousandths.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((parse_time(seconds)?, thousandths.parse().ok()?))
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

/// `dockerid`: 64 lowercase hex characters.
pub(crate) fn parse_dockerid(s: &str) -> Option<[u8; 32]> {
    parse_hex32(s)
}

/// `digest`: `sha256:` and 64 lowercase hex characters.
pub(crate) fn parse_digest(s: &str) -> Option<[u8; 32]> {
    parse_hex32(s.strip_prefix("sha256:")?)
}

/// `keyfp`: `SHA256:` and 43 base64 characters, the unpadded base64 of 32 bytes.
///
/// C1 3.4: no stray bits, so the last character is one whose two low bits are zero, and one
/// fingerprint has one spelling.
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
/// C1 3.4: the name is a DNS name, so an address is not a registry.
pub(crate) fn is_registry(s: &str) -> bool {
    if s.len() > 255 {
        return false;
    }
    match s.split_once(':') {
        None => is_dns_name(s),
        Some((host, port)) => is_dns_name(host) && parse_port(port).is_some(),
    }
}

/// One segment of an image path: runs of letters and digits, joined by one `.`, one or two `_`, or any number
/// of `-`, as registries allow it.
///
/// C1 3.4: so a segment such as `.`, `-a`, `a..b`, `a___b` or `a-_b` is refused.
fn is_path_segment(s: &str) -> bool {
    // What stands before, between and after the letters and digits. Between two that touch it is nothing.
    let mut joins = s.split(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit());
    let ends = joins.next() == Some("") && joins.next_back() == Some("");
    ends && joins
        .all(|join| matches!(join, "" | "." | "_" | "__") || join.bytes().all(|c| c == b'-'))
}

/// `<registry>/<path>`, with no limit on the whole. The path has at least one segment.
fn split_source(s: &str) -> Option<(&str, &str)> {
    let (registry, path) = s.split_once('/')?;
    (is_registry(registry) && path.split('/').all(is_path_segment)).then_some((registry, path))
}

/// `image`: `<registry>/<path>@sha256:<64 hex>`, at most 255 characters, with no tag.
pub(crate) fn parse_image(s: &str) -> Option<Image> {
    if s.len() > 255 {
        return None;
    }
    let (source, digest) = s.split_once('@')?;
    let (registry, path) = split_source(source)?;
    Some(Image {
        registry: registry.to_owned(),
        path: path.to_owned(),
        digest: parse_digest(digest)?,
    })
}

/// `source`: an `image` without a digest and without a tag, at most 183 characters. That is what an `image` leaves
/// when its digest takes 72 of 255.
pub(crate) fn parse_source(s: &str) -> Option<Source> {
    if s.len() > 183 {
        return None;
    }
    let (registry, path) = split_source(s)?;
    Some(Source {
        registry: registry.to_owned(),
        path: path.to_owned(),
    })
}

/// One of `first` and then up to `more` of `A-Za-z0-9._-`: the shape of the four names below.
fn is_open_name(s: &str, first: fn(&u8) -> bool, more: usize) -> bool {
    s.as_bytes().split_first().is_some_and(|(head, rest)| {
        first(head) && rest.len() <= more && rest.iter().all(is_open_character)
    })
}

/// A character of `A-Za-z0-9._-`.
fn is_open_character(c: &u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')
}

/// `tag`: `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`.
pub(crate) fn is_tag(s: &str) -> bool {
    is_open_name(s, |c| c.is_ascii_alphanumeric() || *c == b'_', 127)
}

/// `alias`: `[A-Za-z0-9][A-Za-z0-9_.-]{0,62}`.
pub(crate) fn is_alias(s: &str) -> bool {
    is_open_name(s, u8::is_ascii_alphanumeric, 62)
}

/// `setting`: `[A-Za-z_][A-Za-z0-9_.-]{0,127}`.
pub(crate) fn is_setting(s: &str) -> bool {
    is_open_name(s, |c| c.is_ascii_alphabetic() || *c == b'_', 127)
}

/// `who`: `<user>` or `<user>:<group>`, each a `uint`, or a name of 1 to 32 characters from `A-Za-z0-9_.-` that
/// starts with a letter, a digit or `_`. Digits alone are always a number.
pub(crate) fn is_who(s: &str) -> bool {
    let first = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
    let one = |part: &str| {
        if part.bytes().all(|c| c.is_ascii_digit()) {
            parse_uint(part).is_some()
        } else {
            is_open_name(part, first, 31)
        }
    };
    match s.split_once(':') {
        None => one(s),
        Some((user, group)) => one(user) && one(group),
    }
}

/// `link`: `https://<host>/<path>`, at most 200 characters. The path is from `A-Za-z0-9._~/-` and may be empty,
/// because the front page of a site is a link too. No port, no query and no user.
pub(crate) fn is_link(s: &str) -> bool {
    let Some((host, path)) = s
        .strip_prefix("https://")
        .and_then(|rest| rest.split_once('/'))
    else {
        return false;
    };
    s.len() <= 200
        && is_host(host)
        && path
            .bytes()
            .all(|c| is_open_character(&c) || matches!(c, b'~' | b'/'))
}

/// The shape that both kinds of path have: it starts with `/`, does not end with one, and has no empty part, no `.`
/// and no `..`. So `/` alone is not one.
fn path_parts(path: &str) -> Option<std::str::Split<'_, char>> {
    let parts = path.strip_prefix('/')?.split('/');
    parts
        .clone()
        .all(|part| !matches!(part, "" | "." | ".."))
        .then_some(parts)
}

/// `folder`, once it is turned back into its characters: a path on the server.
pub(crate) fn is_folder(path: &str) -> bool {
    path_parts(path).is_some()
}

/// A device of the server, once it is turned back into its characters: a `folder` that starts with `/dev/`.
pub(crate) fn is_device(path: &str) -> bool {
    path.starts_with("/dev/") && is_folder(path)
}

/// `inside`, once it is turned back into its characters: a path in a container, with no `:` and no `,`, and not
/// `/proc`, `/sys`, `/dev` or anything in them.
pub(crate) fn is_inside(path: &str) -> bool {
    !path.contains([':', ','])
        && path_parts(path)
            .and_then(|mut parts| parts.next())
            .is_some_and(|first| !matches!(first, "proc" | "sys" | "dev"))
}

/// A port inside a container (C2 3.3): `<port>`, or `<port>/udp`.
pub(crate) fn parse_inner_port(s: &str) -> Option<InnerPort> {
    let (port, udp) = match s.strip_suffix("/udp") {
        Some(port) => (port, true),
        None => (s, false),
    };
    Some(InnerPort {
        port: parse_port(port)?,
        udp,
    })
}

/// The name of a label (C2 3.3): 1 to 128 of `A-Za-z0-9._/[]-`.
pub(crate) fn is_label(s: &str) -> bool {
    let allowed = |c: &u8| is_open_character(c) || matches!(c, b'/' | b'[' | b']');
    (1..=128).contains(&s.len()) && s.as_bytes().iter().all(allowed)
}

/// The path of a health check (C2 3.10): as in `health`, at most 200 characters.
pub(crate) fn is_route(s: &str) -> bool {
    let allowed = |c: &u8| is_open_character(c) || matches!(c, b'~' | b'/');
    s.len() <= 200 && s.starts_with('/') && s.as_bytes().iter().all(allowed)
}

/// A signal (C2 3.3): `SIG` and 1 to 10 of `A-Z0-9`.
pub(crate) fn is_signal(s: &str) -> bool {
    s.strip_prefix("SIG").is_some_and(|name| {
        (1..=10).contains(&name.len())
            && name
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    })
}

/// An IPv4 address with no leading zeros.
fn parse_ipv4(s: &str) -> Option<Ipv4Addr> {
    s.parse().ok().filter(|_| is_ipv4(s))
}

/// `<address>/<bits>`, with 1 to 32 bits.
pub(crate) fn parse_subnet(s: &str) -> Option<Subnet> {
    let (address, bits) = s.split_once('/')?;
    let bits = parse_uint(bits)?;
    Some(Subnet {
        address: parse_ipv4(address)?,
        bits: u8::try_from(bits).ok().filter(|b| (1..=32).contains(b))?,
    })
}

/// `<address>:<port>`.
pub(crate) fn parse_endpoint(s: &str) -> Option<SocketAddrV4> {
    let (address, port) = s.split_once(':')?;
    Some(SocketAddrV4::new(parse_ipv4(address)?, parse_port(port)?))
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
