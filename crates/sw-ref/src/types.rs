//! The types of C1 section 3.4, one plain checker for each. A value that is not exactly one of
//! these is refused. Nothing is repaired.

use crate::b64;
use crate::wire::Reader;

/// What a list holds. A list is items joined by `,`, sorted by byte value, with no repeats, 1 to
/// 64 of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    /// A `name`.
    Name,
    /// A `registry`.
    Registry,
    /// A `uint`.
    Uint,
}

/// A type of C1 3.4, or one of the small types a single format adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    /// `[a-z0-9][a-z0-9-]{0,39}`.
    Name,
    /// 26 characters of lowercase Crockford base32, the first from `0` to `7`.
    Id,
    /// `sha256:` and 64 lowercase hex characters.
    Digest,
    /// `0`, or 1 to 10 digits with no leading zero, at most 4294967295.
    Uint,
    /// 1 to 11 digits with no leading zero.
    Time,
    /// `yes` or `no`.
    Bool,
    /// A `uint` from 1 to 65535.
    Port,
    /// 1 to 200 characters from 0x20 to 0x7E, no space at either end.
    Text,
    /// A lowercase host name with an optional `:port`, at most 255 characters.
    Registry,
    /// `<registry>/<path>@sha256:<64 hex>`, at most 255 characters.
    Image,
    /// `SHA256:` and 43 characters of base64.
    Keyfp,
    /// `[a-z][a-z_]{0,31}`.
    Code,
    /// Three numbers of 1 to 4 digits joined by `.`.
    Version,
    /// A lowercase DNS name, or an IPv4 address with no leading zeros, at most 253 characters.
    Host,
    /// `ssh-ed25519 <base64>` or `sk-ssh-ed25519@openssh.com <base64>`.
    Pubkey,
    /// A `pubkey` of the type `ssh-ed25519` only.
    PubkeySw,
    /// `tcp`, or `http:` and a path.
    Health,
    /// 32 lowercase hex characters (C7 4).
    Serial,
    /// 64 lowercase hex characters (the seed in `starwalk-nodekey`).
    Hex64,
    /// One of these words. A `code` that a contract limits to a list.
    Enum(&'static [&'static str]),
    /// A `uint` from the first number to the second, both included.
    Range(u64, u64),
    /// A list of items. `true` also allows the single character `*` (`star(T)`).
    List(Item, bool),
}

/// Does `value` have the type `ty`?
#[must_use]
pub fn check(ty: Ty, value: &str) -> bool {
    check_type(ty, value)
}

/// The type of C1 3.4 that a value is read as. What a contract asks beyond it (a fixed set of
/// words, a range, a form of its own) is a rule of the document, checked after the whole
/// document is read (C1 5 step 4).
#[must_use]
pub fn base(ty: Ty) -> Ty {
    match ty {
        Ty::PubkeySw => Ty::Pubkey,
        Ty::Serial => Ty::Name,
        Ty::Hex64 => Ty::Text,
        Ty::Enum(_) => Ty::Code,
        Ty::Range(..) => Ty::Uint,
        other => other,
    }
}

fn check_type(ty: Ty, value: &str) -> bool {
    match ty {
        Ty::Name => is_name(value),
        Ty::Id => is_id(value),
        Ty::Digest => is_digest(value),
        Ty::Uint => uint_value(value).is_some(),
        Ty::Time => is_time(value),
        Ty::Bool => value == "yes" || value == "no",
        Ty::Port => uint_value(value).is_some_and(|n| (1..=65535).contains(&n)),
        Ty::Text => is_text(value),
        Ty::Registry => is_registry(value),
        Ty::Image => is_image(value),
        Ty::Keyfp => is_keyfp(value),
        Ty::Code => is_code(value),
        Ty::Version => is_version(value),
        Ty::Host => is_host(value),
        Ty::Pubkey => pubkey_blob(value).is_some(),
        Ty::PubkeySw => value.starts_with("ssh-ed25519 ") && pubkey_blob(value).is_some(),
        Ty::Health => is_health(value),
        Ty::Serial => is_hex(value, 32),
        Ty::Hex64 => is_hex(value, 64),
        Ty::Enum(words) => words.contains(&value),
        Ty::Range(low, high) => uint_value(value).is_some_and(|n| (low..=high).contains(&n)),
        Ty::List(item, star) => is_list(item, star, value),
    }
}

fn is_lower_digit(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

/// A `name`.
#[must_use]
pub fn is_name(v: &str) -> bool {
    let b = v.as_bytes();
    (1..=40).contains(&b.len())
        && b.first().copied().is_some_and(is_lower_digit)
        && b.iter().all(|c| is_lower_digit(*c) || *c == b'-')
}

/// The form of a key or a section kind: `[a-z][a-z0-9_]{0,31}` (C1 3.2).
#[must_use]
pub fn is_key_name(v: &str) -> bool {
    let b = v.as_bytes();
    (1..=32).contains(&b.len())
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// An `id`.
#[must_use]
pub fn is_id(v: &str) -> bool {
    const REST: &str = "0123456789abcdefghjkmnpqrstvwxyz";
    let b = v.as_bytes();
    b.len() == 26
        && b.first().is_some_and(|c| (b'0'..=b'7').contains(c))
        && b.iter().all(|c| REST.as_bytes().contains(c))
}

/// `n` lowercase hex characters.
#[must_use]
pub fn is_hex(v: &str, n: usize) -> bool {
    v.len() == n
        && v.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A `digest`.
#[must_use]
pub fn is_digest(v: &str) -> bool {
    v.strip_prefix("sha256:").is_some_and(|h| is_hex(h, 64))
}

/// The number a `uint` stands for, or `None` if the text is not a `uint`.
#[must_use]
pub fn uint_value(v: &str) -> Option<u64> {
    let b = v.as_bytes();
    if b.is_empty() || b.len() > 10 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.len() > 1 && b.first() == Some(&b'0') {
        return None;
    }
    let n: u64 = v.parse().ok()?;
    (n <= 4_294_967_295).then_some(n)
}

/// The number a `time` stands for, or `None` if the text is not a `time`.
#[must_use]
pub fn time_value(v: &str) -> Option<u64> {
    if is_time(v) { v.parse().ok() } else { None }
}

/// A `time`: 1 to 11 digits and no leading zero. The text `0` is not a time here: this follows
/// the phase 0 reader, and C1 3.4 does not say.
#[must_use]
pub fn is_time(v: &str) -> bool {
    let b = v.as_bytes();
    (1..=11).contains(&b.len()) && b.iter().all(u8::is_ascii_digit) && b.first() != Some(&b'0')
}

/// A `text`.
#[must_use]
pub fn is_text(v: &str) -> bool {
    let b = v.as_bytes();
    (1..=200).contains(&b.len())
        && b.iter().all(|c| (0x20..=0x7e).contains(c))
        && b.first() != Some(&b' ')
        && b.last() != Some(&b' ')
}

/// A `registry`: a host name, then optionally `:` and a port. A host name is a DNS name of at
/// most 253 characters: labels of 1 to 63 characters, and a last label that is not all digits, so
/// that an address is not a name.
#[must_use]
pub fn is_registry(v: &str) -> bool {
    if v.len() > 255 {
        return false;
    }
    let (host, port) = match v.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (v, None),
    };
    let last_is_number = host
        .rsplit('.')
        .next()
        .is_some_and(|label| label.bytes().all(|c| c.is_ascii_digit()));
    let host_ok = host.len() <= 253 && host.split('.').all(is_dns_label) && !last_is_number;
    let port_ok = port.is_none_or(|p| uint_value(p).is_some_and(|n| (1..=65535).contains(&n)));
    host_ok && port_ok
}

/// One segment of an image path: runs of lowercase letters and digits, joined by single `.`,
/// `_` or `-`.
fn is_path_segment(s: &str) -> bool {
    let b = s.as_bytes();
    b.first().copied().is_some_and(is_lower_digit)
        && b.last().copied().is_some_and(is_lower_digit)
        && b.iter()
            .all(|c| is_lower_digit(*c) || matches!(*c, b'.' | b'_' | b'-'))
        && b.windows(2).all(|w| {
            !(matches!(w.first(), Some(b'.' | b'_' | b'-'))
                && matches!(w.get(1), Some(b'.' | b'_' | b'-')))
        })
}

/// An `image`: `<registry>/<path>@sha256:<64 hex>`.
#[must_use]
pub fn is_image(v: &str) -> bool {
    if v.len() > 255 {
        return false;
    }
    let Some((left, hash)) = v.split_once('@') else {
        return false;
    };
    if !hash.strip_prefix("sha256:").is_some_and(|h| is_hex(h, 64)) {
        return false;
    }
    let Some((registry, path)) = left.split_once('/') else {
        return false;
    };
    is_registry(registry) && path.split('/').all(is_path_segment)
}

/// A `keyfp`: `SHA256:` and the 43 characters of base64 that 32 bytes make. The last one holds
/// four bits of the hash, so its other two are zero.
#[must_use]
pub fn is_keyfp(v: &str) -> bool {
    v.strip_prefix("SHA256:").is_some_and(|f| {
        f.len() == 43
            && f.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
            && f.bytes()
                .last()
                .is_some_and(|c| b"AEIMQUYcgkosw048".contains(&c))
    })
}

/// A `code`.
#[must_use]
pub fn is_code(v: &str) -> bool {
    let b = v.as_bytes();
    (1..=32).contains(&b.len())
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter().all(|c| c.is_ascii_lowercase() || *c == b'_')
}

/// A `version`.
#[must_use]
pub fn is_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            (1..=4).contains(&p.len())
                && p.bytes().all(|c| c.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
        })
}

/// A `health`.
#[must_use]
pub fn is_health(v: &str) -> bool {
    if v == "tcp" {
        return true;
    }
    v.strip_prefix("http:/").is_some_and(|path| {
        path.len() <= 127
            && path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'/' | b'-'))
    })
}

fn is_dns_label(label: &str) -> bool {
    let b = label.as_bytes();
    (1..=63).contains(&b.len())
        && b.first().copied().is_some_and(is_lower_digit)
        && b.last().copied().is_some_and(is_lower_digit)
        && b.iter().all(|c| is_lower_digit(*c) || *c == b'-')
}

/// A `host`: an IPv4 address with no leading zeros, or a lowercase DNS name. Text of four
/// groups of up to three digits is only ever an address.
#[must_use]
pub fn is_host(v: &str) -> bool {
    if v.len() > 253 {
        return false;
    }
    let groups: Vec<&str> = v.split('.').collect();
    let looks_like_address = groups.len() == 4
        && groups
            .iter()
            .all(|g| (1..=3).contains(&g.len()) && g.bytes().all(|c| c.is_ascii_digit()));
    if looks_like_address {
        return groups
            .iter()
            .all(|g| uint_value(g).is_some_and(|n| n <= 255));
    }
    let last_is_number = groups
        .last()
        .is_some_and(|label| label.bytes().all(|c| c.is_ascii_digit()));
    groups.iter().all(|g| is_dns_label(g)) && !last_is_number
}

/// Whether a list type has more items than a list may hold (C1 3.6).
#[must_use]
pub fn too_many_items(ty: Ty, value: &str) -> bool {
    matches!(ty, Ty::List(..)) && value.split(',').count() > 64
}

fn is_list(item: Item, star: bool, v: &str) -> bool {
    if star && v == "*" {
        return true;
    }
    let parts: Vec<&str> = v.split(',').collect();
    if !(1..=64).contains(&parts.len()) {
        return false;
    }
    let ascending = parts.windows(2).all(|w| matches!(w, [a, b] if a < b));
    ascending
        && parts.iter().all(|p| match item {
            Item::Name => is_name(p),
            Item::Registry => is_registry(p),
            Item::Uint => uint_value(p).is_some(),
        })
}

/// The key blob of a `pubkey` (C1 3.4): the text must be `ssh-ed25519` or
/// `sk-ssh-ed25519@openssh.com`, a space, and base64 that decodes to a blob of that type and
/// encodes back to the same text. A hardware key's application string is 1 to 64 bytes.
#[must_use]
pub fn pubkey_blob(v: &str) -> Option<Vec<u8>> {
    if v.len() > 400 {
        return None;
    }
    let (kind, text) = v.split_once(' ')?;
    if kind != "ssh-ed25519" && kind != "sk-ssh-ed25519@openssh.com" {
        return None;
    }
    let blob = b64::decode(text.as_bytes())?;
    if blob.is_empty() || b64::encode(&blob) != text {
        return None;
    }
    let mut r = Reader::new(&blob);
    let ok = r.string()? == kind.as_bytes() && r.string()?.len() == 32 && {
        if kind == "ssh-ed25519" {
            r.is_done()
        } else {
            r.string().is_some_and(|app| {
                (1..=64).contains(&app.len()) && app.iter().all(|c| (0x20..=0x7e).contains(c))
            }) && r.is_done()
        }
    };
    ok.then_some(blob)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepts(ty: Ty, values: &[&str]) {
        for v in values {
            assert!(check(ty, v), "{ty:?} should accept {v:?}");
        }
    }

    fn refuses(ty: Ty, values: &[&str]) {
        for v in values {
            assert!(!check(ty, v), "{ty:?} should refuse {v:?}");
        }
    }

    #[test]
    fn name() {
        accepts(Ty::Name, &["a", "0", "app-1", "a-", &"a".repeat(40)]);
        refuses(Ty::Name, &["", "-a", "A", "a_b", "a b", &"a".repeat(41)]);
    }

    #[test]
    fn id() {
        accepts(
            Ty::Id,
            &["7k2f9qxm4a8b6c3d5e1g0h2j4n", "00000000000000000000000000"],
        );
        refuses(
            Ty::Id,
            &[
                "8k2f9qxm4a8b6c3d5e1g0h2j4n",
                "7k2f9qxm4a8b6c3d5e1g0h2j4",
                "7k2f9qxm4a8b6c3d5e1g0h2j4nn",
                "7k2f9qxm4a8b6c3d5e1g0h2j4i",
                "7k2f9qxm4a8b6c3d5e1g0h2j4l",
                "7k2f9qxm4a8b6c3d5e1g0h2j4o",
                "7k2f9qxm4a8b6c3d5e1g0h2j4u",
                "7K2F9QXM4A8B6C3D5E1G0H2J4N",
            ],
        );
    }

    #[test]
    fn digest() {
        let ok = format!("sha256:{}", "a".repeat(64));
        accepts(Ty::Digest, &[&ok]);
        refuses(
            Ty::Digest,
            &[
                &format!("sha256:{}", "a".repeat(63)),
                &format!("sha256:{}", "a".repeat(65)),
                &format!("sha256:{}", "A".repeat(64)),
                &format!("sha1:{}", "a".repeat(64)),
                &"a".repeat(64),
            ],
        );
    }

    #[test]
    fn uint() {
        accepts(Ty::Uint, &["0", "1", "10", "4294967295", "1000000000"]);
        refuses(
            Ty::Uint,
            &[
                "",
                "00",
                "01",
                "-1",
                "+1",
                "4294967296",
                "10000000000",
                "1 ",
                "0x1",
                "1.0",
            ],
        );
    }

    #[test]
    fn time() {
        accepts(Ty::Time, &["1", "1797603410", "99999999999"]);
        refuses(Ty::Time, &["", "0", "01", "100000000000", "-1", "1.5"]);
    }

    #[test]
    fn bool_and_port() {
        accepts(Ty::Bool, &["yes", "no"]);
        refuses(Ty::Bool, &["", "Yes", "true", "1", "y"]);
        accepts(Ty::Port, &["1", "80", "65535"]);
        refuses(Ty::Port, &["0", "65536", "-1", "08", ""]);
    }

    #[test]
    fn text() {
        accepts(Ty::Text, &["a", "a b", &"x".repeat(200), "~ is 0x7e"]);
        refuses(
            Ty::Text,
            &[
                "",
                " a",
                "a ",
                &"x".repeat(201),
                "tab\there",
                "caf\u{e9}",
                "a\u{7f}",
            ],
        );
    }

    #[test]
    fn registry_and_image() {
        accepts(
            Ty::Registry,
            &[
                "a",
                "docker.io",
                "registry.example.com:5000",
                "a:1",
                "a:65535",
                &"a".repeat(63),
            ],
        );
        refuses(
            Ty::Registry,
            &[
                "",
                "a:0",
                "a:65536",
                "a:099",
                "a..b",
                "10.0.0.5",
                "10.0.0.5:5000",
                &"a".repeat(64),
                "A.io",
                "-a",
                "a-",
                ".a",
                "a.",
                "a:",
                "a:123456",
                "a:b",
                "a/b",
                &"a".repeat(256),
            ],
        );
        // 253 characters of name and a port: 255 in all, the limit
        let name = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(name.len(), 253);
        accepts(Ty::Registry, &[&format!("{name}:1")]);
        refuses(Ty::Registry, &[&format!("{name}:10")]);
        let hash = "a".repeat(64);
        let ok = format!("registry.example.com/shop@sha256:{hash}");
        accepts(
            Ty::Image,
            &[
                &ok,
                &format!("docker.io/traefik/whoami@sha256:{hash}"),
                &format!("a:5000/b/c.d_e-f@sha256:{hash}"),
            ],
        );
        refuses(
            Ty::Image,
            &[
                &format!("registry.example.com/shop:latest@sha256:{hash}"),
                &format!("registry.example.com/shop@sha256:{}", "a".repeat(63)),
                "registry.example.com/shop",
                &format!("shop@sha256:{hash}"),
                &format!("registry.example.com//shop@sha256:{hash}"),
                &format!("registry.example.com/Shop@sha256:{hash}"),
                &format!("registry.example.com/shop/@sha256:{hash}"),
                &format!("registry.example.com/-shop@sha256:{hash}"),
                &format!("registry.example.com/sh..op@sha256:{hash}"),
                &format!("user@registry.example.com/shop@sha256:{hash}"),
                &format!("registry.example.com/shop@sha1:{hash}"),
            ],
        );
        // 255 characters is the limit
        let fill = 255 - "r.io/".len() - "@sha256:".len() - 64;
        let at_limit = format!("r.io/{}@sha256:{hash}", "p".repeat(fill));
        assert_eq!(at_limit.len(), 255);
        accepts(Ty::Image, &[&at_limit]);
        refuses(
            Ty::Image,
            &[&format!("r.io/{}@sha256:{hash}", "p".repeat(fill + 1))],
        );
    }

    #[test]
    fn keyfp_code_version() {
        let ok = format!("SHA256:{}", "A".repeat(43));
        accepts(Ty::Keyfp, &[&ok, &format!("SHA256:{}+/A", "a".repeat(40))]);
        refuses(
            Ty::Keyfp,
            &[
                &format!("SHA256:{}", "A".repeat(42)),
                &format!("SHA256:{}", "A".repeat(44)),
                &format!("SHA256:{}=", "A".repeat(42)),
                &format!("SHA256:{}B", "A".repeat(42)),
                &format!("SHA1:{}", "A".repeat(43)),
            ],
        );
        accepts(Ty::Code, &["a", "ok", "not_found", &"a".repeat(32)]);
        refuses(Ty::Code, &["", "_a", "a1", "A", "a-b", &"a".repeat(33)]);
        accepts(Ty::Version, &["0.1.0", "1.2.3", "9999.9999.9999"]);
        refuses(
            Ty::Version,
            &[
                "01.02.03",
                "1.2",
                "1.2.3.4",
                "10000.1.1",
                "1..3",
                "a.b.c",
                "1.2.3-rc1",
                "",
            ],
        );
    }

    #[test]
    fn host() {
        accepts(
            Ty::Host,
            &[
                "a",
                "example.com",
                "10.0.0.5",
                "0.0.0.0",
                "255.255.255.255",
                "a-b.c",
            ],
        );
        refuses(
            Ty::Host,
            &[
                "",
                "1",
                "1.2.3.4.5",
                "10.0a0.5",
                "A.com",
                "256.1.1.1",
                "01.2.3.4",
                "1.2.3.00",
                "a..b",
                ".a",
                "a.",
                "-a.com",
                "a-.com",
                "a_b",
                "[::1]",
                "1.2.3.4:80",
            ],
        );
        let label = "a".repeat(63);
        accepts(
            Ty::Host,
            &[
                &label,
                &format!("{label}.{label}.{label}.{}", "b".repeat(61)),
            ],
        );
        refuses(Ty::Host, &[&"a".repeat(64)]);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(longest.len(), 253);
        refuses(Ty::Host, &[&format!("{longest}b")]);
    }

    #[test]
    fn health() {
        accepts(
            Ty::Health,
            &[
                "tcp",
                "http:/",
                "http:/healthz",
                "http:/a/b-c_d.e~f",
                "http://x/y",
                &format!("http:/{}", "a".repeat(127)),
            ],
        );
        refuses(
            Ty::Health,
            &[
                "",
                "TCP",
                "http:",
                "http:healthz",
                "http:/a?b=1",
                "http:/a b",
                "https:/a",
                &format!("http:/{}", "a".repeat(128)),
            ],
        );
    }

    #[test]
    fn lists() {
        let names = Ty::List(Item::Name, false);
        let star = Ty::List(Item::Name, true);
        accepts(names, &["a", "a,b", "a,b-c,d", "0,a"]);
        accepts(star, &["*", "a,b"]);
        refuses(
            names,
            &[
                "*", "", ",", "a,", ",a", "b,a", "a,a", "a, b", "a,B", "a,,b",
            ],
        );
        refuses(star, &["*,a", "a,*", "**"]);
        let many: Vec<String> = (0..64).map(|i| format!("n{i:02}")).collect();
        accepts(names, &[&many.join(",")]);
        let more: Vec<String> = (0..65).map(|i| format!("n{i:02}")).collect();
        refuses(names, &[&more.join(",")]);
        // sorted by byte value, for numbers too
        let numbers = Ty::List(Item::Uint, false);
        accepts(numbers, &["1", "1,2", "1,10", "10,9"]);
        refuses(numbers, &["9,10", "1,1", "2,1", "01", "1,a"]);
        let registries = Ty::List(Item::Registry, false);
        accepts(registries, &["a.io,b.io:5000", "docker.io"]);
        refuses(registries, &["b.io,a.io", "a.io,a.io"]);
    }

    #[test]
    fn enum_range_serial_hex() {
        let e = Ty::Enum(&["intent", "bundle"]);
        accepts(e, &["intent", "bundle"]);
        refuses(e, &["", "Intent", "intents", "report"]);
        let r = Ty::Range(5, 300);
        accepts(r, &["5", "300", "30"]);
        refuses(r, &["4", "301", "05", "", "-5"]);
        accepts(Ty::Range(0, 100), &["0", "100"]);
        refuses(Ty::Range(0, 100), &["101"]);
        accepts(Ty::Serial, &[&"0".repeat(32), &"f".repeat(32)]);
        refuses(
            Ty::Serial,
            &[&"0".repeat(31), &"0".repeat(33), &"F".repeat(32)],
        );
        accepts(Ty::Hex64, &[&"0".repeat(64)]);
        refuses(Ty::Hex64, &[&"0".repeat(63)]);
    }

    const SK: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIGYaYlf5Fn5PmI+TgRayFXdFzUHP5rGD2q0KEKcO+ckrAAAABHNzaDo=";
    const SW: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILuzMYltmBY1OIbmW8lqVJZ5ffUDnWEGXHCWigqCHfIX";

    #[test]
    fn pubkey() {
        accepts(Ty::Pubkey, &[SK, SW]);
        accepts(Ty::PubkeySw, &[SW]);
        refuses(Ty::PubkeySw, &[SK]);
        // a comment, a missing key, the wrong type, or text that does not encode back
        refuses(
            Ty::Pubkey,
            &[
                &format!("{SW} comment"),
                "ssh-ed25519",
                "ssh-ed25519 ",
                "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7",
                &SW.replace("ssh-ed25519 ", "sk-ssh-ed25519@openssh.com "),
                &SK.replace("sk-ssh-ed25519@openssh.com ", "ssh-ed25519 "),
                &SW[..SW.len() - 1],
                &format!("{SW}="),
                // the last character of a hardware key carries two bits that the key does not use
                &SK.replace("HNzaDo=", "HNzaDp="),
                &format!(" {SW}"),
                &format!("{SW} "),
            ],
        );
    }
}
