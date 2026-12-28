//! The types of C1 section 3.4, one plain checker for each. A value that is not exactly one of
//! these is refused. Nothing is repaired.
//!
//! The product turns a written text back, writes it again and compares. This reader never turns one
//! back: it looks at each written character and at its place. The two methods must agree.

use std::cmp::Ordering;

use crate::b64;
use crate::wire::Reader;

/// The longest value (C1 3.2 and 3.6). A text has a limit of its own.
pub const MAX_VALUE_BYTES: usize = 1024;
/// The longest text, as it is written (C1 3.4.1).
pub const MAX_STRING_BYTES: usize = 16384;
/// The most items of a list (C1 3.6).
pub const MAX_ITEMS: usize = 64;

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
    /// An `alias`.
    Alias,
    /// A `folder`. One with a comma or a space in it cannot be in a list.
    Folder,
    /// A `code`.
    Code,
}

/// One part of a row: parts with one space between them, as in `<name> <tag> <digest>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// A value of this type.
    Is(Ty),
    /// A value of this type, or `-`.
    Dash(Ty),
    /// A value of one of two types.
    Or(Ty, Ty),
    /// A path with no space in it, so that something can stand after it.
    Tight(Ty),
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
    /// The type of a key, a space and base64: `ssh-ed25519`, `sk-ssh-ed25519@openssh.com` or
    /// `sk-ecdsa-sha2-nistp256@openssh.com`.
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
    /// One of these words. A `name` that a contract limits to a list, such as an action.
    Named(&'static [&'static str]),
    /// A `uint` from the first number to the second, both included.
    Range(u64, u64),
    /// A list of items. `true` also allows the single character `*` (`star(T)`).
    List(Item, bool),
    /// `none`, or a list of items (`set(T)`).
    Set(Item),
    /// A set of names that a contract limits to these words.
    Words(&'static [&'static str]),
    /// Any text, in the form of C1 3.4.1.
    Str,
    /// `<registry>/<path>`, at most 183 characters.
    Source,
    /// `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`.
    Tag,
    /// A `tag` with stars (C1 3.4.2).
    Line,
    /// 64 lowercase hex characters: a container in Docker.
    Dockerid,
    /// `[A-Za-z0-9][A-Za-z0-9_.-]{0,62}`.
    Alias,
    /// `[A-Za-z_][A-Za-z0-9_.-]{0,127}`.
    Setting,
    /// A path in a container.
    Inside,
    /// A path on the server.
    Folder,
    /// `<user>` or `<user>:<group>`.
    Who,
    /// `https://<host>/<path>`, at most 200 characters.
    Link,
    /// `<port>` or `<port>/udp` (C2 3.3).
    InnerPort,
    /// A `time`, a dot and three digits.
    Moment,
    /// A `folder` that starts with `/dev/` (C3 3.1).
    Device,
    /// `<setting>=<string>` (C2 3.3).
    Assigned,
    /// `<label>=<string>` (C2 3.3).
    Labelled,
    /// The name of a label: 1 to 128 of `A-Za-z0-9._/[]-`.
    Label,
    /// An `inside`, or `/` alone.
    Workdir,
    /// The path of a health check (C2 3.10), at most 200 characters.
    Route,
    /// `SIG` and 1 to 10 of `A-Z0-9`.
    Signal,
    /// `<address>/<bits>`: IPv4, 1 to 32 bits.
    Subnet,
    /// `<address>:<port>`: IPv4.
    Endpoint,
    /// A set of codes that a contract limits to these words.
    Codes(&'static [&'static str]),
    /// One of these words, and after it the parts that it takes.
    Choice(&'static [(&'static str, &'static [Part])]),
    /// Parts with one space between them. Only the last one may be a path, which can hold a space.
    Row(&'static [Part]),
    /// One change of `starwalk-changes` (C8 5).
    Chosen,
}

/// Does `value` have the type `ty`?
#[must_use]
pub fn check(ty: Ty, value: &str) -> bool {
    check_type(ty, value)
}

/// Does `value` read as the type of C1 3.4 that is under `ty`? What a contract asks beyond it (a
/// fixed set of words, a range, a form of its own) is a rule of the document, checked after the
/// whole document is read (C1 5 step 4).
#[must_use]
pub fn reads(ty: Ty, value: &str) -> bool {
    match ty {
        Ty::Row(parts) => row(parts, value, reads),
        Ty::Choice(words) => one_of_these(words, value, reads),
        plain => check_type(base(plain), value),
    }
}

fn base(ty: Ty) -> Ty {
    match ty {
        Ty::PubkeySw => Ty::Pubkey,
        Ty::Serial => Ty::Name,
        Ty::Hex64 => Ty::Text,
        Ty::Enum(_) => Ty::Code,
        Ty::Named(_) => Ty::Name,
        Ty::Range(..) => Ty::Uint,
        Ty::Words(_) => Ty::Set(Item::Name),
        Ty::Codes(_) => Ty::Set(Item::Code),
        other => other,
    }
}

/// Which limit of C1 3.6 a value passes, in fixed words, or `None`. It is asked before the form
/// of the value is looked at. A text counts for itself. What stands before one counts as any
/// value does.
#[must_use]
pub fn over_a_limit(ty: Ty, value: &str) -> Option<&'static str> {
    let (plain, text) = match ty {
        Ty::Str => ("", value),
        Ty::Assigned | Ty::Labelled => value.split_once('=').unwrap_or((value, "")),
        Ty::Chosen => crate::changes::measured(value),
        _ => (value, ""),
    };
    let listed = matches!(ty, Ty::List(..) | Ty::Set(_) | Ty::Words(_) | Ty::Codes(_));
    if plain.len() > MAX_VALUE_BYTES {
        Some("value over 1024 characters")
    } else if text.len() > MAX_STRING_BYTES {
        Some("a text over 16384 characters")
    } else if listed && value.split(',').count() > MAX_ITEMS {
        Some("a list over 64 items")
    } else {
        None
    }
}

/// The part of a value by which the lines of its key are sorted (C1 3.3): the word at `at` of a
/// row, or the name before an equals sign.
#[must_use]
pub fn part_of(ty: Ty, value: &str, at: usize) -> &str {
    match ty {
        Ty::Assigned | Ty::Labelled => value.split('=').next().unwrap_or(""),
        Ty::Choice(words) => {
            let first = value.split(' ').next().unwrap_or("");
            let after = words.iter().find(|(word, _)| *word == first);
            let count = after.map_or(1, |(_, parts)| parts.len() + 1);
            cut(count, value).get(at).copied().unwrap_or("")
        }
        Ty::Row(parts) => cut(parts.len(), value).get(at).copied().unwrap_or(""),
        _ => value,
    }
}

/// Cuts a row into `n` words. The last one is all that is left.
fn cut(n: usize, value: &str) -> Vec<&str> {
    let mut words = Vec::new();
    let mut rest = value;
    while words.len() + 1 < n
        && let Some((word, after)) = rest.split_once(' ')
    {
        words.push(word);
        rest = after;
    }
    words.push(rest);
    words
}

fn row(parts: &[Part], value: &str, good: fn(Ty, &str) -> bool) -> bool {
    let words = cut(parts.len(), value);
    words.len() == parts.len()
        && parts.iter().zip(words).all(|(part, word)| match *part {
            Part::Is(ty) => good(ty, word),
            Part::Dash(ty) => word == "-" || good(ty, word),
            Part::Or(one, other) => good(one, word) || good(other, word),
            Part::Tight(ty) => !word.contains(' ') && good(ty, word),
        })
}

/// One of the words, alone when it takes nothing, and else with its parts after one space.
fn one_of_these(
    words: &[(&'static str, &'static [Part])],
    value: &str,
    good: fn(Ty, &str) -> bool,
) -> bool {
    words.iter().any(|(word, parts)| {
        value.strip_prefix(word).is_some_and(|rest| {
            if parts.is_empty() {
                rest.is_empty()
            } else {
                rest.strip_prefix(' ')
                    .is_some_and(|rest| row(parts, rest, good))
            }
        })
    })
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
        Ty::Enum(words) | Ty::Named(words) => words.contains(&value),
        Ty::Range(low, high) => uint_value(value).is_some_and(|n| (low..=high).contains(&n)),
        Ty::List(item, star) => (star && value == "*") || is_list(item, value),
        Ty::Set(item) => is_set(item, value),
        Ty::Words(words) => {
            is_set(Item::Name, value)
                && (value == "none" || value.split(',').all(|word| words.contains(&word)))
        }
        Ty::Str => is_string(value, true),
        Ty::Source => is_source(value),
        Ty::Tag => is_tag(value),
        Ty::Line => is_line(value),
        Ty::Dockerid => is_hex(value, 64),
        Ty::Alias => starts_and_goes_on(value, 63, |c| c.is_ascii_alphanumeric(), is_name_mark),
        Ty::Setting => is_setting(value),
        Ty::Inside => is_inside(value),
        Ty::Folder => is_folder(value),
        Ty::Who => is_who(value),
        Ty::Link => is_link(value),
        Ty::InnerPort => check_type(Ty::Port, value.strip_suffix("/udp").unwrap_or(value)),
        Ty::Moment => is_moment(value),
        Ty::Device => is_folder(value) && value.starts_with("/dev/"),
        Ty::Assigned => value
            .split_once('=')
            .is_some_and(|(name, text)| is_setting(name) && is_string(text, false)),
        Ty::Row(parts) => row(parts, value, check_type),
        Ty::Chosen => crate::changes::is_change(value),
        Ty::Choice(words) => one_of_these(words, value, check_type),
        Ty::Codes(words) => {
            is_set(Item::Code, value)
                && (value == "none" || value.split(',').all(|word| words.contains(&word)))
        }
        Ty::Label => is_label(value),
        Ty::Labelled => value
            .split_once('=')
            .is_some_and(|(name, text)| is_label(name) && is_string(text, false)),
        Ty::Workdir => value == "/" || is_inside(value),
        Ty::Route => {
            value.len() <= 200
                && value.starts_with('/')
                && value
                    .bytes()
                    .all(|c| is_name_mark(c) || matches!(c, b'~' | b'/'))
        }
        Ty::Signal => {
            let capital = |c: u8| c.is_ascii_uppercase() || c.is_ascii_digit();
            (4..=13).contains(&value.len())
                && value.starts_with("SIG")
                && value.bytes().all(capital)
        }
        Ty::Subnet => value.split_once('/').is_some_and(|(address, bits)| {
            is_address(address) && uint_value(bits).is_some_and(|n| (1..=32).contains(&n))
        }),
        Ty::Endpoint => value
            .split_once(':')
            .is_some_and(|(address, port)| is_address(address) && check_type(Ty::Port, port)),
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

/// A `time`: 1 to 11 digits and no leading zero. `0` is not a time (C1 3.4).
#[must_use]
pub fn is_time(v: &str) -> bool {
    let b = v.as_bytes();
    (1..=11).contains(&b.len()) && b.iter().all(u8::is_ascii_digit) && b.first() != Some(&b'0')
}

/// A `moment`: the last four characters are a dot and three digits, and a `time` is before them.
#[must_use]
pub fn is_moment(v: &str) -> bool {
    let Some((time, after)) = v.len().checked_sub(4).and_then(|at| v.split_at_checked(at)) else {
        return false;
    };
    is_time(time) && after.starts_with('.') && after.bytes().skip(1).all(|c| c.is_ascii_digit())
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

/// One segment of an image path: runs of lowercase letters and digits, joined by one `.`, one or
/// two `_`, or any number of `-`. It counts how many of one mark stand together.
fn is_path_segment(s: &str) -> bool {
    let b = s.as_bytes();
    let mut mark = None;
    let mut together = 0;
    let joined = b.iter().all(|c| {
        if is_lower_digit(*c) {
            mark = None;
            together = 0;
            return true;
        }
        let same = mark.is_none_or(|m| m == *c);
        mark = Some(*c);
        together += 1;
        same && match c {
            b'.' => together == 1,
            b'_' => together <= 2,
            b'-' => true,
            _ => false,
        }
    });
    joined
        && b.first().copied().is_some_and(is_lower_digit)
        && b.last().copied().is_some_and(is_lower_digit)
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

/// An IPv4 address: a `host` of digits and dots alone.
fn is_address(v: &str) -> bool {
    is_host(v) && v.bytes().all(|c| c.is_ascii_digit() || c == b'.')
}

/// The name of a label (C2 3.3).
fn is_label(v: &str) -> bool {
    (1..=128).contains(&v.len())
        && v.bytes()
            .all(|c| is_name_mark(c) || matches!(c, b'/' | b'[' | b']'))
}

fn is_list(item: Item, v: &str) -> bool {
    let parts: Vec<&str> = v.split(',').collect();
    if !(1..=MAX_ITEMS).contains(&parts.len()) || v.contains(' ') {
        return false;
    }
    let ascending = parts.windows(2).all(|w| matches!(w, [a, b] if a < b));
    ascending
        && parts.iter().all(|p| match item {
            Item::Name => is_name(p),
            Item::Registry => is_registry(p),
            Item::Uint => uint_value(p).is_some(),
            Item::Alias => check_type(Ty::Alias, p),
            Item::Folder => is_folder(p),
            Item::Code => is_code(p),
        })
}

/// A `set`: `none`, or a list in which no item is that word.
fn is_set(item: Item, v: &str) -> bool {
    v == "none" || (is_list(item, v) && v.split(',').all(|part| part != "none"))
}

/// 1 to `most` characters: the first one good for `first`, and all of them good for `any`.
fn starts_and_goes_on(v: &str, most: usize, first: fn(u8) -> bool, any: fn(u8) -> bool) -> bool {
    (1..=most).contains(&v.len()) && v.bytes().next().is_some_and(first) && v.bytes().all(any)
}

/// A character of the names that people outside give: letters, digits, `.`, `_` and `-`.
fn is_name_mark(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')
}

/// A `source`: a registry and a path, with no digest and no tag.
#[must_use]
pub fn is_source(v: &str) -> bool {
    v.len() <= 183
        && v.split_once('/').is_some_and(|(registry, path)| {
            is_registry(registry) && path.split('/').all(is_path_segment)
        })
}

/// A `tag`.
#[must_use]
pub fn is_tag(v: &str) -> bool {
    let first = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    starts_and_goes_on(v, 128, first, is_name_mark)
}

/// A `setting`.
#[must_use]
pub fn is_setting(v: &str) -> bool {
    let first = |c: u8| c.is_ascii_alphabetic() || c == b'_';
    starts_and_goes_on(v, 128, first, is_name_mark)
}

/// A `who`: a user, or a user and a group. One of digits alone must also be a `uint`.
#[must_use]
pub fn is_who(v: &str) -> bool {
    let first = |c: u8| is_name_mark(c) && c != b'.' && c != b'-';
    let one = |part: &str| {
        let named = part.contains(|c: char| !c.is_ascii_digit());
        starts_and_goes_on(part, 32, first, is_name_mark) && (named || uint_value(part).is_some())
    };
    match v.split_once(':') {
        Some((user, group)) => one(user) && one(group),
        None => one(v),
    }
}

/// A `link`: `https://`, a host, and a path from the first `/`.
#[must_use]
pub fn is_link(v: &str) -> bool {
    let in_path = |c: u8| is_name_mark(c) || matches!(c, b'~' | b'/');
    v.len() <= 200
        && v.strip_prefix("https://")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(host, path)| is_host(host) && path.bytes().all(in_path))
}

/// One character of a text, as C1 3.4.1 writes it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    /// One that may stand at every place.
    Any,
    /// A space that is written as itself: never the first or the last character.
    Space,
    /// A space that is written `\s`: always the first or the last character.
    EdgeSpace,
    /// `\e`: no text at all.
    Nothing,
}

/// The characters of a written text, one after the other, or `None` when something in it has no
/// meaning or is not the way to write that character.
fn marks(written: &str) -> Option<Vec<Mark>> {
    let mut out = Vec::new();
    let mut chars = written.chars();
    while let Some(c) = chars.next() {
        out.push(match c {
            ' ' => Mark::Space,
            '\\' => match chars.next()? {
                '\\' | 'n' | 't' => Mark::Any,
                's' => Mark::EdgeSpace,
                'e' => Mark::Nothing,
                'u' => {
                    let (hex, rest) = chars.as_str().strip_prefix('{')?.split_once('}')?;
                    if !needs_its_number(hex) {
                        return None;
                    }
                    chars = rest.chars();
                    Mark::Any
                }
                _ => return None,
            },
            '!'..='~' => Mark::Any,
            _ => return None,
        });
    }
    Some(out)
}

/// Whether these digits are how a character is written: 1 to 6 lowercase hex digits with no zero
/// in front, for a character that does not stand as itself and has no letter.
fn needs_its_number(hex: &str) -> bool {
    let digits = (1..=6).contains(&hex.len())
        && hex
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        && !hex.starts_with('0');
    let character = u32::from_str_radix(hex, 16).ok().and_then(char::from_u32);
    digits && character.is_some_and(|c| !matches!(c, ' '..='~' | '\n' | '\t'))
}

/// A `string`. `alone` says whether it is a value by itself: no text at all is then `\e`. After a
/// name and an equals sign it is nothing.
#[must_use]
pub fn is_string(v: &str, alone: bool) -> bool {
    let Some(marks) = marks(v) else {
        return false;
    };
    let last = marks.len().saturating_sub(1);
    match marks.as_slice() {
        [] => !alone,
        [Mark::Nothing] => alone,
        marks => marks.iter().enumerate().all(|(at, mark)| match mark {
            Mark::Any => true,
            Mark::Space => at != 0 && at != last,
            Mark::EdgeSpace => at == 0 || at == last,
            Mark::Nothing => false,
        }),
    }
}

/// A `folder`. Every character that means something in a path is written as itself, so the shape
/// is there to see in the written form.
#[must_use]
pub fn is_folder(v: &str) -> bool {
    is_string(v, true)
        && v.strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(|part| !matches!(part, "" | "." | "..")))
}

/// An `inside`: the shape of a `folder`, with no `:` and no `,`, and not in the three folders that
/// the system makes in a container.
#[must_use]
pub fn is_inside(v: &str) -> bool {
    let top = v.split('/').nth(1).unwrap_or("");
    is_folder(v) && !v.contains([':', ',']) && !matches!(top, "proc" | "sys" | "dev")
}

/// A `line`: a tag when a digit stands in the place of each star. A star has no digit and no other
/// star beside it, and there are at most 8.
#[must_use]
pub fn is_line(v: &str) -> bool {
    let between: Vec<&str> = v.split('*').collect();
    let clear = between.windows(2).all(|two| match two {
        [before, after] => {
            !before.ends_with(|c: char| c.is_ascii_digit())
                && !after.starts_with(|c: char| c.is_ascii_digit())
        }
        _ => false,
    });
    is_tag(&v.replace('*', "0")) && between.len() <= 9 && clear && !v.contains("**")
}

/// The pieces of a line or of a tag: each run of digits, each star, and each run of anything else.
fn pieces(v: &str) -> Vec<&str> {
    let kind = |c: char| match c {
        '0'..='9' => 0,
        '*' => 1,
        _ => 2,
    };
    let mut out = Vec::new();
    let mut rest = v;
    while let Some(first) = rest.chars().next() {
        let end = rest.find(|c| kind(c) != kind(first)).unwrap_or(rest.len());
        let (piece, after) = rest.split_at(end);
        out.push(piece);
        rest = after;
    }
    out
}

/// The numbers that a tag has in the places of the stars, with their zeros in front taken off, or
/// `None` when the tag is not in the line.
fn numbers_in<'a>(line: &str, tag: &'a str) -> Option<Vec<&'a str>> {
    let (line, tag) = (pieces(line), pieces(tag));
    if line.len() != tag.len() {
        return None;
    }
    let mut numbers = Vec::new();
    for (wanted, piece) in line.into_iter().zip(tag) {
        let digits = piece.bytes().all(|c| c.is_ascii_digit());
        match wanted {
            "*" if digits && piece.len() <= 18 => numbers.push(piece.trim_start_matches('0')),
            _ if wanted == piece => {}
            _ => return None,
        }
    }
    Some(numbers)
}

/// Which of two tags of a line is the higher one (C1 3.4.2): `Greater` when it is `a`, and `Equal`
/// for the same tag. `None` when one of them is not in the line.
#[must_use]
pub fn higher_in_line(line: &str, a: &str, b: &str) -> Option<Ordering> {
    let (of_a, of_b) = (numbers_in(line, a)?, numbers_in(line, b)?);
    // Of two numbers without zeros in front the longer is the larger, and with equal lengths the
    // one that sorts last.
    let size = |n: &&str| (n.len(), (*n).to_owned());
    let by_number = of_a.iter().map(size).cmp(of_b.iter().map(size));
    Some(
        by_number
            .then_with(|| b.len().cmp(&a.len()))
            .then_with(|| b.cmp(a)),
    )
}

/// The key blob of a `pubkey` (C1 3.4): the text must be `ssh-ed25519`,
/// `sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`, a space, and base64 that
/// decodes to a blob of that type and encodes back to the same text. A hardware key's application
/// string is 1 to 64 bytes.
#[must_use]
pub fn pubkey_blob(v: &str) -> Option<Vec<u8>> {
    if v.len() > 400 {
        return None;
    }
    let (kind, text) = v.split_once(' ')?;
    let (hardware, p256) = match kind {
        "ssh-ed25519" => (false, false),
        "sk-ssh-ed25519@openssh.com" => (true, false),
        "sk-ecdsa-sha2-nistp256@openssh.com" => (true, true),
        _ => return None,
    };
    let blob = b64::decode(text.as_bytes())?;
    if blob.is_empty() || b64::encode(&blob) != text {
        return None;
    }
    let mut r = Reader::new(&blob);
    if r.string()? != kind.as_bytes() {
        return None;
    }
    let key_fits = if p256 {
        r.string()? == b"nistp256" && {
            let q = r.string()?;
            q.len() == 65 && q.first() == Some(&4)
        }
    } else {
        r.string()?.len() == 32
    };
    let application_fits = !hardware
        || r.string().is_some_and(|app| {
            (1..=64).contains(&app.len()) && app.iter().all(|c| (0x20..=0x7e).contains(c))
        });
    (key_fits && application_fits && r.is_done()).then_some(blob)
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
    fn image_path_marks() {
        accepts(
            Ty::Source,
            &[
                "r.io/a__b",
                "r.io/a---b",
                "r.io/a.b_c-d",
                "r.io/a__b--c.d/e",
            ],
        );
        refuses(
            Ty::Source,
            &[
                "r.io/a___b",
                "r.io/a..b",
                "r.io/a-_b",
                "r.io/a__",
                "r.io/--a",
                "r.io/_",
                "r.io/A",
            ],
        );
    }

    #[test]
    fn any_text_and_paths() {
        accepts(
            Ty::Str,
            &["a", "a b", r"\e", r"\s", r"\sa", r"\u{e9}", r"\\"],
        );
        refuses(
            Ty::Str,
            &[
                "",
                " a",
                r"a\sb",
                r"\u{41}",
                r"\u{0}",
                r"\u{d800}",
                r"\x",
                r"a\e",
                "\u{e9}",
            ],
        );
        accepts(Ty::Assigned, &["A=", "A=b=c", r"_a=\sb"]);
        refuses(Ty::Assigned, &["A", "=b", "1A=b", r"A=\e", "A= b"]);
        accepts(Ty::Folder, &["/a", "/a b/c", "/a:b,c", "/dev/a"]);
        refuses(Ty::Folder, &["/", "a", "/a/", "/a//b", "/a/..", "/./a"]);
        accepts(Ty::Inside, &["/a", "/process", "/a/dev"]);
        refuses(Ty::Inside, &["/a:b", "/a,b", "/proc", "/sys/a", "/dev/a"]);
        accepts(Ty::Device, &["/dev/a", "/dev/serial/by-id/a"]);
        refuses(
            Ty::Device,
            &["/dev", "/dev/", "/device/a", "/dev/../a", "/a"],
        );
    }

    #[test]
    fn names_from_outside() {
        accepts(Ty::Tag, &["1.0", "_a", "latest", &"a".repeat(128)]);
        refuses(Ty::Tag, &["", ".a", "-a", "a/b", &"a".repeat(129)]);
        accepts(Ty::Alias, &["db", "DB", "a.b_c-d", &"a".repeat(63)]);
        refuses(Ty::Alias, &["", "_a", &"a".repeat(64)]);
        accepts(Ty::Setting, &["TZ", "_a", "a.b-c"]);
        refuses(Ty::Setting, &["", "1a", "-a", "a b"]);
        accepts(Ty::Dockerid, &[&"0".repeat(64)]);
        refuses(Ty::Dockerid, &[&"0".repeat(63), &"F".repeat(64)]);
        accepts(
            Ty::Who,
            &["0", "1000:1000", "node", "_apt:0", "0a", &"a".repeat(32)],
        );
        refuses(
            Ty::Who,
            &[
                "",
                "00",
                "-x",
                ".x",
                "a:",
                ":a",
                "a:b:c",
                "4294967296",
                &"a".repeat(33),
            ],
        );
        accepts(Ty::Link, &["https://a.b/", "https://10.0.0.5/a~b"]);
        refuses(
            Ty::Link,
            &[
                "https://a.b",
                "http://a.b/",
                "https://a.b:1/",
                "https://a.b/?c",
            ],
        );
        accepts(Ty::InnerPort, &["80", "53/udp"]);
        refuses(Ty::InnerPort, &["0", "53/tcp", "/udp"]);
        accepts(Ty::Moment, &["1.000", "99999999999.999"]);
        refuses(
            Ty::Moment,
            &[
                "",
                "1",
                "1.00",
                "1.0000",
                "0.000",
                "01.000",
                ".000",
                "1.0a0",
                "1.+00",
                "\u{e9}.000",
                "1.\u{e9}0",
            ],
        );
    }

    #[test]
    fn sets_and_rows() {
        let names = Ty::Set(Item::Name);
        accepts(names, &["none", "a", "a,b", "none-a"]);
        refuses(names, &["", "a,none", "b,a", "a,a", "*"]);
        let words = Ty::Words(&["start", "stop"]);
        accepts(words, &["none", "start", "start,stop"]);
        refuses(words, &["pause", "stop,start"]);
        let mount = Ty::Row(&[
            Part::Is(Ty::Name),
            Part::Dash(Ty::Tag),
            Part::Is(Ty::Folder),
        ]);
        accepts(mount, &["a 1.0 /b", "a - /b c  d"]);
        refuses(mount, &["a 1.0", "a  /b", "a - b", "- - /b"]);
        assert_eq!(part_of(mount, "a - /b c", 2), "/b c");
        assert_eq!(part_of(Ty::Assigned, "A=b=c", 0), "A");
    }

    #[test]
    fn version_lines() {
        accepts(Ty::Line, &["1.*.*", "nightly", "*", "*.*.*.*.*.*.*.*"]);
        refuses(Ty::Line, &["", "**", "1*", "*1", ".*", "*.*.*.*.*.*.*.*.*"]);
        let higher = |a, b| higher_in_line("1.*-*", a, b);
        assert_eq!(higher("1.10-a", "1.9-1"), None);
        assert_eq!(higher("1.10-1", "1.9-1"), Some(Ordering::Greater));
        assert_eq!(higher("1.9-1", "1.9-2"), Some(Ordering::Less));
        assert_eq!(higher("1.9-1", "1.09-1"), Some(Ordering::Greater));
        assert_eq!(higher("1.9-1", "1.9-1"), Some(Ordering::Equal));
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
