//! The types of C1 section 3.4, and the typed values they give.
//!
//! Each type has one check that works on its own: `Type::parse`. A value is held in its typed form
//! (a number, a digest, a key) and written back by `Display`, so a value that is accepted and then
//! written is the same text again only if the check was strict.

use std::fmt;

use crate::limits::{MAX_LIST_ITEMS, MAX_VALUE_CHARS};
use crate::pubkey::PublicKey;
use crate::refusal::Refusal;
use crate::rules;

/// The sixteen types that stand alone. A list or a star holds one of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scalar {
    /// `[a-z0-9][a-z0-9-]{0,39}`.
    Name,
    /// 26 characters of lowercase Crockford base32, the first from `0` to `7`.
    Id,
    /// `sha256:` and 64 lowercase hex characters.
    Digest,
    /// `0`, or 1 to 10 digits with no leading zero, at most 4294967295.
    Uint,
    /// 1 to 11 digits with no leading zero: UTC seconds.
    Time,
    /// `yes` or `no`.
    Bool,
    /// A `uint` from 1 to 65535.
    Port,
    /// 1 to 200 characters from 0x20 to 0x7E, with no space at either end.
    Text,
    /// A lowercase host name with an optional `:port`.
    Registry,
    /// `<registry>/<path>@sha256:<64 hex>`.
    Image,
    /// `SHA256:` and 43 base64 characters: an OpenSSH key fingerprint.
    Keyfp,
    /// `[a-z][a-z_]{0,31}`.
    Code,
    /// Three numbers of 1 to 4 digits joined by `.`.
    Version,
    /// A lowercase DNS name, or an IPv4 address with no leading zeros.
    Host,
    /// `ssh-ed25519 <base64>` or `sk-ssh-ed25519@openssh.com <base64>`.
    Pubkey,
    /// `tcp`, or `http:` and a path.
    Health,
}

impl Scalar {
    /// Every scalar type.
    pub const ALL: [Scalar; 16] = [
        Scalar::Name,
        Scalar::Id,
        Scalar::Digest,
        Scalar::Uint,
        Scalar::Time,
        Scalar::Bool,
        Scalar::Port,
        Scalar::Text,
        Scalar::Registry,
        Scalar::Image,
        Scalar::Keyfp,
        Scalar::Code,
        Scalar::Version,
        Scalar::Host,
        Scalar::Pubkey,
        Scalar::Health,
    ];

    /// The name the contract gives the type.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Scalar::Name => "name",
            Scalar::Id => "id",
            Scalar::Digest => "digest",
            Scalar::Uint => "uint",
            Scalar::Time => "time",
            Scalar::Bool => "bool",
            Scalar::Port => "port",
            Scalar::Text => "text",
            Scalar::Registry => "registry",
            Scalar::Image => "image",
            Scalar::Keyfp => "keyfp",
            Scalar::Code => "code",
            Scalar::Version => "version",
            Scalar::Host => "host",
            Scalar::Pubkey => "pubkey",
            Scalar::Health => "health",
        }
    }

    /// Checks `text` against this type and returns the typed value.
    ///
    /// # Errors
    /// `too_large` if the text is over the value limit of 1024 characters, and `bad_format` if it
    /// is not exactly a value of this type.
    pub fn parse(self, text: &str) -> Result<Value, Refusal> {
        if text.len() > MAX_VALUE_CHARS {
            return Err(Refusal::TooLarge);
        }
        let parsed = match self {
            Scalar::Name => rules::is_name(text).then(|| Value::Name(text.to_owned())),
            Scalar::Id => rules::is_id(text).then(|| Value::Id(text.to_owned())),
            Scalar::Digest => rules::parse_digest(text).map(Value::Digest),
            Scalar::Uint => rules::parse_uint(text).map(Value::Uint),
            Scalar::Time => rules::parse_time(text).map(Value::Time),
            Scalar::Bool => match text {
                "yes" => Some(Value::Bool(true)),
                "no" => Some(Value::Bool(false)),
                _ => None,
            },
            Scalar::Port => rules::parse_port(text).map(Value::Port),
            Scalar::Text => rules::is_text(text).then(|| Value::Text(text.to_owned())),
            Scalar::Registry => rules::is_registry(text).then(|| Value::Registry(text.to_owned())),
            Scalar::Image => rules::parse_image(text).map(Value::Image),
            Scalar::Keyfp => rules::parse_keyfp(text).map(Value::Keyfp),
            Scalar::Code => rules::is_code(text).then(|| Value::Code(text.to_owned())),
            Scalar::Version => rules::parse_version(text).map(|(a, b, c)| Value::Version(a, b, c)),
            Scalar::Host => rules::is_host(text).then(|| Value::Host(text.to_owned())),
            Scalar::Pubkey => PublicKey::parse(text).ok().map(Value::Pubkey),
            Scalar::Health => rules::parse_health(text).map(Value::Health),
        };
        parsed.ok_or(Refusal::BadFormat)
    }
}

impl fmt::Display for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.token())
    }
}

/// The type of a value in a format: one scalar, a list of a scalar, or a star of a scalar.
///
/// The contracts write `star(list(name))` for "`*`, or a list of names". That is `Type::Star`
/// of `Scalar::Name` here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Type {
    /// One value.
    Scalar(Scalar),
    /// `list(T)`: items joined by `,` with no spaces, sorted by byte value, with no repeats, 1 to
    /// 64 items.
    List(Scalar),
    /// `star(T)`: `*`, or a `list(T)`.
    Star(Scalar),
}

impl Type {
    /// The type `name`.
    pub const NAME: Type = Type::Scalar(Scalar::Name);
    /// The type `id`.
    pub const ID: Type = Type::Scalar(Scalar::Id);
    /// The type `digest`.
    pub const DIGEST: Type = Type::Scalar(Scalar::Digest);
    /// The type `uint`.
    pub const UINT: Type = Type::Scalar(Scalar::Uint);
    /// The type `time`.
    pub const TIME: Type = Type::Scalar(Scalar::Time);
    /// The type `bool`.
    pub const BOOL: Type = Type::Scalar(Scalar::Bool);
    /// The type `port`.
    pub const PORT: Type = Type::Scalar(Scalar::Port);
    /// The type `text`.
    pub const TEXT: Type = Type::Scalar(Scalar::Text);
    /// The type `registry`.
    pub const REGISTRY: Type = Type::Scalar(Scalar::Registry);
    /// The type `image`.
    pub const IMAGE: Type = Type::Scalar(Scalar::Image);
    /// The type `keyfp`.
    pub const KEYFP: Type = Type::Scalar(Scalar::Keyfp);
    /// The type `code`.
    pub const CODE: Type = Type::Scalar(Scalar::Code);
    /// The type `version`.
    pub const VERSION: Type = Type::Scalar(Scalar::Version);
    /// The type `host`.
    pub const HOST: Type = Type::Scalar(Scalar::Host);
    /// The type `pubkey`.
    pub const PUBKEY: Type = Type::Scalar(Scalar::Pubkey);
    /// The type `health`.
    pub const HEALTH: Type = Type::Scalar(Scalar::Health);

    /// Checks `text` against this type and returns the typed value.
    ///
    /// # Errors
    /// `too_large` if the text is over the value limit of 1024 characters or a list has more than
    /// 64 items, and `bad_format` if it is not exactly a value of this type.
    pub fn parse(self, text: &str) -> Result<Value, Refusal> {
        if text.len() > MAX_VALUE_CHARS {
            return Err(Refusal::TooLarge);
        }
        match self {
            Type::Scalar(scalar) => scalar.parse(text),
            Type::List(item) => parse_list(item, text),
            Type::Star(_) if text == "*" => Ok(Value::All),
            Type::Star(item) => parse_list(item, text),
        }
    }

    /// Checks `text` against this type and drops the value.
    ///
    /// # Errors
    /// The same as [`Type::parse`].
    pub fn check(self, text: &str) -> Result<(), Refusal> {
        self.parse(text).map(|_| ())
    }
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Type::Scalar(s) => write!(f, "{s}"),
            Type::List(s) => write!(f, "list({s})"),
            Type::Star(s) => write!(f, "star({s})"),
        }
    }
}

/// Reads the items of a list: each item is checked by its type, and the items must be sorted by
/// byte value with no repeats.
///
/// Stricter reading of C1 3.4, "No spaces": a list value has no space anywhere, so an item that
/// has a space (a `pubkey`, or a `text` with a space in it) cannot be listed. No contract lists
/// such items. A comma cannot be in an item either, because it is the separator.
fn parse_list(item: Scalar, text: &str) -> Result<Value, Refusal> {
    // The limit first, as for every limit: then what the items are.
    if text.split(',').count() > MAX_LIST_ITEMS {
        return Err(Refusal::TooLarge);
    }
    if text.contains(' ') {
        return Err(Refusal::BadFormat);
    }
    let mut items: Vec<Value> = Vec::new();
    let mut previous: Option<&str> = None;
    for part in text.split(',') {
        items.push(item.parse(part)?);
        if previous.is_some_and(|p| p.as_bytes() >= part.as_bytes()) {
            return Err(Refusal::BadFormat);
        }
        previous = Some(part);
    }
    Ok(Value::List(items))
}

/// An image reference: a registry, a path and the digest that pins it. There is no tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// The registry, such as `registry.example.com` or `localhost:5000`.
    pub registry: String,
    /// The path inside the registry, such as `shop` or `team/shop`.
    pub path: String,
    /// The SHA-256 digest of the image.
    pub digest: [u8; 32],
}

impl fmt::Display for Image {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}@sha256:{}",
            self.registry,
            self.path,
            rules::hex(&self.digest)
        )
    }
}

/// How a node checks that an app started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Health {
    /// `tcp`: a connection that stays open.
    Tcp,
    /// `http:` and a path. The string is the path, starting with `/`.
    Http(String),
}

impl fmt::Display for Health {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Health::Tcp => f.write_str("tcp"),
            Health::Http(path) => write!(f, "http:{path}"),
        }
    }
}

/// A value that has been checked against its type.
///
/// `Display` writes the one canonical text of the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// A `name`.
    Name(String),
    /// An `id`.
    Id(String),
    /// A `digest`: the 32 bytes.
    Digest([u8; 32]),
    /// A `uint`.
    Uint(u32),
    /// A `time`: seconds since 1970-01-01 UTC.
    Time(u64),
    /// A `bool`.
    Bool(bool),
    /// A `port`.
    Port(u16),
    /// A `text`.
    Text(String),
    /// A `registry`.
    Registry(String),
    /// An `image`.
    Image(Image),
    /// A `keyfp`: the 32 bytes of the SHA-256 of the key blob.
    Keyfp([u8; 32]),
    /// A `code`.
    Code(String),
    /// A `version`: major, minor and patch.
    Version(u16, u16, u16),
    /// A `host`.
    Host(String),
    /// A `pubkey`.
    Pubkey(PublicKey),
    /// A `health`.
    Health(Health),
    /// A `list(T)`, or the list case of a `star(T)`: the items, sorted by their text.
    List(Vec<Value>),
    /// The `*` of a `star(T)`.
    All,
}

impl Value {
    /// The text of a `name`, `id`, `text`, `registry`, `code` or `host`.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Name(s)
            | Value::Id(s)
            | Value::Text(s)
            | Value::Registry(s)
            | Value::Code(s)
            | Value::Host(s) => Some(s),
            _ => None,
        }
    }

    /// The number of a `uint`.
    #[must_use]
    pub fn as_uint(&self) -> Option<u32> {
        match self {
            Value::Uint(n) => Some(*n),
            _ => None,
        }
    }

    /// The seconds of a `time`.
    #[must_use]
    pub fn as_time(&self) -> Option<u64> {
        match self {
            Value::Time(n) => Some(*n),
            _ => None,
        }
    }

    /// The truth of a `bool`.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The number of a `port`.
    #[must_use]
    pub fn as_port(&self) -> Option<u16> {
        match self {
            Value::Port(n) => Some(*n),
            _ => None,
        }
    }

    /// The bytes of a `digest`.
    #[must_use]
    pub fn as_digest(&self) -> Option<&[u8; 32]> {
        match self {
            Value::Digest(d) => Some(d),
            _ => None,
        }
    }

    /// The bytes of a `keyfp`.
    #[must_use]
    pub fn as_keyfp(&self) -> Option<&[u8; 32]> {
        match self {
            Value::Keyfp(d) => Some(d),
            _ => None,
        }
    }

    /// The key of a `pubkey`.
    #[must_use]
    pub fn as_pubkey(&self) -> Option<&PublicKey> {
        match self {
            Value::Pubkey(k) => Some(k),
            _ => None,
        }
    }

    /// The reference of an `image`.
    #[must_use]
    pub fn as_image(&self) -> Option<&Image> {
        match self {
            Value::Image(i) => Some(i),
            _ => None,
        }
    }

    /// The check of a `health`.
    #[must_use]
    pub fn as_health(&self) -> Option<&Health> {
        match self {
            Value::Health(h) => Some(h),
            _ => None,
        }
    }

    /// The three numbers of a `version`.
    #[must_use]
    pub fn as_version(&self) -> Option<(u16, u16, u16)> {
        match self {
            Value::Version(a, b, c) => Some((*a, *b, *c)),
            _ => None,
        }
    }

    /// The items of a list, or of the list case of a star.
    #[must_use]
    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(items) => Some(items),
            _ => None,
        }
    }

    /// True for the `*` of a star.
    #[must_use]
    pub fn is_all(&self) -> bool {
        matches!(self, Value::All)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Name(s)
            | Value::Id(s)
            | Value::Text(s)
            | Value::Registry(s)
            | Value::Code(s)
            | Value::Host(s) => f.write_str(s),
            Value::Digest(d) => write!(f, "sha256:{}", rules::hex(d)),
            Value::Uint(n) => write!(f, "{n}"),
            Value::Time(n) => write!(f, "{n}"),
            Value::Bool(true) => f.write_str("yes"),
            Value::Bool(false) => f.write_str("no"),
            Value::Port(n) => write!(f, "{n}"),
            Value::Image(i) => write!(f, "{i}"),
            Value::Keyfp(d) => f.write_str(&rules::keyfp_text(d)),
            Value::Version(a, b, c) => write!(f, "{a}.{b}.{c}"),
            Value::Pubkey(k) => write!(f, "{k}"),
            Value::Health(h) => write!(f, "{h}"),
            Value::List(items) => {
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{item}")?;
                }
                Ok(())
            }
            Value::All => f.write_str("*"),
        }
    }
}
