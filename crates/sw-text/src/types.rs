//! The types of C1 section 3.4, and the typed values they give.
//!
//! Each type has one check that works on its own: `Type::parse`. A value is held in its typed form
//! (a number, a digest, a key) and written back by `Display`, so a value that is accepted and then
//! written is the same text again only if the check was strict.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::limits::{MAX_LIST_ITEMS, MAX_STRING_CHARS, MAX_VALUE_CHARS};
use crate::pubkey::PublicKey;
use crate::refusal::Refusal;
use crate::rules;
use crate::string::{self, Place};
use crate::version_line::VersionLine;

/// The types that stand alone: the ones of C1 3.4, and the port inside a container of C2 3.3, which three
/// contracts use. A list, a set, a star or a row holds them.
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
    /// Any text, in the written form of C1 3.4.1, at most 16384 characters as it is written.
    String,
    /// `<registry>/<path>`: an `image` without a digest.
    Source,
    /// `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`: the name of a version in a registry.
    Tag,
    /// A `tag` with stars: which versions an app may take (C1 3.4.2).
    Line,
    /// 64 lowercase hex characters: a container in Docker.
    Dockerid,
    /// `[A-Za-z0-9][A-Za-z0-9_.-]{0,62}`: a name in an app's own network.
    Alias,
    /// `[A-Za-z_][A-Za-z0-9_.-]{0,127}`: the name of a setting.
    Setting,
    /// A `string` that is a path in a container.
    Inside,
    /// A `string` that is a path on the server.
    Folder,
    /// `<user>` or `<user>:<group>`, inside a container.
    Who,
    /// `https://<host>/<path>`, with no port, no query and no user.
    Link,
    /// `<port>` or `<port>/udp`: a port inside a container (C2 3.3).
    InnerPort,
    /// A `time`, a dot and three digits: the time of a line of a log.
    Moment,
    /// A `folder` in `/dev`: a device of the server (C3 3.1).
    Device,
    /// 1 to 128 of `A-Za-z0-9._/[]-`: the name of a label (C2 3.3).
    Label,
    /// An `inside`, or `/`: the folder in which a program starts (C2 3.3).
    Workdir,
    /// `/` and more of `A-Za-z0-9._~/-`, at most 200 characters: the path of a health check (C2 3.10).
    Route,
    /// `SIG` and 1 to 10 of `A-Z0-9` (C2 3.3).
    Signal,
    /// `<address>/<bits>`: an IPv4 address and the size of its network, 1 to 32 (C2 3.7, C6 6).
    Subnet,
    /// `<address>:<port>`: a port at an IPv4 address (C6 6).
    Endpoint,
}

impl Scalar {
    /// Every scalar type.
    pub const ALL: [Scalar; 36] = [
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
        Scalar::String,
        Scalar::Source,
        Scalar::Tag,
        Scalar::Line,
        Scalar::Dockerid,
        Scalar::Alias,
        Scalar::Setting,
        Scalar::Inside,
        Scalar::Folder,
        Scalar::Who,
        Scalar::Link,
        Scalar::InnerPort,
        Scalar::Moment,
        Scalar::Device,
        Scalar::Label,
        Scalar::Workdir,
        Scalar::Route,
        Scalar::Signal,
        Scalar::Subnet,
        Scalar::Endpoint,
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
            Scalar::String => "string",
            Scalar::Source => "source",
            Scalar::Tag => "tag",
            Scalar::Line => "line",
            Scalar::Dockerid => "dockerid",
            Scalar::Alias => "alias",
            Scalar::Setting => "setting",
            Scalar::Inside => "inside",
            Scalar::Folder => "folder",
            Scalar::Who => "who",
            Scalar::Link => "link",
            Scalar::InnerPort => "inner_port",
            Scalar::Moment => "moment",
            Scalar::Device => "device",
            Scalar::Label => "label",
            Scalar::Workdir => "workdir",
            Scalar::Route => "route",
            Scalar::Signal => "signal",
            Scalar::Subnet => "subnet",
            Scalar::Endpoint => "endpoint",
        }
    }

    /// The most characters of a value of this type, as it is written.
    ///
    /// C1 3.4: the 1024 characters of a path count as it is written, like those of any value.
    const fn most(self) -> usize {
        match self {
            Scalar::String => MAX_STRING_CHARS,
            _ => MAX_VALUE_CHARS,
        }
    }

    /// Whether a value of this type can hold a space.
    const fn holds_spaces(self) -> bool {
        matches!(
            self,
            Scalar::Text
                | Scalar::Pubkey
                | Scalar::String
                | Scalar::Inside
                | Scalar::Folder
                | Scalar::Device
                | Scalar::Workdir
        )
    }

    /// Checks `text` against this type and returns the typed value.
    ///
    /// # Errors
    /// `too_large` if the text is over the limit of a value (1024 characters, and 16384 for a `string`), and
    /// `bad_format` if it is not exactly a value of this type.
    pub fn parse(self, text: &str) -> Result<Value, Refusal> {
        if text.len() > self.most() {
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
            Scalar::String => string::read(text, Place::Alone).map(Value::String),
            Scalar::Source => rules::parse_source(text).map(Value::Source),
            Scalar::Tag => rules::is_tag(text).then(|| Value::Tag(text.to_owned())),
            Scalar::Line => VersionLine::parse(text).map(Value::Line),
            Scalar::Dockerid => rules::parse_dockerid(text).map(Value::Dockerid),
            Scalar::Alias => rules::is_alias(text).then(|| Value::Alias(text.to_owned())),
            Scalar::Setting => rules::is_setting(text).then(|| Value::Setting(text.to_owned())),
            Scalar::Inside => string::read(text, Place::Alone)
                .filter(|path| rules::is_inside(path))
                .map(Value::Inside),
            Scalar::Folder => string::read(text, Place::Alone)
                .filter(|path| rules::is_folder(path))
                .map(Value::Folder),
            Scalar::Who => rules::is_who(text).then(|| Value::Who(text.to_owned())),
            Scalar::Link => rules::is_link(text).then(|| Value::Link(text.to_owned())),
            Scalar::InnerPort => rules::parse_inner_port(text).map(Value::InnerPort),
            Scalar::Moment => rules::parse_moment(text).map(|(s, ms)| Value::Moment(s, ms)),
            Scalar::Device => string::read(text, Place::Alone)
                .filter(|path| rules::is_device(path))
                .map(Value::Device),
            Scalar::Label => rules::is_label(text).then(|| Value::Label(text.to_owned())),
            Scalar::Workdir => string::read(text, Place::Alone)
                .filter(|path| path == "/" || rules::is_inside(path))
                .map(Value::Inside),
            Scalar::Route => rules::is_route(text).then(|| Value::Route(text.to_owned())),
            Scalar::Signal => rules::is_signal(text).then(|| Value::Signal(text.to_owned())),
            Scalar::Subnet => rules::parse_subnet(text).map(Value::Subnet),
            Scalar::Endpoint => rules::parse_endpoint(text).map(Value::Endpoint),
        };
        parsed.ok_or(Refusal::BadFormat)
    }
}

impl fmt::Display for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.token())
    }
}

/// One part of a row. The parts of a row have one space between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cell {
    /// A value of this type.
    Is(Scalar),
    /// A value of this type, or `-` where there is none.
    OrDash(Scalar),
    /// A value of the first type, or else of the second. No text is a value of both.
    Either(Scalar, Scalar),
    /// A path that holds no space, so that something can stand after it.
    Tight(Scalar),
    /// This word and no other: a `code`, or `-`. Only in a [`Type::Forms`].
    Word(&'static str),
    /// `<name>=<string>`, as the last part of one of [`Type::Forms`].
    Named(Scalar),
}

impl Cell {
    fn parse(self, text: &str) -> Result<Value, Refusal> {
        match self {
            Cell::Is(scalar) => scalar.parse(text),
            Cell::OrDash(_) if text == "-" => Ok(Value::Dash),
            Cell::OrDash(scalar) => scalar.parse(text),
            Cell::Either(first, second) => first.parse(text).or_else(|_| second.parse(text)),
            Cell::Tight(_) if text.contains(' ') => Err(Refusal::BadFormat),
            Cell::Tight(scalar) => scalar.parse(text),
            Cell::Word(word) if text != word => Err(Refusal::BadFormat),
            Cell::Word("-") => Ok(Value::Dash),
            Cell::Word(word) => Ok(Value::Code(word.to_owned())),
            Cell::Named(name) => parse_named(name, text),
        }
    }

    /// Whether this part can hold a space. Only the last part of a row may, and only a path does.
    fn holds_spaces(self) -> bool {
        match self {
            Cell::Is(scalar) | Cell::OrDash(scalar) => scalar.holds_spaces(),
            Cell::Either(first, second) => first.holds_spaces() || second.holds_spaces(),
            Cell::Tight(_) | Cell::Word(_) => false,
            Cell::Named(_) => true,
        }
    }

    /// Whether this part is a path: the one part that may hold a space, because it stands last.
    fn is_path(self) -> bool {
        matches!(
            self,
            Cell::Is(Scalar::Inside | Scalar::Folder | Scalar::Device)
        )
    }
}

impl fmt::Display for Cell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cell::Is(s) | Cell::Tight(s) => write!(f, "{s}"),
            Cell::OrDash(s) => write!(f, "{s} or -"),
            Cell::Either(a, b) => write!(f, "{a} or {b}"),
            Cell::Word(word) => f.write_str(word),
            Cell::Named(s) => write!(f, "{s}=string"),
        }
    }
}

/// The type of a value in a format: one scalar, or a shape that holds scalars.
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
    /// `set(T)`: `none`, or a `list(T)`. No item may be the word `none`.
    Set(Scalar),
    /// `<name>=<string>`, with the name of this type, such as a setting and its value. A text that is empty is
    /// nothing after the equals sign.
    Named(Scalar),
    /// Parts with one space between them, as the contracts write `<container> <tag> <digest>`.
    Row(&'static [Cell]),
    /// One of these words, and after it the parts that this word takes, such as `tcp <port>` or `image`. It is read
    /// as a row, with the word as its first part.
    Choice(&'static [(&'static str, &'static [Cell])]),
    /// One of these forms, each read as a row. Any two of them have different words in the same place, so a text is
    /// never of two forms. The last part of a form may hold spaces, because nothing stands after it.
    Forms(&'static [&'static [Cell]]),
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
    /// The type `string`.
    pub const STRING: Type = Type::Scalar(Scalar::String);
    /// The type `source`.
    pub const SOURCE: Type = Type::Scalar(Scalar::Source);
    /// The type `tag`.
    pub const TAG: Type = Type::Scalar(Scalar::Tag);
    /// The type `line`.
    pub const LINE: Type = Type::Scalar(Scalar::Line);
    /// The type `dockerid`.
    pub const DOCKERID: Type = Type::Scalar(Scalar::Dockerid);
    /// The type `alias`.
    pub const ALIAS: Type = Type::Scalar(Scalar::Alias);
    /// The type `setting`.
    pub const SETTING: Type = Type::Scalar(Scalar::Setting);
    /// The type `inside`.
    pub const INSIDE: Type = Type::Scalar(Scalar::Inside);
    /// The type `folder`.
    pub const FOLDER: Type = Type::Scalar(Scalar::Folder);
    /// The type `who`.
    pub const WHO: Type = Type::Scalar(Scalar::Who);
    /// The type `link`.
    pub const LINK: Type = Type::Scalar(Scalar::Link);
    /// A port inside a container.
    pub const INNER_PORT: Type = Type::Scalar(Scalar::InnerPort);
    /// The type `moment`.
    pub const MOMENT: Type = Type::Scalar(Scalar::Moment);
    /// A device of the server.
    pub const DEVICE: Type = Type::Scalar(Scalar::Device);
    /// The name of a label.
    pub const LABEL: Type = Type::Scalar(Scalar::Label);
    /// The folder in which a program starts.
    pub const WORKDIR: Type = Type::Scalar(Scalar::Workdir);
    /// A signal.
    pub const SIGNAL: Type = Type::Scalar(Scalar::Signal);
    /// An address and the size of its network.
    pub const SUBNET: Type = Type::Scalar(Scalar::Subnet);
    /// A port at an address.
    pub const ENDPOINT: Type = Type::Scalar(Scalar::Endpoint);

    /// Checks `text` against this type and returns the typed value.
    ///
    /// # Errors
    /// `too_large` if the text is over the limit of a value (1024 characters, and 16384 for a `string`) or a list
    /// has more than 64 items, and `bad_format` if it is not exactly a value of this type.
    pub fn parse(self, text: &str) -> Result<Value, Refusal> {
        match self {
            Type::Scalar(scalar) => scalar.parse(text),
            Type::Named(name) => parse_named(name, text),
            Type::Row(cells) => parse_row(cells, text),
            Type::Choice(words) => parse_choice(words, text),
            Type::Forms(forms) => parse_forms(forms, text),
            _ if text.len() > MAX_VALUE_CHARS => Err(Refusal::TooLarge),
            Type::Star(_) if text == "*" => Ok(Value::All),
            Type::Set(_) if text == "none" => Ok(Value::Set(Vec::new())),
            Type::List(item) | Type::Star(item) => parse_list(item, text).map(Value::List),
            Type::Set(item) => {
                let items = parse_list(item, text)?;
                if text.split(',').any(|part| part == "none") {
                    return Err(Refusal::BadFormat);
                }
                Ok(Value::Set(items))
            }
        }
    }

    /// The part of a value by which its lines are sorted: the whole value, or one part of a row, or the name before
    /// an equals sign. `None` for a part that the type does not have.
    pub(crate) fn part(self, text: &str, part: Option<usize>) -> Option<&str> {
        match (self, part) {
            (_, None) => Some(text),
            (Type::Named(_), Some(0)) => text.split_once('=').map(|(name, _)| name),
            (Type::Row(cells), Some(part)) => text.splitn(cells.len(), ' ').nth(part),
            (Type::Choice(words), Some(part)) => {
                let (_, cells) = choice(words, text)?;
                text.splitn(cells.len().saturating_add(1), ' ').nth(part)
            }
            _ => None,
        }
    }

    /// Whether a format may use this type, because each text has one meaning in it: a row has at least two parts and
    /// one way to be split, a name can hold no equals sign, and `*` is no value of its own where it means everything.
    pub(crate) fn is_sound(self) -> bool {
        let dash = |cell: &Cell| match cell {
            Cell::OrDash(scalar) => scalar.parse("-").is_err(),
            _ => true,
        };
        let fit = |cells: &[Cell]| {
            cells.split_last().is_none_or(|(last, before)| {
                !before.iter().any(|cell| cell.holds_spaces())
                    && (last.is_path() || !last.holds_spaces())
            }) && cells.iter().all(dash)
                && !cells.iter().any(|cell| matches!(cell, Cell::Word(_)))
        };
        match self {
            Type::Star(item) => item.parse("*").is_err(),
            Type::Named(name) => matches!(name, Scalar::Setting | Scalar::Label),
            Type::Row(cells) => cells.len() > 1 && fit(cells),
            Type::Choice(words) => words.iter().enumerate().all(|(i, (word, cells))| {
                rules::is_name(word)
                    && fit(cells)
                    && !words.iter().take(i).any(|(other, _)| other == word)
            }),
            Type::Forms(forms) => forms.iter().enumerate().all(|(i, cells)| {
                let good = |cell: &Cell| match cell {
                    Cell::Word(word) => *word == "-" || rules::is_code(word),
                    Cell::Named(name) => matches!(name, Scalar::Setting | Scalar::Label),
                    _ => dash(cell),
                };
                cells.len() > 1
                    && cells.iter().all(good)
                    && !cells.iter().rev().skip(1).any(|cell| cell.holds_spaces())
                    && forms.iter().take(i).all(|other| differ(cells, other))
            }),
            _ => true,
        }
    }

    /// Whether the lines of a key with this type can be sorted by this part.
    pub(crate) fn has_part(self, part: usize) -> bool {
        match self {
            Type::Named(_) => part == 0,
            Type::Row(cells) => part < cells.len(),
            Type::Choice(words) => words.iter().all(|(_, cells)| part <= cells.len()),
            _ => false,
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
            Type::Set(s) => write!(f, "set({s})"),
            Type::Named(s) => write!(f, "{s}=string"),
            Type::Row(cells) => show_cells(f, cells),
            Type::Forms(forms) => {
                for (i, cells) in forms.iter().enumerate() {
                    f.write_str(if i > 0 { " or " } else { "" })?;
                    show_cells(f, cells)?;
                }
                Ok(())
            }
            Type::Choice(words) => {
                for (i, (word, cells)) in words.iter().enumerate() {
                    write!(f, "{}{word}", if i > 0 { " or " } else { "" })?;
                    for cell in *cells {
                        write!(f, " <{cell}>")?;
                    }
                }
                Ok(())
            }
        }
    }
}

fn show_cells(f: &mut fmt::Formatter<'_>, cells: &[Cell]) -> fmt::Result {
    for (i, cell) in cells.iter().enumerate() {
        write!(f, "{}<{cell}>", if i > 0 { " " } else { "" })?;
    }
    Ok(())
}

/// Reads the items of a list: each item is checked by its type, and the items must be sorted by
/// byte value with no repeats.
///
/// Stricter reading of C1 3.4, "No spaces": a list value has no space anywhere, so an item that
/// has a space (a `pubkey`, or a `text` with a space in it) cannot be listed. No contract lists
/// such items. A comma cannot be in an item either, because it is the separator.
fn parse_list(item: Scalar, text: &str) -> Result<Vec<Value>, Refusal> {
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
    Ok(items)
}

/// Reads `<name>=<string>`. The first equals sign ends the name, because no name holds one. The limits come first,
/// as for every limit: the text has its own, and what stands before it, or without it, is a value like any other.
fn parse_named(name: Scalar, text: &str) -> Result<Value, Refusal> {
    let Some((left, right)) = text.split_once('=') else {
        return name.parse(text).and(Err(Refusal::BadFormat));
    };
    if right.len() > MAX_STRING_CHARS {
        return Err(Refusal::TooLarge);
    }
    name.parse(left)?;
    let right = string::read(right, Place::AfterName).ok_or(Refusal::BadFormat)?;
    Ok(Value::Named(left.to_owned(), right))
}

/// One of the words of a [`Type::Choice`], with the parts that it takes.
type Word = (&'static str, &'static [Cell]);

/// The word that a choice begins with.
fn choice(words: &'static [Word], text: &str) -> Option<&'static Word> {
    let first = text.split(' ').next()?;
    words.iter().find(|(word, _)| *word == first)
}

/// Reads a word and the parts that it takes. The limit comes first, as for every value.
fn parse_choice(words: &'static [Word], text: &str) -> Result<Value, Refusal> {
    if text.len() > MAX_VALUE_CHARS {
        return Err(Refusal::TooLarge);
    }
    let (word, cells) = choice(words, text).ok_or(Refusal::BadFormat)?;
    let mut row = vec![Value::Name((*word).to_owned())];
    match text.split_once(' ') {
        None if cells.is_empty() => {}
        Some((_, rest)) if !cells.is_empty() => row.extend(parse_parts(cells, rest)?),
        _ => return Err(Refusal::BadFormat),
    }
    Ok(Value::Row(row))
}

/// Reads the parts of a row. Only a path at the end can hold a space, so the last part is all that is left.
///
/// C1 3.6: the 1024 characters of a value are for the whole row, with a path in it too.
fn parse_row(cells: &[Cell], text: &str) -> Result<Value, Refusal> {
    if text.len() > MAX_VALUE_CHARS {
        return Err(Refusal::TooLarge);
    }
    parse_parts(cells, text).map(Value::Row)
}

/// Whether two forms have different words in the same place.
fn differ(one: &[Cell], other: &[Cell]) -> bool {
    one.iter().zip(other).any(|pair| match pair {
        (Cell::Word(a), Cell::Word(b)) => a != b,
        _ => false,
    })
}

/// Reads a row that has one of these forms. The limit comes first, as for every value. A string counts for itself, and
/// what stands before its equals sign is a value like any other.
fn parse_forms(forms: &[&[Cell]], text: &str) -> Result<Value, Refusal> {
    let form = forms.iter().find(|cells| {
        let mut parts = text.splitn(cells.len(), ' ');
        cells.iter().all(|cell| match (cell, parts.next()) {
            (Cell::Word(word), Some(part)) => part == *word,
            (_, part) => part.is_some(),
        })
    });
    let ends_in_a_string = matches!(form.and_then(|cells| cells.last()), Some(Cell::Named(_)));
    let plain = match text.split_once('=') {
        Some((before, _)) if ends_in_a_string => before,
        _ => text,
    };
    if plain.len() > MAX_VALUE_CHARS {
        return Err(Refusal::TooLarge);
    }
    let cells = form.ok_or(Refusal::BadFormat)?;
    parse_parts(cells, text).map(Value::Row)
}

fn parse_parts(cells: &[Cell], text: &str) -> Result<Vec<Value>, Refusal> {
    let parts: Vec<&str> = text.splitn(cells.len(), ' ').collect();
    if parts.len() != cells.len() {
        return Err(Refusal::BadFormat);
    }
    let values = cells.iter().zip(parts).map(|(cell, part)| cell.parse(part));
    values.collect()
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

/// Where an image comes from: a registry and a path, without a digest and without a tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    /// The registry, such as `docker.io`.
    pub registry: String,
    /// The path inside the registry, such as `library/postgres`.
    pub path: String,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.path)
    }
}

/// A port inside a container. The same number can stand for two ports, one for each protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InnerPort {
    /// The number, 1 to 65535.
    pub port: u16,
    /// Whether it is a port of UDP. Else it is one of TCP.
    pub udp: bool,
}

impl fmt::Display for InnerPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.port, if self.udp { "/udp" } else { "" })
    }
}

/// An IPv4 address, and how many bits of it name its network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Subnet {
    /// The address itself, not the first one of the network.
    pub address: Ipv4Addr,
    /// 1 to 32.
    pub bits: u8,
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.bits)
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
    /// A `string`: the text itself, not its written form.
    String(String),
    /// A `source`.
    Source(Source),
    /// A `tag`.
    Tag(String),
    /// A `line`.
    Line(VersionLine),
    /// A `dockerid`: the 32 bytes.
    Dockerid([u8; 32]),
    /// An `alias`.
    Alias(String),
    /// A `setting`.
    Setting(String),
    /// An `inside`: the path itself, not its written form.
    Inside(String),
    /// A `folder`: the path itself, not its written form.
    Folder(String),
    /// A `who`.
    Who(String),
    /// A `link`.
    Link(String),
    /// A port inside a container.
    InnerPort(InnerPort),
    /// A `moment`: seconds since 1970-01-01 UTC, and thousandths, 0 to 999.
    Moment(u64, u16),
    /// A device: the path itself, not its written form.
    Device(String),
    /// The name of a label.
    Label(String),
    /// The path of a health check.
    Route(String),
    /// A signal.
    Signal(String),
    /// An address and the size of its network.
    Subnet(Subnet),
    /// A port at an address.
    Endpoint(SocketAddrV4),
    /// A `list(T)`, or the list case of a `star(T)`: the items, sorted by their text.
    List(Vec<Value>),
    /// The `*` of a `star(T)`.
    All,
    /// A `set(T)`: the items, sorted by their text. None of them is `none`.
    Set(Vec<Value>),
    /// `<name>=<string>`: the name, and the text itself.
    Named(String, String),
    /// The parts of a row.
    Row(Vec<Value>),
    /// The `-` in a row: nothing stands here.
    Dash,
}

impl Value {
    /// The text of a value that is plain ASCII by its type, such as a `name`, a `code` or a `tag`.
    ///
    /// Not the text of a `string` or a path: that can hold any character, and has [`Value::as_any_text`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Name(s)
            | Value::Id(s)
            | Value::Text(s)
            | Value::Registry(s)
            | Value::Code(s)
            | Value::Host(s)
            | Value::Tag(s)
            | Value::Alias(s)
            | Value::Setting(s)
            | Value::Who(s)
            | Value::Label(s)
            | Value::Route(s)
            | Value::Signal(s)
            | Value::Link(s) => Some(s),
            Value::Line(line) => Some(line.as_str()),
            _ => None,
        }
    }

    /// The text that a `string`, an `inside`, a `folder` or a device stands for, or that follows a name.
    ///
    /// It can hold line breaks, characters that steer a terminal and letters that look like others. It is for the
    /// program that uses it. What a person sees is the written form, which `Display` gives.
    #[must_use]
    pub fn as_any_text(&self) -> Option<&str> {
        match self {
            Value::String(s)
            | Value::Inside(s)
            | Value::Folder(s)
            | Value::Device(s)
            | Value::Named(_, s) => Some(s),
            _ => None,
        }
    }

    /// The registry and the path of a `source`.
    #[must_use]
    pub fn as_source(&self) -> Option<&Source> {
        match self {
            Value::Source(s) => Some(s),
            _ => None,
        }
    }

    /// The version line of a `line`.
    #[must_use]
    pub fn as_line(&self) -> Option<&VersionLine> {
        match self {
            Value::Line(line) => Some(line),
            _ => None,
        }
    }

    /// The bytes of a `dockerid`.
    #[must_use]
    pub fn as_dockerid(&self) -> Option<&[u8; 32]> {
        match self {
            Value::Dockerid(d) => Some(d),
            _ => None,
        }
    }

    /// A port inside a container.
    #[must_use]
    pub fn as_inner_port(&self) -> Option<InnerPort> {
        match self {
            Value::InnerPort(p) => Some(*p),
            _ => None,
        }
    }

    /// An address and the size of its network.
    #[must_use]
    pub fn as_subnet(&self) -> Option<Subnet> {
        match self {
            Value::Subnet(net) => Some(*net),
            _ => None,
        }
    }

    /// A port at an address.
    #[must_use]
    pub fn as_endpoint(&self) -> Option<SocketAddrV4> {
        match self {
            Value::Endpoint(at) => Some(*at),
            _ => None,
        }
    }

    /// The seconds and the thousandths of a `moment`.
    #[must_use]
    pub fn as_moment(&self) -> Option<(u64, u16)> {
        match self {
            Value::Moment(seconds, thousandths) => Some((*seconds, *thousandths)),
            _ => None,
        }
    }

    /// The parts of a row.
    #[must_use]
    pub fn as_row(&self) -> Option<&[Value]> {
        match self {
            Value::Row(parts) => Some(parts),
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

    /// The items of a list, of the list case of a star, or of a set. A set can have none.
    #[must_use]
    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(items) | Value::Set(items) => Some(items),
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
            | Value::Host(s)
            | Value::Tag(s)
            | Value::Alias(s)
            | Value::Setting(s)
            | Value::Who(s)
            | Value::Label(s)
            | Value::Route(s)
            | Value::Signal(s)
            | Value::Link(s) => f.write_str(s),
            Value::Subnet(net) => write!(f, "{net}"),
            Value::Endpoint(at) => write!(f, "{at}"),
            Value::String(s) | Value::Inside(s) | Value::Folder(s) | Value::Device(s) => {
                f.write_str(&string::write(s, Place::Alone))
            }
            Value::Named(name, s) => {
                write!(f, "{name}={}", string::write(s, Place::AfterName))
            }
            Value::Source(s) => write!(f, "{s}"),
            Value::Line(line) => write!(f, "{line}"),
            Value::Dockerid(d) => f.write_str(&rules::hex(d)),
            Value::InnerPort(p) => write!(f, "{p}"),
            Value::Moment(seconds, thousandths) => write!(f, "{seconds}.{thousandths:03}"),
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
            Value::Set(items) if items.is_empty() => f.write_str("none"),
            Value::List(items) | Value::Set(items) => joined(f, items, ","),
            Value::Row(parts) => joined(f, parts, " "),
            Value::All => f.write_str("*"),
            Value::Dash => f.write_str("-"),
        }
    }
}

fn joined(f: &mut fmt::Formatter<'_>, values: &[Value], between: &str) -> fmt::Result {
    for (i, value) in values.iter().enumerate() {
        if i > 0 {
            f.write_str(between)?;
        }
        write!(f, "{value}")?;
    }
    Ok(())
}
