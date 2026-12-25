//! The strict reader and the writer of StarWalk text, version 1 (C1 section 3), and the fixed
//! refusal codes (C1 section 7).
//!
//! The reader is a plain walk down the lines against a schema: nothing is guessed and nothing
//! is repaired. A document is valid only if writing what was read gives back the same bytes
//! (C1 3.5), and `check` says so by doing exactly that.

use crate::types::{self, Ty};

/// The most a document may hold, whatever its contract says (C1 3.6).
pub const MAX_DOC_BYTES: usize = 1 << 20;
/// The most lines a document may have when its contract names no other number (C1 3.6).
pub const MAX_LINES: usize = 2048;
/// The longest line in bytes, with its LF, when its contract names no other number (C1 3.6).
pub const MAX_LINE_BYTES: usize = 1100;

/// A refusal code. A code is a fixed word and never holds text from the sender (C1 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Code {
    /// A limit was passed.
    TooLarge,
    /// Not valid StarWalk text, or not canonical.
    BadFormat,
    /// An unknown format or version.
    BadVersion,
    /// The signature file or its math is wrong, or the namespace is.
    BadSignature,
    /// The signing key is not among the trusted keys.
    UnknownSigner,
    /// `expires` has passed.
    Expired,
    /// `created` is ahead of the clock by more than the skew.
    NotYet,
    /// The clock is not synchronised.
    Clock,
    /// The reader cannot take the work now.
    Busy,
    /// A fault on the reader's side.
    Internal,
    /// C2: the intent is for another node.
    WrongNode,
    /// C2: the environment is not in the policy.
    UnknownEnvironment,
    /// C2: the app belongs to another environment.
    WrongEnvironment,
    /// C2: the key type is not allowed.
    KeyTypeDenied,
    /// C2: a hardware key signed without a touch.
    TouchRequired,
    /// C2: the environment wants user verification.
    VerifyRequired,
    /// C2: the signer may not sign for this app or action.
    ScopeDenied,
    /// C2 and C4: too few different people or keys signed.
    NotEnoughSigners,
    /// C2: the id was seen before.
    Replayed,
    /// C2: the generation is not higher than the app's.
    OldGeneration,
    /// C2: the generation is more than 1000 above the app's.
    GenerationGap,
    /// C2: the node's state was lost.
    StateLost,
    /// C2: the policy does not allow it.
    PolicyDenied,
    /// C4: the version is not higher than the floor.
    OldVersion,
    /// C4: a power was widened.
    PowerWidened,
    /// C10: the verb belongs to the other door.
    WrongDoor,
    /// C10: nothing found.
    NotFound,
    /// C10: the node is not enrolled.
    NotEnrolled,
    /// C10: the node is enrolled already.
    AlreadyEnrolled,
    /// C10: this caller may not ask this here.
    Denied,
    /// C10: the issuer has no keys yet.
    NotReady,
    /// C7 and C10: the denylist is full.
    DenylistFull,
    /// C8: too many calls.
    Rate,
}

impl Code {
    /// Every code, for the tests.
    pub const ALL: [Code; 33] = [
        Code::TooLarge,
        Code::BadFormat,
        Code::BadVersion,
        Code::BadSignature,
        Code::UnknownSigner,
        Code::Expired,
        Code::NotYet,
        Code::Clock,
        Code::Busy,
        Code::Internal,
        Code::WrongNode,
        Code::UnknownEnvironment,
        Code::WrongEnvironment,
        Code::KeyTypeDenied,
        Code::TouchRequired,
        Code::VerifyRequired,
        Code::ScopeDenied,
        Code::NotEnoughSigners,
        Code::Replayed,
        Code::OldGeneration,
        Code::GenerationGap,
        Code::StateLost,
        Code::PolicyDenied,
        Code::OldVersion,
        Code::PowerWidened,
        Code::WrongDoor,
        Code::NotFound,
        Code::NotEnrolled,
        Code::AlreadyEnrolled,
        Code::Denied,
        Code::NotReady,
        Code::DenylistFull,
        Code::Rate,
    ];

    /// The word, as it is written in a receipt or a verdict.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Code::TooLarge => "too_large",
            Code::BadFormat => "bad_format",
            Code::BadVersion => "bad_version",
            Code::BadSignature => "bad_signature",
            Code::UnknownSigner => "unknown_signer",
            Code::Expired => "expired",
            Code::NotYet => "not_yet",
            Code::Clock => "clock",
            Code::Busy => "busy",
            Code::Internal => "internal",
            Code::WrongNode => "wrong_node",
            Code::UnknownEnvironment => "unknown_environment",
            Code::WrongEnvironment => "wrong_environment",
            Code::KeyTypeDenied => "key_type_denied",
            Code::TouchRequired => "touch_required",
            Code::VerifyRequired => "verify_required",
            Code::ScopeDenied => "scope_denied",
            Code::NotEnoughSigners => "not_enough_signers",
            Code::Replayed => "replayed",
            Code::OldGeneration => "old_generation",
            Code::GenerationGap => "generation_gap",
            Code::StateLost => "state_lost",
            Code::PolicyDenied => "policy_denied",
            Code::OldVersion => "old_version",
            Code::PowerWidened => "power_widened",
            Code::WrongDoor => "wrong_door",
            Code::NotFound => "not_found",
            Code::NotEnrolled => "not_enrolled",
            Code::AlreadyEnrolled => "already_enrolled",
            Code::Denied => "denied",
            Code::NotReady => "not_ready",
            Code::DenylistFull => "denylist_full",
            Code::Rate => "rate",
        }
    }
}

/// A refusal: the fixed code, and a fixed note for the person who reads the test output. The
/// note is never made from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refuse {
    /// The code.
    pub code: Code,
    /// Where it went wrong, in a few fixed words.
    pub why: &'static str,
}

impl Refuse {
    /// A refusal with this code.
    #[must_use]
    pub const fn new(code: Code, why: &'static str) -> Self {
        Self { code, why }
    }

    /// `bad_format`, the usual one.
    #[must_use]
    pub const fn bad(why: &'static str) -> Self {
        Self::new(Code::BadFormat, why)
    }

    /// `too_large`.
    #[must_use]
    pub const fn large(why: &'static str) -> Self {
        Self::new(Code::TooLarge, why)
    }
}

/// The order of the lines of a key that repeats (C1 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// Sorted by the bytes of the value. No two are equal.
    Sorted,
    /// Sorted by the bytes of this part of the value. No two are equal.
    By(usize),
    /// As they were given: the order has a meaning.
    Given,
}

/// One key of a format: its name, its type, whether it must be there, and whether it repeats.
#[derive(Debug, Clone, Copy)]
pub struct Key {
    /// `[a-z][a-z0-9_]{0,31}`.
    pub name: &'static str,
    /// The type of its value.
    pub ty: Ty,
    /// Required keys must appear. Optional ones appear only when set.
    pub required: bool,
    /// The most lines, and the order in which they stand together. A key that stands once has one.
    pub most: usize,
    /// The order of its lines.
    pub order: Order,
}

/// A required key.
#[must_use]
pub const fn req(name: &'static str, ty: Ty) -> Key {
    Key {
        name,
        ty,
        required: true,
        most: 1,
        order: Order::Given,
    }
}

/// An optional key.
#[must_use]
pub const fn opt(name: &'static str, ty: Ty) -> Key {
    Key {
        required: false,
        ..req(name, ty)
    }
}

/// An optional key that repeats, up to `most` lines in this order.
#[must_use]
pub const fn many(name: &'static str, ty: Ty, order: Order, most: usize) -> Key {
    Key {
        most,
        order,
        ..opt(name, ty)
    }
}

/// A kind of section: `[kind name]` and the keys under it.
#[derive(Debug, Clone, Copy)]
pub struct Kind {
    /// The kind, in the same form as a key.
    pub name: &'static str,
    /// The keys, in the order the format lists them.
    pub keys: &'static [Key],
    /// The most sections of this kind. One more is `too_large`, refused at its header.
    pub max: usize,
}

/// A format: everything the reader needs to know.
#[derive(Debug, Clone, Copy)]
pub struct Schema {
    /// The value of `format`.
    pub format: &'static str,
    /// The versions this reader supports.
    pub versions: &'static [u32],
    /// The contract's limit on the size of the document.
    pub max_bytes: usize,
    /// The contract's limit on the lines of the document.
    pub max_lines: usize,
    /// The contract's limit on the bytes of a line, with its LF.
    pub max_line: usize,
    /// The keys after `format` and `version`, in order.
    pub top: &'static [Key],
    /// Keys that follow the top keys and depend on the value of the key `action`, in order.
    pub tails: &'static [(&'static str, &'static [Key])],
    /// The section kinds, in the order they appear. Sections of one kind are sorted by name.
    pub sections: &'static [Kind],
}

/// A section as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The kind.
    pub kind: &'static str,
    /// The name.
    pub name: String,
    /// The keys that were there, in order.
    pub keys: Vec<(&'static str, String)>,
}

impl Section {
    /// The value of a key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.all(key).next()
    }

    /// Every value of a key that repeats, in order.
    pub fn all(&self, key: &str) -> impl Iterator<Item = &str> {
        values_of(&self.keys, key)
    }
}

fn values_of<'a>(keys: &'a [(&'static str, String)], key: &str) -> impl Iterator<Item = &'a str> {
    keys.iter()
        .filter(move |(k, _)| *k == key)
        .map(|(_, v)| v.as_str())
}

/// A document as it was read. `format` is not kept: it is the schema's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Doc {
    /// The value of `version`.
    pub version: u32,
    /// The top level keys that were there, in order, tail keys included.
    pub top: Vec<(&'static str, String)>,
    /// The sections, in the order they appeared.
    pub sections: Vec<Section>,
}

impl Doc {
    /// The value of a top level key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.all(key).next()
    }

    /// Every value of a top level key that repeats, in order.
    pub fn all(&self, key: &str) -> impl Iterator<Item = &str> {
        values_of(&self.top, key)
    }

    /// Is the top level key there?
    #[must_use]
    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// The names of the top level keys that are there.
    pub fn top_keys(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.top.iter().map(|(k, _)| *k)
    }

    /// The sections of one kind, in order.
    pub fn sections_of<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Section> {
        self.sections.iter().filter(move |s| s.kind == kind)
    }
}

/// The lines of a document, after the checks that come before any parsing: its size, the number
/// of lines, their length with the LF, and the final LF (C1 3.2 and 3.6). The bytes of a line are
/// checked when the line is read, so that the header decides first.
fn split_lines<'a>(raw: &'a [u8], schema: &Schema) -> Result<Vec<&'a [u8]>, Refuse> {
    if raw.len() > schema.max_bytes.min(MAX_DOC_BYTES) {
        return Err(Refuse::large("document over its size limit"));
    }
    let ended = raw.ends_with(b"\n");
    let body = raw.strip_suffix(b"\n").unwrap_or(raw);
    let lines: Vec<&[u8]> = body.split(|b| *b == b'\n').collect();
    if lines.len() > schema.max_lines {
        return Err(Refuse::large("more lines than allowed"));
    }
    let last = lines.len() - 1;
    let long = |(at, line): (usize, &&[u8])| {
        line.len() + usize::from(ended || at != last) > schema.max_line
    };
    if lines.iter().enumerate().any(long) {
        return Err(Refuse::large("a line over its limit"));
    }
    if !ended {
        return Err(Refuse::bad("no final LF"));
    }
    Ok(lines)
}

/// The text of the line at `at`, empty when there is none: the bytes of C1 3.1 and no others.
fn text_at<'a>(lines: &[&'a [u8]], at: usize) -> Result<&'a str, Refuse> {
    let Some(&line) = lines.get(at) else {
        return Ok("");
    };
    if !line.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(Refuse::bad("a byte that is not allowed"));
    }
    std::str::from_utf8(line).map_err(|_| Refuse::bad("not ASCII"))
}

/// The value in the line at `at`, when it is a line of the key `name`.
fn value_at<'a>(lines: &[&'a [u8]], at: usize, name: &str) -> Result<Option<&'a str>, Refuse> {
    let value = text_at(lines, at)?
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix(" = "));
    if value.is_some_and(|v| v.is_empty() || v.starts_with(' ') || v.ends_with(' ')) {
        return Err(Refuse::bad("empty value or a space at an end"));
    }
    Ok(value)
}

/// Reads the keys of `specs` from `lines`, from `*pos`, in order. A key that is there must have a
/// good value. A required key that is not there is refused. The lines of a key that repeats stand
/// together in the order of that key, and one line more than it may have is over a limit.
fn take_keys(
    lines: &[&[u8]],
    pos: &mut usize,
    specs: &[Key],
) -> Result<Vec<(&'static str, String)>, Refuse> {
    let mut got: Vec<(&'static str, String)> = Vec::new();
    for spec in specs {
        let start = got.len();
        while let Some(value) = value_at(lines, *pos, spec.name)? {
            if got.len() - start == spec.most {
                if spec.most > 1 {
                    return Err(Refuse::large("more lines of a key than it may have"));
                }
                // A key that stands once and is there twice: the line belongs to no place.
                break;
            }
            if let Some(limit) = types::over_a_limit(spec.ty, value) {
                return Err(Refuse::large(limit));
            }
            if !types::reads(spec.ty, value) {
                return Err(Refuse::bad("value of the wrong type"));
            }
            let place = |value| match spec.order {
                Order::Sorted => Some(value),
                Order::By(part) => Some(types::part_of(spec.ty, value, part)),
                Order::Given => None,
            };
            let before = got.get(start..).and_then(<[_]>::last);
            let before = before.and_then(|(_, value)| place(value.as_str()));
            if before.is_some_and(|before| place(value).is_some_and(|now| before >= now)) {
                return Err(Refuse::bad("the lines of a key are not sorted"));
            }
            got.push((spec.name, value.to_string()));
            *pos += 1;
        }
        if spec.required && got.len() == start {
            return Err(Refuse::bad("a required key is missing"));
        }
    }
    Ok(got)
}

/// A section header `[kind name]`: the kind and the name, or `None`.
fn header(line: &str) -> Option<(&str, &str)> {
    let inner = line.strip_prefix('[')?.strip_suffix(']')?;
    let (kind, name) = inner.split_once(' ')?;
    let kind_ok = types::is_key_name(kind);
    (kind_ok && types::is_name(name)).then_some((kind, name))
}

/// Reads a document under `schema`. Anything that is not exactly what the writer would produce
/// is refused (C1 3.5).
///
/// # Errors
///
/// A [`Refuse`] with `too_large`, `bad_format` or `bad_version`.
pub fn parse(raw: &[u8], schema: &Schema) -> Result<Doc, Refuse> {
    let lines = split_lines(raw, schema)?;
    let mut pos = 0usize;
    let first = text_at(&lines, 0)?;
    let named = first
        .strip_prefix("format = ")
        .ok_or(Refuse::bad("the first line is not format"))?;
    // C1 3.3: the value is a name. A name the reader does not know is an unknown format.
    if !types::is_name(named) {
        return Err(Refuse::bad("the format is not a name"));
    }
    if named != schema.format {
        return Err(Refuse::new(
            Code::BadVersion,
            "a format this reader does not know",
        ));
    }
    if lines.len() < 2 {
        return Err(Refuse::bad("no version line"));
    }
    let second = text_at(&lines, 1)?;
    let number = second
        .strip_prefix("version = ")
        .and_then(types::uint_value)
        .ok_or(Refuse::bad("the second line is not a version"))?;
    let version = u32::try_from(number).map_err(|_| Refuse::bad("version too big"))?;
    if !schema.versions.contains(&version) {
        return Err(Refuse::new(
            Code::BadVersion,
            "a version this reader does not know",
        ));
    }
    pos += 2;

    let mut top = take_keys(&lines, &mut pos, schema.top)?;
    if !schema.tails.is_empty() {
        let action = top
            .iter()
            .find(|(k, _)| *k == "action")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let specs = schema
            .tails
            .iter()
            .find(|(name, _)| *name == action)
            .map(|(_, specs)| *specs)
            .ok_or(Refuse::bad("an action this format does not know"))?;
        top.extend(take_keys(&lines, &mut pos, specs)?);
    }

    let mut sections: Vec<Section> = Vec::new();
    let mut last: Option<(usize, String)> = None;
    while pos < lines.len() {
        if !text_at(&lines, pos)?.is_empty() {
            return Err(Refuse::bad("something other than a section after the keys"));
        }
        pos += 1;
        if pos >= lines.len() {
            return Err(Refuse::bad("an empty line at the end"));
        }
        let line = text_at(&lines, pos)?;
        let (kind_name, name) = header(line).ok_or(Refuse::bad("not a section header"))?;
        let rank = schema
            .sections
            .iter()
            .position(|k| k.name == kind_name)
            .ok_or(Refuse::bad("a section kind this format does not know"))?;
        if let Some((last_rank, last_name)) = &last
            && (rank < *last_rank || (rank == *last_rank && name <= last_name.as_str()))
        {
            return Err(Refuse::bad("sections out of order or repeated"));
        }
        last = Some((rank, name.to_string()));
        pos += 1;
        let kind = schema
            .sections
            .get(rank)
            .ok_or(Refuse::new(Code::Internal, "no such kind"))?;
        // A cap is a limit: it is checked at the header of the section that passes it.
        if sections.iter().filter(|s| s.kind == kind.name).count() >= kind.max {
            return Err(Refuse::large("more sections than the format allows"));
        }
        let keys = take_keys(&lines, &mut pos, kind.keys)?;
        sections.push(Section {
            kind: kind.name,
            name: name.to_string(),
            keys,
        });
    }
    // C1 5 step 4: the rules of the values, once the whole document is read.
    let tail = schema.tails.iter().flat_map(|(_, specs)| specs.iter());
    let top_rules = schema.top.iter().chain(tail);
    values_hold(&top, &top_rules.collect::<Vec<_>>())?;
    for section in &sections {
        let kind = schema.sections.iter().find(|k| k.name == section.kind);
        let specs: Vec<&Key> = kind.map_or_else(Vec::new, |k| k.keys.iter().collect());
        values_hold(&section.keys, &specs)?;
    }
    Ok(Doc {
        version,
        top,
        sections,
    })
}

/// Each value against the rule of its key.
fn values_hold(values: &[(&'static str, String)], specs: &[&Key]) -> Result<(), Refuse> {
    for (name, value) in values {
        let spec = specs.iter().find(|spec| spec.name == *name);
        if spec.is_none_or(|spec| !types::check(spec.ty, value)) {
            return Err(Refuse::bad("a value that breaks a rule of the document"));
        }
    }
    Ok(())
}

/// Writes a document in its one canonical form (C1 3.5).
#[must_use]
pub fn write(doc: &Doc, schema: &Schema) -> Vec<u8> {
    let mut out = format!("format = {}\nversion = {}\n", schema.format, doc.version);
    for (key, value) in &doc.top {
        out.push_str(&format!("{key} = {value}\n"));
    }
    for section in &doc.sections {
        out.push_str(&format!("\n[{} {}]\n", section.kind, section.name));
        for (key, value) in &section.keys {
            out.push_str(&format!("{key} = {value}\n"));
        }
    }
    out.into_bytes()
}

/// The rule of C1 3.5: read the document, write it back, and refuse it if the bytes differ.
///
/// # Errors
///
/// A [`Refuse`], as for [`parse`], or `bad_format` if the bytes are not canonical.
pub fn check(raw: &[u8], schema: &Schema) -> Result<Doc, Refuse> {
    let doc = parse(raw, schema)?;
    if write(&doc, schema) != raw {
        return Err(Refuse::bad("not canonical"));
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Item, Ty};

    const SECTION_KEYS: &[Key] = &[req("level", Ty::Uint), opt("note", Ty::Text)];
    const OTHER_KEYS: &[Key] = &[opt("flag", Ty::Bool)];
    static TOY: Schema = Schema {
        format: "starwalk-toy",
        versions: &[1, 2],
        max_bytes: 270,
        max_lines: 30,
        max_line: MAX_LINE_BYTES,
        top: &[
            req("name", Ty::Name),
            opt("size", Ty::Uint),
            req("apps", Ty::List(Item::Name, true)),
        ],
        tails: &[],
        sections: &[
            Kind {
                name: "alpha",
                keys: SECTION_KEYS,
                max: 16,
            },
            Kind {
                name: "beta",
                keys: OTHER_KEYS,
                max: 16,
            },
        ],
    };

    const GOOD: &[u8] = b"format = starwalk-toy\nversion = 1\nname = web-1\nsize = 7\napps = *\n\n[alpha a]\nlevel = 3\nnote = one two\n\n[alpha b]\nlevel = 0\n\n[beta a]\nflag = yes\n";

    fn code(raw: &[u8]) -> Option<Code> {
        check(raw, &TOY).err().map(|r| r.code)
    }

    #[test]
    fn a_good_document_is_read_and_written_back() {
        let doc = check(GOOD, &TOY).unwrap();
        assert_eq!(doc.version, 1);
        assert_eq!(doc.get("name"), Some("web-1"));
        assert_eq!(doc.sections.len(), 3);
        assert_eq!(doc.sections_of("alpha").count(), 2);
        assert_eq!(write(&doc, &TOY), GOOD);
        // an optional key may be left out, and a section may hold only its optional keys
        let short = b"format = starwalk-toy\nversion = 2\nname = a\napps = a,b\n";
        assert_eq!(check(short, &TOY).unwrap().version, 2);
        let empty_section = b"format = starwalk-toy\nversion = 1\nname = a\napps = a\n\n[beta x]\n";
        assert!(check(empty_section, &TOY).is_ok());
    }

    fn replace(from: &str, to: &str) -> Vec<u8> {
        let text = std::str::from_utf8(GOOD).unwrap();
        assert!(text.contains(from), "{from:?}");
        text.replacen(from, to, 1).into_bytes()
    }

    #[test]
    fn every_way_to_be_not_canonical_is_refused() {
        let bad: Vec<(Vec<u8>, &str)> = vec![
            (
                replace("name = web-1", "name  = web-1"),
                "an extra space before =",
            ),
            (
                replace("name = web-1", "name =  web-1"),
                "an extra space after =",
            ),
            (
                replace("name = web-1", "name = web-1 "),
                "a space at the end",
            ),
            (replace("name = web-1", "name =web-1"), "no space after ="),
            (replace("name = web-1", "name= web-1"), "no space before ="),
            (replace("name = web-1", "name = \tweb-1"), "a tab"),
            (replace("\n", "\r\n"), "CRLF"),
            (
                replace("name = web-1\nsize = 7\n", "size = 7\nname = web-1\n"),
                "keys in another order",
            ),
            (replace("size = 7", "size = 07"), "a leading zero"),
            (replace("size = 7", "size = 7\nsize = 7"), "a key twice"),
            (
                replace("size = 7", "size = 7\nmystery = 1"),
                "an unknown key",
            ),
            (replace("[alpha a]", "[gamma a]"), "an unknown kind"),
            (replace("\n[alpha a]", "\n\n[alpha a]"), "two empty lines"),
            (
                replace(
                    "level = 3\nnote = one two\n\n[alpha b]",
                    "level = 3\nnote = one two\n[alpha b]",
                ),
                "no empty line before a header",
            ),
            (replace("[alpha a]", "[alpha A]"), "an upper case name"),
            (replace("[alpha a]", "[alpha  a]"), "two spaces in a header"),
            (
                replace("[alpha b]\nlevel = 0", "[alpha a]\nlevel = 0"),
                "a repeated section",
            ),
            (
                replace(
                    "[alpha a]\nlevel = 3\nnote = one two\n\n[alpha b]\nlevel = 0\n",
                    "[alpha b]\nlevel = 0\n\n[alpha a]\nlevel = 3\nnote = one two\n",
                ),
                "names out of order",
            ),
            (
                replace("level = 3\nnote = one two", "note = one two\nlevel = 3"),
                "keys of a section in another order",
            ),
            (replace("flag = yes", "flag = Yes"), "a wrong value"),
            (
                replace("[beta a]\nflag = yes\n", "[beta a]\nflag = yes\n\n"),
                "an empty line at the end",
            ),
            (
                replace("name = web-1", "name = web\u{e9}"),
                "a byte above 0x7e",
            ),
            (replace("name = web-1", "name = web\u{7f}"), "DEL"),
            (replace("name = web-1", "name = web\0"), "NUL"),
            (replace("flag = yes\n", "flag = yes"), "no final LF"),
            (
                replace("version = 1\n", "version = 1\n\n"),
                "an empty line after version",
            ),
            (
                b"\nformat = starwalk-toy\nversion = 1\nname = a\napps = a\n".to_vec(),
                "an empty line first",
            ),
            (b"".to_vec(), "nothing"),
            (b"\n".to_vec(), "only an LF"),
        ];
        let accepted: Vec<&str> = bad
            .iter()
            .filter(|(raw, _)| check(raw, &TOY).is_ok())
            .map(|(_, why)| *why)
            .collect();
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
    }

    #[test]
    fn the_codes_are_the_right_ones() {
        assert_eq!(
            code(&replace("version = 1", "version = 3")),
            Some(Code::BadVersion)
        );
        assert_eq!(
            code(&replace("version = 1", "version = 0")),
            Some(Code::BadVersion)
        );
        assert_eq!(
            code(&replace("version = 1", "version = 10000")),
            Some(Code::BadVersion)
        );
        assert_eq!(
            code(&replace("version = 1", "version = 01")),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(&replace("version = 1", "version = x")),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(&replace("version = 1", "version = 4294967296")),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(&replace("format = starwalk-toy", "format = starwalk-toz")),
            Some(Code::BadVersion)
        );
        assert_eq!(code(&replace("\n[", "\r\n[")), Some(Code::BadFormat));
        assert_eq!(code(&[GOOD, b"x"].concat()), Some(Code::BadFormat));
    }

    #[test]
    fn limits_are_checked_before_anything_is_read() {
        // 270 bytes is the limit of the toy format
        let filler = |n: usize| {
            let head = "format = starwalk-toy\nversion = 1\nname = a\napps = a\n\n[alpha a]\nlevel = 1\nnote = ";
            let mut text = head.to_string();
            let fill = n.saturating_sub(head.len() + 1);
            text.push_str(&"x".repeat(fill));
            text.push('\n');
            text.into_bytes()
        };
        assert_eq!(filler(270).len(), 270);
        assert!(check(&filler(270), &TOY).is_ok());
        assert_eq!(code(&filler(271)), Some(Code::TooLarge));
        // and a document that is both too large and bad is too large
        assert_eq!(code(&[0u8; 271]), Some(Code::TooLarge));
        // the line limit of the toy format is 30
        let mut many = String::from("format = starwalk-toy\nversion = 1\nname = a\napps = a\n");
        let mut lines = 4;
        let mut i = 0;
        while lines < 30 {
            many.push_str(&format!("\n[beta n{i:02}]\n"));
            lines += 2;
            i += 1;
        }
        assert_eq!(many.matches('\n').count(), 30);
        assert!(check(many.as_bytes(), &TOY).is_ok());
        many.push_str("\n[beta z]\n");
        assert_eq!(code(many.as_bytes()), Some(Code::TooLarge));
    }

    #[test]
    fn a_value_and_a_line_have_their_own_limits() {
        static BIG: Schema = Schema {
            format: "starwalk-big",
            versions: &[1],
            max_bytes: MAX_DOC_BYTES,
            max_lines: MAX_LINES,
            max_line: MAX_LINE_BYTES,
            top: &[req("v", Ty::Enum(&["x"]))],
            tails: &[],
            sections: &[],
        };
        let long = |n: usize| {
            format!(
                "format = starwalk-big\nversion = 1\nv = {}\n",
                "x".repeat(n)
            )
            .into_bytes()
        };
        // a value of 1024 passes the value rule (and then fails its type), 1025 fails the value rule
        assert_eq!(
            check(&long(1024), &BIG).unwrap_err().why,
            "value of the wrong type"
        );
        assert_eq!(
            check(&long(1025), &BIG).unwrap_err().why,
            "value over 1024 characters"
        );
        // a line of 1100 bytes with its LF is at the line limit: "v = " takes 4 and the LF 1. A value
        // over 1024 is too_large by its own limit, so the line limit is tried with a line that is
        // no key line.
        let junk = |n: usize| format!("format = starwalk-big\nversion = 1\n{}\n", "x".repeat(n));
        let code = |n: usize| check(junk(n).as_bytes(), &BIG).unwrap_err().code;
        assert_eq!(code(1099), Code::BadFormat);
        assert_eq!(code(1100), Code::TooLarge);
    }

    #[test]
    fn codes_are_fixed_words() {
        for code in Code::ALL {
            let word = code.as_str();
            assert!(types::check(Ty::Code, word), "{word}");
        }
        let mut words: Vec<&str> = Code::ALL.iter().map(|c| c.as_str()).collect();
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), Code::ALL.len());
    }
}
