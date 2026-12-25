//! The strict reader of C1 section 3.
//!
//! It accepts the canonical form and nothing else, and it never repairs. The order of work is
//! fixed so that a refusal does not depend on how the reader happens to be written:
//!
//! 1. Size, line count and line length (`too_large`), before anything is parsed.
//! 2. The `format` and `version` lines (`bad_version` for an unknown format or version).
//! 3. Each line in order: its bytes, its shape, its place in the schema, its value (`bad_format`,
//!    or `too_large` for a value, a list, the lines of a key or a section count over its limit).

use std::io::Read;

use crate::document::{Document, Section};
use crate::refusal::Refusal;
use crate::rules;
use crate::schema::{Field, Schema};

/// One line of a document, checked on its own.
#[derive(Clone, Copy)]
enum Line<'a> {
    /// An empty line.
    Empty,
    /// `key = value`.
    Key { key: &'a str, value: &'a str },
    /// `[kind name]`.
    Header { kind: &'a str, name: &'a str },
}

/// Splits `key = value`. The key is `[a-z][a-z0-9_]{0,31}`, the separator is one space, an equals
/// sign and one space, and the value is not empty and has no space at either end.
fn split_key_line(line: &str) -> Option<(&str, &str)> {
    let key_len = line
        .bytes()
        .take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
        .count();
    let key = line.get(..key_len)?;
    let value = line.get(key_len..)?.strip_prefix(" = ")?;
    let spaced = value.starts_with(' ') || value.ends_with(' ');
    (rules::is_key(key) && !value.is_empty() && !spaced).then_some((key, value))
}

/// Checks the bytes of one line (without its LF) and says what kind of line it is.
fn classify(raw: &[u8]) -> Result<Line<'_>, Refusal> {
    if !raw.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(Refusal::BadFormat);
    }
    let line = std::str::from_utf8(raw).map_err(|_| Refusal::BadFormat)?;
    if line.is_empty() {
        return Ok(Line::Empty);
    }
    if let Some(inner) = line.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or(Refusal::BadFormat)?;
        let (kind, name) = inner.split_once(' ').ok_or(Refusal::BadFormat)?;
        return if rules::is_key(kind) && rules::is_name(name) {
            Ok(Line::Header { kind, name })
        } else {
            Err(Refusal::BadFormat)
        };
    }
    let (key, value) = split_key_line(line).ok_or(Refusal::BadFormat)?;
    Ok(Line::Key { key, value })
}

/// The lines of a document, with a place in them. A line is read when it is looked at, so a bad
/// line is refused when the reader gets to it and not before.
struct Lines<'a, 'b> {
    raw: &'b [&'a [u8]],
    pos: usize,
}

impl<'a> Lines<'a, '_> {
    fn peek(&self, ahead: usize) -> Result<Option<Line<'a>>, Refusal> {
        match self.raw.get(self.pos.saturating_add(ahead)) {
            Some(raw) => classify(raw).map(Some),
            None => Ok(None),
        }
    }

    fn advance(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }
}

/// Step 1: the limits. The size is checked before a byte is looked at. Then each line is counted
/// and measured, the LF included. Returns the lines without their LF.
fn split_lines<'a>(bytes: &'a [u8], schema: &Schema<'_>) -> Result<Vec<&'a [u8]>, Refusal> {
    if bytes.len() > schema.max_bytes {
        return Err(Refusal::TooLarge);
    }
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut unterminated = false;
    for chunk in bytes.split_inclusive(|b| *b == b'\n') {
        if lines.len() >= schema.max_lines || chunk.len() > schema.max_line {
            return Err(Refusal::TooLarge);
        }
        match chunk.strip_suffix(b"\n") {
            Some(line) => lines.push(line),
            None => {
                unterminated = true;
                lines.push(chunk);
            }
        }
    }
    // Every line ends with LF, the last one too, and a document is never empty.
    if unterminated || lines.is_empty() {
        return Err(Refusal::BadFormat);
    }
    Ok(lines)
}

/// Step 2: `format = <name>` and `version = <number>`.
fn read_header(lines: &mut Lines<'_, '_>, schema: &Schema<'_>) -> Result<(), Refusal> {
    let Some(Line::Key {
        key: "format",
        value,
    }) = lines.peek(0)?
    else {
        return Err(Refusal::BadFormat);
    };
    if !rules::is_name(value) {
        return Err(Refusal::BadFormat);
    }
    if value != schema.format {
        return Err(Refusal::BadVersion);
    }
    lines.advance();
    let Some(Line::Key {
        key: "version",
        value,
    }) = lines.peek(0)?
    else {
        return Err(Refusal::BadFormat);
    };
    let version = rules::parse_uint(value).ok_or(Refusal::BadFormat)?;
    if version != schema.version {
        return Err(Refusal::BadVersion);
    }
    lines.advance();
    Ok(())
}

/// Reads the keys of one place (the top of the document, or one section), in the order of the
/// format. A key that is not next is skipped if it is optional and refused if it is required.
/// What is left over is for the caller to refuse: a second line of a key that stands once is.
fn read_fields<F: FnMut(&str, crate::types::Value)>(
    lines: &mut Lines<'_, '_>,
    fields: &[Field<'_>],
    mut sink: F,
) -> Result<(), Refusal> {
    let mut line = lines.peek(0)?;
    for field in fields {
        let most = field.repeat.map_or(1, |repeat| repeat.max);
        let mut count = 0usize;
        let mut previous: Option<&str> = None;
        while let Some(Line::Key { key, value }) = line
            && key == field.name
        {
            if count == most {
                if field.repeat.is_some() {
                    return Err(Refusal::TooLarge);
                }
                break;
            }
            sink(field.name, field.ty.parse(value)?);
            // The lines of a key that is sorted go up, and no two have the same place.
            if let Some(repeat) = field.repeat {
                let part = repeat.part(field.ty, value)?;
                if let (Some(previous), Some(part)) = (previous, part)
                    && previous.as_bytes() >= part.as_bytes()
                {
                    return Err(Refusal::BadFormat);
                }
                previous = part;
            }
            count += 1;
            lines.advance();
            line = lines.peek(0)?;
        }
        if count == 0 && !field.optional {
            return Err(Refusal::BadFormat);
        }
    }
    Ok(())
}

/// Reads a document under a schema.
///
/// The bytes must be exactly the canonical form of the format (C1 3.5). Anything else is refused
/// and nothing is repaired.
///
/// # Errors
/// `too_large` over a limit, `bad_version` for another format or version, `bad_format` for
/// anything that is not canonical, and `internal` if the schema itself is broken.
pub fn parse(bytes: &[u8], schema: &Schema<'_>) -> Result<Document, Refusal> {
    schema.check()?;
    let raw = split_lines(bytes, schema)?;
    read(&mut Lines { raw: &raw, pos: 0 }, schema)
}

/// The number of the line, from 1, at which [`parse`] refuses a document, or `None` when it reads it or when no
/// one line is at fault, such as a document over its size. It is one more than the last line when something is
/// missing at the end. For a person who edits a file by hand: a refusal stays one fixed code.
#[must_use]
pub fn refused_at(bytes: &[u8], schema: &Schema<'_>) -> Option<usize> {
    schema.check().ok()?;
    let raw = split_lines(bytes, schema).ok()?;
    let mut lines = Lines { raw: &raw, pos: 0 };
    read(&mut lines, schema).err()?;
    Some(lines.pos.saturating_add(1))
}

fn read(lines: &mut Lines<'_, '_>, schema: &Schema<'_>) -> Result<Document, Refusal> {
    read_header(lines, schema)?;

    let mut doc = Document::new();
    read_fields(lines, schema.fields, |key, value| {
        doc.push_entry(key, value)
    })?;

    // Each section is an empty line, a header and its keys. The kinds come in the order of the
    // format, and the names of one kind are in strictly ascending byte order.
    let mut previous: Option<(usize, &str)> = None;
    let mut count = 0usize;
    while lines.peek(0)?.is_some() {
        if !matches!(lines.peek(0)?, Some(Line::Empty)) {
            return Err(Refusal::BadFormat);
        }
        lines.advance();
        let Some(Line::Header { kind, name }) = lines.peek(0)? else {
            return Err(Refusal::BadFormat);
        };
        let (index, def) = schema
            .sections
            .iter()
            .enumerate()
            .find(|(_, def)| def.kind == kind)
            .ok_or(Refusal::BadFormat)?;
        match previous {
            Some((last, _)) if index < last => return Err(Refusal::BadFormat),
            Some((last, last_name)) if index == last => {
                if name.as_bytes() <= last_name.as_bytes() {
                    return Err(Refusal::BadFormat);
                }
                count += 1;
            }
            _ => count = 1,
        }
        if count > def.max {
            return Err(Refusal::TooLarge);
        }
        previous = Some((index, name));
        lines.advance();
        let mut section = Section::new(kind, name);
        read_fields(lines, def.fields, |key, value| {
            section.push_entry(key, value)
        })?;
        doc.push_section(section);
    }
    Ok(doc)
}

/// Reads at most `limit` bytes from `reader`: it takes at most `limit` plus one byte, and refuses
/// at once if there is more (C1 3.6).
///
/// # Errors
/// `too_large` if there is more than `limit`, and `internal` if the reader fails.
pub fn read_limited<R: Read>(reader: R, limit: usize) -> Result<Vec<u8>, Refusal> {
    let most = u64::try_from(limit)
        .map_err(|_| Refusal::Internal)?
        .saturating_add(1);
    let mut bytes = Vec::new();
    reader
        .take(most)
        .read_to_end(&mut bytes)
        .map_err(|_| Refusal::Internal)?;
    if bytes.len() > limit {
        Err(Refusal::TooLarge)
    } else {
        Ok(bytes)
    }
}

/// Reads a document from `reader`, taking at most the format's size limit plus one byte.
///
/// # Errors
/// The same as [`read_limited`] and [`parse`].
pub fn read_document<R: Read>(reader: R, schema: &Schema<'_>) -> Result<Document, Refusal> {
    schema.check()?;
    let bytes = read_limited(reader, schema.max_bytes)?;
    parse(&bytes, schema)
}
