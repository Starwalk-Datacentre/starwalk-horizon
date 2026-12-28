//! The entry points of the fuzz targets `text_parse`, `string` and `line`, and of the ordinary tests that share
//! them.
//!
//! Not part of the format. [`text_parse`] runs arbitrary bytes through the reader under a small set of
//! formats that between them use every type, optional keys, keys that repeat, several kinds of section and other
//! limits, and it checks what must always hold:
//!
//! * the reader returns only `too_large`, `bad_format` or `bad_version`, and `too_large` for
//!   anything over the size limit;
//! * whatever the reader accepts, the writer gives back byte for byte (C1 3.5);
//! * reading the written bytes gives the same document;
//! * a text that a type accepts is the type's own writing of that value.
//!
//! [`string`] asks the same of any text (C1 3.4.1), and [`line`] asks of three texts that a version line gives its
//! tags one order (C1 3.4.2).

use std::cmp::Ordering;

use crate::document::Document;
use crate::parse::parse;
use crate::refusal::Refusal;
use crate::schema::{Field, Order, Schema, SectionKind};
use crate::string::{self as any_text, Place};
use crate::types::{Cell, Scalar, Type, Value};
use crate::version_line::VersionLine;
use crate::write::write;

/// An invariant that broke. The fuzz target turns it into a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The reader returned a code that the reader never returns, or the wrong one for its size.
    Code,
    /// The writer refused a document that the reader had accepted.
    WriteFailed,
    /// The writer's bytes differ from the bytes that were read.
    WriteDiffers,
    /// The reader refused the writer's bytes.
    ReparseFailed,
    /// The reader gave another document for the writer's bytes.
    ReparseDiffers,
    /// A type accepted a text that is not its own writing of the value.
    TypeText,
    /// A text did not come back from its written form, or the form was not plain ASCII.
    AnyText,
    /// A version line gave two tags no order, or another one the other way round.
    LineOrder,
}

const ROW: Type = Type::Row(&[
    Cell::Is(Scalar::Name),
    Cell::Either(Scalar::Registry, Scalar::Source),
    Cell::OrDash(Scalar::Tag),
    Cell::Is(Scalar::Time),
]);
const PATH_ROW: Type = Type::Row(&[Cell::Is(Scalar::Code), Cell::Is(Scalar::Inside)]);
/// Forms that words tell apart, one of them with a string at its end.
const FORMS: Type = Type::Forms(&[
    &[Cell::Word("set"), Cell::Word("-"), Cell::Is(Scalar::Uint)],
    &[
        Cell::Word("set"),
        Cell::Word("wait_days"),
        Cell::OrDash(Scalar::Tag),
        Cell::Named(Scalar::Setting),
    ],
    &[
        Cell::Word("drop"),
        Cell::Is(Scalar::Name),
        Cell::Is(Scalar::Text),
    ],
]);

const EVERY_TYPE: [Field<'static>; 42] = [
    Field::required("t_name", Type::NAME),
    Field::optional("t_id", Type::ID),
    Field::optional("t_digest", Type::DIGEST),
    Field::optional("t_uint", Type::UINT),
    Field::optional("t_time", Type::TIME),
    Field::optional("t_bool", Type::BOOL),
    Field::optional("t_port", Type::PORT),
    Field::optional("t_text", Type::TEXT),
    Field::optional("t_registry", Type::REGISTRY),
    Field::optional("t_image", Type::IMAGE),
    Field::optional("t_keyfp", Type::KEYFP),
    Field::optional("t_code", Type::CODE),
    Field::optional("t_version", Type::VERSION),
    Field::optional("t_host", Type::HOST),
    Field::optional("t_pubkey", Type::PUBKEY),
    Field::optional("t_health", Type::HEALTH),
    Field::optional("l_name", Type::List(Scalar::Name)),
    Field::optional("l_uint", Type::List(Scalar::Uint)),
    Field::optional("s_name", Type::Star(Scalar::Name)),
    Field::optional("s_registry", Type::Star(Scalar::Registry)),
    Field::optional("t_string", Type::STRING),
    Field::optional("t_source", Type::SOURCE),
    Field::optional("t_tag", Type::TAG),
    Field::optional("t_line", Type::LINE),
    Field::optional("t_dockerid", Type::DOCKERID),
    Field::optional("t_alias", Type::ALIAS),
    Field::optional("t_setting", Type::SETTING),
    Field::optional("t_inside", Type::INSIDE),
    Field::optional("t_folder", Type::FOLDER),
    Field::optional("t_who", Type::WHO),
    Field::optional("t_link", Type::LINK),
    Field::optional("t_inner_port", Type::INNER_PORT),
    Field::optional("t_moment", Type::MOMENT),
    Field::optional("t_device", Type::DEVICE),
    Field::optional("n_folder", Type::Set(Scalar::Folder)),
    Field::optional("n_name", Type::Set(Scalar::Name)),
    Field::optional("r_word", Type::STRING).repeated(Order::Given, 4),
    Field::optional("r_name", Type::NAME).repeated(Order::Sorted, 3),
    Field::optional("r_row", ROW).repeated(Order::Sorted, 3),
    Field::optional("r_path", PATH_ROW).repeated(Order::SortedBy(1), 3),
    Field::optional("r_setting", Type::Named(Scalar::Setting)).repeated(Order::SortedBy(0), 3),
    Field::optional("r_forms", FORMS).repeated(Order::Given, 3),
];

const ITEM: [Field<'static>; 2] = [
    Field::required("first", Type::NAME),
    Field::optional("second", Type::UINT),
];

const SECTIONS: [SectionKind<'static>; 3] = [
    SectionKind::new("item", 4, &ITEM),
    SectionKind::new("note", 3, &[]),
    SectionKind::new("tail", 2, &ITEM),
];

const SMALL_FIELDS: [Field<'static>; 1] = [Field::required("n", Type::UINT)];
const LONG_FIELDS: [Field<'static>; 2] = [
    Field::required("n", Type::UINT).repeated(Order::Sorted, 32768),
    Field::optional("v", Type::Named(Scalar::Setting)).repeated(Order::SortedBy(0), 512),
];
const SMALL_SECTION: [Field<'static>; 1] = [Field::optional("v", Type::BOOL)];
const SMALL_SECTIONS: [SectionKind<'static>; 1] = [SectionKind::new("s", 2, &SMALL_SECTION)];

fn catalog() -> [Schema<'static>; 4] {
    [
        Schema::new("starwalk-fuzz", 1, &EVERY_TYPE, &SECTIONS),
        // Higher limits, as some contracts set for their own documents.
        Schema::new("starwalk-fuzz-long", 1, &LONG_FIELDS, &[])
            .with_max_lines(32768)
            .with_max_line(16640),
        // Lower limits, as the contracts set for their own documents.
        Schema::new("starwalk-fuzz-small", 2, &SMALL_FIELDS, &SMALL_SECTIONS)
            .with_max_bytes(200)
            .with_max_lines(6)
            .with_max_line(80),
        Schema::new("starwalk-fuzz-empty", 1, &[], &[]),
    ]
}

fn check_schema(data: &[u8], schema: &Schema<'_>) -> Result<(), Fault> {
    let doc: Document = match parse(data, schema) {
        Ok(doc) => doc,
        Err(Refusal::TooLarge) => return Ok(()),
        Err(Refusal::BadFormat | Refusal::BadVersion) if data.len() <= schema.max_bytes => {
            return Ok(());
        }
        Err(_) => return Err(Fault::Code),
    };
    let written = write(&doc, schema).map_err(|_| Fault::WriteFailed)?;
    if written != data {
        return Err(Fault::WriteDiffers);
    }
    match parse(&written, schema) {
        Ok(again) if again == doc => Ok(()),
        Ok(_) => Err(Fault::ReparseDiffers),
        Err(_) => Err(Fault::ReparseFailed),
    }
}

fn check_types(data: &[u8]) -> Result<(), Fault> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(());
    };
    let shapes = [ROW, PATH_ROW, Type::Named(Scalar::Setting), FORMS];
    let types = Scalar::ALL.into_iter().flat_map(|scalar| {
        let list = [Type::Scalar(scalar), Type::List(scalar)];
        list.into_iter()
            .chain([Type::Star(scalar), Type::Set(scalar)])
    });
    for ty in types.chain(shapes) {
        if let Ok(value) = ty.parse(text)
            && value.to_string() != text
        {
            return Err(Fault::TypeText);
        }
    }
    Ok(())
}

/// Runs arbitrary bytes through the reader and the writer and checks the invariants above.
///
/// Each format is tried twice: with the bytes as they are, and with the bytes after that
/// format's own first two lines, so that the fuzzer reaches the parts behind the header.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn text_parse(data: &[u8]) -> Result<(), Fault> {
    check_types(data)?;
    for schema in catalog() {
        check_schema(data, &schema)?;
        let mut prefixed =
            format!("format = {}\nversion = {}\n", schema.format, schema.version).into_bytes();
        prefixed.extend_from_slice(data);
        check_schema(&prefixed, &schema)?;
    }
    Ok(())
}

/// Reads arbitrary bytes as a text and as a written form, by itself and after a name (C1 3.4.1).
///
/// # Errors
/// [`Fault::AnyText`] when a text does not come back from its written form, when the form is not plain ASCII with no
/// space at an end, or when a second form of a text is read.
pub fn string(data: &[u8]) -> Result<(), Fault> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(());
    };
    for place in [Place::Alone, Place::AfterName] {
        let written = any_text::write(text, place);
        let plain = written.bytes().all(|b| (0x20..=0x7e).contains(&b))
            && !written.starts_with(' ')
            && !written.ends_with(' ')
            && (place == Place::AfterName || !written.is_empty());
        // A zero character is the only one that has no form.
        let back = any_text::read(&written, place);
        if !plain || back.is_some() == text.contains('\0') || back.is_some_and(|b| b != text) {
            return Err(Fault::AnyText);
        }
        if let Some(read) = any_text::read(text, place)
            && any_text::write(&read, place) != text
        {
            return Err(Fault::AnyText);
        }
    }
    Ok(())
}

/// Reads the first line of the input as a version line and the others as tags (C1 3.4.2).
///
/// # Errors
/// [`Fault::TypeText`] when the line is not its own writing, and [`Fault::LineOrder`] when the tags in it have no
/// order, more than one, or an order that depends on which is asked first.
pub fn line(data: &[u8]) -> Result<(), Fault> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(());
    };
    let mut texts = text.split('\n');
    let Some(line) = texts.next().and_then(VersionLine::parse) else {
        return Ok(());
    };
    if Type::LINE.parse(line.as_str()) != Ok(Value::Line(line.clone())) {
        return Err(Fault::TypeText);
    }
    let tags: Vec<&str> = texts.take(4).collect();
    for a in &tags {
        let own = line.compare(a, a);
        // A tag that is in the line has the plain text of the line in it, and a line of one tag holds only itself.
        let shape = !line.is_one_tag() || *a == line.as_str();
        if own != line.holds(a).then_some(Ordering::Equal) || (own.is_some() && !shape) {
            return Err(Fault::LineOrder);
        }
        for b in &tags {
            let order = line.compare(a, b);
            let both = line.holds(a) && line.holds(b);
            if order.is_some() != both
                || order.map(Ordering::reverse) != line.compare(b, a)
                || (order == Some(Ordering::Equal)) != (both && a == b)
            {
                return Err(Fault::LineOrder);
            }
            // Higher than one that is higher: then higher than both.
            let above = |c: &&&str| line.compare(b, c) == Some(Ordering::Greater);
            if order == Some(Ordering::Greater)
                && !tags
                    .iter()
                    .filter(above)
                    .all(|c| line.compare(a, c) == Some(Ordering::Greater))
            {
                return Err(Fault::LineOrder);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{catalog, line, string, text_parse};

    #[test]
    fn the_catalog_schemas_are_valid() {
        for schema in catalog() {
            assert_eq!(schema.check(), Ok(()), "{}", schema.format);
        }
    }

    #[test]
    fn a_few_inputs_hold_the_invariants() {
        let inputs: [&[u8]; 11] = [
            b"",
            b"\n",
            b"format = starwalk-fuzz\n",
            b"format = starwalk-fuzz\nversion = 1\nt_name = web-1\n",
            b"format = starwalk-fuzz\nversion = 1\nt_name = web-1\nt_uint = 7\nl_uint = 1,2\ns_name = *\n\n[item a]\nfirst = x\n\n[note a]\n\n[note b]\n",
            b"format = starwalk-fuzz\nversion = 1\nt_name = web-1\n\n",
            b"format = starwalk-fuzz\r\nversion = 1\r\n",
            b"format = starwalk-fuzz-small\nversion = 2\nn = 5\n\n[s x]\nv = yes\n",
            b"\xff\xfe\x00 = ",
            b"t_name = web-1\nt_line = 16.*-alpine\nn_name = none\nr_word = a\nr_word = a\nr_name = a\nr_name = b\nr_path = x /b\nr_path = a /c d\nr_setting = A=\nr_setting = B=\\s\n",
            b"n = 1\nn = 10\nn = 2\nv = A=\\u{e9}\n",
        ];
        for input in inputs {
            assert_eq!(text_parse(input), Ok(()), "{input:?}");
        }
    }

    #[test]
    fn a_few_texts_and_lines_hold_the_invariants() {
        let texts: [&[u8]; 8] = [
            b"",
            b" ",
            b"a\0b",
            b"\\e",
            b"\\u{e9}",
            b"\\u{0}",
            "gr\u{fc}n \r\n".as_bytes(),
            b"\xff",
        ];
        for text in texts {
            assert_eq!(string(text), Ok(()), "{text:?}");
        }
        let lines: [&[u8]; 6] = [
            b"",
            b"nightly\nnightly\nother",
            b"16.*-alpine\n16.9-alpine\n16.10-alpine\n16.010-alpine\n16.x-alpine",
            b"*.*.*\n2026.11.1\n2026.9.9\n1.2\n1.2.3",
            b"**\n1",
            b"v*\nv1\nv01\nv001\nv2",
        ];
        for input in lines {
            assert_eq!(line(input), Ok(()), "{input:?}");
        }
    }
}
