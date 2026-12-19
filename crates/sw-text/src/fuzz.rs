//! The entry point of the `text_parse` fuzz target, and of the ordinary test that shares it.
//!
//! Not part of the format. It runs arbitrary bytes through the reader under a small set of
//! formats that between them use every type, optional keys, several kinds of section and lower
//! limits, and it checks what must always hold:
//!
//! * the reader returns only `too_large`, `bad_format` or `bad_version`, and `too_large` for
//!   anything over the size limit;
//! * whatever the reader accepts, the writer gives back byte for byte (C1 3.5);
//! * reading the written bytes gives the same document;
//! * a text that a type accepts is the type's own writing of that value.

use crate::document::Document;
use crate::parse::parse;
use crate::refusal::Refusal;
use crate::schema::{Field, Schema, SectionKind};
use crate::types::{Scalar, Type};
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
}

const EVERY_TYPE: [Field<'static>; 20] = [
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
const SMALL_SECTION: [Field<'static>; 1] = [Field::optional("v", Type::BOOL)];
const SMALL_SECTIONS: [SectionKind<'static>; 1] = [SectionKind::new("s", 2, &SMALL_SECTION)];

fn catalog() -> [Schema<'static>; 3] {
    [
        Schema::new("starwalk-fuzz", 1, &EVERY_TYPE, &SECTIONS),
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
    for scalar in Scalar::ALL {
        for ty in [Type::Scalar(scalar), Type::List(scalar), Type::Star(scalar)] {
            if let Ok(value) = ty.parse(text)
                && value.to_string() != text
            {
                return Err(Fault::TypeText);
            }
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

#[cfg(test)]
mod tests {
    use super::{catalog, text_parse};

    #[test]
    fn the_catalog_schemas_are_valid() {
        for schema in catalog() {
            assert_eq!(schema.check(), Ok(()), "{}", schema.format);
        }
    }

    #[test]
    fn a_few_inputs_hold_the_invariants() {
        let inputs: [&[u8]; 9] = [
            b"",
            b"\n",
            b"format = starwalk-fuzz\n",
            b"format = starwalk-fuzz\nversion = 1\nt_name = web-1\n",
            b"format = starwalk-fuzz\nversion = 1\nt_name = web-1\nt_uint = 7\nl_uint = 1,2\ns_name = *\n\n[item a]\nfirst = x\n\n[note a]\n\n[note b]\n",
            b"format = starwalk-fuzz\nversion = 1\nt_name = web-1\n\n",
            b"format = starwalk-fuzz\r\nversion = 1\r\n",
            b"format = starwalk-fuzz-small\nversion = 2\nn = 5\n\n[s x]\nv = yes\n",
            b"\xff\xfe\x00 = ",
        ];
        for input in inputs {
            assert_eq!(text_parse(input), Ok(()), "{input:?}");
        }
    }
}
