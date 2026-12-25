//! The writer of C1 section 3: the one canonical form of a document.

use crate::document::{Document, Fields, Section};
use crate::parse::parse;
use crate::refusal::Refusal;
use crate::rules;
use crate::schema::{Field, Schema};
use crate::types::Value;

/// Writes the keys of one place in the order of the format, and the lines of a key that repeats in
/// theirs. Each value is written, read back under its type and compared, so a value that is not the
/// canonical form of its type is refused here and not written.
fn write_fields(
    out: &mut String,
    fields: &[Field<'_>],
    entries: &[(String, Value)],
) -> Result<(), Refusal> {
    if entries
        .iter()
        .any(|(key, _)| !fields.iter().any(|f| f.name == key))
    {
        return Err(Refusal::BadFormat);
    }
    for field in fields {
        let mut texts: Vec<String> = Vec::new();
        for (_, value) in entries.iter().filter(|(key, _)| key == field.name) {
            let text = value.to_string();
            if field.ty.parse(&text)? != *value {
                return Err(Refusal::BadFormat);
            }
            texts.push(text);
        }
        let missing = texts.is_empty() && !field.optional;
        if missing || (texts.len() > 1 && field.repeat.is_none()) {
            return Err(Refusal::BadFormat);
        }
        if let Some(repeat) = field.repeat {
            // Two lines with the same place stay beside each other, and the reader refuses them below.
            texts.sort_by_cached_key(|text| {
                let part = repeat.part(field.ty, text).ok().flatten();
                part.map(|part| part.as_bytes().to_vec())
            });
        }
        for text in texts {
            out.push_str(field.name);
            out.push_str(" = ");
            out.push_str(&text);
            out.push('\n');
        }
    }
    Ok(())
}

/// Writes a document in the canonical form of a format.
///
/// The keys come out in the order of the format whatever order they were set in, and so do the lines
/// of a key that is sorted. The lines of a key whose order is given keep the order they were added
/// in. The sections come out by kind and then by name. A document that cannot be written in that form is refused:
/// a missing required key, a key the format does not list, a value that is not the canonical form
/// of its type, a section twice, or a limit passed. The output is read back under the same schema
/// before it is returned, so the writer never gives out what the reader would refuse.
///
/// # Errors
/// `bad_format` for a document the format cannot hold, `too_large` over a limit, and `internal`
/// if the schema itself is broken.
pub fn write(doc: &Document, schema: &Schema<'_>) -> Result<Vec<u8>, Refusal> {
    schema.check()?;
    let mut out = format!("format = {}\nversion = {}\n", schema.format, schema.version);
    write_fields(&mut out, schema.fields, doc.entries())?;

    let mut order: Vec<(usize, &Section)> = Vec::with_capacity(doc.all_sections().len());
    for section in doc.all_sections() {
        let index = schema
            .sections
            .iter()
            .position(|def| def.kind == section.kind())
            .ok_or(Refusal::BadFormat)?;
        order.push((index, section));
    }
    order.sort_by(|a, b| (a.0, a.1.name().as_bytes()).cmp(&(b.0, b.1.name().as_bytes())));
    let mut counts = vec![0usize; schema.sections.len()];
    let mut previous: Option<(usize, &str)> = None;
    for &(index, section) in &order {
        let def = schema.sections.get(index).ok_or(Refusal::Internal)?;
        if previous == Some((index, section.name())) {
            return Err(Refusal::BadFormat);
        }
        previous = Some((index, section.name()));
        let count = counts.get_mut(index).ok_or(Refusal::Internal)?;
        *count += 1;
        if *count > def.max {
            return Err(Refusal::TooLarge);
        }
        if !rules::is_name(section.name()) {
            return Err(Refusal::BadFormat);
        }
        out.push_str(&format!("\n[{} {}]\n", def.kind, section.name()));
        write_fields(&mut out, def.fields, section.entries())?;
    }

    let bytes = out.into_bytes();
    parse(&bytes, schema)?;
    Ok(bytes)
}
