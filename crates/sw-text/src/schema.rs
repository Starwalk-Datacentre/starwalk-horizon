//! A format as data: its keys in order, its section kinds in order, and its own lower limits.
//!
//! The order of keys is part of the format (C1 3.3), so the reader and the writer are driven by
//! a `Schema`. A later crate describes each document of C2 to C9 as one `Schema`.

use crate::limits::{MAX_DOCUMENT_BYTES, MAX_DOCUMENT_LINES, MAX_LINE_BYTES};
use crate::refusal::Refusal;
use crate::rules;
use crate::types::Type;

/// One key of a format: its name, its type and whether it may be left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field<'a> {
    /// The key, `[a-z][a-z0-9_]{0,31}`.
    pub name: &'a str,
    /// What its value must be.
    pub ty: Type,
    /// An optional key appears only when it is set.
    pub optional: bool,
}

impl<'a> Field<'a> {
    /// A key that must be there.
    #[must_use]
    pub const fn required(name: &'a str, ty: Type) -> Self {
        Field {
            name,
            ty,
            optional: false,
        }
    }

    /// A key that appears only when it is set.
    #[must_use]
    pub const fn optional(name: &'a str, ty: Type) -> Self {
        Field {
            name,
            ty,
            optional: true,
        }
    }
}

/// One kind of section: `[kind name]` and its keys, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionKind<'a> {
    /// The kind, `[a-z][a-z0-9_]{0,31}`.
    pub kind: &'a str,
    /// The most sections of this kind in one document. More is `too_large`.
    pub max: usize,
    /// The keys of one section, in order.
    pub fields: &'a [Field<'a>],
}

impl<'a> SectionKind<'a> {
    /// A kind of section with at most `max` sections and these keys.
    #[must_use]
    pub const fn new(kind: &'a str, max: usize, fields: &'a [Field<'a>]) -> Self {
        SectionKind { kind, max, fields }
    }
}

/// A format: everything the reader and the writer need to know about one version of a document.
///
/// The limits start at the ones of C1 section 3.6. A format may only lower them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schema<'a> {
    /// The `format` line, a `name` such as `starwalk-intent`.
    pub format: &'a str,
    /// The `version` line. A document of any other version is `bad_version`.
    pub version: u32,
    /// The most bytes in a document of this format.
    pub max_bytes: usize,
    /// The most lines in a document of this format.
    pub max_lines: usize,
    /// The most bytes in a line of this format, counting its LF.
    pub max_line: usize,
    /// The keys after `version`, in order.
    pub fields: &'a [Field<'a>],
    /// The section kinds, in order.
    pub sections: &'a [SectionKind<'a>],
}

impl<'a> Schema<'a> {
    /// A format with the limits of C1 section 3.6.
    #[must_use]
    pub const fn new(
        format: &'a str,
        version: u32,
        fields: &'a [Field<'a>],
        sections: &'a [SectionKind<'a>],
    ) -> Self {
        Schema {
            format,
            version,
            max_bytes: MAX_DOCUMENT_BYTES,
            max_lines: MAX_DOCUMENT_LINES,
            max_line: MAX_LINE_BYTES,
            fields,
            sections,
        }
    }

    /// The same format with a lower limit on the size of a document.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// The same format with a lower limit on the number of lines.
    #[must_use]
    pub const fn with_max_lines(mut self, max_lines: usize) -> Self {
        self.max_lines = max_lines;
        self
    }

    /// The same format with a lower limit on the length of a line.
    #[must_use]
    pub const fn with_max_line(mut self, max_line: usize) -> Self {
        self.max_line = max_line;
        self
    }

    /// Checks that the schema itself can be used: names of the right form with no repeats, and
    /// limits that are not above those of C1. The reader and the writer call this first.
    ///
    /// # Errors
    /// `internal`: a broken schema is a fault of the program that holds it, not of any input.
    pub fn check(&self) -> Result<(), Refusal> {
        let limits_ok = (1..=MAX_DOCUMENT_BYTES).contains(&self.max_bytes)
            && (2..=MAX_DOCUMENT_LINES).contains(&self.max_lines)
            && (1..=MAX_LINE_BYTES).contains(&self.max_line);
        let top_ok = rules::is_name(self.format) && fields_ok(self.fields, &["format", "version"]);
        let kinds_ok = self.sections.iter().enumerate().all(|(i, kind)| {
            rules::is_key(kind.kind)
                && kind.max >= 1
                && fields_ok(kind.fields, &[])
                && !self
                    .sections
                    .iter()
                    .take(i)
                    .any(|other| other.kind == kind.kind)
        });
        if limits_ok && top_ok && kinds_ok {
            Ok(())
        } else {
            Err(Refusal::Internal)
        }
    }
}

/// Every name has the form of a key, appears once, and is not one of `reserved`.
fn fields_ok(fields: &[Field<'_>], reserved: &[&str]) -> bool {
    fields.iter().enumerate().all(|(i, field)| {
        rules::is_key(field.name)
            && !reserved.contains(&field.name)
            && !fields.iter().take(i).any(|other| other.name == field.name)
    })
}

#[cfg(test)]
mod tests {
    use super::{Field, Schema, SectionKind};
    use crate::refusal::Refusal;
    use crate::types::Type;

    const FIELDS: [Field<'static>; 2] = [
        Field::required("id", Type::ID),
        Field::optional("note", Type::TEXT),
    ];

    #[test]
    fn a_good_schema_passes() {
        let sections = [SectionKind::new("item", 3, &FIELDS)];
        assert_eq!(
            Schema::new("starwalk-test", 1, &FIELDS, &sections).check(),
            Ok(())
        );
    }

    #[test]
    fn a_broken_schema_is_an_internal_fault() {
        let bad_kind = [SectionKind::new("Item", 3, &[])];
        let zero_max = [SectionKind::new("item", 0, &[])];
        let twice = [
            SectionKind::new("item", 1, &[]),
            SectionKind::new("item", 1, &[]),
        ];
        let dup = [
            Field::required("a", Type::ID),
            Field::optional("a", Type::ID),
        ];
        let reserved = [Field::required("version", Type::ID)];
        let upper = [Field::required("A", Type::ID)];
        let cases = [
            Schema::new("Starwalk", 1, &[], &[]),
            Schema::new("starwalk-test", 1, &dup, &[]),
            Schema::new("starwalk-test", 1, &reserved, &[]),
            Schema::new("starwalk-test", 1, &upper, &[]),
            Schema::new("starwalk-test", 1, &[], &bad_kind),
            Schema::new("starwalk-test", 1, &[], &zero_max),
            Schema::new("starwalk-test", 1, &[], &twice),
            Schema::new("starwalk-test", 1, &[], &[]).with_max_bytes(0),
            Schema::new("starwalk-test", 1, &[], &[]).with_max_bytes(1024 * 1024 + 1),
            Schema::new("starwalk-test", 1, &[], &[]).with_max_lines(1),
            Schema::new("starwalk-test", 1, &[], &[]).with_max_lines(2049),
            Schema::new("starwalk-test", 1, &[], &[]).with_max_line(0),
            Schema::new("starwalk-test", 1, &[], &[]).with_max_line(1101),
        ];
        for (i, schema) in cases.iter().enumerate() {
            assert_eq!(schema.check(), Err(Refusal::Internal), "case {i}");
        }
    }
}
