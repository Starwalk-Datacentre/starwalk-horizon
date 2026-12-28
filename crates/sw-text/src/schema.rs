//! A format as data: its keys in order, its section kinds in order, and its own limits.
//!
//! The order of keys is part of the format (C1 3.3), so the reader and the writer are driven by
//! a `Schema`. A later crate describes each document of C2 to C10 as one `Schema`.

use crate::limits::{
    HIGHEST_DOCUMENT_LINES, HIGHEST_LINE_BYTES, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_LINES,
    MAX_LINE_BYTES,
};
use crate::refusal::Refusal;
use crate::rules;
use crate::types::Type;

/// The order in which the lines of a key that repeats stand (C1 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// By the bytes of the value, as it is written. No two are equal.
    Sorted,
    /// By the bytes of one part of the value, counted from 0: a part of a row, or the name before an equals sign.
    /// No two lines have the same part.
    SortedBy(usize),
    /// The order has a meaning, as in the words of a command. Two lines may be equal.
    Given,
}

/// How a key repeats: the order of its lines, and the most there may be. More is `too_large`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Repeat {
    /// The order.
    pub order: Order,
    /// The most lines of this key in one place.
    pub max: usize,
}

impl Repeat {
    /// The part of a value that decides its place among the lines of its key, or `None` when the order is given.
    pub(crate) fn part(self, ty: Type, text: &str) -> Result<Option<&str>, Refusal> {
        let part = match self.order {
            Order::Given => return Ok(None),
            Order::Sorted => None,
            Order::SortedBy(part) => Some(part),
        };
        ty.part(text, part).map(Some).ok_or(Refusal::Internal)
    }
}

/// One key of a format: its name, its type, whether it may be left out, and how it repeats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field<'a> {
    /// The key, `[a-z][a-z0-9_]{0,31}`.
    pub name: &'a str,
    /// What its value must be.
    pub ty: Type,
    /// An optional key appears only when it is set.
    pub optional: bool,
    /// How the key repeats. `None` for a key that stands once.
    pub repeat: Option<Repeat>,
}

impl<'a> Field<'a> {
    /// A key that must be there.
    #[must_use]
    pub const fn required(name: &'a str, ty: Type) -> Self {
        Field {
            name,
            ty,
            optional: false,
            repeat: None,
        }
    }

    /// A key that appears only when it is set.
    #[must_use]
    pub const fn optional(name: &'a str, ty: Type) -> Self {
        Field {
            name,
            ty,
            optional: true,
            repeat: None,
        }
    }

    /// The same key, but it repeats, with at most `max` lines in this order. A key that is required then has at least
    /// one line.
    #[must_use]
    pub const fn repeated(mut self, order: Order, max: usize) -> Self {
        self.repeat = Some(Repeat { order, max });
        self
    }

    /// Whether the key repeats in a way that its type allows.
    fn repeats_well(&self) -> bool {
        self.repeat.is_none_or(|repeat| {
            repeat.max >= 1
                && match repeat.order {
                    Order::Sorted | Order::Given => true,
                    Order::SortedBy(part) => self.ty.has_part(part),
                }
        })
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
/// The limits start at the ones of C1 section 3.6. A contract sets its own: it may lower them, and it may raise the
/// lines and the bytes of a line. No format is over 1 MiB.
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

    /// The same format with the size of a document that its contract sets.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// The same format with the number of lines that its contract sets.
    #[must_use]
    pub const fn with_max_lines(mut self, max_lines: usize) -> Self {
        self.max_lines = max_lines;
        self
    }

    /// The same format with the length of a line that its contract sets.
    #[must_use]
    pub const fn with_max_line(mut self, max_line: usize) -> Self {
        self.max_line = max_line;
        self
    }

    /// Checks that the schema itself can be used: names of the right form with none twice, types and orders that
    /// fit together, and limits that are not above the highest that a contract sets. The reader and the writer call
    /// this first.
    ///
    /// # Errors
    /// `internal`: a broken schema is a fault of the program that holds it, not of any input.
    pub fn check(&self) -> Result<(), Refusal> {
        let limits_ok = (1..=MAX_DOCUMENT_BYTES).contains(&self.max_bytes)
            && (2..=HIGHEST_DOCUMENT_LINES).contains(&self.max_lines)
            && (1..=HIGHEST_LINE_BYTES).contains(&self.max_line);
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

/// Every name has the form of a key, is there once, and is not one of `reserved`. Every type can be used.
fn fields_ok(fields: &[Field<'_>], reserved: &[&str]) -> bool {
    fields.iter().enumerate().all(|(i, field)| {
        rules::is_key(field.name)
            && !reserved.contains(&field.name)
            && field.ty.is_sound()
            && field.repeats_well()
            && !fields.iter().take(i).any(|other| other.name == field.name)
    })
}

#[cfg(test)]
mod tests {
    use super::{Field, Order, Schema, SectionKind};
    use crate::refusal::Refusal;
    use crate::types::{Cell, Scalar, Type};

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
    fn a_key_may_repeat_and_a_contract_may_set_higher_limits() {
        const ROW: Type = Type::Row(&[
            Cell::Is(Scalar::Name),
            Cell::OrDash(Scalar::Tag),
            Cell::Either(Scalar::Registry, Scalar::Source),
            Cell::Is(Scalar::Inside),
        ]);
        let fields = [
            Field::required("a", Type::ID).repeated(Order::Sorted, 1),
            Field::optional("b", ROW).repeated(Order::SortedBy(3), 64),
            Field::optional("c", Type::Named(Scalar::Setting)).repeated(Order::SortedBy(0), 512),
            Field::optional("d", Type::STRING).repeated(Order::Given, 512),
        ];
        let schema = Schema::new("starwalk-test", 1, &fields, &[])
            .with_max_lines(32768)
            .with_max_line(16640);
        assert_eq!(schema.check(), Ok(()));
    }

    #[test]
    fn a_broken_shape_or_order_is_an_internal_fault() {
        const DASH: Type = Type::Row(&[Cell::Is(Scalar::Name), Cell::OrDash(Scalar::Text)]);
        const SPACE: Type = Type::Row(&[Cell::Is(Scalar::Folder), Cell::Is(Scalar::Name)]);
        const TEXT: Type = Type::Row(&[Cell::Is(Scalar::Name), Cell::Is(Scalar::Text)]);
        const EITHER: Type = Type::Row(&[
            Cell::Is(Scalar::Name),
            Cell::Either(Scalar::Name, Scalar::Folder),
        ]);
        const ONE: Type = Type::Row(&[Cell::Is(Scalar::Name)]);
        const PAIR: Type = Type::Row(&[Cell::Is(Scalar::Name), Cell::Is(Scalar::Time)]);
        let one = |field: Field<'static>| Schema::new("starwalk-test", 1, &[field], &[]).check();
        for ty in [DASH, SPACE, TEXT, EITHER, ONE, Type::Row(&[])] {
            assert_eq!(
                one(Field::required("a", ty)),
                Err(Refusal::Internal),
                "{ty}"
            );
        }
        // `*` means everything in a star, so it cannot be a value too.
        for item in [Scalar::Line, Scalar::Text, Scalar::String] {
            let field = Field::required("a", Type::Star(item));
            assert_eq!(one(field), Err(Refusal::Internal), "{item}");
        }
        // Any type whose values could hold the equals sign itself.
        assert_eq!(
            one(Field::required("a", Type::Named(Scalar::Text))),
            Err(Refusal::Internal)
        );
        for (ty, order, max) in [
            (Type::ID, Order::Sorted, 0),
            (Type::ID, Order::Given, 0),
            (Type::ID, Order::SortedBy(0), 1),
            (PAIR, Order::SortedBy(2), 1),
            (Type::Named(Scalar::Setting), Order::SortedBy(1), 1),
        ] {
            let field = Field::required("a", ty).repeated(order, max);
            assert_eq!(one(field), Err(Refusal::Internal), "{ty} {order:?} {max}");
        }
        assert_eq!(
            one(Field::required("a", PAIR).repeated(Order::SortedBy(1), 1)),
            Ok(())
        );
    }

    #[test]
    fn forms_differ_in_a_word() {
        const NAME: Cell = Cell::Is(Scalar::Name);
        const SETTING: Cell = Cell::Named(Scalar::Setting);
        const SET: Cell = Cell::Word("set");
        const DROP: Cell = Cell::Word("drop");
        const GOOD: Type = Type::Forms(&[
            &[SET, Cell::Word("-"), Cell::Is(Scalar::Text)],
            &[SET, Cell::Word("wait_days"), SETTING],
            &[DROP, NAME],
        ]);
        let broken = [
            // One is the start of the other, or the words stand in different places.
            Type::Forms(&[&[SET, NAME], &[SET, NAME, NAME]]),
            Type::Forms(&[&[SET, NAME], &[NAME, DROP]]),
            // One part alone, something after a part with spaces, a word that is none, a name that holds the sign.
            Type::Forms(&[&[SET]]),
            Type::Forms(&[&[SET, SETTING, NAME]]),
            Type::Forms(&[&[SET, Cell::Is(Scalar::Text), NAME]]),
            Type::Forms(&[&[Cell::Word("two words"), NAME]]),
            Type::Forms(&[&[SET, Cell::Named(Scalar::Text)]]),
            Type::Forms(&[&[SET, Cell::OrDash(Scalar::Text)]]),
            // Neither belongs in a row.
            Type::Row(&[SET, NAME]),
            Type::Row(&[NAME, SETTING]),
        ];
        let check = |ty, order| {
            let field = Field::required("a", ty).repeated(order, 3);
            Schema::new("starwalk-test", 1, &[field], &[]).check()
        };
        assert_eq!(check(GOOD, Order::Given), Ok(()));
        assert_eq!(check(GOOD, Order::Sorted), Ok(()));
        assert_eq!(check(GOOD, Order::SortedBy(0)), Err(Refusal::Internal));
        for ty in broken {
            assert_eq!(check(ty, Order::Given), Err(Refusal::Internal), "{ty}");
        }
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
            Schema::new("starwalk-test", 1, &[], &[]).with_max_lines(32769),
            Schema::new("starwalk-test", 1, &[], &[]).with_max_line(0),
            Schema::new("starwalk-test", 1, &[], &[]).with_max_line(16641),
        ];
        for (i, schema) in cases.iter().enumerate() {
            assert_eq!(schema.check(), Err(Refusal::Internal), "case {i}");
        }
    }
}
