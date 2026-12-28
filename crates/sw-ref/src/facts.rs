//! What a server found out when it was asked (C6 7.2), as this reader understands the table. It has the answer about an
//! image. The other two kinds come with the parts that ask for them.

use crate::lookup::{Row, stands};
use crate::text::{Doc, Order, Schema, many, opt, req};
use crate::types::{Part, Ty, higher_in_line};
use crate::v2::{must, schema};

use Order::Sorted;
use Part::Is;

/// C6 7.2, the first table and the row `image` of the second.
pub static FACTS: Schema = schema(
    "starwalk-facts",
    &[1],
    (262_144, 8192),
    &[
        req("node", Ty::Name),
        req("id", Ty::Id),
        req("time", Ty::Time),
        req("kind", Ty::Enum(&["image"])),
        req("code", Ty::Code),
        req("source", Ty::Source),
        req("asked", Ty::Tag),
        opt("line", Ty::Line),
        opt("tag", Ty::Tag),
        opt("digest", Ty::Digest),
        opt("made", Ty::Time),
        opt("first_seen", Ty::Time),
        opt("size_mb", Ty::Uint),
        many("port", Ty::InnerPort, Sorted, 64),
        many("data", Ty::Inside, Sorted, 64),
        opt("user", Ty::Who),
        opt("health", Ty::Bool),
        opt("link", Ty::Link),
        opt(
            "before",
            Ty::Row(&[Is(Ty::Tag), Is(Ty::Digest), Is(Ty::Time)]),
        ),
    ],
    &[],
);

const ALWAYS: [&str; 7] = ["node", "id", "time", "kind", "code", "source", "asked"];

pub(crate) fn rules(doc: &Doc) -> Result<(), &'static str> {
    let row: Row = match doc.get("code") {
        Some("ok") => (
            &["tag", "digest", "first_seen", "health"],
            &[
                "line", "made", "size_mb", "port", "data", "user", "link", "before",
            ],
        ),
        _ => (&[], &[]),
    };
    must(stands(doc, &ALWAYS, row), "the keys of the answer")?;
    let before: Vec<&str> = doc
        .get("before")
        .map(|row| row.split(' ').collect())
        .unwrap_or_default();
    let Some(line) = doc.get("line") else {
        return must(before.is_empty(), "a version before, and no line");
    };
    let in_line = |tag: Option<&str>| tag.is_none_or(|t| higher_in_line(line, t, t).is_some());
    must(
        in_line(doc.get("tag")) && in_line(before.first().copied()),
        "a version that is not in its line",
    )?;
    must(
        before.is_empty() || before.get(1).copied() != doc.get("digest"),
        "the version before is this one",
    )
}
