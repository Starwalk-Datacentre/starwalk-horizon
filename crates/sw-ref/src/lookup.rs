//! The question to the lookup and its answer (C10 5.1.1), and what a server saw of one source (C10 6.1), as this reader
//! understands their tables.

use std::collections::BTreeSet;

use crate::text::{Doc, Order, Schema, many, opt, req};
use crate::types::{Part, Ty, uint_value};
use crate::v2::{YES, must, schema};

use Order::{Given, Sorted};
use Part::Is;

const ASK: Ty = Ty::Enum(&["digest", "tags", "about"]);
const RESULT: Ty = Ty::Enum(&[
    "ok",
    "not_found",
    "registry_limit",
    "unreachable",
    "too_large",
    "bad_answer",
]);

/// The question: one of three, to one source.
pub static LOOKUP: Schema = schema(
    "starwalk-lookup",
    &[1],
    (1024, 2048),
    &[
        req("ask", ASK),
        req("source", Ty::Source),
        opt("private", YES),
        opt("tag", Ty::Tag),
        opt("digest", Ty::Digest),
    ],
    &[],
);

/// The answer.
pub static FOUND: Schema = schema(
    "starwalk-found",
    &[1],
    (1_048_576, 20_480),
    &[
        req("ask", ASK),
        req("result", RESULT),
        opt("retry", Ty::Range(1, 86_400)),
        opt("digest", Ty::Digest),
        opt("left_out", Ty::Range(1, 4_294_967_295)),
        many("tag", Ty::Tag, Sorted, 20_000),
        many("port", Ty::InnerPort, Given, 64),
        many("folder", Ty::Inside, Sorted, 64),
        opt("made", Ty::Time),
        opt("size_mb", Ty::Uint),
        opt("user", Ty::Who),
        opt("health", Ty::Bool),
        opt("link", Ty::Link),
    ],
    &[],
);

/// What a server saw of one source.
pub static VERSIONS: Schema = schema(
    "starwalk-versions",
    &[1],
    (131_072, 512),
    &[
        req("source", Ty::Source),
        req("looked", Ty::Time),
        req("code", RESULT),
        many(
            "seen",
            Ty::Row(&[Is(Ty::Tag), Is(Ty::Digest), Is(Ty::Time)]),
            Sorted,
            256,
        ),
    ],
    &[],
);

/// Which keys stand beside the first ones: those that must, and those that may.
pub(crate) type Row = (&'static [&'static str], &'static [&'static str]);

pub(crate) fn stands(doc: &Doc, always: &[&str], (must_be, may_be): Row) -> bool {
    let there: BTreeSet<&str> = doc.top_keys().filter(|k| !always.contains(k)).collect();
    must_be.iter().all(|k| there.contains(k))
        && there
            .iter()
            .all(|k| must_be.contains(k) || may_be.contains(k))
}

pub(crate) fn question_rules(doc: &Doc) -> Result<(), &'static str> {
    let row: Row = match doc.get("ask") {
        Some("digest") => (&["tag"], &["private"]),
        Some("about") => (&["digest"], &["private"]),
        // The version that runs today may stand there (revision 33).
        _ => (&[], &["private", "tag"]),
    };
    must(
        stands(doc, &["ask", "source"], row),
        "the keys of the question",
    )
}

pub(crate) fn answer_rules(doc: &Doc) -> Result<(), &'static str> {
    let row: Row = match (doc.get("result"), doc.get("ask")) {
        (Some("ok"), Some("digest")) => (&["digest"], &[]),
        (Some("ok"), Some("tags")) => (&[], &["left_out", "tag"]),
        // Whether it has a check is always said (revision 34).
        (Some("ok"), Some("about")) => (
            &["health"],
            &["port", "folder", "made", "size_mb", "user", "link"],
        ),
        (Some("registry_limit"), _) => (&[], &["retry"]),
        _ => (&[], &[]),
    };
    must(
        stands(doc, &["ask", "result"], row),
        "the keys of the answer",
    )?;
    // By number: twice the number, and one more for UDP, grows from line to line.
    let place = |port: &str| {
        let (number, udp) = match port.split_once('/') {
            Some((number, _)) => (number, 1),
            None => (port, 0),
        };
        uint_value(number).map_or(0, |n| n * 2 + udp)
    };
    let places: Vec<u64> = doc.all("port").map(place).collect();
    must(
        places.iter().zip(places.iter().skip(1)).all(|(a, b)| a < b),
        "ports by number, each once",
    )
}

pub(crate) fn versions_rules(doc: &Doc) -> Result<(), &'static str> {
    let without_time = |line: &str| line.rsplit_once(' ').map(|(pair, _)| pair.to_owned());
    let pairs: BTreeSet<Option<String>> = doc.all("seen").map(without_time).collect();
    must(
        pairs.len() == doc.all("seen").count(),
        "a tag with its content twice",
    )
}

#[cfg(test)]
mod tests {
    use super::FOUND;
    use crate::text::check;

    #[test]
    fn an_answer_holds_so_many_tags_and_no_more() {
        let with = |count: usize| {
            let lines: String = (0..count).map(|n| format!("tag = {n:05}\n")).collect();
            format!("format = starwalk-found\nversion = 1\nask = tags\nresult = ok\n{lines}")
        };
        assert!(check(with(20_000).as_bytes(), &FOUND).is_ok());
        assert!(check(with(20_001).as_bytes(), &FOUND).is_err());
    }
}
