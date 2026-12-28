//! What a person chose for an app on a page (C8 5), as this reader understands the two tables. A change is read word by
//! word: what the third word says decides what may stand around it.

use std::collections::BTreeSet;

use crate::text::{Doc, Order, Schema, many, opt, req};
use crate::types::{Ty, check};
use crate::v2::{must, schema};

/// C8 5, the first table.
pub static CHANGES: Schema = schema(
    "starwalk-changes",
    &[1],
    (65_536, 512),
    &[
        req("node", Ty::Name),
        req("app", Ty::Name),
        opt("approval", Ty::Digest),
        req("by", Ty::Name),
        req("time", Ty::Time),
        many("change", Ty::Chosen, Order::Given, 256),
    ],
    &[],
);

/// C8 5, the ten words of `access`.
const ACCESS: Ty = Ty::Named(&[
    "all-rights",
    "containers",
    "docker",
    "graphics",
    "home",
    "serial",
    "server-docker",
    "server-network",
    "tuner",
    "vpn",
]);

/// The first three words of a change, and what is left. Nothing is left when no space comes after the third.
fn words(line: &str) -> Option<(&str, &str, &str, Option<&str>)> {
    let (verb, rest) = line.split_once(' ')?;
    let (of, rest) = rest.split_once(' ')?;
    Some(match rest.split_once(' ') {
        Some((key, value)) => (verb, of, key, Some(value)),
        None => (verb, of, rest, None),
    })
}

/// C8 5, the second table, row by row.
pub(crate) fn is_change(line: &str) -> bool {
    let Some((verb, of, key, value)) = words(line) else {
        return false;
    };
    let is = |ty: Ty| value.is_some_and(|value| check(ty, value));
    let nothing = value.is_none();
    let app = of == "-";
    let container = check(Ty::Name, of);
    match (verb, key) {
        ("set", "updates") => app && is(Ty::Enum(&["touch", "show", "self"])),
        ("set", "wait_days") => app && is(Ty::Range(0, 30)),
        ("set", "memory_mb" | "cpu_millis") => app && is(Ty::Range(1, 4_294_967_295)),
        ("drop", "memory_mb" | "cpu_millis") => app && nothing,
        ("set", "setting") => container && is(Ty::Assigned),
        ("drop", "setting") => container && is(Ty::Setting),
        ("set" | "drop", "access") => container && is(ACCESS),
        ("set", "image") => container && is(Ty::Text),
        ("set", "port") => container && is(Ty::InnerPort),
        ("set", "data") => container && is(Ty::Inside),
        _ => false,
    }
}

/// C1 3.6: what counts as a value, and what as a string of its own. Only the text of a setting is a string.
pub(crate) fn measured(line: &str) -> (&str, &str) {
    match words(line) {
        Some(("set", _, "setting", Some(value))) if value.contains('=') => {
            line.split_once('=').unwrap_or((line, ""))
        }
        _ => (line, ""),
    }
}

pub(crate) fn rules(doc: &Doc) -> Result<(), &'static str> {
    let of_a_new_app = |key: &str| ["image", "port", "data"].contains(&key);
    let mut things = BTreeSet::new();
    for line in doc.all("change") {
        let (_, of, key, value) = words(line).ok_or("no change")?;
        must(
            !(doc.has("approval") && of_a_new_app(key)),
            "a part of a new app, for one that is there",
        )?;
        // There may be many of these four in a container. Of everything else there is one.
        let which = match key {
            "setting" => value.and_then(|value| value.split('=').next()),
            "access" | "port" | "data" => value,
            _ => None,
        };
        must(things.insert((of, key, which)), "a thing twice")?;
    }
    must(!things.is_empty(), "no change at all")
}
