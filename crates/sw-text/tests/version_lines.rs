#![cfg(test)]
//! The type `line` of C1 3.4.2: which versions an app may take, and which of two is the higher one.

use std::cmp::Ordering;

use sw_text::{Refusal, Type, VersionLine};

fn line(text: &str) -> VersionLine {
    VersionLine::parse(text).unwrap_or_else(|| panic!("{text} is not a line"))
}

/// Every text of 1 to `longest` characters from `letters`.
fn texts(letters: &str, longest: usize) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    let mut last = vec![String::new()];
    for _ in 0..longest {
        last = last
            .iter()
            .flat_map(|text| letters.chars().map(move |c| format!("{text}{c}")))
            .collect();
        all.extend(last.iter().cloned());
    }
    all
}

/// Every way to lay a tag over a line, tried one by one: each star takes 1 to 18 digits.
fn ways(line: &str, tag: &str) -> usize {
    match line.chars().next() {
        None => usize::from(tag.is_empty()),
        Some('*') => (1..=18.min(tag.len()))
            .take_while(|n| tag[..*n].bytes().all(|b| b.is_ascii_digit()))
            .map(|n| ways(&line[1..], &tag[n..]))
            .sum(),
        Some(c) => tag
            .strip_prefix(c)
            .map_or(0, |rest| ways(&line[c.len_utf8()..], rest)),
    }
}

#[test]
fn line_compares_numbers_not_text() {
    // Each row is a line and its tags, from the highest to the lowest.
    let rows: [(&str, &[&str]); 9] = [
        (
            "16.*-alpine",
            &["16.10-alpine", "16.9-alpine", "16.2-alpine"],
        ),
        (
            "1.*.*",
            &["1.30.0", "1.29.10", "1.29.4", "1.4.29", "1.0.99"],
        ),
        (
            "*.*.*",
            &["2026.11.1", "2026.2.30", "2025.12.31", "9.9.9", "0.0.0"],
        ),
        // Equal numbers: the shorter tag is higher.
        ("v*", &["v2", "v02", "v1", "v01", "v001", "v0"]),
        // Equal numbers and equal length: the one that sorts first is higher.
        ("*.*", &["1.02", "01.02", "1.002"]),
        // The first star where they differ decides, whatever comes after it.
        ("*-*", &["2-1", "1-999999999999999999", "1-2"]),
        // Numbers near the largest that a star stands for.
        (
            "*",
            &[
                "999999999999999999",
                "999999999999999998",
                "100000000000000000",
                "99999999999999999",
                "9",
            ],
        ),
        ("*.*.*.*.*.*.*.*", &["1.1.1.1.1.1.1.2", "1.1.1.1.1.1.1.1"]),
        ("nightly", &["nightly"]),
    ];
    for (text, tags) in rows {
        let line = line(text);
        for (i, a) in tags.iter().enumerate() {
            assert!(line.holds(a), "{text} holds {a}");
            for (j, b) in tags.iter().enumerate() {
                assert_eq!(line.compare(a, b), Some(j.cmp(&i)), "{text}: {a} and {b}");
            }
        }
    }

    // "1.02" and "01.2" have the same numbers and the same length. The one that sorts first is higher.
    assert_eq!(line("*.*").compare("01.2", "1.02"), Some(Ordering::Greater));

    // What is not in the line has no place in it.
    for (text, not_in_it) in [
        (
            "16.*-alpine",
            [
                "16-alpine",
                "16.9",
                "16.9-alpine3.20",
                "17.0-alpine",
                "16.9.1-alpine",
                "16.-alpine",
                "16.rc1-alpine",
            ],
        ),
        (
            "1.*.*",
            [
                "1.29",
                "1.29.4-perl",
                "2.0.0",
                "11.0.0",
                "1..4",
                "1.29.4 ",
                "",
            ],
        ),
        (
            "nightly",
            [
                "nightly-2026",
                "Nightly",
                "night",
                "latest",
                "nightly2",
                "1",
                "",
            ],
        ),
        (
            "*",
            [
                "1000000000000000000",
                "0000000000000000001",
                "1a",
                "-1",
                "+1",
                " 1",
                "\u{661}",
            ],
        ),
    ] {
        let line = line(text);
        for tag in not_in_it {
            assert!(!line.holds(tag), "{text} does not hold {tag:?}");
            for good in ["16.9-alpine", "1.29.4", "nightly", "7"] {
                assert_eq!(line.compare(tag, good), None);
                assert_eq!(line.compare(good, tag), None);
            }
        }
    }
    assert!(line("nightly").is_one_tag());
    assert!(!line("*").is_one_tag());
    assert_eq!(line("16.*-alpine").to_string(), "16.*-alpine");
    assert_eq!(line("16.*-alpine").as_str(), "16.*-alpine");
}

#[test]
fn line_refuses_two_ways_to_read() {
    let good = [
        "*",
        "v*",
        "*-alpine",
        "16.*-alpine",
        "2026.*.*",
        "*.*.*.*.*.*.*.*",
        "1a*b1",
        "latest",
        "16",
        "_x",
    ];
    for text in good {
        assert!(Type::LINE.parse(text).is_ok(), "{text}");
    }
    let longest = format!("*{}", "a".repeat(127));
    assert!(Type::LINE.parse(&longest).is_ok());
    let bad = [
        "",
        "**",
        "1*",
        "*1",
        "16.1*",
        "16.*0-alpine",
        "a**b",
        "*.*.*.*.*.*.*.*.*",
        ".*",
        "-*",
        "a *",
        "a/*",
        "a:*",
        "a*\u{e9}",
        "a@*",
        "?",
        "[0-9]",
    ];
    for text in bad {
        assert_eq!(Type::LINE.parse(text), Err(Refusal::BadFormat), "{text:?}");
    }
    assert_eq!(
        Type::LINE.parse(&format!("*{}", "a".repeat(128))),
        Err(Refusal::BadFormat)
    );

    // Every line of up to four characters over every tag of up to six: there is one way to lay it, or none. The
    // library says the same as trying every way does.
    let tags = texts("10a.", 6);
    let mut laid = 0;
    for text in texts("1a.*", 4) {
        let Some(line) = VersionLine::parse(&text) else {
            continue;
        };
        for tag in &tags {
            let ways = ways(&text, tag);
            assert!(ways <= 1, "{ways} ways to lay {tag} over {text}");
            let is_tag = Type::TAG.parse(tag).is_ok();
            assert_eq!(line.holds(tag), ways == 1 && is_tag, "{text} and {tag}");
            laid += ways;
        }
    }
    assert!(laid > 2000, "only {laid} tags were in a line");

    // Without the rule there would be two ways, so the rule is what keeps it at one.
    assert_eq!(ways("**", "123"), 2);
    assert_eq!(ways("*1*", "1111"), 2);
}
