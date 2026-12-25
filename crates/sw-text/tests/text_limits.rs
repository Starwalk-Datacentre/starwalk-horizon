#![cfg(test)]
//! `text_limits` (C1 section 10): every limit of section 3.6 at the limit and at the limit plus
//! one. At the limit the input is read. One past it is `too_large`, before anything is parsed.
//!
//! The two limits that belong to signature files (4096 bytes, 8 signatures) are enforced by
//! `sw-sig` and tested there. Their values are pinned here.

use std::io::{self, Cursor, Read};

use sw_text::{
    Document, Field, Fields, HIGHEST_DOCUMENT_LINES, HIGHEST_LINE_BYTES, MAX_DOCUMENT_BYTES,
    MAX_DOCUMENT_LINES, MAX_LINE_BYTES, MAX_LIST_ITEMS, MAX_SIGNATURE_FILE_BYTES, MAX_SIGNATURES,
    MAX_STRING_CHARS, MAX_VALUE_CHARS, Order, Refusal, Scalar, Schema, SectionKind, Type, Value,
    parse, read_document, read_limited, write,
};

const HEADER: &str = "format = starwalk-limits\nversion = 1\n";

/// A `list(name)` value of exactly `len` characters (`len` is at least 1): sorted names with no
/// repeats, each at most 40 characters.
fn list_value(len: usize) -> String {
    if len <= 40 {
        return "a".repeat(len);
    }
    let n = (len + 1).div_ceil(41);
    let sum = len - (n - 1);
    let (base, extra) = (sum / n, sum % n);
    let items: Vec<String> = (0..n)
        .map(|i| {
            let item_len = base + usize::from(i < extra);
            format!("{i:02}{}", "x".repeat(item_len - 2))
        })
        .collect();
    items.join(",")
}

/// The names of 1100 optional `list(name)` keys, `k0000` to `k1099`.
fn key_names() -> Vec<String> {
    (0..1100).map(|i| format!("k{i:04}")).collect()
}

fn list_fields(names: &[String]) -> Vec<Field<'_>> {
    names
        .iter()
        .map(|n| Field::optional(n, Type::List(Scalar::Name)))
        .collect()
}

/// A document of exactly `total` bytes that is valid under a schema with the keys of
/// `key_names`: the header, then key lines of at most 1033 bytes.
fn document_of(total: usize) -> Vec<u8> {
    let mut out = String::from(HEADER);
    let mut remaining = total - out.len();
    let mut i = 0;
    while remaining > 0 {
        let take = if remaining > 1033 + 10 {
            1033
        } else if remaining <= 1033 {
            remaining
        } else {
            remaining - 10
        };
        // "kNNNN = " is 8 characters and the line ends with a line feed.
        out.push_str(&format!("k{i:04} = {}\n", list_value(take - 9)));
        remaining -= take;
        i += 1;
    }
    assert_eq!(out.len(), total);
    out.into_bytes()
}

/// A document of sections `[item 0000]`, `[item 0001]` and so on, each an empty line and a
/// header. Its line count is `2 + 2 * sections`, and one more if the last section has a key.
fn sections_document(sections: usize, last_has_key: bool) -> Vec<u8> {
    let mut out = String::from(HEADER);
    for i in 0..sections {
        out.push_str(&format!("\n[item {i:04}]\n"));
        if last_has_key && i + 1 == sections {
            out.push_str("v = yes\n");
        }
    }
    out.into_bytes()
}

/// A reader that never ends and counts what it gives out.
struct Endless {
    served: usize,
}

impl Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        buf.fill(b'a');
        self.served += buf.len();
        Ok(buf.len())
    }
}

#[test]
fn text_limits() {
    // The table of C1 3.6.
    assert_eq!(MAX_DOCUMENT_BYTES, 1024 * 1024);
    assert_eq!(MAX_DOCUMENT_LINES, 2048);
    assert_eq!(MAX_LINE_BYTES, 1100);
    assert_eq!(MAX_VALUE_CHARS, 1024);
    assert_eq!(MAX_LIST_ITEMS, 64);
    assert_eq!(MAX_SIGNATURE_FILE_BYTES, 4096);
    assert_eq!(MAX_SIGNATURES, 8);

    let names = key_names();
    let fields = list_fields(&names);
    let schema = Schema::new("starwalk-limits", 1, &fields, &[]);

    // Any document: 1 MiB. Exactly 1 MiB is read, one byte more is `too_large`.
    let at_limit = document_of(MAX_DOCUMENT_BYTES);
    assert_eq!(at_limit.len(), 1024 * 1024);
    let doc = parse(&at_limit, &schema);
    assert!(doc.is_ok(), "1 MiB: {doc:?}");
    assert_eq!(
        write(&doc.unwrap_or_default(), &schema).as_deref(),
        Ok(at_limit.as_slice())
    );
    let over = document_of(MAX_DOCUMENT_BYTES + 1);
    assert_eq!(parse(&over, &schema), Err(Refusal::TooLarge));
    // The size is judged before the content: any bytes over the limit are refused the same way.
    assert_eq!(
        parse(&vec![0u8; MAX_DOCUMENT_BYTES + 1], &schema),
        Err(Refusal::TooLarge)
    );

    // A format's own lower limit on size: at the limit and one past it.
    let intent_like = Schema::new("starwalk-limits", 1, &fields, &[]).with_max_bytes(4096);
    assert!(parse(&document_of(4096), &intent_like).is_ok());
    assert_eq!(
        parse(&document_of(4097), &intent_like),
        Err(Refusal::TooLarge)
    );
    assert!(parse(&document_of(4095), &intent_like).is_ok());

    // Any document: 2048 lines. Exactly 2048 is read, 2049 is `too_large`.
    let item_fields = [Field::optional("v", Type::BOOL)];
    let item_kinds = [SectionKind::new("item", 2000, &item_fields)];
    let many = Schema::new("starwalk-limits", 1, &[], &item_kinds);
    let lines = |doc: &[u8]| doc.iter().filter(|b| **b == b'\n').count();
    for (sections, key, count, ok) in [
        (1022, true, 2047, true),
        (1023, false, 2048, true),
        (1023, true, 2049, false),
        (1024, false, 2050, false),
    ] {
        let doc = sections_document(sections, key);
        assert_eq!(lines(&doc), count);
        let got = parse(&doc, &many);
        if ok {
            assert!(got.is_ok(), "{count} lines: {got:?}");
            assert_eq!(
                write(&got.unwrap_or_default(), &many).as_deref(),
                Ok(doc.as_slice())
            );
        } else {
            assert_eq!(got, Err(Refusal::TooLarge), "{count} lines");
        }
    }
    // The lines are counted before anything else: 3000 empty lines are `too_large`, not
    // `bad_format`.
    assert_eq!(parse(&vec![b'\n'; 3000], &many), Err(Refusal::TooLarge));
    // A format's own lower limit on lines.
    let ten = Schema::new("starwalk-limits", 1, &fields, &[]).with_max_lines(10);
    let lines_of = |n: usize| {
        let mut out = String::from(HEADER);
        for i in 0..n - 2 {
            out.push_str(&format!("k{i:04} = a\n"));
        }
        out.into_bytes()
    };
    assert!(parse(&lines_of(10), &ten).is_ok());
    assert_eq!(parse(&lines_of(11), &ten), Err(Refusal::TooLarge));

    // Any document: 1100 bytes a line, the line feed counted. A line of 1100 bytes passes this
    // limit and is then refused for what it is. One more byte is `too_large`.
    let junk = |len: usize| format!("{HEADER}{}\n", "x".repeat(len - 1)).into_bytes();
    assert_eq!(
        parse(&junk(MAX_LINE_BYTES), &schema),
        Err(Refusal::BadFormat)
    );
    assert_eq!(
        parse(&junk(MAX_LINE_BYTES + 1), &schema),
        Err(Refusal::TooLarge)
    );
    // The longest line that a format can hold is a 32 character key and 1024 characters: 1060.
    let long_key = "k".repeat(32);
    let long_fields = [Field::required(&long_key, Type::List(Scalar::Name))];
    let long = Schema::new("starwalk-limits", 1, &long_fields, &[]);
    let longest = format!("{HEADER}{long_key} = {}\n", list_value(1024)).into_bytes();
    assert!(parse(&longest, &long).is_ok());
    // A format's own lower limit on the length of a line.
    let eighty = Schema::new("starwalk-limits", 1, &fields, &[]).with_max_line(80);
    let line_of =
        |total: usize| format!("{HEADER}k0000 = {}\n", list_value(total - 9)).into_bytes();
    assert!(parse(&line_of(80), &eighty).is_ok());
    assert_eq!(parse(&line_of(81), &eighty), Err(Refusal::TooLarge));

    // A value: 1024 characters. 1024 is read, 1025 is `too_large`, even though the list is
    // otherwise good and the line is far under 1100 bytes.
    let one = |value: String| format!("{HEADER}k0000 = {value}\n").into_bytes();
    assert!(parse(&one(list_value(MAX_VALUE_CHARS)), &schema).is_ok());
    assert_eq!(
        parse(&one(list_value(MAX_VALUE_CHARS + 1)), &schema),
        Err(Refusal::TooLarge)
    );

    // A list: 64 items. 64 is read, 65 is `too_large`.
    let items = |n: usize| {
        (0..n)
            .map(|i| format!("n{i:02}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let got = parse(&one(items(MAX_LIST_ITEMS)), &schema);
    assert!(got.is_ok(), "64 items: {got:?}");
    assert_eq!(
        parse(&one(items(MAX_LIST_ITEMS + 1)), &schema),
        Err(Refusal::TooLarge)
    );

    // The most sections of one kind that a format allows: at the limit, and one past it.
    let three = [SectionKind::new("item", 3, &item_fields)];
    let capped = Schema::new("starwalk-limits", 1, &[], &three);
    assert!(parse(&sections_document(3, false), &capped).is_ok());
    assert_eq!(
        parse(&sections_document(4, false), &capped),
        Err(Refusal::TooLarge)
    );

    // The reader takes at most the limit plus one byte, and refuses at once if there is more.
    let mut endless = Endless { served: 0 };
    assert_eq!(read_limited(&mut endless, 1000), Err(Refusal::TooLarge));
    assert_eq!(endless.served, 1001);
    assert_eq!(
        read_limited(Cursor::new(vec![b'a'; 1000]), 1000).map(|b| b.len()),
        Ok(1000)
    );
    assert_eq!(
        read_limited(Cursor::new(vec![b'a'; 1001]), 1000),
        Err(Refusal::TooLarge)
    );
    assert_eq!(read_limited(Cursor::new(Vec::new()), 0), Ok(Vec::new()));
    assert_eq!(
        read_limited(Cursor::new(vec![b'a']), 0),
        Err(Refusal::TooLarge)
    );
    let mut endless = Endless { served: 0 };
    assert_eq!(
        read_document(&mut endless, &intent_like),
        Err(Refusal::TooLarge)
    );
    assert_eq!(endless.served, 4097);
    assert!(read_document(Cursor::new(document_of(4096)), &intent_like).is_ok());
    assert_eq!(
        read_document(Cursor::new(document_of(4097)), &intent_like),
        Err(Refusal::TooLarge)
    );

    // The writer holds the same limits: it will not write what the reader would refuse.
    let mut big = Document::new();
    let list = |n: usize| Value::List((0..n).map(|i| Value::Name(format!("n{i:02}"))).collect());
    big.set("k0000", list(MAX_LIST_ITEMS));
    assert!(write(&big, &schema).is_ok());
    big.set("k0000", list(MAX_LIST_ITEMS + 1));
    assert_eq!(write(&big, &schema), Err(Refusal::TooLarge));
    let tiny = Schema::new("starwalk-limits", 1, &fields, &[]).with_max_bytes(80);
    let mut small = Document::new();
    small.set(
        "k0000",
        Value::List(vec![
            Value::Name("a".repeat(10)),
            Value::Name("b".repeat(10)),
        ]),
    );
    assert!(write(&small, &tiny).is_ok());
    small.set("k0001", Value::List(vec![Value::Name("c".repeat(20))]));
    assert_eq!(write(&small, &tiny), Err(Refusal::TooLarge));
    let mut sections = Document::new();
    for i in 0..4 {
        sections.add_section(sw_text::Section::new("item", &format!("n{i}")));
    }
    assert_eq!(write(&sections, &capped), Err(Refusal::TooLarge));
}

/// A contract sets higher limits for its own format: C2 a longer line, C6 more lines. They hold for that format only.
#[test]
fn a_contract_may_set_higher_limits() {
    assert_eq!(MAX_STRING_CHARS, 16384);
    assert_eq!(HIGHEST_LINE_BYTES, 16640);
    assert_eq!(HIGHEST_DOCUMENT_LINES, 32768);

    let setting = Type::Named(Scalar::Setting);
    let fields = [
        Field::optional("setting", setting).repeated(Order::SortedBy(0), 512),
        Field::optional("word", Type::STRING).repeated(Order::Given, 512),
    ];
    let long = Schema::new("starwalk-limits", 1, &fields, &[])
        .with_max_bytes(131_072)
        .with_max_lines(4096)
        .with_max_line(16640);
    // The longest line that this format can hold: a name of 128 characters and a text of 16384.
    let line = |name: usize, text: usize| {
        let (name, text) = ("N".repeat(name), "t".repeat(text));
        format!("{HEADER}setting = {name}={text}\n").into_bytes()
    };
    let longest = line(128, MAX_STRING_CHARS);
    let doc = parse(&longest, &long);
    assert!(doc.is_ok(), "{doc:?}");
    assert_eq!(
        write(&doc.unwrap_or_default(), &long).as_deref(),
        Ok(longest.as_slice())
    );
    assert_eq!(
        parse(&line(128, MAX_STRING_CHARS + 1), &long),
        Err(Refusal::TooLarge)
    );
    // Without a word from a contract the line has its usual limit, and then the text has no room.
    let usual = Schema::new("starwalk-limits", 1, &fields, &[]);
    assert!(parse(&line(1, 1000), &usual).is_ok());
    assert_eq!(parse(&line(1, 1100), &usual), Err(Refusal::TooLarge));

    // The lines are counted before anything else, at the limit of the format.
    let words = |n: usize| format!("{HEADER}{}", "word = a\n".repeat(n)).into_bytes();
    let counted = [Field::optional("word", Type::STRING).repeated(Order::Given, 40_000)];
    let many = Schema::new("starwalk-limits", 1, &counted, &[]).with_max_lines(32768);
    let doc = parse(&words(32766), &many).unwrap_or_default();
    assert_eq!(doc.all("word").count(), 32766);
    assert_eq!(parse(&words(32767), &many), Err(Refusal::TooLarge));
    assert_eq!(
        parse(
            &words(2047),
            &Schema::new("starwalk-limits", 1, &counted, &[])
        ),
        Err(Refusal::TooLarge)
    );

    // The most lines of one key: at the limit, and one more.
    assert!(parse(&words(512), &long).is_ok());
    assert_eq!(parse(&words(513), &long), Err(Refusal::TooLarge));
}
