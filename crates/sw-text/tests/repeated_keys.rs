#![cfg(test)]
//! Keys that repeat (C1 3.3) and choices that can be empty (`set(T)`, C1 3.4).

use sw_text::{
    Cell, Document, Field, Fields, Order, Refusal, Scalar, Schema, Section, SectionKind, Type,
    Value, parse, write,
};

const PAIR: Type = Type::Row(&[Cell::Is(Scalar::Name), Cell::Is(Scalar::Inside)]);
const FIELDS: [Field<'static>; 6] = [
    Field::required("first", Type::UINT),
    Field::optional("word", Type::STRING).repeated(Order::Given, 3),
    Field::optional("tag", Type::TAG).repeated(Order::Sorted, 3),
    Field::optional("path", PAIR).repeated(Order::SortedBy(1), 3),
    Field::optional("setting", Type::Named(Scalar::Setting)).repeated(Order::SortedBy(0), 3),
    Field::optional("last", Type::UINT),
];
const PART: [Field<'static>; 2] = [
    Field::required("word", Type::STRING).repeated(Order::Given, 2),
    Field::optional("tag", Type::TAG).repeated(Order::Sorted, 2),
];
const PARTS: [SectionKind<'static>; 1] = [SectionKind::new("part", 2, &PART)];

fn schema() -> Schema<'static> {
    Schema::new("starwalk-repeats", 1, &FIELDS, &PARTS)
}

/// Reads these lines after the first key, and checks that what is read is written back the same.
fn read(lines: &[&str]) -> Result<Document, Refusal> {
    let mut text = String::from("format = starwalk-repeats\nversion = 1\nfirst = 1\n");
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    let doc = parse(text.as_bytes(), &schema())?;
    assert_eq!(write(&doc, &schema()).as_deref(), Ok(text.as_bytes()));
    Ok(doc)
}

fn texts(doc: &Document, key: &str) -> Vec<String> {
    doc.all(key).map(ToString::to_string).collect()
}

#[test]
fn repeated_keys_keep_their_order() {
    // Given: the order is part of the content, and two lines may be equal.
    let doc = read(&["word = run", "word = b", "word = b"]).unwrap();
    assert_eq!(texts(&doc, "word"), ["run", "b", "b"]);
    let other = read(&["word = b", "word = run", "word = b"]).unwrap();
    assert_eq!(texts(&other, "word"), ["b", "run", "b"]);
    assert_ne!(doc, other);

    // Sorted by the bytes of the value: 10 stands before 2, a capital before a small letter, and none is twice.
    assert!(read(&["tag = 10", "tag = 2", "tag = A"]).is_ok());
    assert!(read(&["tag = A", "tag = a"]).is_ok());
    for lines in [
        ["tag = 2", "tag = 10"],
        ["tag = a", "tag = A"],
        ["tag = a", "tag = a"],
    ] {
        assert_eq!(read(&lines), Err(Refusal::BadFormat), "{lines:?}");
    }

    // Sorted by one part: the other parts do not matter, and no two lines have the same one.
    assert!(read(&["path = z /a", "path = a /b"]).is_ok());
    for lines in [
        ["path = a /b", "path = z /a"],
        ["path = a /b", "path = b /b"],
        ["path = a /b", "path = a /b"],
    ] {
        assert_eq!(read(&lines), Err(Refusal::BadFormat), "{lines:?}");
    }
    // The part is compared as it is written, up to the end of the part and not of the line.
    assert!(read(&["setting = A=z", "setting = AB=a", "setting = B="]).is_ok());
    assert!(read(&["setting = A=1", "setting = A.B=1"]).is_ok());
    for lines in [
        ["setting = AB=a", "setting = A=z"],
        ["setting = A=1", "setting = A=2"],
        ["setting = A=", "setting = A="],
    ] {
        assert_eq!(read(&lines), Err(Refusal::BadFormat), "{lines:?}");
    }

    // The lines of a key stand together, with nothing between them, at the place of the key.
    for lines in [
        vec!["word = a", "tag = a", "word = b"],
        vec!["tag = a", "word = a"],
        vec!["word = a", "", "word = b"],
        vec!["last = 1", "word = a"],
        vec!["last = 1", "last = 1"],
        vec!["first = 1"],
    ] {
        assert_eq!(read(&lines), Err(Refusal::BadFormat), "{lines:?}");
    }

    // One more than the most is too large, and it is said at that line. What stands in the line does not matter.
    assert!(read(&["word = a", "word = b", "word = c", "last = 1"]).is_ok());
    for fourth in ["word = d", r"word = \x"] {
        let lines = ["word = a", "word = b", "word = c", fourth];
        assert_eq!(read(&lines), Err(Refusal::TooLarge), "{fourth}");
    }

    // In a section it is the same, and a key that is required has at least one line.
    let part = |lines: &[&str]| {
        let mut all = vec!["", "[part a]"];
        all.extend_from_slice(lines);
        read(&all)
    };
    let doc = part(&["word = b", "word = a", "tag = a", "tag = b"]).unwrap();
    let section = doc.section("part", "a").unwrap();
    let words: Vec<String> = section.all("word").map(ToString::to_string).collect();
    assert_eq!(words, ["b", "a"]);
    assert_eq!(section.all("other").count(), 0);
    assert_eq!(part(&["tag = a"]), Err(Refusal::BadFormat));
    assert_eq!(part(&[]), Err(Refusal::BadFormat));
    assert_eq!(
        part(&["word = a", "tag = b", "tag = a"]),
        Err(Refusal::BadFormat)
    );
    assert_eq!(
        part(&["word = a", "word = b", "word = c"]),
        Err(Refusal::TooLarge)
    );

    // The writer sorts what is sorted, keeps what is given, and refuses what the reader would refuse.
    let tag = |t: &str| Value::Tag(t.to_owned());
    let setting = |n: &str, t: &str| Value::Named(n.to_owned(), t.to_owned());
    let mut doc = Document::new();
    doc.set("last", Value::Uint(2));
    doc.set("first", Value::Uint(1));
    doc.add("setting", setting("B", "1"));
    doc.add("tag", tag("b"));
    doc.add("word", Value::String("z".to_owned()));
    doc.add("setting", setting("A", "2"));
    doc.add("tag", tag("a"));
    doc.add("word", Value::String("a".to_owned()));
    let mut section = Section::new("part", "a");
    section.add("word", Value::String(String::new()));
    doc.add_section(section);
    let written = "format = starwalk-repeats\nversion = 1\nfirst = 1\nword = z\nword = a\ntag = a\ntag = b\nsetting = A=2\nsetting = B=1\nlast = 2\n\n[part a]\nword = \\e\n";
    assert_eq!(write(&doc, &schema()).as_deref(), Ok(written.as_bytes()));

    let mut twice = doc.clone();
    twice.add("tag", tag("a"));
    assert_eq!(write(&twice, &schema()), Err(Refusal::BadFormat));
    let mut same_part = doc.clone();
    same_part.add("setting", setting("A", "3"));
    assert_eq!(write(&same_part, &schema()), Err(Refusal::BadFormat));
    let mut once = doc.clone();
    once.add("last", Value::Uint(3));
    assert_eq!(write(&once, &schema()), Err(Refusal::BadFormat));
    let mut many = doc.clone();
    many.add("tag", tag("c"));
    assert!(write(&many, &schema()).is_ok());
    many.add("tag", tag("d"));
    assert_eq!(write(&many, &schema()), Err(Refusal::TooLarge));
}

#[test]
fn set_none_is_not_a_name() {
    let set = Type::Set(Scalar::Name);
    let names = |names: &[&str]| {
        let name = |n: &&str| Value::Name((*n).to_owned());
        Value::Set(names.iter().map(name).collect())
    };
    // `none` is no item at all.
    assert_eq!(set.parse("none"), Ok(names(&[])));
    assert_eq!(names(&[]).to_string(), "none");
    assert_eq!(set.parse("none").unwrap().as_list(), Some([].as_slice()));
    // So no item can be called that, alone or beside others.
    for text in ["a,none", "none,z", "a,none,z", "none,none", "none,"] {
        assert_eq!(set.parse(text), Err(Refusal::BadFormat), "{text}");
    }
    // A name that only starts or ends with the word is a name like any other.
    for text in ["nonesuch", "a-none", "none-a,none1", "a,b"] {
        let value = set.parse(text).unwrap();
        assert_eq!(value.to_string(), text);
    }
    // Everything else is as in a list. In a list `none` is a name.
    for text in ["", "b,a", "a,a", "a, b", "None", "*"] {
        assert_eq!(set.parse(text), Err(Refusal::BadFormat), "{text:?}");
    }
    let many: Vec<String> = (0..65).map(|i| format!("n{i:02}")).collect();
    assert_eq!(set.parse(&many.join(",")), Err(Refusal::TooLarge));
    assert!(set.parse(&many[..64].join(",")).is_ok());
    // The items are counted before they are read, so the word `none` among too many is one too many first.
    let with_none = format!("{},none", many[..64].join(","));
    assert_eq!(set.parse(&with_none), Err(Refusal::TooLarge));
    let list = Type::List(Scalar::Name);
    assert_eq!(
        list.parse("a,none").map(|v| v.to_string()).as_deref(),
        Ok("a,none")
    );

    // The writer cannot write a set that would be read as another one.
    let fields = [Field::required("given", set)];
    let schema = Schema::new("starwalk-set", 1, &fields, &[]);
    let mut doc = Document::new();
    for (value, written) in [
        (names(&[]), Ok("none")),
        (names(&["a", "b"]), Ok("a,b")),
        (names(&["none"]), Err(Refusal::BadFormat)),
        (names(&["a", "none"]), Err(Refusal::BadFormat)),
        (names(&["b", "a"]), Err(Refusal::BadFormat)),
        // A list is not a set, even with the same items.
        (
            Value::List(vec![Value::Name("a".to_owned())]),
            Err(Refusal::BadFormat),
        ),
    ] {
        doc.set("given", value);
        let expected = written
            .map(|w| format!("format = starwalk-set\nversion = 1\ngiven = {w}\n").into_bytes());
        assert_eq!(write(&doc, &schema), expected);
    }
    // A key that must be there says `none`. Leaving it out is not the same as choosing nothing.
    assert_eq!(
        parse(b"format = starwalk-set\nversion = 1\n", &schema),
        Err(Refusal::BadFormat)
    );
}
