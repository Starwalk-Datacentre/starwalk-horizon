#![cfg(test)]
//! The type `string` of C1 3.4.1: any text in plain ASCII, with one written form.

use std::collections::HashMap;

use sw_text::{Document, Field, MAX_STRING_CHARS, Refusal, Scalar, Schema, Type, Value, write};

const NAMED: Type = Type::Named(Scalar::Setting);

fn text_of(written: &str) -> Result<String, Refusal> {
    let value = Type::STRING.parse(written)?;
    Ok(value.as_any_text().unwrap_or("not a text").to_owned())
}

/// Every character except the zero character, in blocks of 700: ten characters each at the most, so a block fits.
fn every_character() -> Vec<String> {
    let all: Vec<char> = ('\u{1}'..=char::MAX).collect();
    assert_eq!(all.len(), 0x11_0000 - 0x800 - 1);
    all.chunks(700)
        .map(|block| block.iter().collect())
        .collect()
}

#[test]
fn string_has_one_form() {
    // Every character comes back from its form, and the form is plain ASCII.
    for block in every_character() {
        // The letters keep a space in the block from standing at an end.
        let text = format!("a{block}z");
        for (value, start) in [
            (Value::String(text.clone()), ""),
            (Value::Named("A".to_owned(), text.clone()), "A="),
        ] {
            let ty = if start.is_empty() {
                Type::STRING
            } else {
                NAMED
            };
            let written = value.to_string();
            assert!(written.bytes().all(|b| (0x20..=0x7e).contains(&b)));
            assert_eq!(ty.parse(&written), Ok(value), "{written}");
        }
    }

    // The table of the contract, and every place where a space or no text at all can stand.
    for (text, written) in [
        ("a b", "a b"),
        ("back\\slash", r"back\\slash"),
        ("two\nlines\tand a tab", r"two\nlines\tand a tab"),
        (" both ends ", r"\sboth ends\s"),
        (" ", r"\s"),
        ("  ", r"\s\s"),
        ("gr\u{fc}n", r"gr\u{fc}n"),
        ("\u{1f600}", r"\u{1f600}"),
        ("\r\n", r"\u{d}\n"),
        ("\u{7f}", r"\u{7f}"),
        ("\\u{fc}", r"\\u{fc}"),
        (r#"{"a": 'b'} = $c #d"#, r#"{"a": 'b'} = $c #d"#),
        ("", r"\e"),
        ("\\e", r"\\e"),
    ] {
        assert_eq!(text_of(written).as_deref(), Ok(text), "{written}");
        assert_eq!(Value::String(text.to_owned()).to_string(), written);
    }
    // After a name, no text at all is nothing. The first equals sign ends the name.
    for (written, name, text) in [
        ("EMPTY=", "EMPTY", ""),
        ("A==", "A", "="),
        ("A=b=c", "A", "b=c"),
        (r"A=\s", "A", " "),
        (r"A=\\e", "A", "\\e"),
        ("_x.y-Z=1", "_x.y-Z", "1"),
    ] {
        let value = Value::Named(name.to_owned(), text.to_owned());
        assert_eq!(NAMED.parse(written), Ok(value.clone()), "{written}");
        assert_eq!(value.to_string(), written);
    }

    // No two forms of up to five characters mean the same text. The letters are the ones that an escape is made of.
    let letters: Vec<char> = r"\ntsue{}0ad ~".chars().collect();
    let mut forms = vec![String::new()];
    let mut meanings: HashMap<String, String> = HashMap::new();
    let mut read = 0;
    for _ in 0..5 {
        forms = forms
            .iter()
            .flat_map(|form| letters.iter().map(move |c| format!("{form}{c}")))
            .collect();
        for form in &forms {
            if let Ok(text) = text_of(form) {
                read += 1;
                let other = meanings.insert(text.clone(), form.clone());
                assert_eq!(other, None, "{form} means {text:?} too");
            }
        }
    }
    assert!(read > 100_000, "only {read} forms were read");
}

#[test]
fn string_refuses_what_has_no_form() {
    let refused = [
        // A character that has a shorter form, or that stands for itself.
        r"\u{41}",
        r"\u{20}",
        r"\u{a}",
        r"\u{9}",
        r"\u{5c}",
        // A zero in front, a capital letter, no digit, too many digits, brackets that are missing.
        r"\u{0fc}",
        r"\u{00fc}",
        r"\u{FC}",
        r"\u{}",
        r"\u{1f6000}",
        r"\u{01f6000}",
        r"\u{fffffffff}",
        r"\u{fc",
        r"\ufc",
        r"\u00fc",
        r"\u",
        r"\u{ fc}",
        r"\u{+fc}",
        // The zero character, half of a pair, and past the last character.
        r"\u{0}",
        r"\u{d800}",
        r"\u{dbff}",
        r"\u{dc00}",
        r"\u{dfff}",
        r"\u{110000}",
        // Anything else after a backslash, and a backslash at the end.
        r"\x41",
        r"\r",
        r"\0",
        r"\a",
        r"\'",
        "\\\"",
        r"\N",
        r"\ ",
        r"\",
        r"a\",
        r"\\\",
        // No text at all has a form of its own, which stands alone.
        r"\e\e",
        r"a\e",
        r"\ea",
        r"\s\e",
        // A space at an end is written, and a space inside stands for itself.
        " a",
        "a ",
        " ",
        r"a\sb",
        r"\s\s\s",
        // Not plain ASCII.
        "gr\u{fc}n",
        "a\tb",
        "a\nb",
        "a\u{7f}",
        "\u{0}",
        "",
    ];
    for written in refused {
        assert_eq!(text_of(written), Err(Refusal::BadFormat), "{written:?}");
        // After a name, no text at all is nothing. Everything else is as before.
        let named = NAMED.parse(&format!("A={written}"));
        assert_eq!(named.is_ok(), written.is_empty(), "{written:?}");
    }
    assert_eq!(NAMED.parse(r"A=\e"), Err(Refusal::BadFormat));
    for not_named in [
        "", "A", "=", "=a", "1A=b", "A B=c", "A\\=b", "\u{e4}=b", "-a=b",
    ] {
        assert_eq!(
            NAMED.parse(not_named),
            Err(Refusal::BadFormat),
            "{not_named:?}"
        );
    }

    // The limit is on the text as it is written, and it comes first.
    let long = "a".repeat(MAX_STRING_CHARS);
    assert!(text_of(&long).is_ok());
    assert_eq!(text_of(&format!("{long}a")), Err(Refusal::TooLarge));
    assert_eq!(text_of(&format!("{long}\\")), Err(Refusal::TooLarge));
    assert!(NAMED.parse(&format!("A={long}")).is_ok());
    assert_eq!(NAMED.parse(&format!("A={long}a")), Err(Refusal::TooLarge));

    // What has no form is not written either.
    let fields = [
        Field::required("word", Type::STRING),
        Field::optional("setting", NAMED),
    ];
    let schema = Schema::new("starwalk-any", 1, &fields, &[]);
    let mut doc = Document::new();
    doc.set("word", Value::String("a\0b".to_owned()));
    assert_eq!(write(&doc, &schema), Err(Refusal::BadFormat));
    doc.set("word", Value::String("\n".to_owned()));
    doc.set("setting", Value::Named("A".to_owned(), "\0".to_owned()));
    assert_eq!(write(&doc, &schema), Err(Refusal::BadFormat));
    doc.set("setting", Value::Named("A=".to_owned(), "b".to_owned()));
    assert_eq!(write(&doc, &schema), Err(Refusal::BadFormat));
    doc.set("setting", Value::Named("A".to_owned(), "=b".to_owned()));
    assert_eq!(
        write(&doc, &schema).as_deref(),
        Ok(b"format = starwalk-any\nversion = 1\nword = \\n\nsetting = A==b\n".as_slice())
    );
}
