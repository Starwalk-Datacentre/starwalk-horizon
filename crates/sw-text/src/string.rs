//! Any text in plain ASCII: the type `string` of C1 section 3.4.1.
//!
//! What a person signs stays plain ASCII, and each text has one written form. Settings, commands and folders of
//! real people hold letters beyond English, line breaks and quotes, so every character has a form, except the zero
//! character. A text that is read is turned back into its characters, written again and compared. So a second
//! spelling of a text is refused, whatever it looks like.

use std::fmt::Write as _;

/// Where a text stands. It decides how no text at all is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// The text is a value by itself. No text is `\e`, because a value is never empty.
    Alone,
    /// The text follows a name and an equals sign. No text is nothing.
    AfterName,
}

/// The written form of a text.
///
/// A zero character has no form. It comes out as `\u{0}`, which [`read`] refuses, so a document that holds one
/// cannot be written.
pub(crate) fn write(text: &str, place: Place) -> String {
    if text.is_empty() {
        return match place {
            Place::Alone => r"\e".to_owned(),
            Place::AfterName => String::new(),
        };
    }
    let mut out = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    let mut first = true;
    while let Some(c) = characters.next() {
        let at_an_end = first || characters.peek().is_none();
        first = false;
        match c {
            '\\' => out.push_str(r"\\"),
            '\n' => out.push_str(r"\n"),
            '\t' => out.push_str(r"\t"),
            ' ' if at_an_end => out.push_str(r"\s"),
            ' '..='~' => out.push(c),
            other => {
                // Writing to a String does not fail.
                let _ = write!(out, "\\u{{{:x}}}", u32::from(other));
            }
        }
    }
    out
}

/// The text that a written form stands for, or `None` when it is not the one form of any text.
pub(crate) fn read(written: &str, place: Place) -> Option<String> {
    let mut text = String::with_capacity(written.len());
    if !(place == Place::Alone && written == r"\e") {
        let mut characters = written.chars();
        while let Some(c) = characters.next() {
            text.push(if c == '\\' {
                escaped(&mut characters)?
            } else {
                c
            });
        }
    }
    (write(&text, place) == written).then_some(text)
}

/// The character that the letters after a backslash stand for. A zero character has no form.
fn escaped(characters: &mut std::str::Chars<'_>) -> Option<char> {
    match characters.next()? {
        '\\' => Some('\\'),
        'n' => Some('\n'),
        't' => Some('\t'),
        's' => Some(' '),
        'u' => {
            let (digits, _) = characters.as_str().strip_prefix('{')?.split_once('}')?;
            if !(1..=6).contains(&digits.len()) {
                return None;
            }
            // The brackets and the digits are read. This also refuses a half of a surrogate pair.
            characters.nth(digits.len().saturating_add(1))?;
            let number = u32::from_str_radix(digits, 16).ok()?;
            char::from_u32(number).filter(|c| *c != '\0')
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Place, read, write};

    #[test]
    fn the_table_of_the_contract() {
        for (text, written) in [
            ("a b", "a b"),
            ("~!\"'#$%&(){}", "~!\"'#$%&(){}"),
            (r"C:\x", r"C:\\x"),
            ("one\ntwo\tthree", r"one\ntwo\tthree"),
            (" a ", r"\sa\s"),
            (" ", r"\s"),
            ("  ", r"\s\s"),
            ("   ", r"\s \s"),
            ("gr\u{fc}n", r"gr\u{fc}n"),
            ("\u{1f600}", r"\u{1f600}"),
            ("\r", r"\u{d}"),
            ("\u{7f}\u{1}", r"\u{7f}\u{1}"),
            (r"\e", r"\\e"),
        ] {
            for place in [Place::Alone, Place::AfterName] {
                assert_eq!(write(text, place), written);
                assert_eq!(read(written, place).as_deref(), Some(text));
            }
        }
        assert_eq!(write("", Place::Alone), r"\e");
        assert_eq!(read(r"\e", Place::Alone).as_deref(), Some(""));
        assert_eq!(write("", Place::AfterName), "");
        assert_eq!(read("", Place::AfterName).as_deref(), Some(""));
        assert_eq!(read("", Place::Alone), None);
        assert_eq!(read(r"\e", Place::AfterName), None);
    }

    #[test]
    fn a_number_is_read_with_its_brackets_and_nothing_more() {
        assert_eq!(read(r"\u{e9}}", Place::Alone).as_deref(), Some("\u{e9}}"));
        assert_eq!(read(r"a\u{e9}b", Place::Alone).as_deref(), Some("a\u{e9}b"));
        for bad in [
            r"\u", r"\u{", r"\u{e9", r"\u{}", r"\u{+e9}", r"\ue9", r"\u{e9 }", r"\u{\}",
        ] {
            assert_eq!(read(bad, Place::Alone), None, "{bad}");
        }
    }
}
