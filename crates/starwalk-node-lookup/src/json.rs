//! A small reader of JSON (RFC 8259). It takes what is asked for out of the bytes and steps over the rest, builds no
//! tree, and refuses what is not JSON. What a registry sends is hostile: nothing here goes deeper than [`DEPTH`].

/// How deep values may stand in each other.
pub const DEPTH: usize = 32;

/// The bytes are no JSON, or not what was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wrong;

/// A place in the bytes of a JSON text.
#[derive(Debug)]
pub struct Json<'a> {
    rest: &'a [u8],
    depth: usize,
}

/// Reads one value and nothing after it. `take` must take the whole value.
///
/// # Errors
/// [`Wrong`] when the bytes are no JSON, when something follows, or when `take` says so.
pub fn read<T>(
    bytes: &[u8],
    take: impl FnOnce(&mut Json<'_>) -> Result<T, Wrong>,
) -> Result<T, Wrong> {
    let mut json = Json {
        rest: bytes,
        depth: 0,
    };
    json.space();
    let value = take(&mut json)?;
    json.space();
    if json.rest.is_empty() {
        Ok(value)
    } else {
        Err(Wrong)
    }
}

impl Json<'_> {
    fn space(&mut self) {
        while let [b' ' | b'\t' | b'\n' | b'\r', rest @ ..] = self.rest {
            self.rest = rest;
        }
    }

    fn next(&mut self) -> Result<u8, Wrong> {
        let (first, rest) = self.rest.split_first().ok_or(Wrong)?;
        self.rest = rest;
        Ok(*first)
    }

    fn word(&mut self, word: &[u8]) -> bool {
        match self.rest.strip_prefix(word) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn sign(&mut self, sign: u8) -> Result<(), Wrong> {
        self.space();
        if self.next()? == sign {
            Ok(())
        } else {
            Err(Wrong)
        }
    }

    /// What stands between two brackets, with a comma between any two.
    fn between(
        &mut self,
        (open, close): (u8, u8),
        mut one: impl FnMut(&mut Self) -> Result<(), Wrong>,
    ) -> Result<(), Wrong> {
        self.sign(open)?;
        self.depth += 1;
        if self.depth > DEPTH {
            return Err(Wrong);
        }
        self.space();
        if self.rest.first() == Some(&close) {
            self.next()?;
        } else {
            loop {
                self.space();
                one(self)?;
                self.space();
                match self.next()? {
                    b',' => {}
                    end if end == close => break,
                    _ => return Err(Wrong),
                }
            }
        }
        self.depth -= 1;
        Ok(())
    }

    /// An object: `each` gets every key and must take its value.
    ///
    /// # Errors
    /// [`Wrong`] when the next value is no object, or when `each` says so.
    pub fn object(
        &mut self,
        mut each: impl FnMut(&str, &mut Self) -> Result<(), Wrong>,
    ) -> Result<(), Wrong> {
        self.between((b'{', b'}'), |json| {
            let key = json.string()?;
            json.sign(b':')?;
            json.space();
            each(&key, json)
        })
    }

    /// An array: `each` must take every value.
    ///
    /// # Errors
    /// [`Wrong`] when the next value is no array, or when `each` says so.
    pub fn array(&mut self, each: impl FnMut(&mut Self) -> Result<(), Wrong>) -> Result<(), Wrong> {
        self.between((b'[', b']'), each)
    }

    /// Takes a `null`, if one is next.
    pub fn null(&mut self) -> bool {
        self.word(b"null")
    }

    /// A string.
    ///
    /// # Errors
    /// [`Wrong`] when the next value is no string.
    pub fn string(&mut self) -> Result<String, Wrong> {
        if self.next()? != b'"' {
            return Err(Wrong);
        }
        let mut out = Vec::new();
        loop {
            match self.next()? {
                b'"' => return String::from_utf8(out).map_err(|_| Wrong),
                b'\\' => {
                    let c = self.escaped()?;
                    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                }
                0..0x20 => return Err(Wrong),
                byte => out.push(byte),
            }
        }
    }

    fn escaped(&mut self) -> Result<char, Wrong> {
        Ok(match self.next()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.four()?;
                let second = if (0xd800..0xdc00).contains(&first) {
                    if !self.word(b"\\u") {
                        return Err(Wrong);
                    }
                    Some(self.four()?)
                } else {
                    None
                };
                // One character from one number or from a pair. Half a pair is none.
                char::decode_utf16([first].into_iter().chain(second))
                    .next()
                    .and_then(Result::ok)
                    .ok_or(Wrong)?
            }
            _ => return Err(Wrong),
        })
    }

    fn four(&mut self) -> Result<u16, Wrong> {
        let mut number = 0u16;
        for _ in 0..4 {
            let digit = char::from(self.next()?).to_digit(16).ok_or(Wrong)?;
            number = number << 4 | u16::try_from(digit).map_err(|_| Wrong)?;
        }
        Ok(number)
    }

    fn digits(&mut self) -> usize {
        let count = self.rest.iter().take_while(|b| b.is_ascii_digit()).count();
        self.rest = self.rest.get(count..).unwrap_or(&[]);
        count
    }

    /// A string, or `None` when the next value is something else, which is stepped over.
    ///
    /// # Errors
    /// [`Wrong`] when it is no value.
    pub fn string_if(&mut self) -> Result<Option<String>, Wrong> {
        if self.rest.first() == Some(&b'"') {
            self.string().map(Some)
        } else {
            self.skip().map(|()| None)
        }
    }

    /// A number written with digits only, or `None` when the next value is something else, which is stepped over.
    ///
    /// # Errors
    /// [`Wrong`] when it is no value.
    pub fn whole_if(&mut self) -> Result<Option<u64>, Wrong> {
        let before = self.rest;
        self.skip()?;
        let taken = before.len().saturating_sub(self.rest.len());
        let text = before
            .get(..taken)
            .and_then(|t| std::str::from_utf8(t).ok());
        // `parse` takes a plus sign, which is no JSON, so it cannot stand here.
        Ok(text.and_then(|text| text.parse().ok()))
    }

    /// Whether an object comes next.
    #[must_use]
    pub fn is_object(&self) -> bool {
        self.rest.first() == Some(&b'{')
    }

    /// Whether an array comes next.
    #[must_use]
    pub fn is_array(&self) -> bool {
        self.rest.first() == Some(&b'[')
    }

    /// `-0.5e+3`: no zero before another digit, and digits after a point and after an `e`.
    fn number(&mut self) -> Result<(), Wrong> {
        self.word(b"-");
        let zero = self.rest.first() == Some(&b'0');
        let whole = self.digits();
        let mut good = whole == 1 || (whole > 1 && !zero);
        if self.word(b".") {
            good &= self.digits() > 0;
        }
        if self.word(b"e") || self.word(b"E") {
            let _ = self.word(b"+") || self.word(b"-");
            good &= self.digits() > 0;
        }
        if good { Ok(()) } else { Err(Wrong) }
    }

    /// Steps over the next value, whatever it is.
    ///
    /// # Errors
    /// [`Wrong`] when it is no value.
    pub fn skip(&mut self) -> Result<(), Wrong> {
        match self.rest.first() {
            Some(b'{') => self.object(|_, json| json.skip()),
            Some(b'[') => self.array(Self::skip),
            Some(b'"') => self.string().map(|_| ()),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ if self.word(b"true") || self.word(b"false") || self.null() => Ok(()),
            _ => Err(Wrong),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DEPTH, Wrong, read};

    fn good(text: &str) -> bool {
        read(text.as_bytes(), |j| j.skip()).is_ok()
    }

    #[test]
    fn what_is_json_and_what_is_not() {
        for text in [
            "null",
            " true ",
            "false",
            "0",
            "-0",
            "10",
            "-1.5e+3",
            "2E9",
            "0.1",
            "\"\"",
            "[]",
            "{}",
            "[1, 2]",
            "{\"a\": {\"b\": [null]}}",
            "\"\\u00e9 \\ud83d\\ude00 \\/\"",
            "\t[ ]\r\n",
        ] {
            assert!(good(text), "{text}");
        }
        for text in [
            "",
            " ",
            "nul",
            "nulll",
            "+1",
            "01",
            "-",
            "1.",
            ".5",
            "1e",
            "1e+",
            "\"",
            "\"\\x\"",
            "\"\\ud83d\"",
            "\"\\ud83d\\u0041\"",
            "\"\\ude00\"",
            "\"\\u12g4\"",
            "\"\n\"",
            "[1 2]",
            "[1,]",
            "[,1]",
            "[",
            "{\"a\"}",
            "{\"a\":}",
            "{\"a\":1,}",
            "{a:1}",
            "{1:1}",
            "[1}",
            "1 1",
            "{} x",
            "\u{feff}1",
            "'a'",
            "NaN",
        ] {
            assert!(!good(text), "{text}");
        }
        assert_eq!(read(b"\"\xff\"", |j| j.skip()), Err(Wrong));
        assert_eq!(read(b"\"\xc3\"", |j| j.skip()), Err(Wrong));
    }

    #[test]
    fn it_goes_so_deep_and_no_deeper() {
        let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(good(&nested(DEPTH)));
        assert!(!good(&nested(DEPTH + 1)));
        assert!(!good(&"[".repeat(1_000_000)));
        // Beside each other they are as many as there is room for.
        assert!(good(&format!("[{}[]]", "[],".repeat(100_000))));
    }

    #[test]
    fn a_string_is_what_it_stands_for() {
        let text = |json: &str| read(json.as_bytes(), |j| j.string());
        assert_eq!(
            text("\"a\\n\\\"\\u0041\\ud83d\\ude00é\"").unwrap(),
            "a\n\"A😀é"
        );
        assert_eq!(text("7"), Err(Wrong));
        assert_eq!(text("null"), Err(Wrong));
    }

    #[test]
    fn a_value_that_is_not_taken_is_a_fault() {
        assert_eq!(read(b"{\"a\":1}", |j| j.object(|_, _| Ok(()))), Err(Wrong));
        assert_eq!(read(b"[1]", |j| j.array(|_| Ok(()))), Err(Wrong));
    }
}
