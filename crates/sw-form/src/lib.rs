//! What a browser's form sends, `application/x-www-form-urlencoded`, for the web process, the setup program and `sw`
//! behind StarWalk's window. It is hostile, so it is bounded and read strictly, and its values are wiped when it is
//! dropped, since they hold passwords.

use zeroize::Zeroize;

/// The most fields of any other form.
pub const MOST_FIELDS: usize = 16;
/// The most fields of a form that lists things, such as the variables of an app.
pub const MOST_LISTED: usize = 512;
const MOST_VALUE: usize = 4096;

/// The fields of a form.
#[derive(Default)]
pub struct Form(Vec<(String, String)>);

/// The names only: the values hold passwords.
impl std::fmt::Debug for Form {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(name, _)| name))
            .finish()
    }
}

impl Drop for Form {
    fn drop(&mut self) {
        for (_, value) in &mut self.0 {
            value.zeroize();
        }
    }
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// One name or value: `+` is a space and `%XX` a byte, the result is UTF-8 with no control characters.
fn decode(bytes: &[u8]) -> Option<String> {
    // The result is never longer than the input, so nothing is copied as it grows and left behind.
    let mut out = Vec::with_capacity(bytes.len().min(MOST_VALUE));
    let mut rest = bytes;
    while let Some((&first, tail)) = rest.split_first() {
        rest = tail;
        let byte = match first {
            b'+' => b' ',
            b'%' => {
                let (pair, tail) = rest.split_at_checked(2)?;
                rest = tail;
                (hex_value(*pair.first()?)? << 4) | hex_value(*pair.last()?)?
            }
            other => other,
        };
        if out.len() >= MOST_VALUE {
            out.zeroize();
            return None;
        }
        out.push(byte);
    }
    match String::from_utf8(out) {
        Ok(text) if !text.chars().any(char::is_control) => Some(text),
        Ok(mut text) => {
            text.zeroize();
            None
        }
        Err(error) => {
            error.into_bytes().zeroize();
            None
        }
    }
}

impl Form {
    /// Reads a body. `None` for anything that is not a form: too many fields, a field twice, one without `=`,
    /// a bad escape, a control character or bytes that are not UTF-8.
    #[must_use]
    pub fn parse(body: &[u8]) -> Option<Form> {
        Form::parse_of(body, MOST_FIELDS)
    }

    /// The same with another bound for the number of fields.
    #[must_use]
    pub fn parse_of(body: &[u8], most: usize) -> Option<Form> {
        let mut form = Form(Vec::new());
        if body.is_empty() {
            return Some(form);
        }
        for pair in body.split(|b| *b == b'&') {
            if form.0.len() >= most {
                return None;
            }
            let at = pair.iter().position(|b| *b == b'=')?;
            let (name, value) = pair.split_at(at);
            let name = decode(name)?;
            let value = decode(value.get(1..)?)?;
            if name.is_empty() || form.0.iter().any(|(n, _)| *n == name) {
                return None;
            }
            form.0.push((name, value));
        }
        Some(form)
    }

    /// The value of a field that is there, also of an empty one.
    #[must_use]
    pub fn has(&self, name: &str) -> Option<&str> {
        let mut all = self.0.iter();
        all.find(|(n, _)| n == name).map(|(_, value)| &**value)
    }

    /// The fields whose names begin like this: the rest of each name, and the value.
    pub fn starting<'a>(&'a self, with: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.0
            .iter()
            .filter_map(move |(name, value)| Some((name.strip_prefix(with)?, &**value)))
    }

    /// The value of a field, or an empty text.
    #[must_use]
    pub fn get(&self, name: &str) -> &str {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map_or("", |(_, value)| value)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::Form;

    #[test]
    fn a_form_is_read_strictly() {
        let form = Form::parse(b"name=admin-kim&password=a+b%26c%3Dd%C3%A9&empty=").unwrap();
        assert_eq!(form.get("name"), "admin-kim");
        assert_eq!(form.get("password"), "a b&c=d\u{e9}");
        assert_eq!(form.get("empty"), "");
        assert_eq!(form.get("none"), "");
        for bad in [
            &b"name"[..],
            b"a=1&a=2",
            b"=1",
            b"a=%",
            b"a=%4",
            b"a=%zz",
            b"a=%00",
            b"a=%0a",
            b"a=%ff",
            b"a=1&",
        ] {
            assert!(
                Form::parse(bad).is_none(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let many: Vec<String> = (0..17).map(|n| format!("f{n}=1")).collect();
        assert!(Form::parse(many.join("&").as_bytes()).is_none());
        assert!(Form::parse(format!("a={}", "x".repeat(4097)).as_bytes()).is_none());
        // A form that lists things has more of them, and the other rules stay.
        let long = Form::parse_of(many.join("&").as_bytes(), 17).unwrap();
        assert_eq!((long.has("f16"), long.has("f17")), (Some("1"), None));
        assert_eq!(long.starting("f1").count(), 8);
        assert!(long.starting("f1").any(|field| field == ("6", "1")));
        assert!(Form::parse_of(b"a=1&a=2", 17).is_none());
    }
}
