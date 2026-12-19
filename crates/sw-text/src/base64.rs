//! Base64 as RFC 4648 section 4 writes it: the standard alphabet, with padding.
//!
//! The reader takes one form only. A character outside the alphabet, a wrong length, padding in
//! the wrong place and padding bits that are not zero are all refused, so that two different
//! texts never mean the same bytes.

/// The base64 character for a value from 0 to 63.
fn symbol(v: u8) -> char {
    match v {
        0..=25 => char::from(b'A' + v),
        26..=51 => char::from(b'a' + (v - 26)),
        52..=61 => char::from(b'0' + (v - 52)),
        62 => '+',
        _ => '/',
    }
}

/// The value from 0 to 63 of a base64 character, or `None` for any other byte, `=` included.
fn value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Writes `data` as base64 with padding.
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3).saturating_mul(4));
    for chunk in data.chunks(3) {
        match *chunk {
            [a, b, c] => {
                out.push(symbol(a >> 2));
                out.push(symbol(((a & 0x03) << 4) | (b >> 4)));
                out.push(symbol(((b & 0x0f) << 2) | (c >> 6)));
                out.push(symbol(c & 0x3f));
            }
            [a, b] => {
                out.push(symbol(a >> 2));
                out.push(symbol(((a & 0x03) << 4) | (b >> 4)));
                out.push(symbol((b & 0x0f) << 2));
                out.push('=');
            }
            [a] => {
                out.push(symbol(a >> 2));
                out.push(symbol((a & 0x03) << 4));
                out.push('=');
                out.push('=');
            }
            _ => {}
        }
    }
    out
}

/// Reads base64 text in its one canonical form. `None` for anything else.
pub fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let (quads, rest) = text.as_chunks::<4>();
    if !rest.is_empty() {
        return None;
    }
    let count = quads.len();
    let mut out = Vec::with_capacity(count.saturating_mul(3));
    for (i, &[a, b, c, d]) in quads.iter().enumerate() {
        let last = i + 1 == count;
        let (va, vb) = (value(a)?, value(b)?);
        if c == b'=' {
            // `XX==`: one byte, and only as the last group. The low 4 bits of the second
            // character are padding and must be zero.
            if !last || d != b'=' || vb & 0x0f != 0 {
                return None;
            }
            out.push((va << 2) | (vb >> 4));
        } else if d == b'=' {
            // `XXX=`: two bytes, only as the last group. The low 2 bits of the third character
            // are padding and must be zero.
            let vc = value(c)?;
            if !last || vc & 0x03 != 0 {
                return None;
            }
            out.push((va << 2) | (vb >> 4));
            out.push((vb << 4) | (vc >> 2));
        } else {
            let (vc, vd) = (value(c)?, value(d)?);
            out.push((va << 2) | (vb >> 4));
            out.push((vb << 4) | (vc >> 2));
            out.push((vc << 6) | vd);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};

    #[test]
    fn rfc4648_test_vectors() {
        let vectors: [(&str, &str); 7] = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, coded) in vectors {
            assert_eq!(encode(plain.as_bytes()), coded);
            assert_eq!(decode(coded.as_bytes()).as_deref(), Some(plain.as_bytes()));
        }
    }

    #[test]
    fn all_byte_values_round_trip() {
        let data: Vec<u8> = (0..=255).collect();
        for len in 0..data.len() {
            let part = data.get(..len).unwrap_or_default();
            assert_eq!(decode(encode(part).as_bytes()).as_deref(), Some(part));
        }
    }

    #[test]
    fn refuses_every_other_form() {
        let bad = [
            "Zg=",        // padding missing
            "Zg",         // no padding at all
            "Zg===",      // too long
            "Z===",       // three pads
            "====",       // only pads
            "=Zg=",       // pad first
            "Zm9v Zg==",  // a space
            "Zm9v\nZg==", // a line feed
            "Zm9v\r\n",   // CRLF
            "Zh==",       // padding bits of the second character are not zero
            "Zm9=",       // padding bits of the third character are not zero
            "Zm9v=A==",   // padding before the end
            "Zg==Zg==",   // padding in a middle group
            "Zm-v",       // URL alphabet
            "Zm_v",       // URL alphabet
            "\u{e9}m9v",  // not ASCII
        ];
        for text in bad {
            assert_eq!(decode(text.as_bytes()), None, "{text:?}");
        }
    }
}
