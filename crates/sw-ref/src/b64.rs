//! Base64 as OpenSSH writes it: the standard alphabet, padding to a multiple of four, and no
//! stray bits. The reader accepts only text that the writer would produce, so that
//! `encode(decode(text)) == text` always holds.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn letter(sextet: u8) -> char {
    ALPHABET
        .get(usize::from(sextet))
        .map_or('?', |b| char::from(*b))
}

/// Base64 of `data`, padded with `=`.
#[must_use]
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3).saturating_mul(4));
    for chunk in data.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(letter(b0 >> 2));
        out.push(letter(((b0 & 0x03) << 4) | (b1 >> 4)));
        if chunk.len() > 1 {
            out.push(letter(((b1 & 0x0f) << 2) | (b2 >> 6)));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(letter(b2 & 0x3f));
        } else {
            out.push('=');
        }
    }
    out
}

/// Base64 without the padding, as a key fingerprint is written.
#[must_use]
pub fn encode_unpadded(data: &[u8]) -> String {
    let mut text = encode(data);
    while text.ends_with('=') {
        text.pop();
    }
    text
}

fn sextet(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// The bytes of canonical base64 text, or `None`: wrong characters, wrong length, padding in the
/// wrong place, or bits left over in the last character.
#[must_use]
pub fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let (groups, rest) = text.as_chunks::<4>();
    if !rest.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(groups.len().saturating_mul(3));
    let count = groups.len();
    for (i, [a, b, c, d]) in groups.iter().copied().enumerate() {
        let last = i + 1 == count;
        let (a, b) = (sextet(a)?, sextet(b)?);
        out.push((a << 2) | (b >> 4));
        if c == b'=' {
            // two padding characters: only in the last group, and the unused bits must be zero
            if d != b'=' || !last || b & 0x0f != 0 {
                return None;
            }
            continue;
        }
        let c = sextet(c)?;
        out.push(((b & 0x0f) << 4) | (c >> 2));
        if d == b'=' {
            if !last || c & 0x03 != 0 {
                return None;
            }
            continue;
        }
        out.push(((c & 0x03) << 6) | sextet(d)?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain.as_bytes()), coded);
            assert_eq!(decode(coded.as_bytes()).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn only_canonical_text_decodes() {
        for bad in [
            "Zg=", "Zg", "Zh==", "Zm9=", "Z===", "====", "Zg==Zg==", "Zm9v\n", "Zm 9v", "Zm9-",
            "=Zg=",
        ] {
            assert_eq!(decode(bad.as_bytes()), None, "{bad:?}");
        }
    }

    #[test]
    fn every_length_round_trips() {
        for n in 0..70u8 {
            let data: Vec<u8> = (0..n)
                .map(|i| i.wrapping_mul(37).wrapping_add(11))
                .collect();
            let coded = encode(&data);
            assert_eq!(decode(coded.as_bytes()).unwrap(), data);
            assert_eq!(encode(&decode(coded.as_bytes()).unwrap()), coded);
        }
        assert_eq!(encode_unpadded(b"f"), "Zg");
    }
}
