//! PEM, in the one form this crate writes and reads. Strict: standard base64 with padding, 64 characters to a
//! line, a final newline, nothing before the first line or after the last, and base64 that encodes back to
//! the same text. The issuer's own files and the keys it is handed are PEM, so a reader that took any form
//! would be one more thing to get wrong.

use zeroize::Zeroizing;

use crate::Error;

/// A certificate is under 1 KiB and a key under 200 bytes. The cap is only a bound.
const MAX_PEM: usize = 16 * 1024;
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `der` as a PEM block with the label (`CERTIFICATE`, `PRIVATE KEY`).
#[must_use]
pub fn encode(label: &str, der: &[u8]) -> String {
    // A key passes through here. Each buffer is asked for once at its full size, and the first one is
    // wiped: a buffer that grew would leave copies behind.
    let mut body = Zeroizing::new(String::with_capacity(der.len().div_ceil(3) * 4));
    for chunk in der.chunks(3) {
        let (a, b, c) = (
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        );
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        let sextets = [(n >> 18) & 63, (n >> 12) & 63, (n >> 6) & 63, n & 63];
        for (i, s) in sextets.iter().enumerate() {
            // Characters past the data are padding.
            if i <= chunk.len() {
                let at = usize::try_from(*s).unwrap_or(0);
                body.push(char::from(ALPHABET.get(at).copied().unwrap_or(b'A')));
            } else {
                body.push('=');
            }
        }
    }
    // The two label lines are 32 bytes and the label twice, and each line of the body ends in an LF.
    let size = body.len() + body.len().div_ceil(64) + 2 * label.len() + 32;
    let mut out = String::with_capacity(size);
    for piece in ["-----BEGIN ", label, "-----\n"] {
        out.push_str(piece);
    }
    let mut rest = body.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(64));
        out.push_str(line);
        out.push('\n');
        rest = tail;
    }
    for piece in ["-----END ", label, "-----\n"] {
        out.push_str(piece);
    }
    out
}

/// The DER inside a PEM block with exactly this label.
///
/// # Errors
/// [`Error::Pem`] for any other form.
pub fn decode(text: &str, label: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    decode_into(text, label, &mut out)?;
    Ok(out)
}

/// As [`decode`], for a key: the bytes are wiped when dropped, and a failed read leaves none behind.
///
/// # Errors
/// [`Error::Pem`] for any other form.
pub fn decode_secret(text: &str, label: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out = Zeroizing::new(Vec::new());
    decode_into(text, label, &mut out)?;
    Ok(out)
}

fn decode_into(text: &str, label: &str, out: &mut Vec<u8>) -> Result<(), Error> {
    if text.len() > MAX_PEM {
        return Err(Error::Pem("too large"));
    }
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let body = text
        .strip_prefix(begin.as_str())
        .and_then(|t| t.strip_prefix('\n'))
        .and_then(|t| t.strip_suffix('\n'))
        .and_then(|t| t.strip_suffix(end.as_str()))
        .ok_or(Error::Pem("lines or label"))?;
    let lines: Vec<&str> = body.split('\n').collect();
    // `body` ends with the newline before the footer, so the last piece is empty.
    let (last, lines) = lines.split_last().ok_or(Error::Pem("empty"))?;
    if !last.is_empty() || lines.is_empty() {
        return Err(Error::Pem("empty or no final newline"));
    }
    let mut chars = Vec::with_capacity(body.len());
    for (i, line) in lines.iter().enumerate() {
        let is_last = i + 1 == lines.len();
        let full = line.len() == 64;
        if line.is_empty() || line.len() > 64 || (!is_last && !full) {
            return Err(Error::Pem("line length"));
        }
        chars.extend_from_slice(line.as_bytes());
    }
    base64_decode(&chars, out)
}

fn sextet(byte: u8) -> Result<u32, Error> {
    let at = ALPHABET
        .iter()
        .position(|c| *c == byte)
        .ok_or(Error::Pem("character"))?;
    u32::try_from(at).map_err(|_| Error::Pem("character"))
}

fn base64_decode(chars: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if chars.is_empty() || !chars.len().is_multiple_of(4) {
        return Err(Error::Pem("length"));
    }
    let groups = chars.len() / 4;
    for (g, [a, b, c, d]) in chars.as_chunks::<4>().0.iter().enumerate() {
        let last = g + 1 == groups;
        let (n, take) = match (*c, *d, last) {
            (b'=', b'=', true) => ((sextet(*a)? << 18) | (sextet(*b)? << 12), 1),
            (_, b'=', true) if *c != b'=' => (
                (sextet(*a)? << 18) | (sextet(*b)? << 12) | (sextet(*c)? << 6),
                2,
            ),
            _ => (
                (sextet(*a)? << 18) | (sextet(*b)? << 12) | (sextet(*c)? << 6) | sextet(*d)?,
                3,
            ),
        };
        let bytes = n.to_be_bytes();
        let used = bytes.get(1..=take).ok_or(Error::Pem("length"))?;
        out.extend_from_slice(used);
        // The bits that the padding leaves must be zero, or two texts would give one key.
        let spare = bytes.get(1 + take..).ok_or(Error::Pem("length"))?;
        if spare.iter().any(|x| *x != 0) {
            return Err(Error::Pem("stray bits"));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn every_length_round_trips() {
        for len in 0..=200usize {
            let der: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i * 7 % 251).unwrap())
                .collect();
            if der.is_empty() {
                assert!(
                    decode(&encode("X", &der), "X").is_err(),
                    "an empty block is refused"
                );
                continue;
            }
            let text = encode("CERTIFICATE", &der);
            assert!(text.ends_with("-----END CERTIFICATE-----\n"));
            assert_eq!(decode(&text, "CERTIFICATE").unwrap(), der, "{len}");
            assert_eq!(
                decode_secret(&text, "CERTIFICATE").unwrap().as_slice(),
                der.as_slice()
            );
        }
    }

    #[test]
    fn only_the_one_form_is_read() {
        let good = encode("PRIVATE KEY", &[1, 2, 3, 4, 5, 6, 7]);
        assert!(decode(&good, "PRIVATE KEY").is_ok());
        assert!(decode(&good, "CERTIFICATE").is_err(), "another label");
        assert!(
            decode(&format!("\n{good}"), "PRIVATE KEY").is_err(),
            "something before"
        );
        assert!(
            decode(&format!("{good}\n"), "PRIVATE KEY").is_err(),
            "something after"
        );
        assert!(
            decode(&good.replace('\n', "\r\n"), "PRIVATE KEY").is_err(),
            "carriage returns"
        );
        assert!(
            decode(good.trim_end(), "PRIVATE KEY").is_err(),
            "no final newline"
        );
        assert!(
            decode(&good.replace("AQIDBAUGBw==", "AQIDBAUGBx=="), "PRIVATE KEY").is_err(),
            "stray bits"
        );
        assert!(
            decode(&good.replace("AQIDBAUGBw==", "AQIDBAUGBw="), "PRIVATE KEY").is_err(),
            "short padding"
        );
        assert!(
            decode(&good.replace("AQIDBAUGBw==", "AQIDBAUG-w=="), "PRIVATE KEY").is_err(),
            "another alphabet"
        );
        // a line of 65 characters, and a short line before the last one
        let long = format!("-----BEGIN X-----\n{}\n-----END X-----\n", "A".repeat(68));
        assert!(decode(&long, "X").is_err());
        let der = vec![0u8; 100];
        let text = encode("X", &der);
        let reflowed = text.replacen('\n', "\n\n", 2);
        assert!(decode(&reflowed, "X").is_err());
    }
}
