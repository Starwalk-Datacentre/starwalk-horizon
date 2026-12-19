//! The signature file of C1 section 6.2: exactly what `ssh-keygen -Y sign` writes.
//!
//! The line `-----BEGIN SSH SIGNATURE-----`, base64 in lines of exactly 70 characters except the
//! last one (1 to 70), then `-----END SSH SIGNATURE-----`, each line ending in LF. Nothing before,
//! after or between. At most 4096 bytes.

use sw_text::{MAX_SIGNATURE_FILE_BYTES, Refusal, base64};

const BEGIN: &[u8] = b"-----BEGIN SSH SIGNATURE-----\n";
const END: &[u8] = b"-----END SSH SIGNATURE-----\n";

/// Writes a signature blob as a signature file: the one form that [`decode`] accepts.
#[must_use]
pub fn encode(blob: &[u8]) -> Vec<u8> {
    let text = base64::encode(blob);
    let mut out = Vec::with_capacity(BEGIN.len() + END.len() + text.len() + text.len() / 70 + 1);
    out.extend_from_slice(BEGIN);
    for line in text.as_bytes().chunks(70) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(END);
    out
}

/// Reads a signature file and returns the signature blob inside it.
///
/// The size is checked first. Then the base64 must be canonical, and the file must be exactly
/// what [`encode`] writes for the blob it holds. A file that differs in any byte is refused, so
/// there is one signature file for one blob.
///
/// # Errors
/// `too_large` for more than 4096 bytes, and `bad_signature` for anything that is not exactly a
/// signature file.
pub fn decode(file: &[u8]) -> Result<Vec<u8>, Refusal> {
    if file.len() > MAX_SIGNATURE_FILE_BYTES {
        return Err(Refusal::TooLarge);
    }
    let body = file
        .strip_prefix(BEGIN)
        .and_then(|rest| rest.strip_suffix(END))
        .ok_or(Refusal::BadSignature)?;
    let text: Vec<u8> = body.iter().copied().filter(|b| *b != b'\n').collect();
    let blob = base64::decode(&text)
        .filter(|b| !b.is_empty())
        .ok_or(Refusal::BadSignature)?;
    if encode(&blob) != file {
        return Err(Refusal::BadSignature);
    }
    Ok(blob)
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};
    use sw_text::Refusal;

    #[test]
    fn lines_are_70_characters_and_the_last_is_1_to_70() {
        for len in 1..=200usize {
            let blob: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i % 251).unwrap_or(0))
                .collect();
            let file = encode(&blob);
            assert_eq!(decode(&file).as_deref(), Ok(blob.as_slice()), "{len} bytes");
            let text = String::from_utf8_lossy(&file).into_owned();
            let lines: Vec<&str> = text.lines().collect();
            let body = &lines[1..lines.len() - 1];
            for (i, line) in body.iter().enumerate() {
                let last = i + 1 == body.len();
                assert!(if last {
                    (1..=70).contains(&line.len())
                } else {
                    line.len() == 70
                });
            }
        }
    }

    #[test]
    fn a_file_that_is_not_the_one_form_is_refused() {
        // 100 bytes of base64 is 136 characters, two lines, and ends with `==`.
        let blob: Vec<u8> = (0..100u8)
            .map(|i| i.wrapping_mul(7).wrapping_add(3))
            .collect();
        let good = String::from_utf8_lossy(&encode(&blob)).into_owned();
        assert_eq!(decode(good.as_bytes()).as_deref(), Ok(blob.as_slice()));
        let text: String = good.lines().skip(1).take(2).collect();
        assert_eq!(text.len(), 136);
        let wrap = |width: usize| {
            let mut out = String::from("-----BEGIN SSH SIGNATURE-----\n");
            for chunk in text.as_bytes().chunks(width) {
                out.push_str(&String::from_utf8_lossy(chunk));
                out.push('\n');
            }
            out.push_str("-----END SSH SIGNATURE-----\n");
            out
        };
        assert_eq!(wrap(70), good, "the helper writes the one form at width 70");
        let loosened = {
            // The last character before `==` has four padding bits. Make them not zero.
            let at = good.rfind("==\n").unwrap();
            let c = good.as_bytes()[at - 1];
            let other = if c == b'A' { "B" } else { "A" };
            format!("{}{}{}", &good[..at - 1], other, &good[at..])
        };
        let bad: Vec<(&str, String)> = vec![
            ("crlf", good.replace('\n', "\r\n")),
            ("no final lf", good.trim_end_matches('\n').to_owned()),
            (
                "blank line first",
                good.replacen("SIGNATURE-----\n", "SIGNATURE-----\n\n", 1),
            ),
            ("blank line last", good.replace("-----END", "\n-----END")),
            ("after the end", format!("{good}\n")),
            ("before the begin", format!("\n{good}")),
            ("lower case", good.to_lowercase()),
            ("space at the end of a line", good.replacen('\n', " \n", 2)),
            ("lines of 69", wrap(69)),
            ("lines of 71", wrap(71)),
            ("lines of 64", wrap(64)),
            ("one long line", wrap(1000)),
            (
                "last line empty",
                format!(
                    "{}\n-----END SSH SIGNATURE-----\n",
                    good.trim_end_matches("-----END SSH SIGNATURE-----\n")
                ),
            ),
            (
                "wrong begin",
                good.replace("BEGIN SSH SIGNATURE", "BEGIN SSH SIGNATURES"),
            ),
            (
                "wrong end",
                good.replace("END SSH SIGNATURE", "END SSH SIGNATUR"),
            ),
            ("base64 padding bits", loosened),
            ("not base64", good.replacen('A', "!", 1)),
            (
                "url alphabet",
                good.replacen('+', "-", 1).replacen('/', "_", 1),
            ),
            ("padding in the middle", good.replacen('Q', "=", 1)),
        ];
        for (what, text) in bad {
            assert_ne!(text, good, "{what} must change the file");
            assert_eq!(
                decode(text.as_bytes()),
                Err(Refusal::BadSignature),
                "{what}"
            );
        }
        assert_eq!(decode(b""), Err(Refusal::BadSignature));
        assert_eq!(
            decode(b"-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n"),
            Err(Refusal::BadSignature)
        );
    }

    #[test]
    fn the_size_limit_is_4096_bytes() {
        assert_eq!(decode(&vec![b'A'; 4096]), Err(Refusal::BadSignature));
        assert_eq!(decode(&vec![b'A'; 4097]), Err(Refusal::TooLarge));
        // The largest canonical file under the limit: base64 of 2985 bytes is 3980 characters in 57
        // lines, which makes a file of 4095 bytes.
        let blob = vec![9u8; 2985];
        let file = encode(&blob);
        assert_eq!(file.len(), 4095);
        assert_eq!(decode(&file), Ok(blob));
        assert_eq!(decode(&encode(&vec![9u8; 2988])), Err(Refusal::TooLarge));
    }
}
