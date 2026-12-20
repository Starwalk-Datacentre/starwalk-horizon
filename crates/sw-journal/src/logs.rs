//! The body of a logs answer (contract C6 7): what an app printed, bounded and cleaned by the
//! helper before it is signed.
//!
//! Every byte outside 0x20 to 0x7E and LF becomes `?`. A line longer than 1000 bytes is cut at
//! 1000. At most 1000 lines and 131072 bytes, keeping the newest. A log with no lines is a body of
//! one LF byte, with `lines = 0`, because a frame part is never empty.

use sw_docs::Logs;
use sw_docs::reports::{LOG_MAX_BYTES, LOG_MAX_LINES};
use sw_sig::sha256;
use sw_text::Refusal;

/// The most bytes in a line, not counting its LF.
pub const MAX_LINE: usize = 1000;

/// A body ready to sign over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cleaned {
    /// The lines, each with its LF. One LF byte when there is no line.
    pub body: Vec<u8>,
    /// How many lines.
    pub lines: u32,
    /// Something was cut or left out.
    pub truncated: bool,
}

/// Bounds and cleans what an app printed.
#[must_use]
pub fn clean(raw: &[u8]) -> Cleaned {
    let mut pieces: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    // The LF that ends the last line does not start another.
    if pieces.last().is_some_and(|p| p.is_empty()) {
        pieces.pop();
    }
    let mut truncated = false;
    let mut kept: Vec<Vec<u8>> = Vec::new();
    let mut size = 0usize;
    // From the newest, so that what is left out is the oldest.
    for piece in pieces.iter().rev() {
        let line: Vec<u8> = piece
            .iter()
            .take(MAX_LINE)
            .map(|&b| if (0x20..=0x7e).contains(&b) { b } else { b'?' })
            .collect();
        let with_lf = line.len() + 1;
        if kept.len() as u64 == u64::from(LOG_MAX_LINES) || size + with_lf > LOG_MAX_BYTES as usize
        {
            truncated = true;
            break;
        }
        truncated |= piece.len() > MAX_LINE;
        size += with_lf;
        kept.push(line);
    }
    let lines = u32::try_from(kept.len()).unwrap_or(LOG_MAX_LINES);
    let mut body = Vec::with_capacity(size.max(1));
    for line in kept.iter().rev() {
        body.extend_from_slice(line);
        body.push(b'\n');
    }
    if body.is_empty() {
        body.push(b'\n');
    }
    Cleaned {
        body,
        lines,
        truncated,
    }
}

/// Checks a body against its signed header: its size, its digest and its line count, and that it
/// is as clean as the helper makes it.
///
/// # Errors
/// `bad_format`, and `too_large` for a body over the limit.
pub fn check(header: &Logs, body: &[u8]) -> Result<(), Refusal> {
    if body.len() > LOG_MAX_BYTES as usize {
        return Err(Refusal::TooLarge);
    }
    let clean = body
        .iter()
        .all(|&b| b == b'\n' || (0x20..=0x7e).contains(&b));
    let ends = body.last() == Some(&b'\n');
    let count = body.iter().filter(|&&b| b == b'\n').count() as u64;
    let empty = header.lines == 0 && body == b"\n";
    let long = body.split(|&b| b == b'\n').any(|l| l.len() > MAX_LINE);
    if !clean
        || !ends
        || long
        || body.len() as u64 != u64::from(header.bytes)
        || !(empty || count == u64::from(header.lines))
        || sha256(body)? != header.body
    {
        return Err(Refusal::BadFormat);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Cleaned, check, clean};
    use sw_docs::Logs;
    use sw_sig::sha256;
    use sw_text::Refusal;

    fn header(cleaned: &Cleaned) -> Logs {
        Logs {
            node: "app-1".to_owned(),
            id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
            app: "shop".to_owned(),
            time: 1,
            lines: cleaned.lines,
            bytes: u32::try_from(cleaned.body.len()).unwrap(),
            truncated: cleaned.truncated,
            body: sha256(&cleaned.body).unwrap(),
        }
    }

    /// Bytes outside printable ASCII, long lines, more than 1000 lines, more than the byte limit,
    /// and a body that does not match its header.
    #[test]
    fn logs_clean() {
        let odd = clean(b"a\x1b[31mred\x1b[0m\r\n\xff\x00tab\there\nlast");
        assert_eq!(odd.body, b"a?[31mred?[0m?\n??tab?here\nlast\n");
        assert_eq!((odd.lines, odd.truncated), (3, false));

        let long = clean(&[vec![b'x'; 1500], b"\nshort\n".to_vec()].concat());
        assert_eq!(long.lines, 2);
        assert_eq!(long.body.len(), 1001 + 6);
        assert!(long.truncated);

        let many: Vec<u8> = (0..1200)
            .flat_map(|n| format!("{n}\n").into_bytes())
            .collect();
        let many = clean(&many);
        assert_eq!((many.lines, many.truncated), (1000, true));
        assert!(many.body.starts_with(b"200\n") && many.body.ends_with(b"1199\n"));

        let wide = clean(&[vec![b'y'; 999], b"\n".to_vec()].concat().repeat(500));
        assert_eq!((wide.lines, wide.body.len()), (131, 131_000));
        assert!(wide.truncated);

        for empty in [&b""[..], b"\n"] {
            let got = clean(empty);
            assert_eq!(got.body, b"\n");
            let lines = u32::from(!empty.is_empty());
            assert_eq!(got.lines, lines);
            assert_eq!(check(&header(&got), &got.body), Ok(()));
        }

        for cleaned in [odd, long, many, wide] {
            let head = header(&cleaned);
            assert_eq!(check(&head, &cleaned.body), Ok(()));
            let mut other = cleaned.body.clone();
            other[0] = b'z';
            assert_eq!(check(&head, &other), Err(Refusal::BadFormat));
        }
        let dirty = Cleaned {
            body: b"a\x1b\n".to_vec(),
            lines: 1,
            truncated: false,
        };
        assert_eq!(check(&header(&dirty), &dirty.body), Err(Refusal::BadFormat));
    }
}
