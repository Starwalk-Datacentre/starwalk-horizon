//! A list of parts (C8 3): one body that is several documents or files. It is laid out like a frame of the
//! agent protocol without the type byte.
//!
//! ```text
//! byte    part count            (1 to 32)
//! uint32  part length, once for each part    (big endian, each at least 1)
//! bytes   the parts, one after another
//! ```
//!
//! The reader checks the count, every length and their total before it reads any part.

use crate::Fail;

/// The most parts in one list.
pub const MOST_PARTS: usize = 32;

/// Reads a list of parts out of the whole body.
///
/// # Errors
/// [`Fail::BadFormat`] for a count out of range, a length of zero, bytes missing or bytes left over.
pub fn parse(body: &[u8]) -> Result<Vec<&[u8]>, Fail> {
    let (&count, rest) = body.split_first().ok_or(Fail::BadFormat)?;
    let count = usize::from(count);
    if !(1..=MOST_PARTS).contains(&count) {
        return Err(Fail::BadFormat);
    }
    let table = rest.get(..count * 4).ok_or(Fail::BadFormat)?;
    let mut data = rest.get(count * 4..).ok_or(Fail::BadFormat)?;
    let (lengths, _) = table.as_chunks::<4>();
    let mut total: u64 = 0;
    for length in lengths {
        let length = u32::from_be_bytes(*length);
        if length == 0 {
            return Err(Fail::BadFormat);
        }
        total += u64::from(length);
    }
    if total != u64::try_from(data.len()).map_err(|_| Fail::BadFormat)? {
        return Err(Fail::BadFormat);
    }
    let mut parts = Vec::with_capacity(count);
    for length in lengths {
        let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| Fail::BadFormat)?;
        let (part, after) = data.split_at_checked(length).ok_or(Fail::BadFormat)?;
        parts.push(part);
        data = after;
    }
    Ok(parts)
}

/// Writes a list of parts.
///
/// # Errors
/// [`Fail::BadFormat`] for no part, more than 32, an empty part, or a part past what a length can hold.
pub fn write(parts: &[&[u8]]) -> Result<Vec<u8>, Fail> {
    if !(1..=MOST_PARTS).contains(&parts.len()) {
        return Err(Fail::BadFormat);
    }
    let count = u8::try_from(parts.len()).map_err(|_| Fail::BadFormat)?;
    let mut out = vec![count];
    let mut total = 0usize;
    for part in parts {
        if part.is_empty() {
            return Err(Fail::BadFormat);
        }
        let length = u32::try_from(part.len()).map_err(|_| Fail::BadFormat)?;
        out.extend_from_slice(&length.to_be_bytes());
        total = total.checked_add(part.len()).ok_or(Fail::BadFormat)?;
    }
    out.reserve(total);
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{MOST_PARTS, parse, write};
    use crate::Fail;

    #[test]
    fn what_is_written_is_read_back() {
        let list = write(&[b"one", b"second", b"3"]).expect("written");
        assert_eq!(list.len(), 1 + 12 + 3 + 6 + 1);
        assert_eq!(parse(&list), Ok(vec![&b"one"[..], b"second", b"3"]));
    }

    #[test]
    fn every_break_of_the_layout_is_refused() {
        let good = write(&[b"abc", b"de"]).expect("written");
        // The count: none, and more than 32.
        assert_eq!(parse(&[]), Err(Fail::BadFormat));
        assert_eq!(parse(&[0]), Err(Fail::BadFormat));
        assert_eq!(parse(&[33]), Err(Fail::BadFormat));
        // A part of no bytes.
        assert_eq!(
            parse(&[1, 0, 0, 0, 0]),
            Err(Fail::BadFormat),
            "an empty part"
        );
        // Bytes missing, and bytes left over.
        assert_eq!(
            parse(good.get(..good.len() - 1).unwrap_or(&[])),
            Err(Fail::BadFormat)
        );
        let mut more = good.clone();
        more.push(0);
        assert_eq!(parse(&more), Err(Fail::BadFormat));
        // A length that would overflow the sum.
        let huge = [2, 255, 255, 255, 255, 255, 255, 255, 255, 1];
        assert_eq!(parse(&huge), Err(Fail::BadFormat));
        // The table cut short.
        assert_eq!(parse(&[3, 0, 0, 0, 1]), Err(Fail::BadFormat));
    }

    #[test]
    fn the_writer_keeps_to_the_same_limits() {
        assert_eq!(write(&[]), Err(Fail::BadFormat));
        assert_eq!(write(&[b""]), Err(Fail::BadFormat));
        let many = vec![&b"x"[..]; MOST_PARTS + 1];
        assert_eq!(write(&many), Err(Fail::BadFormat));
        let most = vec![&b"x"[..]; MOST_PARTS];
        assert_eq!(
            parse(&write(&most).expect("written")).map(|p| p.len()),
            Ok(MOST_PARTS)
        );
    }
}
