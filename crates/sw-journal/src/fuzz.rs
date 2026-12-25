//! The entry points of the fuzz targets `receipt_position` and `journal_read`, and of the tests
//! that share them. Not part of the library.

use std::io::Cursor;

use sw_docs::{Receipt, v2};

use crate::journal::{Unreadable, scan};
use crate::position;

/// An invariant that broke. The fuzz target turns it into a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The reader of the fixed lines and the parser disagree about a receipt.
    Position,
    /// A journal read twice gave two answers, or kept more than it holds.
    Journal,
}

fn agree(data: &[u8]) -> Result<(), Fault> {
    let read = position::read(data);
    let parsed = Receipt::parse(data)
        .map(|r| (r.epoch, r.rseq))
        .or_else(|_| v2::receipt::Receipt::parse(data).map(|r| (r.epoch, r.rseq)));
    if let Ok((epoch, rseq)) = parsed {
        // Every receipt the parser takes has its position where it is read.
        if read != Ok(position::Position { epoch, rseq }) || position::item(data).is_err() {
            return Err(Fault::Position);
        }
    }
    Ok(())
}

/// The fuzz target `receipt_position`: arbitrary bytes into the reader of the fixed lines, held
/// against the parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn receipt_position(data: &[u8]) -> Result<(), Fault> {
    agree(data)?;
    for version in ["1", "2"] {
        let mut prefixed = format!("format = starwalk-receipt\nversion = {version}\n").into_bytes();
        prefixed.extend_from_slice(data);
        agree(&prefixed)?;
    }
    Ok(())
}

/// The fuzz target `journal_read`: arbitrary bytes as a journal.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn journal_read(data: &[u8]) -> Result<(), Fault> {
    let Ok(found) = scan(Cursor::new(data)) else {
        return Ok(());
    };
    let kept = usize::try_from(found.kept).map_err(|_| Fault::Journal)?;
    let whole = data.get(..kept).ok_or(Fault::Journal)?;
    let mut end = 0;
    for entry in &found.entries {
        if entry.offset != end {
            return Err(Fault::Journal);
        }
        end += u64::from(entry.length);
    }
    if end != found.kept || found.torn == (kept == data.len()) {
        return Err(Fault::Journal);
    }
    match scan(Cursor::new(whole)) {
        Ok(again) if again.entries == found.entries && !again.torn => Ok(()),
        Ok(_) | Err(Unreadable::Damaged(_) | Unreadable::Io(_)) => Err(Fault::Journal),
    }
}

#[cfg(test)]
mod tests {
    use super::{journal_read, receipt_position};

    #[test]
    fn the_examples_hold_the_invariants() {
        for name in ["wire/receipt1", "wire/receipt2", "internal/journal.bin"] {
            let path = format!(
                "{}/../../docs/contracts/examples/{name}",
                env!("CARGO_MANIFEST_DIR")
            );
            let bytes = std::fs::read(path).unwrap();
            for cut in [0, 1, 7, bytes.len() / 2, bytes.len()] {
                assert_eq!(receipt_position(&bytes[..cut]), Ok(()), "{name} {cut}");
                assert_eq!(journal_read(&bytes[..cut]), Ok(()), "{name} {cut}");
            }
        }
    }
}
