//! The journal (contract C10 6.2): the helper's receipts, one `RECEIPT` frame after another, each
//! a receipt and its signature, appended and flushed one at a time.
//!
//! The helper reads it once at start, by the fixed lines of each receipt and its SHA-256, and never
//! checks its signatures. A torn last record is cut off. Any other damage means that the journal
//! is lost, and the helper starts a new epoch (C10 6.4). Writing the file is the helper's.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read};

use sw_frame::{Kind, ReadError, Reject, Spec, Table};
use sw_sig::sha256;

use crate::position;

/// A journal holds receipts of both versions, and those of version 2 may be larger (C6 5).
const RECORD: [Spec; 1] = [Kind::Receipt.spec_2()];

/// The one type of frame that a journal holds.
pub const TABLE: Table = Table {
    specs: &RECORD,
    other_door: &[],
};

/// The most receipts that one `receipts` answer gives (C10 4.2).
pub const RECEIPTS_A_CALL: usize = 15;

/// Where one receipt is in the journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The journal epoch.
    pub epoch: u32,
    /// The place in the epoch, from 1.
    pub rseq: u32,
    /// The SHA-256 of the receipt's bytes.
    pub digest: [u8; 32],
    /// The item that this receipt answers for: `None` for a local event, and for a refusal that
    /// could end differently for the same bytes (C10 4.2).
    pub item: Option<[u8; 32]>,
    /// Where its frame starts in the file.
    pub offset: u64,
    /// The length of its frame.
    pub length: u32,
}

/// What a journal held.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scan {
    /// The receipts, in the order they were written.
    pub entries: Vec<Entry>,
    /// The bytes that hold whole records. Anything after them was torn and is cut off.
    pub kept: u64,
    /// The file ended in the middle of its last record.
    pub torn: bool,
}

/// Why a journal is lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Damage {
    /// A record that is not a receipt frame.
    Frame,
    /// A receipt whose fixed lines are not there.
    Position,
    /// A receipt out of order: not one more than the one before, and not the first of a later
    /// epoch.
    Sequence,
}

impl fmt::Display for Damage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Damage::Frame => "a record that is not a receipt",
            Damage::Position => "a receipt without its fixed lines",
            Damage::Sequence => "a receipt out of order",
        })
    }
}

/// Why a journal could not be read.
#[derive(Debug)]
pub enum Unreadable {
    /// The file is damaged.
    Damaged(Damage),
    /// The file system failed.
    Io(io::Error),
}

struct Counted<R> {
    inner: R,
    at: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let got = self.inner.read(buffer)?;
        self.at = self.at.saturating_add(got as u64);
        Ok(got)
    }
}

/// Reads a journal from its start.
///
/// # Errors
/// [`Unreadable::Damaged`] for any damage but a torn last record.
pub fn scan(journal: impl Read) -> Result<Scan, Unreadable> {
    let mut stream = Counted {
        inner: journal,
        at: 0,
    };
    let mut found = Scan::default();
    loop {
        let start = stream.at;
        let frame = match sw_frame::read_frame(&mut stream, &TABLE) {
            Ok(frame) => frame,
            Err(ReadError::Closed) => return Ok(found),
            Err(ReadError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                found.torn = true;
                return Ok(found);
            }
            Err(ReadError::Io(error)) => return Err(Unreadable::Io(error)),
            Err(ReadError::Refused(_)) => return Err(Unreadable::Damaged(Damage::Frame)),
        };
        let receipt = frame
            .parts
            .first()
            .ok_or(Unreadable::Damaged(Damage::Frame))?;
        let at = position::read(receipt).map_err(|_| Unreadable::Damaged(Damage::Position))?;
        let item = position::item(receipt).map_err(|_| Unreadable::Damaged(Damage::Position))?;
        let follows = match found.entries.last() {
            None => at.rseq == 1,
            Some(last) if at.epoch == last.epoch => Some(at.rseq) == last.rseq.checked_add(1),
            Some(last) => at.epoch > last.epoch && at.rseq == 1,
        };
        if !follows {
            return Err(Unreadable::Damaged(Damage::Sequence));
        }
        found.entries.push(Entry {
            epoch: at.epoch,
            rseq: at.rseq,
            digest: sha256(receipt).map_err(|_| Unreadable::Damaged(Damage::Frame))?,
            item,
            offset: start,
            length: u32::try_from(stream.at - start)
                .map_err(|_| Unreadable::Damaged(Damage::Frame))?,
        });
        found.kept = stream.at;
    }
}

/// The bytes of one record, to append.
///
/// # Errors
/// `too_large` or `bad_format` for a receipt or signature that does not fit a record.
pub fn record(receipt: &[u8], signature: &[u8]) -> Result<Vec<u8>, Reject> {
    let bytes = sw_frame::pack(Kind::Receipt.byte(), &[receipt, signature])?;
    sw_frame::parse(&bytes, &TABLE)?;
    Ok(bytes)
}

/// The next place in a chain: the epoch and number of the next receipt, and its `prev`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Next {
    /// The epoch.
    pub epoch: u32,
    /// One more than the last receipt of the epoch, or 1.
    pub rseq: u32,
    /// The digest of the last receipt of the epoch, or zeros.
    pub prev: [u8; 32],
}

/// The epoch of a journal that starts now: the clock, or one more than the last epoch known when
/// the clock is behind it (C6 4).
#[must_use]
pub fn new_epoch(now: u64, last: Option<u32>) -> u32 {
    let clock = u32::try_from(now).unwrap_or(u32::MAX);
    match last {
        Some(last) => clock.max(last.saturating_add(1)),
        None => clock,
    }
}

/// The journal's records by number, and by the item each decided on.
#[derive(Clone, Debug, Default)]
pub struct Index {
    entries: Vec<Entry>,
    by_item: HashMap<[u8; 32], usize>,
}

impl Index {
    /// The index of a scan.
    #[must_use]
    pub fn new(entries: Vec<Entry>) -> Index {
        // A later receipt of the same item takes the place of an earlier one.
        let by_item = entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| Some((e.item?, i)))
            .collect();
        Index { entries, by_item }
    }

    /// The last receipt.
    #[must_use]
    pub fn last(&self) -> Option<&Entry> {
        self.entries.last()
    }

    /// Every record, in the order written.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Adds a record that was appended and flushed.
    pub fn push(&mut self, entry: Entry) {
        if let Some(item) = entry.item {
            self.by_item.insert(item, self.entries.len());
        }
        self.entries.push(entry);
    }

    /// Where the next receipt of `epoch` goes: after the last one of that epoch, or first.
    #[must_use]
    pub fn next(&self, epoch: u32) -> Next {
        match self.entries.last() {
            Some(last) if last.epoch == epoch => Next {
                epoch,
                rseq: last.rseq.saturating_add(1),
                prev: last.digest,
            },
            _ => Next {
                epoch,
                rseq: 1,
                prev: [0; 32],
            },
        }
    }

    /// The newest receipt that answers for the item with this SHA-256 (C10 4.2).
    #[must_use]
    pub fn find(&self, item: &[u8; 32]) -> Option<&Entry> {
        self.by_item.get(item).and_then(|&i| self.entries.get(i))
    }
    /// Up to 15 receipts after a position in the epoch of the newest one, or from its first if
    /// the position is in another epoch (C10 4.2).
    #[must_use]
    pub fn after(&self, epoch: u32, rseq: u32) -> &[Entry] {
        let Some(last) = self.entries.last() else {
            return &[];
        };
        let rseq = if epoch == last.epoch { rseq } else { 0 };
        let start = self
            .entries
            .partition_point(|e| (e.epoch, e.rseq) <= (last.epoch, rseq));
        let rest = self.entries.get(start..).unwrap_or_default();
        rest.get(..RECEIPTS_A_CALL.min(rest.len()))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{Damage, Index, Scan, Unreadable, new_epoch, record, scan};

    fn receipt(epoch: u32, rseq: u32) -> Vec<u8> {
        format!(
            "format = starwalk-receipt\nversion = 1\nnode = app-1\nepoch = {epoch}\nrseq = {rseq}\n\
             prev = sha256:{zeros}\ntime = 1\nkind = intent\ndigest = sha256:{zeros}\n\
             result = applied\ncode = ok\n",
            zeros = "0".repeat(64)
        )
        .into_bytes()
    }

    fn file(positions: &[(u32, u32)]) -> Vec<u8> {
        positions
            .iter()
            .flat_map(|&(e, r)| record(&receipt(e, r), b"signature").unwrap())
            .collect()
    }

    fn read(bytes: &[u8]) -> Result<Scan, Damage> {
        match scan(Cursor::new(bytes)) {
            Ok(found) => Ok(found),
            Err(Unreadable::Damaged(damage)) => Err(damage),
            Err(Unreadable::Io(error)) => panic!("{error}"),
        }
    }

    /// Numbering, linking, a crash in the middle of a write, loss of the file and a new epoch,
    /// and a clock behind the last epoch.
    #[test]
    fn journal() {
        let bytes = file(&[(100, 1), (100, 2), (200, 1), (200, 2), (200, 3)]);
        let found = read(&bytes).unwrap();
        assert_eq!(found.entries.len(), 5);
        assert_eq!(found.kept, bytes.len() as u64);
        assert!(!found.torn);
        // Every cut inside the last record loses that record and nothing else.
        let last = usize::try_from(found.entries[4].offset).unwrap();
        for cut in last + 1..bytes.len() {
            let torn = read(&bytes[..cut]).unwrap();
            assert!(torn.torn, "{cut}");
            assert_eq!((torn.entries.len(), torn.kept), (4, last as u64));
        }
        assert_eq!(read(&bytes[..last]).map(|s| s.torn), Ok(false));
        assert_eq!(read(b""), Ok(Scan::default()));
        assert_eq!(new_epoch(5000, Some(100)), 5000);
        assert_eq!(new_epoch(50, Some(100)), 101);
        assert_eq!(new_epoch(50, None), 50);
    }

    #[test]
    fn damage_loses_the_journal() {
        for positions in [
            &[(100, 2)][..],
            &[(100, 1), (100, 3)],
            &[(100, 1), (100, 1)],
            &[(200, 1), (100, 1)],
            &[(100, 1), (200, 2)],
        ] {
            assert_eq!(
                read(&file(positions)),
                Err(Damage::Sequence),
                "{positions:?}"
            );
        }
        let mut wrong_type = file(&[(100, 1)]);
        wrong_type[0] = 0x20;
        assert_eq!(read(&wrong_type), Err(Damage::Frame));
        let zeros = [file(&[(100, 1)]), vec![0; 64]].concat();
        assert_eq!(read(&zeros), Err(Damage::Frame));
        let other = record(b"format = starwalk-report\nversion = 1\n", b"s").unwrap();
        assert_eq!(read(&other), Err(Damage::Position));
        // The largest receipt with the largest signature file of C6 5 fits, and one byte more does not.
        assert!(record(&vec![b'x'; 65_536], &[b's'; 8192]).is_ok());
        assert!(record(&vec![b'x'; 65_537], &[b's'; 8192]).is_err());
    }

    /// The example journal of C10 10 holds the two receipts of C6 10.
    #[test]
    fn the_example_journal() {
        let path = format!(
            "{}/../../docs/contracts/examples/internal/journal.bin",
            env!("CARGO_MANIFEST_DIR")
        );
        let found = read(&std::fs::read(path).unwrap()).unwrap();
        let positions: Vec<(u32, u32)> = found.entries.iter().map(|e| (e.epoch, e.rseq)).collect();
        assert_eq!(positions, [(1_797_599_000, 1), (1_797_599_000, 2)]);
        let index = Index::new(found.entries);
        assert_eq!(index.after(1_797_599_000, 1).len(), 1);
        assert_eq!(index.after(1_797_599_000, 2).len(), 0);
        assert_eq!(index.after(5, 1).len(), 2);
        let next = index.next(1_797_599_000);
        assert_eq!((next.rseq, next.prev), (3, index.last().unwrap().digest));
        assert_eq!(index.next(1_800_000_000).rseq, 1);
        // Found by the item, the intent of C2, and not by the receipt's own digest.
        let second = index.last().unwrap();
        let item = second.item.unwrap();
        assert_eq!(index.find(&item).map(|e| e.rseq), Some(2));
        assert_eq!(index.find(&second.digest), None);
    }

    #[test]
    fn a_call_gives_at_most_15() {
        let positions: Vec<(u32, u32)> = (1..=40).map(|r| (7, r)).collect();
        let index = Index::new(read(&file(&positions)).unwrap().entries);
        let first = index.after(7, 0);
        assert_eq!((first.len(), first[0].rseq, first[14].rseq), (15, 1, 15));
        assert_eq!(index.after(7, 30).len(), 10);
    }
}
