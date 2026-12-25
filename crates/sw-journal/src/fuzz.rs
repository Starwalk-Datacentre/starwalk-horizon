//! The entry points of the fuzz targets `receipt_position`, `journal_read` and `log_file`, and of the tests
//! that share them. Not part of the library.

use std::io::Cursor;
use std::time::{Duration, Instant};

use sw_docs::v2::click::Target;
use sw_docs::v2::logs::Logs;
use sw_docs::v2::wire::Lines;
use sw_docs::{Receipt, v2};
use sw_sig::sha256;

use crate::journal::{Unreadable, scan};
use crate::lines::{self, Files, Found};
use crate::position;

/// An invariant that broke. The fuzz target turns it into a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The reader of the fixed lines and the parser disagree about a receipt.
    Position,
    /// A journal read twice gave two answers, or kept more than it holds.
    Journal,
    /// An answer about a log does not pass its own check, or pages of it are not the whole.
    Log,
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

/// The files of two containers: what stands between two bytes 0xFF, the older file of each first.
fn containers(data: &[u8]) -> Vec<Files<Cursor<&[u8]>>> {
    let mut parts = data.split(|&b| b == 0xff);
    ["a", "b"]
        .into_iter()
        .map(|name| {
            let mut files: Vec<_> = parts.by_ref().take(2).map(Cursor::new).collect();
            files.reverse();
            Files {
                container: name.to_owned(),
                files,
            }
        })
        .collect()
}

fn page(data: &[u8], asked: &Lines) -> Result<(Found, Vec<String>), Fault> {
    let until = Instant::now() + Duration::from_secs(60);
    let found = lines::read(containers(data), asked, (1_798_100_060, 0), until, 1 << 40)
        .map_err(|_| Fault::Log)?;
    let header = Logs {
        node: "app-1".to_owned(),
        id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
        target: Target::App("shop".to_owned()),
        container: None,
        failed: false,
        time: 1,
        lines: found.lines,
        bytes: u32::try_from(found.body.len()).map_err(|_| Fault::Log)?,
        next: found.next,
        oldest: found.oldest,
        counted: found.counted,
        slots: found.slots.clone(),
        body: sha256(&found.body).map_err(|_| Fault::Log)?,
    };
    let bytes = header.to_bytes().map_err(|_| Fault::Log)?;
    if Logs::parse(&bytes) != Ok(header.clone()) {
        return Err(Fault::Log);
    }
    let shown = lines::check(&header, &found.body).map_err(|_| Fault::Log)?;
    let shown = shown.iter().map(|line| format!("{line:?}")).collect();
    Ok((found, shown))
}

/// The fuzz target `log_file`: arbitrary bytes as the log files of two containers (C9 9.2), read whole and in pages.
/// The first byte says how many lines a page has.
///
/// # Errors
/// An answer that does not pass its check, a page that repeats or leaves out a line, or a count that is not right.
pub fn log_file(data: &[u8]) -> Result<(), Fault> {
    let Some((&first, data)) = data.split_first() else {
        return Ok(());
    };
    // An answer with arbitrary bytes for a body is refused or read, and never ends the program.
    let _ = lines::check_form(data);
    let data = data.get(..64 * 1024).unwrap_or(data);
    let mut asked = Lines {
        slots: Some(7),
        marks: vec!["error".to_owned()],
        ..Lines::default()
    };
    let (whole, expected) = page(data, &asked)?;
    let counted: u32 = whole.slots.iter().map(|slot| slot.lines).sum();
    if whole.next.is_none() && counted != whole.lines {
        return Err(Fault::Log);
    }
    asked = Lines {
        lines: Some(u32::from(first % 5) + 1),
        ..Lines::default()
    };
    let mut pages: Vec<Vec<String>> = Vec::new();
    // As many pages as the lines of the whole need, and at most so many that a run stays short.
    for _ in 0..64 {
        let (found, shown) = page(data, &asked)?;
        pages.push(shown);
        asked.before = found.next;
        if asked.before.is_none() {
            break;
        }
    }
    let mut together: Vec<String> = pages.into_iter().rev().flatten().collect();
    if asked.before.is_some() {
        let from = expected.len().saturating_sub(together.len());
        return match expected.get(from..) {
            Some(newest) if newest == together => Ok(()),
            _ if whole.next.is_some() => Ok(()),
            _ => Err(Fault::Log),
        };
    }
    let from = together.len().saturating_sub(expected.len());
    if together.split_off(from) == expected {
        Ok(())
    } else {
        Err(Fault::Log)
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
