//! The lines of a receipt that are read by position (contract C10 9.3).
//!
//! The listener answers `STORED` from them, and the helper indexes its journal by them, so neither
//! parses a whole receipt. Line 1 names the format, line 2 the version, line 3 is the `node` line,
//! and lines 4 and 5 are `epoch = <uint>` and `rseq = <uint>`, all in the first 512 bytes. C6 5
//! fixes these places, and any other form is `bad_format`.

use sw_text::{Refusal, Scalar, Value};

/// The most bytes of a receipt in which the five lines must lie.
pub const WINDOW: usize = 512;

/// The most bytes in a receipt (C6 5).
pub const MAX_RECEIPT: usize = 16_384;

/// The epoch and the number of a receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    /// The journal epoch.
    pub epoch: u32,
    /// The place of the receipt in the epoch.
    pub rseq: u32,
}

/// The position of a receipt, from its first five lines. The receipt ends in LF and is at most
/// 16384 bytes.
///
/// # Errors
/// `bad_format` for any other form.
pub fn read(receipt: &[u8]) -> Result<Position, Refusal> {
    if receipt.len() > MAX_RECEIPT || receipt.last() != Some(&b'\n') {
        return Err(Refusal::BadFormat);
    }
    let window = receipt.get(..WINDOW.min(receipt.len())).unwrap_or_default();
    // Only whole lines: what follows the last LF in the window is not a line of it.
    let end = window
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1);
    let mut lines = window.get(..end).unwrap_or_default().split(|&b| b == b'\n');
    let mut next = || lines.next().ok_or(Refusal::BadFormat);
    if next()? != b"format = starwalk-receipt" || next()? != b"version = 1" {
        return Err(Refusal::BadFormat);
    }
    if !next()?.starts_with(b"node = ") {
        return Err(Refusal::BadFormat);
    }
    let epoch = number(next()?, b"epoch = ")?;
    let rseq = number(next()?, b"rseq = ")?;
    Ok(Position { epoch, rseq })
}

/// The item that a receipt decided on: its `digest`, line 9, which every receipt has after its
/// required keys `node` to `kind`. `None` for a `local` receipt, whose digest names the policy in
/// force and no item.
///
/// # Errors
/// `bad_format` for any other form.
pub fn item(receipt: &[u8]) -> Result<Option<[u8; 32]>, Refusal> {
    read(receipt)?;
    let window = receipt.get(..WINDOW.min(receipt.len())).unwrap_or_default();
    let mut lines = window.split(|&b| b == b'\n').skip(5);
    let mut next = || lines.next().ok_or(Refusal::BadFormat);
    if !next()?.starts_with(b"prev = ") || !next()?.starts_with(b"time = ") {
        return Err(Refusal::BadFormat);
    }
    let kind = next()?;
    let digest = next()?
        .strip_prefix(b"digest = ")
        .and_then(|rest| std::str::from_utf8(rest).ok())
        .ok_or(Refusal::BadFormat)?;
    let digest = match Scalar::Digest.parse(digest) {
        Ok(Value::Digest(d)) => d,
        _ => return Err(Refusal::BadFormat),
    };
    match kind {
        b"kind = intent" | b"kind = bundle" => Ok(Some(digest)),
        b"kind = local" => Ok(None),
        _ => Err(Refusal::BadFormat),
    }
}

/// `<key> = <uint>` in its one form.
fn number(line: &[u8], prefix: &[u8]) -> Result<u32, Refusal> {
    let text = line
        .strip_prefix(prefix)
        .and_then(|rest| std::str::from_utf8(rest).ok())
        .ok_or(Refusal::BadFormat)?;
    match Scalar::Uint.parse(text) {
        Ok(Value::Uint(n)) => Ok(n),
        _ => Err(Refusal::BadFormat),
    }
}

#[cfg(test)]
mod tests {
    use super::{Position, read};
    use sw_text::Refusal;

    #[test]
    fn the_example_receipts() {
        for (name, rseq) in [("receipt1", 1), ("receipt2", 2)] {
            let path = format!(
                "{}/../../docs/contracts/examples/wire/{name}",
                env!("CARGO_MANIFEST_DIR")
            );
            let receipt = std::fs::read(path).unwrap();
            assert_eq!(
                read(&receipt),
                Ok(Position {
                    epoch: 1_797_599_000,
                    rseq
                })
            );
        }
    }

    #[test]
    fn the_item_of_a_receipt() {
        let path = |name: &str| {
            format!(
                "{}/../../docs/contracts/examples/wire/{name}",
                env!("CARGO_MANIFEST_DIR")
            )
        };
        let receipt = std::fs::read(path("receipt2")).unwrap();
        let digest = sw_docs::Receipt::parse(&receipt).unwrap().digest;
        assert_eq!(super::item(&receipt), Ok(Some(digest)));
        let local = String::from_utf8(receipt)
            .unwrap()
            .replace("kind = intent", "kind = local");
        assert_eq!(super::item(local.as_bytes()), Ok(None));
    }

    #[test]
    fn any_other_form_is_refused() {
        let good = "format = starwalk-receipt\nversion = 1\nnode = app-1\nepoch = 5\nrseq = 1\n";
        assert!(read(good.as_bytes()).is_ok());
        for bad in [
            good.replace("receipt", "report"),
            good.replace("version = 1", "version = 2"),
            good.replace("node =", "app ="),
            good.replace("epoch = 5", "epoch = 05"),
            good.replace("rseq = 1", "rseq = x"),
            good.replace("epoch = 5\nrseq = 1", "rseq = 1\nepoch = 5"),
            good.replace("app-1", &"a".repeat(600)),
            good.trim_end().to_owned(),
        ] {
            assert_eq!(read(bad.as_bytes()), Err(Refusal::BadFormat), "{bad:?}");
        }
    }
}
