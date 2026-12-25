//! The lines of a receipt that are read by position (contract C10 9.3).
//!
//! The listener answers `STORED` from them, and the helper indexes its journal by them, so neither
//! parses a whole receipt. Line 1 names the format, line 2 the version, line 3 is the `node` line,
//! and lines 4 and 5 are `epoch = <uint>` and `rseq = <uint>`, all in the first 512 bytes. C6 5
//! fixes these places, and any other form is `bad_format`.

use sw_text::{Refusal, Scalar, Value};

/// The most bytes of a receipt in which the five lines must lie.
pub const WINDOW: usize = 512;

/// The most bytes in a receipt of version 2 (C6 5).
pub const MAX_RECEIPT: usize = 65_536;

/// The most bytes in a receipt of version 1 (C6 5.1).
const MAX_RECEIPT_1: usize = 16_384;

/// The epoch and the number of a receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    /// The journal epoch.
    pub epoch: u32,
    /// The place of the receipt in the epoch.
    pub rseq: u32,
}

/// The position of a receipt, from its first five lines. The receipt ends in LF and is at most
/// 65536 bytes, 16384 in version 1.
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
    if next()? != b"format = starwalk-receipt" {
        return Err(Refusal::BadFormat);
    }
    match next()? {
        b"version = 2" => {}
        b"version = 1" if receipt.len() <= MAX_RECEIPT_1 => {}
        _ => return Err(Refusal::BadFormat),
    }
    if !next()?.starts_with(b"node = ") {
        return Err(Refusal::BadFormat);
    }
    let epoch = number(next()?, b"epoch = ")?;
    let rseq = number(next()?, b"rseq = ")?;
    Ok(Position { epoch, rseq })
}

/// The digest of what a receipt is about, line 9, whatever became of it. For an approval, a bundle and a click it
/// is the digest of their bytes (C6 5), so the agent sees by it that something it waits for has ended.
///
/// # Errors
/// `bad_format` for any other form.
pub fn digest(receipt: &[u8]) -> Result<[u8; 32], Refusal> {
    read(receipt)?;
    let window = receipt.get(..WINDOW.min(receipt.len())).unwrap_or_default();
    let line = window.split(|&b| b == b'\n').nth(8);
    digest_of(line.ok_or(Refusal::BadFormat)?)
}

fn digest_of(line: &[u8]) -> Result<[u8; 32], Refusal> {
    let text = line
        .strip_prefix(b"digest = ")
        .and_then(|rest| std::str::from_utf8(rest).ok())
        .ok_or(Refusal::BadFormat)?;
    match Scalar::Digest.parse(text) {
        Ok(Value::Digest(digest)) => Ok(digest),
        _ => Err(Refusal::BadFormat),
    }
}

/// The refusals that could end differently for the same bytes (C10 4.2): the first seven are
/// about the signatures, the next three about the node at that moment, and the rest are those of
/// C2 5 step 10, about what the server can do then. Version 1 has none of these.
const PASSING: [&[u8]; 24] = [
    b"bad_signature",
    b"unknown_signer",
    b"key_type_denied",
    b"touch_required",
    b"verify_required",
    b"scope_denied",
    b"not_enough_signers",
    b"clock",
    b"not_yet",
    b"internal",
    b"no_filter",
    b"device_missing",
    b"address_taken",
    b"cannot_lend",
    b"no_port",
    b"no_value",
    b"no_space",
    b"source_gone",
    b"source_changed",
    b"copy_gone",
    b"copies_full",
    b"nothing_ready",
    b"nothing_to_undo",
    b"nothing_to_do",
];

/// The item that a receipt answers for when the node is asked about it again (C10 4.2): its
/// `digest`, line 9, which every receipt has after its required keys `node` to `kind`. `None`
/// for a `local` or `self` receipt, whose digest names what is in force and no item, for a click,
/// because only an approval and a bundle are asked about, and for a refusal that could end
/// differently for the same bytes, so that such an item is decided again.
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
    let digest = digest_of(next()?)?;
    // `ref`, `action` and `by` are optional and stand before `result` and `code` (C6 5).
    let mut line = next()?;
    for key in [&b"ref = "[..], b"action = ", b"by = "] {
        if line.starts_with(key) {
            line = next()?;
        }
    }
    let result = line.strip_prefix(b"result = ").ok_or(Refusal::BadFormat)?;
    let code = next()?.strip_prefix(b"code = ").ok_or(Refusal::BadFormat)?;
    let passing = result == b"refused" && PASSING.contains(&code);
    match kind {
        b"kind = intent" | b"kind = bundle" => Ok((!passing).then_some(digest)),
        b"kind = local" | b"kind = self" | b"kind = click" => Ok(None),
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
        let receipt = String::from_utf8(receipt).unwrap();
        let local = receipt.replace("kind = intent", "kind = local");
        assert_eq!(super::item(local.as_bytes()), Ok(None));
        // The agent waits for a click too, but nobody asks about one again.
        assert_eq!(super::digest(local.as_bytes()), Ok(digest));
        let click = std::fs::read(path("click")).unwrap();
        let receipt = std::fs::read(path("receipt-click")).unwrap();
        assert_eq!(super::item(&receipt), Ok(None));
        assert_eq!(super::digest(&receipt), Ok(sw_sig::sha256(&click).unwrap()));
    }

    /// C10 4.2: a refusal that could end differently for the same bytes answers for nothing,
    /// and every other receipt answers for its item, with a `ref` or without one.
    #[test]
    fn a_refusal_that_may_pass_answers_for_no_item() {
        let path = format!(
            "{}/../../docs/contracts/examples/wire/receipt2",
            env!("CARGO_MANIFEST_DIR")
        );
        let applied = std::fs::read_to_string(path).unwrap();
        let digest = sw_docs::Receipt::parse(applied.as_bytes()).unwrap().digest;
        let ended = |result: &str, code: &str| {
            applied.replace(
                "result = applied\ncode = ok",
                &format!("result = {result}\ncode = {code}"),
            )
        };
        assert_ne!(
            ended("refused", "clock"),
            applied,
            "the example has changed"
        );
        let without_ref: String = applied
            .lines()
            .filter(|l| !l.starts_with("ref = "))
            .map(|l| format!("{l}\n"))
            .collect();
        for code in [
            "bad_signature",
            "unknown_signer",
            "key_type_denied",
            "touch_required",
            "verify_required",
            "scope_denied",
            "not_enough_signers",
            "clock",
            "not_yet",
            "internal",
        ] {
            let refused = ended("refused", code);
            assert_eq!(super::item(refused.as_bytes()), Ok(None), "{code}");
        }
        for (result, code) in [
            ("refused", "expired"),
            ("refused", "wrong_node"),
            ("refused", "replayed"),
            ("refused", "old_generation"),
            ("refused", "policy_denied"),
            ("refused", "too_large"),
            ("refused", "bad_format"),
            ("refused", "state_lost"),
            // An action that was accepted and failed is no refusal.
            ("failed", "internal"),
            ("applied", "ok"),
        ] {
            let receipt = ended(result, code);
            assert_eq!(super::item(receipt.as_bytes()), Ok(Some(digest)), "{code}");
        }
        assert_eq!(super::item(without_ref.as_bytes()), Ok(Some(digest)));
    }

    /// A receipt of version 2 has its place where one of version 1 has it, may be four times as
    /// large, and answers for its item in the same way.
    #[test]
    fn version_2_is_read_by_position_too() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/contracts/examples/wire/receipt-click"
        );
        let click = std::fs::read_to_string(path).unwrap();
        let at = Position {
            epoch: 1_798_100_000,
            rseq: 18,
        };
        assert_eq!(read(click.as_bytes()), Ok(at));
        assert_eq!(super::item(click.as_bytes()), Ok(None));
        let digest = sw_docs::v2::receipt::Receipt::parse(click.as_bytes())
            .unwrap()
            .digest;
        let intent = click
            .replace("kind = click", "kind = intent")
            .replace("by = admin-lead\n", "");
        assert_eq!(super::item(intent.as_bytes()), Ok(Some(digest)));
        for (code, item) in [("no_space", None), ("not_in_list", Some(digest))] {
            let refused = intent.replace(
                "result = applied\ncode = ok",
                &format!("result = refused\ncode = {code}"),
            );
            assert_eq!(super::item(refused.as_bytes()), Ok(item), "{code}");
        }
        for (version, most) in [("version = 1", 16_384), ("version = 2", 65_536)] {
            let mut long = click.replace("version = 2", version);
            long.extend(std::iter::repeat_n('x', most - long.len() - 1));
            long.push('\n');
            assert_eq!(read(long.as_bytes()), Ok(at), "{version}");
            long.insert(long.len() - 1, 'x');
            assert_eq!(read(long.as_bytes()), Err(Refusal::BadFormat), "{version}");
        }
    }

    #[test]
    fn any_other_form_is_refused() {
        let good = "format = starwalk-receipt\nversion = 1\nnode = app-1\nepoch = 5\nrseq = 1\n";
        assert!(read(good.as_bytes()).is_ok());
        for bad in [
            good.replace("receipt", "report"),
            good.replace("version = 1", "version = 3"),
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
