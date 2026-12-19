#![cfg(test)]
#![allow(dead_code)]
//! Helpers for the tests of this crate: the worked examples as data, edits of a text, and a score
//! that collects every failed case so that one run shows all of them.

use std::fs;
use std::path::PathBuf;

use sw_text::Refusal;

/// A file under `docs/contracts/examples`, as bytes.
pub(crate) fn example_bytes(path: &str) -> Vec<u8> {
    let mut file = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    file.push("../../docs/contracts/examples");
    file.push(path);
    fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
}

/// A file under `docs/contracts/examples`, as text.
pub(crate) fn example(path: &str) -> String {
    String::from_utf8(example_bytes(path)).unwrap()
}

/// `text` with the first `from` replaced by `to`. `from` must be there.
pub(crate) fn change(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from:?} is not in the text");
    text.replacen(from, to, 1)
}

/// What a parser said about one text: nothing if it read it and wrote it back to the same bytes,
/// the code of its refusal otherwise. A text that is read but not written back is `Internal`.
pub(crate) type Verdict = Result<(), Refusal>;

/// Collects the cases that did not give the wanted verdict.
#[derive(Default)]
pub(crate) struct Cases {
    pub(crate) failures: Vec<String>,
    pub(crate) checked: usize,
}

impl Cases {
    pub(crate) fn accept(&mut self, what: &str, got: Verdict) {
        self.checked += 1;
        if got != Ok(()) {
            self.failures
                .push(format!("{what}: {got:?}, wanted a read and a write back"));
        }
    }

    pub(crate) fn refuse(&mut self, what: &str, got: Verdict, want: Refusal) {
        self.checked += 1;
        if got != Err(want) {
            self.failures
                .push(format!("{what}: {got:?}, wanted {want}"));
        }
    }

    pub(crate) fn is(&mut self, what: &str, holds: bool) {
        self.checked += 1;
        if !holds {
            self.failures.push(what.to_owned());
        }
    }

    pub(crate) fn done(self) {
        assert!(
            self.failures.is_empty(),
            "{} of {} cases failed:\n{}",
            self.failures.len(),
            self.checked,
            self.failures.join("\n")
        );
    }
}
