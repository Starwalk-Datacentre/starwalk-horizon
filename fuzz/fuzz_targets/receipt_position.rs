//! C10 `receipt_position`: arbitrary bytes into the journal's readers (`sw-journal`).
//!
//! A broken invariant is a crash: the reader of the fixed lines disagreeing with the parser, or a
//! journal that reads two ways.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_journal::fuzz::receipt_position(data), Ok(()));
});
