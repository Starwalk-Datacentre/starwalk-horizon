//! C9 9.2 `log_file`: arbitrary bytes as the log files of two containers (`sw-journal`).
//!
//! A broken invariant is a crash: an answer that its own check refuses, or pages that repeat or leave out a line.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_journal::fuzz::log_file(data), Ok(()));
});
