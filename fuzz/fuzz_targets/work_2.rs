//! C5 `work_2`: arbitrary bytes as the header of `WORK` and as its answer (C5 5).
//!
//! One call to a public function of `sw-docs`. A document that is read and does not write back to the same bytes is
//! a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::work_2(data), Ok(()));
});
