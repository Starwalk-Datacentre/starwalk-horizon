//! C6 `report_2`: arbitrary bytes as a report and as the header of a log (C6 6 and 7.1).
//!
//! One call to a public function of `sw-docs`. A document that is read and does not write back to the same bytes is
//! a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::report_2(data), Ok(()));
});
