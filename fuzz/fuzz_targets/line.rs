//! C1 `line`: arbitrary bytes as a version line and up to four tags (C1 3.4.2).
//!
//! One call to a public function of `sw-text`. Two tags of a line without one order, or an order that depends on
//! which of them is asked about first, is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_text::fuzz::line(data), Ok(()));
});
