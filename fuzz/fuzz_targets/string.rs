//! C1 `string`: arbitrary bytes as any text, and as the written form of one (C1 3.4.1).
//!
//! One call to a public function of `sw-text`. A text that does not come back from its written form is a crash, and
//! so is a second form of a text that is read.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_text::fuzz::string(data), Ok(()));
});
