//! C10 `versions`: arbitrary bytes as the question to the lookup, as its answer and as the versions of an image
//! (C10 5.1.1, 6.1).
//!
//! One call to a public function of `sw-docs`. A document that is read and does not write back to the same bytes is
//! a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::versions(data), Ok(()));
});
