//! C10 `hcall_2`: arbitrary bytes as a call to the helper and as its answer, for every verb (C10 4.3).
//!
//! One call to a public function of `sw-docs`. A document that is read and does not write back to the same bytes is
//! a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::hcall_2(data), Ok(()));
});
