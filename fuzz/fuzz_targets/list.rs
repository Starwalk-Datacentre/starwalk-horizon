//! C2 `list`: arbitrary bytes as a list of approvals (C2 4.2).
//!
//! One call to a public function of `sw-docs`. A document that is read and does not write back to the same bytes is
//! a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::list(data), Ok(()));
});
