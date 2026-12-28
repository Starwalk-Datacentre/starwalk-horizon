//! C6 `facts`: arbitrary bytes as what a server found out when it was asked (C6 7.2).
//!
//! One call to a public function of `sw-docs`. A document that is read and does not write back to the same bytes is
//! a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::facts(data), Ok(()));
});
