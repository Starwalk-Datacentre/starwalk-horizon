//! C8 `parts_parse`: arbitrary bytes into the reader of a list of parts.
//!
//! One call to a public function of a crate. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_api::fuzz::parts_parse(data), Ok(()));
});
