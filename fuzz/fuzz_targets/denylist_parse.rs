//! C7 `denylist_parse`: arbitrary bytes into the denylist parser and its rules.
//!
//! One call to a public function of `sw-docs`. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::denylist_parse(data), Ok(()));
});
