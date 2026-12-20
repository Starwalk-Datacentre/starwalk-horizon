//! C7 and C9 `person_parse`: arbitrary bytes into the parser of the first person.
//!
//! One call to a public function of `sw-docs`. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::person_parse(data), Ok(()));
});
