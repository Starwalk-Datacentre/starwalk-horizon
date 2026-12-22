//! C8 `api_docs`: arbitrary bytes into the parser of each document of the API.
//!
//! One call to a public function of a crate. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::api_docs(data), Ok(()));
});
