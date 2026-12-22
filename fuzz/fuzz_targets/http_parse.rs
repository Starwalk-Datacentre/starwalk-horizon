//! C8 `http_parse`: arbitrary bytes into the readers of the API's HTTP, as a request and as a response.
//!
//! One call to a public function of a crate. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_api::fuzz::http_parse(data), Ok(()));
});
