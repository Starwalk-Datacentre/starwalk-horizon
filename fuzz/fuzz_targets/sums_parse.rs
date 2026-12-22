//! `sums_parse`: arbitrary bytes into the parser of a release's `SHA256SUMS`, which `sw` and `swh` read from a
//! download (C9 4).
//!
//! One call to a public function of `sw-release`. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_release::fuzz::sums_parse(data), Ok(()));
});
