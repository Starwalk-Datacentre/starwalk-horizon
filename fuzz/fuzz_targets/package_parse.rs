//! C7 `package_parse`: arbitrary bytes into the package reader of `sw`.
//!
//! One call to a public function of `sw-pkcs12`. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_pkcs12::fuzz::package_parse(data), Ok(()));
});
