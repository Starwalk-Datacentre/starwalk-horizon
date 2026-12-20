//! C7 `cert_read`: arbitrary bytes into the small reader that takes the serial and the name from a client certificate.
//!
//! One call to a public function of `sw-pki`. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_pki::fuzz::cert_read(data), Ok(()));
});
