//! C1 `ecdsa_signature`: arbitrary bytes as the signature of a hardware key on P-256 (C1 6.4).
//!
//! One call to a public function of `sw-sig`. The reader must accept only bytes that it writes
//! back unchanged, and must never find a signature of a key that nobody holds. A broken invariant
//! is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_sig::fuzz::ecdsa_signature(data), Ok(()));
});
