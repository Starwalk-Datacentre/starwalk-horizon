//! C1 `sshsig_blob`: arbitrary blobs into the blob parser.
//!
//! One call to a public function of `sw-sig`. The blob reader must accept only bytes that it
//! writes back unchanged, the verifier must never accept the bytes, and every refusal must be one
//! of the fixed codes. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_sig::fuzz::sshsig_blob(data), Ok(()));
});
