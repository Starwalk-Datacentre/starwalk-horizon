//! C1 `sshsig_armor`: arbitrary bytes into the signature file parser.
//!
//! One call to a public function of `sw-sig`. The armor reader must accept only the one canonical
//! form of a blob, the whole verifier must never accept the bytes, and every refusal must be one of
//! the fixed codes. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_sig::fuzz::sshsig_armor(data), Ok(()));
});
