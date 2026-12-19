//! C10 `icall_parse`: arbitrary bytes into the issuer call parser and the rules of every operation.
//!
//! One call to a public function of `sw-docs`. A broken invariant is a crash: a code that the
//! reader never returns, a document that the writer does not give back byte for byte, or a value
//! that breaks a rule the reader holds.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::icall_parse(data), Ok(()));
});
