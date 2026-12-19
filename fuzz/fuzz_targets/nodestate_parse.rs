//! C10 `nodestate_parse`: arbitrary bytes into the node state parser and its rules.
//!
//! One call to a public function of `sw-docs`. A broken invariant is a crash: a code that the
//! reader never returns, a document that the writer does not give back byte for byte, or a value
//! that breaks a rule the reader holds.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::nodestate_parse(data), Ok(()));
});
