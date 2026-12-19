//! C1 `text_parse`: arbitrary bytes into the strict parser of every format.
//!
//! One call to a public function of `sw-text`. It runs the bytes through the reader and the writer
//! under a set of formats that use every type, and a broken invariant is a crash: a code that the
//! reader never returns, a document that the writer does not give back byte for byte, or a type
//! that accepts a second spelling of a value.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_text::fuzz::text_parse(data), Ok(()));
});
