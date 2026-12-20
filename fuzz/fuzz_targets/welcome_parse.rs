//! C5 `welcome_parse`: arbitrary bytes into one reader of `sw-docs`.
//!
//! A broken invariant is a crash: a code that the reader never returns, a document that the writer
//! does not give back byte for byte, or a value that reads back differently.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::welcome_parse(data), Ok(()));
});
