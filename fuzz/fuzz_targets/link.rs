//! C8 `link`: arbitrary bytes as the address that opens StarWalk's window, as the code of it, and as its session
//! (C8 4.1).
//!
//! One call to a public function of `sw-docs`. A document that is read and does not write back to the same bytes is
//! a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::link(data), Ok(()));
});
