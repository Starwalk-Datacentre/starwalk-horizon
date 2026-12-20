//! C9 `config_parse`: arbitrary bytes into the parser of Horizon's config and its rule.
//!
//! One call to a public function of `sw-docs`. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_docs::fuzz::config_parse(data), Ok(()));
});
