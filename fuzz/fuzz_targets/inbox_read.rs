//! C10 `inbox_read`: arbitrary bytes as an inbox file and as an outbox file, as the parse process and the agent
//! listener read them.
//!
//! One call to a public function of `sw-horizon`. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_horizon::fuzz::inbox_read(data), Ok(()));
});
