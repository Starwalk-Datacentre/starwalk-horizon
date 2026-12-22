//! `backup_parse`: arbitrary bytes into the header, body and part readers of a backup and a snapshot (C9 10).
//!
//! One call to a public function of `sw-backup`. A broken invariant is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_backup::fuzz::backup_parse(data), Ok(()));
});
