//! C10 `lframe_parse`: arbitrary bytes into the frame reader, for each table.
//!
//! A broken invariant is a crash: a frame that does not pack back to its bytes, one outside its
//! limits, or a difference between the stream reader and the buffer reader.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_frame::fuzz::lframe_parse(data), Ok(()));
});
