//! C10 `window_frames`: arbitrary bytes into the readers of what StarWalk's window and `sw` say to each other.
//!
//! A broken invariant is a crash: a message that does not write back to its bytes, one outside its limits, or a
//! difference between the stream reader and the buffer reader.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert_eq!(sw_frame::fuzz::window_frames(data), Ok(()));
});
