//! The fuzz target `inbox_read` (contract C10 12): arbitrary bytes as an inbox file and as an outbox file, as
//! the parse process and the agent listener read them.

use crate::inbox;
use crate::outbox::{self, Asks};

/// An invariant that broke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault(pub &'static str);

/// Reads the bytes in every way Horizon reads a file of frames. A file that is read is written back to the
/// same bytes, so that no two readers can see two frames in it.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn inbox_read(data: &[u8]) -> Result<(), Fault> {
    if let Ok((carries, frame)) = inbox::read_file(data) {
        let again = frame
            .to_bytes()
            .map_err(|_| Fault("an inbox frame that cannot be written"))?;
        if again != data {
            return Err(Fault("an inbox frame that reads two ways"));
        }
        if frame.ftype != carries.kind().byte() {
            return Err(Fault("an inbox frame of another kind"));
        }
    }
    for asks in [Asks::Work, Asks::Read, Asks::Click] {
        if let Ok(frame) = outbox::check_frame(asks, data) {
            let again = frame
                .to_bytes()
                .map_err(|_| Fault("an outbox frame that cannot be written"))?;
            if again != data {
                return Err(Fault("an outbox frame that reads two ways"));
            }
        }
    }
    Ok(())
}
