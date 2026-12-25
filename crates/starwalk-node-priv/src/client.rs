//! The command line as a client of the root socket (C10 4.1). It opens no state file itself, so that the helper stays
//! the only writer.

use std::io;
use std::path::Path;
use std::time::Duration;

use sw_docs::ErrorDoc;
use sw_docs::hcall::Direction;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_frame::{ERROR_TYPE, Frame, OK_TYPE, ReadError};

use crate::writer::ACTION_LIMIT;

/// The root socket in a run folder.
pub const ROOT_SOCKET: &str = "root.sock";

/// The agent's socket in a run folder.
pub const AGENT_SOCKET: &str = "priv.sock";

/// What a person reads whom the root socket does not let in: `sudo` is what is missing most often.
pub const NOT_ROOT: &str = "Only root may do this. Run it again with sudo.";

/// The longest the helper takes to answer (C10 4.5), with room.
const WITHIN: Duration = Duration::from_secs(20);

/// Sends one request and gives back the parts of its `OK` answer. `act` waits until the action has ended.
///
/// # Errors
/// The code of an `ERROR` answer, or what went wrong with the socket.
pub fn call(
    socket: &Path,
    verb: Verb,
    call: &Hcall,
    parts: Vec<Vec<u8>>,
) -> Result<Vec<Vec<u8>>, String> {
    let first = call
        .to_bytes(verb, Direction::Request)
        .map_err(|e| e.to_string())?;
    let mut all = vec![first];
    all.extend(parts);
    let within = match verb {
        Verb::Act => ACTION_LIMIT + WITHIN,
        _ => WITHIN,
    };
    send(socket, &Frame::new(verb.type_byte(), all), within)
}

/// Sends the request of an `enrol-finish` as it came, which `sw` wrote (C8 6).
///
/// # Errors
/// As [`call`].
pub fn finish(socket: &Path, request: &Frame) -> Result<(), String> {
    send(socket, request, WITHIN).map(|_| ())
}

fn send(socket: &Path, request: &Frame, within: Duration) -> Result<Vec<Vec<u8>>, String> {
    let answer = sw_frame::ask_v2(socket, request, within).map_err(|error| match error {
        ReadError::Io(why) if why.kind() == io::ErrorKind::PermissionDenied => NOT_ROOT.to_owned(),
        _ => format!("the helper at {}: {error}", socket.display()),
    })?;
    match answer.ftype {
        OK_TYPE => Ok(answer.parts),
        ERROR_TYPE => Err(answer
            .parts
            .first()
            .and_then(|p| ErrorDoc::parse(p).ok())
            .map_or_else(|| "internal".to_owned(), |e| e.code)),
        _ => Err("internal".to_owned()),
    }
}
