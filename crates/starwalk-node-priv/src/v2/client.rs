//! A client of the helper's sockets in version 2.

use std::path::Path;
use std::time::Duration;

use sw_docs::ErrorDoc;
use sw_docs::hcall::Direction;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_frame::{ERROR_TYPE, Frame, OK_TYPE};

use super::writer::ACTION_LIMIT;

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
    let answer = sw_frame::ask_v2(socket, &Frame::new(verb.type_byte(), all), within)
        .map_err(|e| format!("the helper at {}: {e}", socket.display()))?;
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
