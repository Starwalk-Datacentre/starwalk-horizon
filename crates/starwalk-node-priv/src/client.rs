//! The command line as a client of the root socket (C10 4.1). It opens no state file itself, so
//! that the helper stays the only writer.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use sw_docs::ErrorDoc;
use sw_docs::hcall::{Hcall, Verb};
use sw_frame::{ERROR_TYPE, Frame, OK_TYPE, answers};

/// The root socket in a run folder.
pub const ROOT_SOCKET: &str = "root.sock";

/// The agent's socket in a run folder.
pub const AGENT_SOCKET: &str = "priv.sock";

/// Sends one request on a socket of the helper and gives back the parts of its `OK` answer.
///
/// # Errors
/// The code of an `ERROR` answer, or what went wrong with the socket.
pub fn call(
    socket: &Path,
    verb: Verb,
    call: &Hcall,
    parts: Vec<Vec<u8>>,
) -> Result<Vec<Vec<u8>>, String> {
    let mut all = vec![call.to_bytes().map_err(|e| e.to_string())?];
    all.extend(parts);
    send(socket, &Frame::new(verb.type_byte(), all))
}

/// Sends a request frame as it is.
///
/// # Errors
/// As [`call`].
pub fn send(socket: &Path, request: &Frame) -> Result<Vec<Vec<u8>>, String> {
    let table = answers(request.ftype).ok_or("not a verb of the helper")?;
    let bytes = request.to_bytes().map_err(|e| e.to_string())?;
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| format!("cannot reach the helper at {}: {e}", socket.display()))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(|e| e.to_string())?;
    stream.write_all(&bytes).map_err(|e| e.to_string())?;
    let answer = sw_frame::read_frame(&mut stream, &table).map_err(|e| e.to_string())?;
    match answer.ftype {
        OK_TYPE => Ok(answer.parts),
        ERROR_TYPE => {
            let code = answer
                .parts
                .first()
                .and_then(|p| ErrorDoc::parse(p).ok())
                .map_or_else(|| "internal".to_owned(), |e| e.code);
            Err(code)
        }
        _ => Err("internal".to_owned()),
    }
}
