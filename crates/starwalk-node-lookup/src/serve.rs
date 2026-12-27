//! One question over the socket, and its answer. The frame is the one of every local socket (C10 3.1).

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use sw_docs::ErrorDoc;
use sw_docs::v2::lookup::{Found, Lookup};
use sw_frame::{Deadline, ERROR_TYPE, Frame, LOOKUP_DOOR, OK_TYPE, ReadError};

/// How long the helper may take to send its question, and to take the answer.
const SOCKET: Duration = Duration::from_secs(10);

/// Reads the one question of a connection, has it answered and sends the answer.
///
/// # Errors
/// What went wrong with the socket or with the question, for the log.
pub fn one(
    mut stream: UnixStream,
    answer: impl FnOnce(&Lookup) -> Found,
) -> Result<(), &'static str> {
    let frame = sw_frame::read_frame(&mut Deadline::new(&mut stream, SOCKET), &LOOKUP_DOOR);
    let question = match &frame {
        Ok(frame) => frame
            .parts
            .first()
            .ok_or("bad_format")
            .and_then(|part| Lookup::parse(part).map_err(|refusal| refusal.code())),
        Err(ReadError::Refused(why)) => Err(why.as_str()),
        Err(ReadError::Closed | ReadError::Io(_)) => return Err("no question came"),
    };
    let reply = question.and_then(|question| {
        answer(&question)
            .to_bytes()
            .map(|bytes| Frame::new(OK_TYPE, vec![bytes]))
            .map_err(|_| "internal")
    });
    let said = reply.as_ref().map(|_| ()).map_err(|code| *code);
    let frame = reply.unwrap_or_else(|code| {
        let body = ErrorDoc::new(code).to_bytes().unwrap_or_default();
        Frame::new(ERROR_TYPE, vec![body])
    });
    let bytes = frame.to_bytes().map_err(|_| "internal")?;
    Deadline::new(&mut stream, SOCKET)
        .write_all(&bytes)
        .map_err(|_| "nobody took the answer")?;
    said
}
