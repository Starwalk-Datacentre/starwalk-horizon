//! A client of the issuer's sockets (contract C10 8). The web process, the agent listener, the setup program
//! and `swh` ask the issuer like this, and the tests do too. It is here and not in the issuer's crate, so
//! that a client carries none of the issuer's code.

use std::path::Path;
use std::time::Duration;

use sw_docs::icall::Direction;
use sw_docs::{ErrorDoc, Icall, Op};
use sw_frame::{ERROR_TYPE, Frame, OK_TYPE};
use zeroize::Zeroize;

/// The longest the issuer takes to answer (C10 8: 10 seconds), with room.
const WITHIN: Duration = Duration::from_secs(20);

/// An `OK` answer: the call document, and the parts after it. The parts may hold a key, so they are wiped when
/// this is dropped.
pub struct Answer {
    /// The first part.
    pub call: Icall,
    /// The parts after it.
    pub rest: Vec<Vec<u8>>,
}

impl Drop for Answer {
    fn drop(&mut self) {
        for part in &mut self.rest {
            part.zeroize();
        }
    }
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Answer")
            .field("call", &self.call.keys_set())
            .field("rest", &self.rest.iter().map(Vec::len).collect::<Vec<_>>())
            .finish()
    }
}

/// Why a call did not give an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The issuer answered `ERROR`: the code, and for `rate` the seconds to wait.
    Refused {
        /// `denied`, `not_ready`, `rate` and the others of C10 8.
        code: String,
        /// For `rate`.
        retry: Option<u32>,
    },
    /// The socket failed, or the answer was no frame of the issuer.
    Failed(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused { code, .. } => write!(f, "the issuer refused: {code}"),
            Error::Failed(why) => write!(f, "the issuer: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// Sends one operation on a socket of the issuer and reads its answer.
///
/// # Errors
/// [`Error::Refused`] for an `ERROR` answer, and [`Error::Failed`] for anything else that went wrong.
pub fn call(socket: &Path, op: Op, call: &Icall) -> Result<Answer, Error> {
    let bytes = call
        .to_bytes()
        .map_err(|_| Error::Failed("a call that does not fit its format".to_owned()))?;
    let request = Frame::new(op.type_byte(), vec![bytes]);
    let answer = sw_frame::ask_issuer(socket, &request, WITHIN)
        .map_err(|e| Error::Failed(format!("{}: {e}", socket.display())))?;
    let mut parts = answer.parts.into_iter();
    let mut first = parts
        .next()
        .ok_or_else(|| Error::Failed("an answer with no parts".to_owned()))?;
    match answer.ftype {
        OK_TYPE => {
            // Held by the answer from here on, so that a refused answer is wiped as well.
            let mut answer = Answer {
                call: Icall::default(),
                rest: parts.collect(),
            };
            let call = Icall::parse(&first);
            first.zeroize();
            answer.call =
                call.map_err(|_| Error::Failed("a call document that is not one".to_owned()))?;
            answer
                .call
                .check(op, Direction::Answer)
                .map_err(|_| Error::Failed("a call document with the wrong keys".to_owned()))?;
            Ok(answer)
        }
        ERROR_TYPE => {
            let error = ErrorDoc::parse(&first)
                .map_err(|_| Error::Failed("an error that is not one".to_owned()))?;
            Err(Error::Refused {
                code: error.code,
                retry: error.retry,
            })
        }
        _ => Err(Error::Failed("an answer of an unknown type".to_owned())),
    }
}
