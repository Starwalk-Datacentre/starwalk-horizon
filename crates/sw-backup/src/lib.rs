//! The backup of a Horizon and the snapshot that an upgrade takes (contract C9 10.1 and 10.2).
//!
//! A file is a header document, one empty line and a body of entries. The body of a backup is encrypted in
//! parts with AES-256-GCM, under a key that the caller derives from a passphrase (`sw_password::derive_key`).
//! The body of a snapshot is not encrypted: it stays on its host, and only root reads it.
//!
//! Nothing here opens a file by a name that the input gave. The name of an entry is one of a closed list, and
//! the caller says where each one goes, with which owner and mode.

mod body;
pub mod fuzz;
mod header;
mod item;
mod parts;

use std::fmt;
use std::io;

pub use body::{BodyWriter, Each, Kind, MOST_BYTES, MOST_ENTRIES, read_body};
pub use header::{BackupHeader, SnapshotHeader, read_header};
pub use item::Item;
pub use parts::{Opener, PART, Sealer};

/// Why a file was not read or written.
#[derive(Debug)]
pub enum Error {
    /// The file system, or the stream.
    Io(io::Error),
    /// The file breaks a rule, in words for the person.
    Refused(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(why) => why.fmt(f),
            Error::Refused(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    /// A refusal that crossed a stream comes back as itself.
    fn from(why: io::Error) -> Error {
        match why.downcast::<Error>() {
            Ok(refusal) => refusal,
            Err(why) => Error::Io(why),
        }
    }
}

pub(crate) fn refused(why: impl Into<String>) -> Error {
    Error::Refused(why.into())
}
