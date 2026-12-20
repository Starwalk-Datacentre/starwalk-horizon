//! The node registry `agent/<node>` (contract C10 9.4). The web process writes it. The agent listener and the
//! parse process read it.

use std::io;

use sw_docs::{NodeRecord, RecordState};
use sw_text::Scalar;

use crate::Layout;
use crate::files;

/// The longest record.
const MAX: u64 = 1024;

/// What the registry says about a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// Enrolled, with its pinned key.
    Active(Box<NodeRecord>),
    /// Cut off. Its key still checks what it sent before.
    Revoked(Box<NodeRecord>),
    /// Never enrolled.
    Missing,
    /// A record that cannot be read. It cuts the node off, and is logged.
    Damaged(String),
}

/// Whether a text is a node's name, so that it can be a file name.
#[must_use]
pub fn is_name(node: &str) -> bool {
    Scalar::Name.parse(node).is_ok()
}

/// Reads the record of a node.
#[must_use]
pub fn look(layout: &Layout, node: &str) -> Lookup {
    if !is_name(node) {
        return Lookup::Missing;
    }
    let bytes = match sw_files::read(&layout.registry().join(node), MAX) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Lookup::Missing,
        Err(error) => return Lookup::Damaged(error.to_string()),
    };
    match NodeRecord::parse(&bytes) {
        Ok(record) if record.check_file_name(node).is_ok() => match record.state {
            RecordState::Active => Lookup::Active(Box::new(record)),
            RecordState::Revoked => Lookup::Revoked(Box::new(record)),
        },
        Ok(_) => Lookup::Damaged("the record names another node".to_owned()),
        Err(refusal) => Lookup::Damaged(refusal.code().to_owned()),
    }
}

/// Writes the record of a node in place of the old one.
///
/// # Errors
/// The record breaks a rule, or the file system failed.
pub fn write(layout: &Layout, record: &NodeRecord) -> io::Result<()> {
    let bytes = record
        .to_bytes()
        .map_err(|refusal| io::Error::other(refusal.code()))?;
    files::replace(&layout.registry().join(&record.node), &bytes, files::SHARED)
}
