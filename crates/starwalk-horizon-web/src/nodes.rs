//! What the web process does to the node registry (contract C10 9.4): a node enrolled, enrolled again, or cut
//! off. The agent listener reads the record when a session starts and every 10 seconds after.

use std::io;

use sw_docs::{Icall, NodeRecord, Op, RecordState};
use sw_horizon::{Layout, issuer, registry};
use sw_text::PublicKey;

/// Why a change to the registry did not happen.
#[derive(Debug)]
pub enum Error {
    /// The record is missing or damaged.
    NoSuchNode,
    /// The file system, or a record that does not fit its format.
    File(io::Error),
    /// The issuer did not put the certificates on the denylist. The record is already revoked.
    Issuer(issuer::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoSuchNode => f.write_str("there is no such node"),
            Error::File(why) => write!(f, "the registry: {why}"),
            Error::Issuer(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for Error {}

/// Enrols a node with its pinned report key, or enrols it again with a new one (C8 6, `replace`).
///
/// # Errors
/// [`Error`].
pub fn enrol(
    layout: &Layout,
    node: &str,
    report_key: PublicKey,
    by: &str,
    now: u64,
) -> Result<(), Error> {
    let enrolled = match registry::look(layout, node) {
        registry::Lookup::Active(old) | registry::Lookup::Revoked(old) => old.enrolled,
        _ => now,
    };
    let record = NodeRecord {
        node: node.to_owned(),
        report_key,
        state: RecordState::Active,
        enrolled,
        by: by.to_owned(),
        changed: now,
    };
    registry::write(layout, &record).map_err(Error::File)
}

/// Cuts a node off. The record first, so that the listener ends its session within 10 seconds, then its
/// certificates on the denylist, which the issuer finds by the node's name (C10 8).
///
/// # Errors
/// [`Error`].
pub fn revoke(layout: &Layout, node: &str, now: u64) -> Result<(), Error> {
    let mut record = match registry::look(layout, node) {
        registry::Lookup::Active(record) | registry::Lookup::Revoked(record) => *record,
        _ => return Err(Error::NoSuchNode),
    };
    record.state = RecordState::Revoked;
    record.changed = now;
    registry::write(layout, &record).map_err(Error::File)?;
    let call = Icall {
        kind: Some("node".to_owned()),
        who: Some(node.to_owned()),
        reason: Some("revoked".to_owned()),
        ..Icall::default()
    };
    issuer::call(&layout.issuer_socket(), Op::Revoke, &call)
        .map(|_| ())
        .map_err(Error::Issuer)
}
