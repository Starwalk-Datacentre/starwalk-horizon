//! The position that Horizon holds for each node, for `STORED` (contract C10 9.3): `listener/<node>`, a
//! `starwalk-stored` document. A missing or damaged one is (0, 0).

use std::io;

use sw_docs::Stored;
use sw_horizon::{Layout, files};

/// The longest the file may be.
const MAX: u64 = 128;

/// The position held for a node.
pub(crate) fn load(layout: &Layout, node: &str) -> Stored {
    let none = Stored { epoch: 0, rseq: 0 };
    match sw_files::read(&layout.positions().join(node), MAX) {
        Ok(Some(bytes)) => Stored::parse(&bytes).unwrap_or(none),
        _ => none,
    }
}

/// Saves the position of a node.
///
/// # Errors
/// The file system failed.
pub(crate) fn save(layout: &Layout, node: &str, stored: &Stored) -> io::Result<()> {
    let bytes = stored.to_bytes().map_err(|r| io::Error::other(r.code()))?;
    files::replace(&layout.positions().join(node), &bytes, 0o600)
}
