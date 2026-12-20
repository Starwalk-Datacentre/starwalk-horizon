//! The helper's files: the safe reading and writing of `sw-files`, and the facts of C3 4 about a
//! file and the folders above it.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use sw_policy::files::{Facts, Folder, Kind};

pub use sw_files::{open, read, rename, replace, set_owner, sync_folder, write_temporary};

use crate::layout::Layout;

/// The facts of a file and of every folder above it up to the trusted root, with root's ids
/// written as 0, for the rules of C3 4.
///
/// # Errors
/// The file system failed. A file that is not there is `Ok(None)`.
pub fn facts(layout: &Layout, path: &Path) -> io::Result<Option<(Facts, Vec<Folder>)>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let kind = if meta.file_type().is_symlink() {
        Kind::Link
    } else if meta.is_file() {
        Kind::File
    } else {
        Kind::Other
    };
    let uid = |id: u32| if id == layout.root.uid { 0 } else { id.max(1) };
    let gid = |id: u32| if id == layout.root.gid { 0 } else { id.max(1) };
    let facts = Facts {
        kind,
        uid: uid(meta.uid()),
        gid: gid(meta.gid()),
        mode: meta.mode() & 0o7777,
        len: meta.len(),
    };
    let mut folders = Vec::new();
    for folder in path.ancestors().skip(1) {
        let meta = fs::symlink_metadata(folder)?;
        folders.push(Folder {
            uid: uid(meta.uid()),
            mode: meta.mode() & 0o7777,
        });
        if folder == layout.trusted_root {
            break;
        }
    }
    Ok(Some((facts, folders)))
}
