//! Files, as contract C10 3.3 writes them: a temporary file in the same folder, flushed, renamed over the old
//! one, so that a reader sees the old file or the new one and never half of one.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;

use sw_files::Owner;

/// Writes a whole file. It is this user's, in the group of its folder: a folder with the setgid bit gives its
/// group to what is made in it, which is how a listener's group reaches `issued/web/identity.pem`.
///
/// # Errors
/// The file system failed. The old file, if there was one, is then still in place.
pub(crate) fn put(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("a path with no folder"))?;
    let owner = Owner {
        uid: Owner::current().uid,
        gid: fs::metadata(parent)?.gid(),
    };
    sw_files::replace(path, None, bytes, mode, owner)
}

/// Makes a folder for this user alone, if there is none.
///
/// # Errors
/// The file system failed.
pub(crate) fn make_private_dir(path: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}

/// Whether a path is there. It fails closed: a path that cannot be looked at counts as there.
pub(crate) fn there(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

/// Removes every file of a folder that holds files only, and ignores a folder that is not there.
///
/// # Errors
/// The file system failed.
pub(crate) fn empty_dir(path: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            return Err(io::Error::other(
                "a folder in a folder that holds files only",
            ));
        }
        fs::remove_file(entry.path())?;
    }
    Ok(())
}
