//! The helper's files: the safe reading and writing of `sw-files`, and the facts of C3 4 about a
//! file and the folders above it.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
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

/// Makes the helper's folder, checks that it is root's alone, takes the lock and empties the folder for half written
/// files. The lock lasts as long as the file that comes back.
///
/// # Errors
/// Another helper holds the lock, the folder is not root's alone, or the file system failed.
pub fn claim(layout: &Layout) -> io::Result<File> {
    fs::create_dir_all(&layout.state_dir)?;
    // Its files are trusted only in a folder that is root's alone (C10 3.3 and 6).
    let folder = fs::symlink_metadata(&layout.state_dir)?;
    if !folder.is_dir() || folder.uid() != layout.root.uid || folder.mode() & 0o077 != 0 {
        return Err(io::Error::other("the helper's folder is not root's alone"));
    }
    let lock = take_lock(layout)?;
    empty_folder(&layout.tmp())?;
    Ok(lock)
}

/// Takes the lock that stops a second helper (C10 6).
fn take_lock(layout: &Layout) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(layout.lock())?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| io::Error::other("another helper holds the lock"))?;
    Ok(file)
}

fn empty_folder(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    for entry in fs::read_dir(path)? {
        fs::remove_file(entry?.path())?;
    }
    Ok(())
}
