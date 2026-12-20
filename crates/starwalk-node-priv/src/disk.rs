//! Files as C10 3.3 reads and writes them: opened without following links, read at most to their
//! limit plus one, and replaced by a temporary file that is flushed and renamed over the old one.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rustix::fs::OFlags;
use sw_policy::files::{Facts, Folder, Kind};

use crate::layout::{Layout, Owner};

fn nofollow() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.custom_flags(flags(OFlags::NOFOLLOW));
    options
}

fn flags(flags: OFlags) -> i32 {
    // The bits fit in the `int` that `open` takes.
    i32::try_from(flags.bits()).unwrap_or(0)
}

/// Opens a file for reading, never through a link. `None` when there is none.
///
/// # Errors
/// The file system failed, or the name is a link.
pub fn open(path: &Path) -> io::Result<Option<File>> {
    match nofollow().read(true).open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Reads a whole file of at most `max` bytes. `None` when there is none.
///
/// # Errors
/// The file system failed, the name is a link or not a file, or the file is over the limit.
pub fn read(path: &Path, max: u64) -> io::Result<Option<Vec<u8>>> {
    let Some(file) = open(path)? else {
        return Ok(None);
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(io::Error::other("over its limit"));
    }
    Ok(Some(bytes))
}

/// Writes `bytes` to a temporary file beside `path`, or in `tmp_dir`, gives it its owner and
/// mode, flushes it, renames it over `path` and flushes the folder.
///
/// # Errors
/// The file system failed. The old file, if any, is then still in place.
pub fn replace(
    path: &Path,
    tmp_dir: Option<&Path>,
    bytes: &[u8],
    mode: u32,
    owner: Owner,
) -> io::Result<()> {
    let temporary = write_temporary(path, tmp_dir, bytes, mode, owner)?;
    rename(&temporary, path)
}

/// The temporary file of [`replace`], written and flushed.
///
/// # Errors
/// The file system failed.
pub fn write_temporary(
    path: &Path,
    tmp_dir: Option<&Path>,
    bytes: &[u8],
    mode: u32,
    owner: Owner,
) -> io::Result<std::path::PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("no name"))?;
    let parent = path.parent().ok_or_else(|| io::Error::other("no folder"))?;
    let temporary = tmp_dir
        .unwrap_or(parent)
        .join(format!(".{}.new", name.to_string_lossy()));
    let _ = fs::remove_file(&temporary);
    let mut file = nofollow()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(bytes)?;
    // The mode first: once the file is another user's, changing it would need another capability.
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    set_owner(&file, owner)?;
    file.sync_all()?;
    Ok(temporary)
}

/// Renames a file into place and flushes the folder.
///
/// # Errors
/// The file system failed.
pub fn rename(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    sync_folder(to)
}

/// Flushes the folder that holds `path`.
///
/// # Errors
/// The file system failed.
pub fn sync_folder(path: &Path) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| io::Error::other("no folder"))?;
    File::open(parent)?.sync_all()
}

/// Gives a file its owner, when it does not have it already. Only root can give a file away.
///
/// # Errors
/// The file system refused.
pub fn set_owner(file: &File, owner: Owner) -> io::Result<()> {
    let has = file.metadata()?;
    if has.uid() == owner.uid && has.gid() == owner.gid {
        return Ok(());
    }
    std::os::unix::fs::fchown(file, Some(owner.uid), Some(owner.gid))
}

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
