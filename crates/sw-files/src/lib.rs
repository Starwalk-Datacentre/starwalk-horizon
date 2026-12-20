//! Files as contract C10 3.3 reads and writes them: opened without following links, read at most
//! to their limit plus one byte, and replaced by a temporary file that is flushed and renamed over
//! the old one. A reader never repairs a damaged file and never uses part of one.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;

/// A user and group that own a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    /// The user id.
    pub uid: u32,
    /// The group id.
    pub gid: u32,
}

impl Owner {
    /// The user and group of the running program.
    #[must_use]
    pub fn current() -> Owner {
        Owner {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        }
    }
}

/// Never through a link, and never waiting: a pipe put where a file is expected cannot make the
/// reader wait for someone to write to it. The helper reads a file in a folder the agent owns.
fn nofollow() -> OpenOptions {
    let mut options = OpenOptions::new();
    // The bits fit in the `int` that `open` takes.
    let flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits();
    options.custom_flags(i32::try_from(flags).unwrap_or(0));
    options
}

/// Opens a regular file for reading, never through a link and never waiting (C10 3.3). `None`
/// when there is none.
///
/// # Errors
/// The file system failed, or the name is a link or not a regular file.
pub fn open(path: &Path) -> io::Result<Option<File>> {
    match nofollow().read(true).open(path) {
        Ok(file) if file.metadata()?.is_file() => Ok(Some(file)),
        Ok(_) => Err(io::Error::other("not a regular file")),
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
    // Room for the whole file at once: a file may hold a key, and a buffer that grew would leave
    // copies of it behind.
    let size = file.metadata()?.len().min(max.saturating_add(1));
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0).saturating_add(1));
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(io::Error::other("over its limit"));
    }
    Ok(Some(bytes))
}

/// Writes `bytes` to a temporary file beside `path`, or in `tmp_dir`, gives it its mode and owner,
/// flushes it, renames it over `path` and flushes the folder.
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

/// The temporary file of [`replace`], written and flushed. Its name starts with a dot and ends in
/// `.new`, so that readers skip it.
///
/// # Errors
/// The file system failed.
pub fn write_temporary(
    path: &Path,
    tmp_dir: Option<&Path>,
    bytes: &[u8],
    mode: u32,
    owner: Owner,
) -> io::Result<PathBuf> {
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

#[cfg(test)]
mod tests {
    use super::{Owner, open, read, replace};

    #[test]
    fn a_file_is_replaced_whole_and_never_followed() {
        let dir = std::env::temp_dir().join(format!("sw-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("one");
        let me = Owner::current();
        replace(&path, None, b"first", 0o600, me).unwrap();
        replace(&path, None, b"second", 0o640, me).unwrap();
        assert_eq!(read(&path, 6).unwrap().as_deref(), Some(&b"second"[..]));
        assert!(read(&path, 5).is_err());
        assert_eq!(read(&dir.join("none"), 1).unwrap(), None);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read(&link, 100).is_err());
        let pipe = dir.join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap();
        assert!(made.success());
        let (done, finished) = std::sync::mpsc::channel();
        let looked = pipe.clone();
        std::thread::spawn(move || {
            done.send(read(&looked, 100).is_err() && open(&looked).is_err())
        });
        let answer = finished.recv_timeout(std::time::Duration::from_secs(5));
        assert_eq!(answer, Ok(true), "a pipe is refused at once");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
