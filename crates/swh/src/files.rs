//! Files that `swh` writes. They are root's, or their owner is set afterwards.

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Writes a file in place of an earlier one, whole or not at all, with this mode.
///
/// # Errors
/// As the file system says.
pub fn write(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::other("a path with no name"))?;
    let next = path.with_file_name(format!(".{name}.new"));
    match fs::remove_file(&next) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&next)?;
    file.write_all(bytes)?;
    // The umask of a unit would take bits away.
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    fs::rename(&next, path)
}

/// Whether there is something at `path`, a link included, without following it.
#[must_use]
pub fn there(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}
