//! Files as contract C10 9 writes them: mode 0640 in the group of their folder, and a new name that is never
//! used twice.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;

use sw_files::Owner;

/// The mode of Horizon's shared files: the units' `UMask=0077` would clear the group bits, so it is set.
pub const SHARED: u32 = 0o640;

/// The owner of a file made in this folder: this program's user, in the folder's group.
fn owner_in(folder: &Path) -> io::Result<Owner> {
    Ok(Owner {
        uid: Owner::current().uid,
        gid: fs::metadata(folder)?.gid(),
    })
}

fn parent(path: &Path) -> io::Result<&Path> {
    path.parent()
        .ok_or_else(|| io::Error::other("a path with no folder"))
}

/// Writes a whole file in place of the old one, so that a reader sees the old or the new.
///
/// # Errors
/// The file system failed. The old file, if there was one, is then still in place.
pub fn replace(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let owner = owner_in(parent(path)?)?;
    sw_files::replace(path, None, bytes, mode, owner)
}

/// Writes a file under a name that no file has yet, or gives `false` if one has it (C10 9). The name appears
/// with the whole content: the bytes go to a temporary file first, and a hard link gives it its name, which
/// fails if the name is taken.
///
/// # Errors
/// The file system failed.
pub fn put_new(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    let owner = owner_in(parent(path)?)?;
    let temporary = sw_files::write_temporary(path, None, bytes, SHARED, owner)?;
    let linked = fs::hard_link(&temporary, path);
    let _ = fs::remove_file(&temporary);
    match linked {
        Ok(()) => {
            sw_files::sync_folder(path)?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error),
    }
}

/// Makes a folder, if there is none, with `mode`. The folder above has the setgid bit, so this one gets the bit
/// and its group (Linux passes both on), and so do the files made in it: a program of another user in that group
/// can read them.
///
/// The mode is given to `mkdir` under an empty umask, and never set afterwards: a umask of 0077, which the units
/// have, would take the group's bits, and the units' `RestrictSUIDSGID` refuses a `chmod` that keeps the setgid bit.
/// The umask is the whole process's, and these programs run on one thread.
///
/// # Errors
/// The file system failed.
pub fn make_dir(path: &Path, mode: u32) -> io::Result<()> {
    let before = rustix::process::umask(rustix::fs::Mode::empty());
    let made = fs::DirBuilder::new().mode(mode).create(path);
    rustix::process::umask(before);
    match made {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

/// The names of the files of a folder in byte order, without temporary ones, which start with a dot, and
/// without folders. A folder that is not there has none. At most `most` names are read.
///
/// # Errors
/// The file system failed, or a name is not text.
pub fn names(folder: &Path, most: usize) -> io::Result<Vec<String>> {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') || entry.file_type()?.is_dir() {
            continue;
        }
        names.push(name);
        if names.len() >= most {
            break;
        }
    }
    names.sort_unstable();
    Ok(names)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_new_folder_keeps_the_group_of_the_one_above() {
        let dir = std::env::temp_dir().join(format!("swh-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // As the units' folders are: with the setgid bit, and a umask of 0077 in the program.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2750)).unwrap();
        let before = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
        for (name, mode) in [("web-1", 0o750), ("bad", 0o770)] {
            let inner = dir.join(name);
            super::make_dir(&inner, mode).unwrap();
            let found = std::fs::metadata(&inner).unwrap().permissions().mode();
            assert_eq!(found & 0o777, mode, "{name}: the group's bits are there");
            // Linux passes the setgid bit on, which keeps the group of the files made in it.
            #[cfg(target_os = "linux")]
            assert_eq!(found & 0o2000, 0o2000, "{name}");
            // Made again: left as it is.
            super::make_dir(&inner, mode).unwrap();
        }
        rustix::process::umask(before);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
