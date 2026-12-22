//! The folder where `sw` keeps its files (C8 3.1): private to the person, and nothing in it is a link.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use sw_files::Owner;
use zeroize::Zeroizing;

use crate::Fail;

/// The folder of `sw`.
#[derive(Clone, Debug)]
pub struct Folder {
    path: PathBuf,
}

/// Where the folder is: `$XDG_CONFIG_HOME/starwalk`, or `~/.config/starwalk`.
///
/// # Errors
/// [`Fail::Refused`] when neither the variable nor the home folder is known.
pub fn locate() -> Result<PathBuf, Fail> {
    let from = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(base) = from("XDG_CONFIG_HOME") {
        return Ok(base.join("starwalk"));
    }
    from("HOME")
        .map(|home| home.join(".config").join("starwalk"))
        .ok_or_else(|| {
            Fail::Refused(
                "Neither XDG_CONFIG_HOME nor HOME is set, so there is nowhere to keep sw's files."
                    .to_owned(),
            )
        })
}

fn io_fail(what: &str, path: &Path, why: &std::io::Error) -> Fail {
    Fail::Refused(format!("{what} {}: {why}", path.display()))
}

impl Folder {
    /// Opens the folder, making it (mode 0700) when there is none. A folder that is a link, belongs to someone
    /// else or lets the group or others in is refused.
    ///
    /// # Errors
    /// [`Fail::Refused`].
    pub fn open(path: PathBuf) -> Result<Folder, Fail> {
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&path)
                    .map_err(|why| io_fail("Cannot make", &path, &why))?;
            }
            Err(why) => return Err(io_fail("Cannot look at", &path, &why)),
        }
        let meta =
            fs::symlink_metadata(&path).map_err(|why| io_fail("Cannot look at", &path, &why))?;
        let mine = rustix::process::geteuid().as_raw();
        if !meta.is_dir() || meta.uid() != mine || meta.permissions().mode() & 0o077 != 0 {
            return Err(Fail::Refused(format!(
                "{} must be a folder of yours that only you can open. Run: chmod 700 {}",
                path.display(),
                path.display()
            )));
        }
        Ok(Folder { path })
    }

    /// A folder of its own inside this one, made (mode 0700) when there is none, under the same rules.
    ///
    /// # Errors
    /// [`Fail::Refused`].
    pub fn sub(&self, name: &str) -> Result<Folder, Fail> {
        Folder::open(self.path.join(name))
    }

    /// Reads a file of at most `most` bytes. `None` when there is none. A link, a file of someone else, or one
    /// that others can read is refused.
    ///
    /// # Errors
    /// [`Fail::Refused`].
    pub fn read(&self, name: &str, most: u64) -> Result<Option<Zeroizing<Vec<u8>>>, Fail> {
        let path = self.path.join(name);
        let opened = sw_files::open(&path).map_err(|why| io_fail("Cannot read", &path, &why))?;
        let Some(file) = opened else {
            return Ok(None);
        };
        let meta = file
            .metadata()
            .map_err(|why| io_fail("Cannot look at", &path, &why))?;
        if meta.uid() != rustix::process::geteuid().as_raw()
            || meta.permissions().mode() & 0o077 != 0
        {
            return Err(Fail::Refused(format!(
                "{} must be yours and private. Run: chmod 600 {}",
                path.display(),
                path.display()
            )));
        }
        let bytes = sw_files::read(&path, most)
            .map_err(|why| io_fail("Cannot read", &path, &why))?
            .ok_or_else(|| Fail::Failed(format!("{} went away", path.display())))?;
        Ok(Some(Zeroizing::new(bytes)))
    }

    /// Writes a file, whole or not at all, with mode 0600.
    ///
    /// # Errors
    /// [`Fail::Refused`].
    pub fn write(&self, name: &str, bytes: &[u8]) -> Result<(), Fail> {
        let path = self.path.join(name);
        sw_files::replace(&path, None, bytes, 0o600, Owner::current())
            .map_err(|why| io_fail("Cannot write", &path, &why))
    }

    /// Removes a file. One that is not there is no error.
    ///
    /// # Errors
    /// [`Fail::Refused`].
    pub fn remove(&self, name: &str) -> Result<(), Fail> {
        let path = self.path.join(name);
        match fs::remove_file(&path) {
            Err(why) if why.kind() != std::io::ErrorKind::NotFound => {
                Err(io_fail("Cannot remove", &path, &why))
            }
            _ => Ok(()),
        }
    }

    /// The names of the files in the folder, sorted: at most 1000, and none that is not UTF-8.
    ///
    /// # Errors
    /// [`Fail::Refused`].
    pub fn names(&self) -> Result<Vec<String>, Fail> {
        let entries =
            fs::read_dir(&self.path).map_err(|why| io_fail("Cannot read", &self.path, &why))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|why| io_fail("Cannot read", &self.path, &why))?;
            if let Ok(name) = entry.file_name().into_string()
                && names.len() < 1000
            {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    /// Where the folder is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::Folder;
    use crate::Fail;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sw-folder-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn sw_files() {
        let path = scratch("files");
        let folder = Folder::open(path.join("starwalk")).unwrap();
        // Made private, and written whole with mode 0600.
        let mode = std::fs::metadata(folder.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        assert_eq!(
            folder.read("session", 100).unwrap().map(|b| b.to_vec()),
            None
        );
        folder.write("session", b"one").unwrap();
        folder.write("session", b"two").unwrap();
        assert_eq!(
            folder.read("session", 100).unwrap().unwrap().to_vec(),
            b"two"
        );
        let mode = std::fs::metadata(folder.path().join("session"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        // Over its limit is refused, not cut.
        assert!(folder.read("session", 2).is_err());
        // A file others can read is refused, and says how to mend it.
        std::fs::set_permissions(
            folder.path().join("session"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        assert!(
            matches!(folder.read("session", 100), Err(Fail::Refused(why)) if why.contains("chmod 600"))
        );
        // A link is not followed.
        std::os::unix::fs::symlink("/etc/hosts", folder.path().join("identity.pem")).unwrap();
        assert!(folder.read("identity.pem", 100000).is_err());
        folder.remove("identity.pem").unwrap();
        folder.remove("identity.pem").unwrap();
        // A folder that others can open is refused, and so is one that is a link.
        std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(Folder::open(folder.path().to_path_buf()), Err(Fail::Refused(why)) if why.contains("chmod 700"))
        );
        let link = path.join("elsewhere");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(Folder::open(link).is_err());
        let _ = std::fs::remove_dir_all(path);
    }
}
