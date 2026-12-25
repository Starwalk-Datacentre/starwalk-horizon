//! The policy file, its last good copy and the owner file, as C3 4 and 5 and C4 3 read them.

use std::io;
use std::path::{Path, PathBuf};

use sw_docs::OwnerFile;
use sw_policy::bundle;
use sw_policy::files::{self, Opened, PolicyFiles, usable};

use crate::disk;
use crate::layout::Layout;

/// The policy file and the last good copy, as C3 4 and 5 read them.
#[derive(Clone, Copy)]
pub(crate) struct Files<'a> {
    /// Where they are.
    pub(crate) layout: &'a Layout,
    /// The most bytes in a policy.
    pub(crate) max: u64,
}

impl Files<'_> {
    /// The SHA-256 of the policy file, whatever is in it.
    pub(crate) fn digest(&self) -> Option<[u8; 32]> {
        self.read(&self.layout.policy())
            .and_then(|bytes| sw_sig::sha256(&bytes).ok())
    }

    fn read(&self, path: &Path) -> Option<Vec<u8>> {
        disk::read(path, self.max).ok().flatten()
    }

    /// Keeps the bytes of a policy that loaded (C3 5).
    pub(crate) fn keep_last_good(&self, bytes: &[u8], log: fn(&str)) {
        let (path, tmp) = (self.layout.last_good(), self.layout.tmp());
        if let Err(error) = disk::replace(&path, Some(&tmp), bytes, 0o600, self.layout.root) {
            log(&format!("cannot keep the last good policy: {error}"));
        }
    }
}

impl PolicyFiles for Files<'_> {
    fn policy(&self) -> Option<Opened> {
        let path = self.layout.policy();
        let (facts, folders) = disk::facts(self.layout, &path).ok()??;
        // A file that breaks a rule is not read, and `usable` will say so.
        let bytes = if usable(&facts, &folders, self.max).is_ok() {
            self.read(&path)?
        } else {
            Vec::new()
        };
        Some(Opened {
            facts,
            folders,
            bytes,
        })
    }

    fn last_good(&self) -> Option<Vec<u8>> {
        self.read(&self.layout.last_good())
    }
}

/// The owner file, or one with no key when there is none or it cannot be used: then no
/// signature is by an owner.
pub(crate) fn read_owner(layout: &Layout) -> OwnerFile {
    let none = OwnerFile {
        required: 1,
        keys: Vec::new(),
    };
    let path = layout.owner_file();
    let Ok(Some((facts, folders))) = disk::facts(layout, &path) else {
        return none;
    };
    if usable(&facts, &folders, files::MAX_OWNER_BYTES).is_err() {
        return none;
    }
    disk::read(&path, files::MAX_OWNER_BYTES)
        .ok()
        .flatten()
        .and_then(|bytes| OwnerFile::parse(&bytes).ok())
        .unwrap_or(none)
}

/// What saves the state.
type Save<'a, S> = Box<dyn Fn(&S) -> io::Result<()> + 'a>;

/// The steps of C4 5 step 7 on the node's files.
pub(crate) struct Installing<'a, S> {
    files: Files<'a>,
    save: Save<'a, S>,
    temporary: Option<PathBuf>,
}

impl<'a, S> Installing<'a, S> {
    /// With what saves the state.
    pub(crate) fn new(
        files: Files<'a>,
        save: impl Fn(&S) -> io::Result<()> + 'a,
    ) -> Installing<'a, S> {
        Installing {
            files,
            save: Box::new(save),
            temporary: None,
        }
    }
}

impl<S> bundle::Installer for Installing<'_, S> {
    type State = S;
    type Error = io::Error;

    fn save_state(&mut self, state: &S) -> io::Result<()> {
        (self.save)(state)
    }

    fn write_temporary(&mut self, policy: &[u8]) -> io::Result<()> {
        let path = self.files.layout.policy();
        self.temporary = Some(disk::write_temporary(
            &path,
            None,
            policy,
            0o644,
            self.files.layout.root,
        )?);
        Ok(())
    }

    fn flush_temporary(&mut self) -> io::Result<()> {
        // `write_temporary` flushes what it wrote.
        Ok(())
    }

    fn keep_previous(&mut self) -> io::Result<()> {
        let Some(old) = disk::read(&self.files.layout.policy(), self.files.max)? else {
            return Ok(());
        };
        let tmp = self.files.layout.tmp();
        disk::replace(
            &self.files.layout.previous_policy(),
            Some(&tmp),
            &old,
            0o600,
            self.files.layout.root,
        )
    }

    fn rename_into_place(&mut self) -> io::Result<()> {
        let temporary = self
            .temporary
            .take()
            .ok_or_else(|| io::Error::other("nothing written"))?;
        disk::rename(&temporary, &self.files.layout.policy())
    }

    fn write_last_good(&mut self, policy: &[u8]) -> io::Result<()> {
        let tmp = self.files.layout.tmp();
        disk::replace(
            &self.files.layout.last_good(),
            Some(&tmp),
            policy,
            0o600,
            self.files.layout.root,
        )
    }
}
