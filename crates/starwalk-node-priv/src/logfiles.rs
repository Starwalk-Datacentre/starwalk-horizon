//! The files that hold the logs of an app (contract C9 9.2 point 7): their names, and which of them go.
//!
//! | Name | What it is |
//! |---|---|
//! | `web` | The file in use. Podman writes it. When it is full, Podman puts a new one under this name |
//! | `web.0` | The second name of the file in use |
//! | `web.1` | The file before |
//! | `web.check` | What the container of a first check prints |
//! | `web.failed` | The last lines of a try that failed |
//!
//! The folder belongs to the app's user, who may put anything in it. It is opened once for each look, and never through
//! a link. Everything else is done by name inside that folder, follows no link, and opens no file. What does not work
//! there is not said anywhere: the app's user could fill the log of the server with it.

use std::ffi::CStr;
use std::path::Path;

use rustix::fd::OwnedFd;
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags};
use sw_docs::v2::approval::MAX_OF_EACH;
use sw_text::Type;

use crate::apps::{Apps, is_app_user};
use crate::commands::Commands;
use crate::seen::Spot;

/// The name of the file in use, the second name, and the name of the file before it.
const IN_USE: [&str; 2] = [".0", ".1"];
/// The end of the name of what a first check prints.
pub(crate) const CHECK: &str = ".check";
/// The end of the name of the lines of a try that failed.
pub(crate) const FAILED: &str = ".failed";
/// The most names that are looked at in one folder. The helper makes a few for each container.
const NAMES: usize = 4096;

/// The names of the files of a container that runs, the newest first.
pub(crate) fn names(container: &str) -> Vec<String> {
    let mut names = vec![container.to_owned()];
    names.extend(IN_USE.map(|end| format!("{container}{end}")));
    names
}

/// The folder `logs` of an app.
struct Folder(OwnedFd);

impl Folder {
    fn open(home: &Path) -> Option<Folder> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let folder = fs::open(home.join("logs"), flags, Mode::empty());
        folder.ok().map(Folder)
    }

    /// Which file has a name. `None` when there is none, or something that is no file.
    fn file(&self, name: &str) -> Option<(u64, u64)> {
        let found = fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
        let is_file = FileType::from_raw_mode(found.st_mode) == FileType::RegularFile;
        // The kinds of these numbers are not the same on every system.
        #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
        is_file.then_some((found.st_dev as u64, found.st_ino as u64))
    }

    /// Gives the file in use its second name. When that name is still on another file, Podman has put a new one in its
    /// place since the last look, and that other one is the file before.
    fn second_name(&self, container: &str) {
        let [second, before] = IN_USE.map(|end| format!("{container}{end}"));
        let Some(in_use) = self.file(container) else {
            return;
        };
        match self.file(&second) {
            Some(file) if file == in_use => return,
            Some(_) => {
                let _ = fs::renameat(&self.0, &second, &self.0, &before);
            }
            None => {}
        }
        let _ = fs::linkat(&self.0, container, &self.0, &second, AtFlags::empty());
    }

    fn all(&self) -> Vec<String> {
        let Ok(found) = Dir::read_from(&self.0) else {
            return Vec::new();
        };
        let name = |name: &CStr| name.to_str().ok().map(str::to_owned);
        found
            .take(NAMES)
            .filter_map(|entry| name(entry.ok()?.file_name()))
            .filter(|name| name != "." && name != "..")
            .collect()
    }

    fn drop(&self, name: &str) {
        let _ = fs::unlinkat(&self.0, name, AtFlags::empty());
    }
}

impl<C: Commands> Apps<C> {
    fn log_folder(&self, user: &str) -> Option<Folder> {
        if !is_app_user(user) {
            return None;
        }
        Folder::open(&self.folders.homes.join(user))
    }

    /// Keeps the file before the one in use, for each container of an app. An app of 0.1.0 has no such files.
    pub(crate) fn name_logs(&self, spot: &Spot) {
        if spot.form == 1 {
            return;
        }
        let Some(folder) = self.log_folder(&spot.user) else {
            return;
        };
        for container in &spot.containers {
            folder.second_name(container);
        }
    }

    /// The containers of an app of which lines of a failed try are kept.
    pub(crate) fn failed_ones(&self, user: &str) -> Vec<String> {
        let Some(folder) = self.log_folder(user) else {
            return Vec::new();
        };
        let mut found: Vec<String> = folder
            .all()
            .iter()
            .filter(|name| folder.file(name).is_some())
            .filter_map(|name| name.strip_suffix(FAILED))
            .filter(|name| Type::NAME.check(name).is_ok())
            .map(str::to_owned)
            .collect();
        found.sort();
        found.truncate(MAX_OF_EACH);
        found
    }

    /// Deletes what a condition says of the files of an app's logs.
    pub(crate) fn drop_logs(&self, user: &str, goes: impl Fn(&str) -> bool) {
        let Some(folder) = self.log_folder(user) else {
            return;
        };
        for name in folder.all().iter().filter(|name| goes(name)) {
            folder.drop(name);
        }
    }
}
