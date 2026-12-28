//! The state on disk with one file for each app (C10 6 and 6.1), and the one time that the state of 0.1.0 is read
//! and written anew (C9 10.5).
//!
//! The move is safe to repeat. `state` keeps the old form until every app has its file, and is replaced last. A crash
//! before that starts the move again from the old state, and a crash after it finds the move done.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use sw_docs::v2::approval::{self, Approval, Ask, Change};
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::lookup::Versions;
use sw_docs::v2::nodestate::NodeState;
use sw_policy::v2::state::{Before, Ended, Unit, take_over};
use sw_sig::sha256;
use sw_text::{Refusal, Source, Type};

use crate::apps::UNIT_MAX;
use crate::chain::JournalView;
use crate::disk;
use crate::filter;
use crate::layout::Layout;
use crate::plan::Approved;
use crate::unit;

/// The most bytes in the state and in the file of an app (C10 6).
const MAX_BYTES: u64 = 131_072;

/// The most files of apps (C10 6.1).
pub const MAX_APPS: usize = 1000;

/// The most bytes in a unit.
const MAX_UNIT: u64 = 65_536;

/// What a start finds.
#[derive(Debug, Default)]
pub struct Loaded {
    /// The server's own part. `None` when it is lost (C10 6.4).
    pub node: Option<NodeState>,
    /// The apps, by name.
    pub apps: BTreeMap<String, AppState>,
    /// The apps whose file cannot be used. The others are not touched by it.
    pub damaged: BTreeSet<String>,
    /// What people approved for each app of today, by its name.
    pub approved: BTreeMap<String, Approved>,
    /// The state was one of 0.1.0, and was written anew.
    pub moved: bool,
}

/// What 0.1.0 left on a real server: the units, and the receipts of its journal.
#[derive(Debug)]
pub struct Old {
    /// The folder of the units: `/etc/systemd/user`.
    pub units: PathBuf,
    /// How the actions ended, by the id of their intent.
    pub endings: HashMap<String, Ended>,
    /// The number of the newest receipt.
    pub newest: u32,
    /// Where the log lines go.
    pub log: fn(&str),
}

impl Old {
    /// Whether the state is still one of 0.1.0. Only then is the whole journal read for it.
    #[must_use]
    pub fn is_there(layout: &Layout) -> bool {
        let bytes = disk::read(&layout.state_file(), MAX_BYTES).ok().flatten();
        bytes.is_some_and(|bytes| matches!(NodeState::parse(&bytes), Err(Refusal::BadVersion)))
    }

    /// For a server whose state is not one of 0.1.0.
    #[must_use]
    pub fn nothing(log: fn(&str)) -> Old {
        Old {
            units: PathBuf::new(),
            endings: HashMap::new(),
            newest: 0,
            log,
        }
    }

    /// What lies in the folder of units and in the journal.
    ///
    /// # Errors
    /// The journal could not be read. Without it nobody knows whether an open action had its receipt.
    pub fn of(units: PathBuf, journal: &JournalView, log: fn(&str)) -> io::Result<Old> {
        Ok(Old {
            units,
            endings: journal.endings()?,
            newest: journal.last().map_or(0, |entry| entry.rseq),
            log,
        })
    }
}

/// What `sw-files` says about a name that is there and is no plain file within the limit.
fn is_no_unit(error: &io::Error) -> bool {
    let link = rustix::io::Errno::LOOP.raw_os_error();
    error.raw_os_error() == Some(link) || error.kind() == io::ErrorKind::Other
}

impl Before for Old {
    type Error = io::Error;

    fn unit(&self, app: &str, user: &str) -> io::Result<Option<Unit>> {
        let path = self.units.join(format!("starwalk-{app}.service"));
        let bytes = match disk::read(&path, MAX_UNIT) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(None),
            // A link, a folder or a file that is far too long is no unit of 0.1.0, and stays none. It must not keep
            // the whole server from starting. Any other failure can be over at the next start.
            Err(error) if is_no_unit(&error) => {
                (self.log)(&format!("the unit of {app} is not used: {error}"));
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let text = String::from_utf8_lossy(&bytes);
        // An app may be named like another app's first check, so the user decides whose unit it is.
        if !unit::belongs_to(&text, user) {
            return Ok(None);
        }
        Ok(unit::image_of(&text)
            .zip(unit::container_port_of(&text))
            .map(|(image, inner)| Unit { image, inner }))
    }

    fn ended(&self, id: &str) -> Option<Ended> {
        self.endings.get(id).copied()
    }

    fn newest(&self) -> u32 {
        self.newest
    }
}

/// Reads the state and the files of the apps. A state of 0.1.0 is moved first.
///
/// # Errors
/// The file system failed in the middle of the move, or a unit could not be read. The old state is still in place
/// then, and the next start tries again.
pub fn load<B: Before<Error = io::Error>>(
    layout: &Layout,
    before: &B,
    now: u64,
    log: fn(&str),
) -> io::Result<Loaded> {
    let bytes = match disk::read(&layout.state_file(), MAX_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => {
            log(&format!("the state cannot be read: {error}"));
            None
        }
    };
    let mut loaded = Loaded::default();
    if let Some(bytes) = bytes {
        match NodeState::parse(&bytes) {
            Ok(node) => loaded.node = Some(node),
            Err(Refusal::BadVersion) => {
                if let Some(node) = move_old(layout, &bytes, before, now, log)? {
                    loaded.node = Some(node);
                    loaded.moved = true;
                }
            }
            Err(refusal) => log(&format!("the state is damaged: {refusal}")),
        }
    }
    read_apps(layout, &mut loaded, log)?;
    read_approvals(layout, &mut loaded, log);
    Ok(loaded)
}

/// The state of 0.1.0, written in the form of today. `None` when it is damaged.
fn move_old<B: Before<Error = io::Error>>(
    layout: &Layout,
    bytes: &[u8],
    before: &B,
    now: u64,
    log: fn(&str),
) -> io::Result<Option<NodeState>> {
    let old = sw_docs::NodeState::parse(bytes).and_then(|old| {
        old.check_users(|name| sha256(name).unwrap_or_default())?;
        Ok(old)
    });
    let old = match old {
        Ok(old) => old,
        Err(refusal) => {
            log(&format!("the state of 0.1.0 is damaged: {refusal}"));
            return Ok(None);
        }
    };
    make_folder(&layout.apps())?;
    // What lies there is from a move that did not finish, or root put an old state back. An app with an approval is
    // never thrown away for an older state.
    let mut there = Loaded::default();
    read_apps(layout, &mut there, |_| {})?;
    if there.apps.values().any(|app| app.form == 2) {
        log("an old state was put back after apps were allowed in the new form: it is not used");
        return Ok(None);
    }
    let (node, apps) = take_over(&old, before, now)?;

    save(layout, &layout.state_of_0_1_0(), bytes)?;
    for name in there.apps.keys().chain(&there.damaged) {
        forget_app(layout, name)?;
    }
    for app in &apps {
        save_app(layout, app)?;
    }
    // The move counts from here.
    save_node(layout, &node)?;
    log(&format!(
        "the state of 0.1.0 is written anew, with {} apps",
        apps.len()
    ));
    Ok(Some(node))
}

fn make_folder(folder: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(folder) {
        Ok(()) => disk::sync_folder(folder),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

fn read_apps(layout: &Layout, loaded: &mut Loaded, log: fn(&str)) -> io::Result<()> {
    let entries = match fs::read_dir(layout.apps()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let mut names = BTreeSet::new();
    for entry in entries {
        match entry?.file_name().into_string() {
            Ok(name) if Type::NAME.check(&name).is_ok() => {
                names.insert(name);
            }
            _ => log("a file in the folder of the apps has no app's name, and is left alone"),
        }
    }
    for (at, name) in names.into_iter().enumerate() {
        let read = if at < MAX_APPS {
            read_app(layout, &name)
        } else {
            Err("more apps than a server may have".to_owned())
        };
        match read {
            Ok(app) => {
                loaded.apps.insert(name, app);
            }
            Err(why) => {
                log(&format!("the file of the app {name} is damaged: {why}"));
                loaded.damaged.insert(name);
            }
        }
    }
    // Nobody can say which of two apps with one port is right, so neither file is used.
    let mut owners: BTreeMap<u16, BTreeSet<&str>> = BTreeMap::new();
    for app in loaded.apps.values() {
        for port in &app.ports {
            owners.entry(port.host).or_default().insert(&app.app);
        }
    }
    let twice: BTreeSet<String> = owners
        .into_values()
        .filter(|apps| apps.len() > 1)
        .flatten()
        .map(str::to_owned)
        .collect();
    for name in twice {
        log(&format!("the app {name} has a port that another app has"));
        loaded.apps.remove(&name);
        loaded.damaged.insert(name);
    }
    Ok(())
}

/// Reads what people approved for each app that is there. An app without its approval is as one whose own file is
/// damaged (C10 6): nobody can say any more what it may be.
fn read_approvals(layout: &Layout, loaded: &mut Loaded, log: fn(&str)) {
    let mut lost = Vec::new();
    for app in loaded.apps.values() {
        let Some(digest) = app.approval.filter(|_| app.removed.is_none()) else {
            continue;
        };
        match read_approved(layout, &app.app, &digest) {
            Ok(approved) => {
                loaded.approved.insert(app.app.clone(), approved);
            }
            Err(why) => {
                log(&format!(
                    "the approval of the app {} is lost: {why}",
                    app.app
                ));
                lost.push(app.app.clone());
            }
        }
    }
    for name in lost {
        loaded.apps.remove(&name);
        loaded.damaged.insert(name);
    }
}

/// Reads an approval that is kept here: a `deploy` of this app.
///
/// # Errors
/// Why it cannot be used.
pub(crate) fn read_approved(
    layout: &Layout,
    app: &str,
    digest: &[u8; 32],
) -> Result<Approved, String> {
    let most = u64::try_from(approval::MAX_BYTES).unwrap_or(u64::MAX);
    let bytes = disk::read(&layout.approvals().join(hex(digest)), most)
        .map_err(|error| error.to_string())?
        .ok_or("it is gone")?;
    if sha256(&bytes).ok() != Some(*digest) {
        return Err("it was changed".to_owned());
    }
    match Approval::parse(&bytes).map(|approval| approval.ask) {
        Ok(Ask::App(of, Change::Deploy(deploy))) if of.name == app => Ok(Approved {
            generation: of.generation,
            deploy: *deploy,
        }),
        Ok(_) => Err("it is about something else".to_owned()),
        Err(refusal) => Err(refusal.to_string()),
    }
}

/// Keeps the text of an approval, before any state names it.
pub(crate) fn save_approval(layout: &Layout, digest: &[u8; 32], text: &[u8]) -> io::Result<()> {
    make_folder(&layout.approvals())?;
    save(layout, &layout.approvals().join(hex(digest)), text)
}

/// Removes the approvals that nothing needs any more. Their settings are in them.
pub(crate) fn keep_approvals(layout: &Layout, needed: &BTreeSet<[u8; 32]>) -> io::Result<()> {
    let entries = match fs::read_dir(layout.approvals()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let needed: BTreeSet<String> = needed.iter().map(hex).collect();
    for entry in entries {
        let entry = entry?;
        let over = |name: &str| is_digest(name) && !needed.contains(name);
        if entry.file_name().to_str().is_some_and(over) {
            fs::remove_file(entry.path())?;
        }
    }
    disk::sync_folder(&layout.approvals())
}

fn is_digest(name: &str) -> bool {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    name.len() == 64 && name.bytes().all(hex)
}

fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The file with what this server saw of a source.
fn versions_file(layout: &Layout, source: &Source) -> io::Result<PathBuf> {
    let digest = sha256(source.to_string().as_bytes()).map_err(io::Error::other)?;
    Ok(layout.versions().join(hex(&digest)))
}

/// The users of apps whom the filter lets through, read when the server starts and the helper does not run yet. `None`
/// while the state is still one of 0.1.0, which has no app that is kept out. It changes no file.
///
/// # Errors
/// The folder of the apps could not be read.
pub fn let_through(layout: &Layout, log: fn(&str)) -> io::Result<Option<Vec<String>>> {
    if Old::is_there(layout) {
        return Ok(None);
    }
    let mut loaded = Loaded::default();
    read_apps(layout, &mut loaded, log)?;
    read_approvals(layout, &mut loaded, log);
    let users = filter::let_through(loaded.apps.values(), &loaded.approved);
    Ok(Some(users))
}

/// What this server saw of a source. A file that cannot be used is as none: the wait starts anew (C10 6).
pub(crate) fn read_versions(layout: &Layout, source: &Source, log: fn(&str)) -> Option<Versions> {
    let path = versions_file(layout, source).ok()?;
    let read = disk::read(&path, MAX_BYTES).map(|bytes| bytes.map(|b| Versions::parse(&b)));
    match read {
        Ok(None) => None,
        Ok(Some(Ok(versions))) if versions.source == *source => Some(versions),
        Ok(Some(_)) | Err(_) => {
            log(&format!(
                "what was seen of {source} is damaged, so new versions wait again"
            ));
            None
        }
    }
}

/// Writes down what this server saw of a source.
pub(crate) fn save_versions(layout: &Layout, versions: &Versions) -> io::Result<()> {
    let bytes = versions.to_bytes().map_err(io::Error::other)?;
    make_folder(&layout.versions())?;
    save(layout, &versions_file(layout, &versions.source)?, &bytes)
}

/// The apps as they are on disk now, what people approved for them, and the names of those whose file cannot be used.
/// Each file is replaced whole, so a reader finds the one from before a change or the one after it.
///
/// # Errors
/// The folder could not be read.
pub fn apps(layout: &Layout, log: fn(&str)) -> io::Result<Loaded> {
    let mut loaded = Loaded::default();
    read_apps(layout, &mut loaded, log)?;
    read_approvals(layout, &mut loaded, log);
    Ok(loaded)
}

/// The ports that the units of an app lead to, for one whose own file is damaged (C10 6.4). A unit that cannot be read
/// has none.
pub(crate) fn ports_of_units(units: &Path, app: &str) -> BTreeSet<u16> {
    let is_its = |name: &str| {
        let rest = name.strip_prefix("starwalk-");
        let rest = rest.and_then(|rest| rest.strip_prefix(app)?.strip_suffix("service"));
        rest.is_some_and(|rest| rest.starts_with('.'))
    };
    let entries = fs::read_dir(units).into_iter().flatten().flatten();
    entries
        .filter(|entry| entry.file_name().to_str().is_some_and(is_its))
        .filter_map(|entry| disk::read(&entry.path(), UNIT_MAX).ok().flatten())
        .flat_map(|unit| unit::ports_of(&String::from_utf8_lossy(&unit)))
        .collect()
}

/// The ports that the units of the apps open in the home network, each with the user whose unit it is (C9 9.4).
///
/// # Errors
/// The folder or a unit could not be read: nobody can say then which port has to be guarded.
pub(crate) fn opened(units: &Path) -> io::Result<BTreeMap<u16, String>> {
    let mut opened = BTreeMap::new();
    let entries = match fs::read_dir(units) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(opened),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let is_ours = |name: &str| name.starts_with("starwalk-") && name.ends_with(".service");
        if !name.to_str().is_some_and(is_ours) {
            continue;
        }
        let bytes = match disk::read(&entry.path(), UNIT_MAX) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            // The helper writes files, and no app has a unit that is something else.
            Err(error) if is_no_unit(&error) => continue,
            Err(error) => return Err(error),
        };
        if let Some((port, user)) = unit::opens(&String::from_utf8_lossy(&bytes)) {
            opened.insert(port, user.to_owned());
        }
    }
    Ok(opened)
}

/// The limits that the unit of an app of 0.1.0 has.
#[must_use]
pub fn limits(units: &Path, app: &AppState) -> Option<unit::Limits> {
    let path = units.join(format!("starwalk-{}.service", app.app));
    let unit = disk::read(&path, MAX_UNIT).ok().flatten()?;
    let unit = String::from_utf8(unit).ok()?;
    unit::limits_of(&unit).filter(|_| unit::belongs_to(&unit, &app.user))
}

fn read_app(layout: &Layout, name: &str) -> Result<AppState, String> {
    let bytes = disk::read(&layout.app(name), MAX_BYTES)
        .map_err(|error| error.to_string())?
        .ok_or("it is gone")?;
    let app = AppState::parse(&bytes).map_err(|refusal| refusal.to_string())?;
    app.check_user(|name| sha256(name).unwrap_or_default())
        .map_err(|_| "its user is another app's")?;
    if app.app != name {
        return Err("it is about another app".to_owned());
    }
    Ok(app)
}

fn save(layout: &Layout, path: &Path, bytes: &[u8]) -> io::Result<()> {
    disk::replace(path, Some(&layout.tmp()), bytes, 0o600, layout.root)
}

/// The server's own part as it is on disk now. `None` when it is lost.
///
/// # Errors
/// It could not be read.
pub fn read_node(layout: &Layout) -> io::Result<Option<NodeState>> {
    let bytes = disk::read(&layout.state_file(), MAX_BYTES)?;
    Ok(bytes.and_then(|bytes| NodeState::parse(&bytes).ok()))
}

/// Writes the server's own part.
///
/// # Errors
/// A rule of C10 6.1 is broken, or the file system failed. The old file is then still in place.
pub fn save_node(layout: &Layout, node: &NodeState) -> io::Result<()> {
    let bytes = node.to_bytes().map_err(io::Error::other)?;
    save(layout, &layout.state_file(), &bytes)
}

/// Writes the file of one app, and no other.
///
/// # Errors
/// As [`save_node`].
pub fn save_app(layout: &Layout, app: &AppState) -> io::Result<()> {
    // Written first: only a name that the format takes becomes a part of a path.
    let bytes = app.to_bytes().map_err(io::Error::other)?;
    make_folder(&layout.apps())?;
    save(layout, &layout.app(&app.app), &bytes)
}

/// Deletes the file of an app that may be forgotten.
///
/// # Errors
/// The name is no app's, or the file system failed. A file that is gone already is no error.
pub fn forget_app(layout: &Layout, name: &str) -> io::Result<()> {
    Type::NAME.check(name).map_err(io::Error::other)?;
    let path = layout.app(name);
    match fs::remove_file(&path) {
        Ok(()) => disk::sync_folder(&path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}
