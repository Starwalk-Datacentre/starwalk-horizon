//! What a backup and a snapshot hold, on this host (C9 10.1): where each entry is, with the owner and mode
//! that section 6 gives it, and how it is copied. The names in a file choose only among these places.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sw_backup::{BodyWriter, Item, Kind, MOST_ENTRIES, SnapshotHeader};
use sw_horizon::{files, inbox, registry};
use sw_store::{PEOPLE_VERSION, People, VIEW_VERSION, View};

use crate::Fail;
use crate::host::{Host, active, systemctl};
use crate::install::{self, numbers};
use crate::paths::Paths;
use crate::version::Version;

/// Where one entry is, with its owner, group and mode.
pub(crate) struct Place {
    pub path: PathBuf,
    pub owner: &'static str,
    pub group: &'static str,
    pub mode: u32,
}

/// The place of an entry. The CA keys have none: the issuer holds them.
pub(crate) fn place(paths: &Paths, item: &Item) -> Option<Place> {
    let at = |path, owner, group, mode| {
        Some(Place {
            path,
            owner,
            group,
            mode,
        })
    };
    let layout = &paths.layout;
    let state = &layout.state;
    match item {
        Item::Config => at(layout.config.clone(), "root", "root", 0o644),
        Item::AccessKey | Item::AgentKey => None,
        Item::AccessCa => at(layout.access_ca(), "swh-issuer", "swh-issuer", 0o644),
        Item::AgentCa => at(layout.agent_ca(), "swh-issuer", "swh-issuer", 0o644),
        Item::Denylist => at(layout.denylist(), "swh-issuer", "swh-issuer", 0o644),
        Item::IssuerState => at(
            state.join("issuer/state"),
            "swh-issuer",
            "swh-issuer",
            0o600,
        ),
        Item::Serials(node) => at(
            state.join("issuer/nodes").join(node),
            "swh-issuer",
            "swh-issuer",
            0o600,
        ),
        Item::Node(node) => at(layout.registry().join(node), "swh-web", "swh-inbox", 0o640),
        Item::Position(node) => at(
            layout.positions().join(node),
            "swh-agent",
            "swh-agent",
            0o600,
        ),
        Item::Inbox(file) => at(layout.inbox().join(file), "swh-agent", "swh-inbox", 0o640),
        Item::AppDb => at(layout.app_db(), "swh-web", "swh-web", 0o600),
        Item::ViewDb => at(layout.view_db(), "swh-parse", "swh-view", 0o640),
    }
}

/// The names in a folder of the host, none for a folder that is not there.
fn names(folder: &Path) -> Result<Vec<String>, Fail> {
    files::names(folder, MOST_ENTRIES).map_err(failed(&folder.display().to_string()))
}

/// What this host holds, but the CA keys, in the order of a file.
pub(crate) fn held(paths: &Paths) -> Result<Vec<Item>, Fail> {
    let mut items = vec![
        Item::Config,
        Item::AccessCa,
        Item::AgentCa,
        Item::Denylist,
        Item::IssuerState,
    ];
    let serials = paths.layout.state.join("issuer/nodes");
    items.extend(
        names(&serials)?
            .into_iter()
            .filter(|n| registry::is_name(n))
            .map(Item::Serials),
    );
    items.extend(
        names(&paths.layout.registry())?
            .into_iter()
            .filter(|n| registry::is_name(n))
            .map(Item::Node),
    );
    items.extend(
        names(&paths.layout.positions())?
            .into_iter()
            .filter(|n| registry::is_name(n))
            .map(Item::Position),
    );
    items.extend(
        names(&paths.layout.inbox())?
            .into_iter()
            .filter(|n| inbox::Name::parse(n).is_some())
            .map(Item::Inbox),
    );
    items.extend([Item::AppDb, Item::ViewDb]);
    Ok(items)
}

pub(crate) fn failed(what: &str) -> impl Fn(io::Error) -> Fail {
    let what = what.to_owned();
    move |e| Fail::Failed(format!("{what}: {e}"))
}

/// A read that ends with an error once a stop is asked for.
pub(crate) struct Interruptible<'a, R> {
    pub inner: R,
    pub stop: &'a AtomicBool,
}

impl<R: Read> Read for Interruptible<'_, R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(io::Error::other("stopped, as asked"));
        }
        self.inner.read(into)
    }
}

/// Copies one entry of this host into a body, from the file that section 6 names, without following a link, and
/// only when the file is its owner's. `false` when there is none.
pub(crate) fn copy<W: Write>(
    paths: &Paths,
    host: &dyn Host,
    item: &Item,
    body: &mut BodyWriter<W>,
    stop: &AtomicBool,
) -> Result<bool, Fail> {
    let Some(place) = place(paths, item) else {
        return Ok(false);
    };
    let what = place.path.display().to_string();
    let Some(file) = sw_files::open(&place.path).map_err(failed(&what))? else {
        return Ok(false);
    };
    let (uid, _) = numbers(host, place.owner, place.group)?;
    if !host
        .owned_by(&file, &place.path, uid)
        .map_err(failed(&what))?
    {
        return Err(Fail::Failed(format!(
            "{what} is not {}'s, so it is not copied. Look with: sudo swh doctor",
            place.owner
        )));
    }
    let size = file.metadata().map_err(failed(&what))?.len();
    let mut from = Interruptible { inner: file, stop };
    body.stream(item, size, &mut from)
        .map_err(|why| Fail::Failed(format!("{what}: {why}")))?;
    Ok(true)
}

/// The version that a database says it has, from the first bytes of its file, or `None` for other bytes.
pub(crate) fn schema_of(head: &[u8]) -> Option<u32> {
    if head.get(..16)? != b"SQLite format 3\0" {
        return None;
    }
    Some(u32::from_be_bytes(head.get(60..64)?.try_into().ok()?))
}

/// The version of a database of this host, 0 for one that is not there.
pub(crate) fn schema_at(path: &Path) -> Result<u32, Fail> {
    let what = path.display().to_string();
    let Some(mut file) = sw_files::open(path).map_err(failed(&what))? else {
        return Ok(0);
    };
    let mut head = [0u8; 100];
    file.read_exact(&mut head).map_err(failed(&what))?;
    schema_of(&head).ok_or_else(|| Fail::Failed(format!("{what} is not a database")))
}

/// Refuses databases that a newer release wrote: this one could not open them (C9 5.5).
pub(crate) fn readable(paths: &Paths) -> Result<(), Fail> {
    for (path, newest) in [
        (paths.layout.app_db(), PEOPLE_VERSION),
        (paths.layout.view_db(), VIEW_VERSION),
    ] {
        if i64::from(schema_at(&path)?) > newest {
            return Err(Fail::Unusable(format!(
                "{} was written by a newer release: run get.sh of that release, or of a newer one",
                path.display()
            )));
        }
    }
    Ok(())
}

/// What writes to Horizon's data, stopped while it is copied. Apps on the servers keep running.
const WRITERS: [&str; 3] = [
    "starwalk-horizon-web.service",
    "starwalk-horizon-agent.service",
    "starwalk-horizon-parse.path",
];
/// The parse process, started by its path unit, which is let finish.
const PARSE: &str = "starwalk-horizon-parse.service";
/// The longest a parse is waited for.
const PARSE_WITHIN: Duration = Duration::from_secs(60);

/// Stops what writes to the data, and gives the units that ran, to start them again.
pub(crate) fn stop_writers(host: &dyn Host) -> Result<Vec<&'static str>, Fail> {
    let ran: Vec<&str> = WRITERS
        .into_iter()
        .filter(|unit| active(host, unit))
        .collect();
    let mut args = vec!["stop"];
    args.extend(WRITERS);
    let stopped = systemctl(host, &args).map_err(Fail::Failed);
    let waited = stopped.and_then(|_| wait_for_parse(host));
    match waited {
        Ok(()) => Ok(ran),
        Err(why) => {
            let _ = start(host, &ran);
            Err(why)
        }
    }
}

fn wait_for_parse(host: &dyn Host) -> Result<(), Fail> {
    let started = Instant::now();
    loop {
        let state = systemctl(host, &["show", "--property=ActiveState", "--value", PARSE])
            .map_err(Fail::Failed)?
            .text();
        if !matches!(
            state.as_str(),
            "active" | "activating" | "deactivating" | "reloading"
        ) {
            return Ok(());
        }
        if started.elapsed() > PARSE_WITHIN {
            return Err(Fail::Failed(
                "the parse process is still busy: try again in a minute".to_owned(),
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Starts these units again.
pub(crate) fn start(host: &dyn Host, units: &[&str]) -> Result<(), Fail> {
    if units.is_empty() {
        return Ok(());
    }
    let mut args = vec!["start"];
    args.extend(units);
    systemctl(host, &args).map_err(Fail::Failed)?;
    Ok(())
}

fn journal(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push("-journal");
    PathBuf::from(name)
}

/// Finishes what a database was writing when its program stopped hard, so that its file alone is whole. The
/// writers are stopped.
pub(crate) fn settle(paths: &Paths) -> Result<(), Fail> {
    let store = |why: sw_store::Error| Fail::Failed(format!("a database: {why}"));
    let app = paths.layout.app_db();
    if journal(&app).exists() {
        drop(People::open(&app).map_err(store)?);
    }
    let view = paths.layout.view_db();
    if journal(&view).exists() {
        drop(View::open(&view).map_err(store)?);
    }
    for database in [app, view] {
        if journal(&database).exists() {
            return Err(Fail::Failed(format!(
                "{} has a journal that cannot be applied",
                database.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Writes what this host holds to a new file of `/var/backups/starwalk`, which only root reads (C9 10.2).
/// `version` is the release in use. What writes to the data has been stopped.
pub(crate) fn snapshot(
    paths: &Paths,
    host: &dyn Host,
    version: &str,
    stop: &AtomicBool,
) -> Result<PathBuf, Fail> {
    settle(paths)?;
    let items = held(paths)?;
    let size: u64 = items
        .iter()
        .filter_map(|item| place(paths, item))
        .filter_map(|place| fs::symlink_metadata(place.path).ok())
        .map(|found| found.len())
        .sum();
    install::folder(host, &paths.backups, "root", "root", 0o700)?;
    if host
        .free_bytes(&paths.backups)
        .is_some_and(|free| free < size.saturating_add(64 * 1024 * 1024))
    {
        return Err(Fail::Failed(format!(
            "not enough room for a snapshot in {}",
            paths.backups.display()
        )));
    }
    let release = Version::parse(version)
        .and_then(|v| v.base())
        .ok_or_else(|| Fail::Failed(format!("{version} is not a version")))?;
    // The time names the file, so two in one second take the next.
    let named = |created: u64| paths.backups.join(format!("snapshot-{created}-{version}"));
    let mut created = now();
    while named(created).exists() {
        created += 1;
    }
    let header = SnapshotHeader {
        release,
        created,
        app_schema: schema_at(&paths.layout.app_db())?,
        view_schema: schema_at(&paths.layout.view_db())?,
    };
    let path = named(created);
    let next = paths
        .backups
        .join(format!(".snapshot-{created}-{version}.new"));
    let _ = fs::remove_file(&next);
    let what = path.display().to_string();
    let written = write_snapshot(paths, host, &items, &header, &next, stop).and_then(|()| {
        fs::rename(&next, &path).map_err(failed(&what))?;
        sw_files::sync_folder(&path).map_err(failed(&what))
    });
    if written.is_err() {
        let _ = fs::remove_file(&next);
    }
    written.map(|()| path)
}

fn write_snapshot(
    paths: &Paths,
    host: &dyn Host,
    items: &[Item],
    header: &SnapshotHeader,
    to: &Path,
    stop: &AtomicBool,
) -> Result<(), Fail> {
    let what = to.display().to_string();
    let why = |e: sw_backup::Error| Fail::Failed(format!("the snapshot: {e}"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)
        .map_err(failed(&what))?;
    file.write_all(&header.to_bytes().map_err(why)?)
        .map_err(failed(&what))?;
    file.write_all(b"\n").map_err(failed(&what))?;
    let mut body = BodyWriter::new(io::BufWriter::new(file), Kind::Snapshot);
    for item in items {
        copy(paths, host, item, &mut body, stop)?;
    }
    let file: File = body
        .finish()
        .map_err(why)?
        .into_inner()
        .map_err(|e| failed(&what)(e.into_error()))?;
    file.sync_all().map_err(failed(&what))
}

/// A time in UTC, such as `22 Dec 2026 14:03 UTC`.
pub(crate) fn utc(time: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Howard Hinnant's `civil_from_days`.
    let z = time / 86_400 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let name = usize::try_from(month)
        .ok()
        .and_then(|m| MONTHS.get(m.wrapping_sub(1)))
        .copied()
        .unwrap_or("");
    format!(
        "{day} {name} {year} {:02}:{:02} UTC",
        time / 3600 % 24,
        time / 60 % 60
    )
}

#[cfg(test)]
mod tests {
    use super::{schema_of, utc};

    #[test]
    fn a_time_and_a_database_version() {
        assert_eq!(utc(1_797_603_000), "18 Dec 2026 14:10 UTC");
        let mut head = [0u8; 100];
        head[..16].copy_from_slice(b"SQLite format 3\0");
        head[60..64].copy_from_slice(&[0, 0, 0, 4]);
        assert_eq!(schema_of(&head), Some(4));
        assert_eq!(schema_of(&head[..60]), None);
        head[0] = b's';
        assert_eq!(schema_of(&head), None);
    }
}
