//! `swh upgrade` and `swh upgrade --rollback` (C9 10.3). A release is checked as `get.sh` checks it. A snapshot
//! is taken, and the new release's own `swh` puts itself in place. When it does not come up, the `swh` that ran
//! the upgrade puts its release back, and the data with it when the new one changed what it can read. A removal
//! is never undone. Servers and their apps are not touched.

use std::fs::{self, DirBuilder, File};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use sw_backup::{Kind, SnapshotHeader, read_header};
use sw_release::{MOST_ARCHIVE, PROCESSORS, Signature, Tools};

use crate::HERE;
use crate::data::{self, failed};
use crate::host::{Host, must};
use crate::paths::Paths;
use crate::report::Report;
use crate::restore::{self, Staging};
use crate::{Fail, confirm, doctor, install};
use sw_release::Version;

/// What `swh apply <release folder>` does, which the `swh` of that release runs: its users, folders, programs
/// and units take the place of those in use, and it starts.
///
/// # Errors
/// Not root, setup not finished, or a step did not work.
pub fn apply(
    paths: &Paths,
    host: &dyn Host,
    release: &Path,
    version: &str,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    ready(paths, host)?;
    install::bring(paths, host, release, version)?;
    restore::start_issuer(host)?;
    restore::start_horizon(host)?;
    out.line(&format!("v{version} is in place and running."));
    Ok(())
}

fn ready(paths: &Paths, host: &dyn Host) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run it with sudo".to_owned()));
    }
    if !paths.layout.setup_done().exists() {
        return Err(Fail::Unusable(
            "setup has not finished here: for another release, run get.sh again".to_owned(),
        ));
    }
    Ok(())
}

fn stopped(stop: &AtomicBool) -> Result<(), Fail> {
    if stop.load(Ordering::Relaxed) {
        return Err(Fail::Failed(
            "stopped, as asked: nothing was changed".to_owned(),
        ));
    }
    Ok(())
}

fn text(path: &Path) -> Result<&str, Fail> {
    path.to_str()
        .ok_or_else(|| Fail::Failed("a path that is not text".to_owned()))
}

/// A folder of root's for a download, gone when it is dropped.
struct Download(PathBuf);

impl Download {
    fn new(paths: &Paths) -> Result<Download, Fail> {
        // What an earlier run left goes first.
        if let Ok(entries) = fs::read_dir(&paths.opt) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with("download-") {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
        let path = paths.opt.join(format!("download-{}", std::process::id()));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(failed(&path.display().to_string()))?;
        Ok(Download(path))
    }
}

impl Drop for Download {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs the `swh` of a release, and shows what it says.
fn run_swh(host: &dyn Host, swh: &Path, args: &[&str], out: &mut Report<'_>) -> Result<(), Fail> {
    let output = host
        .run(text(swh)?, args, None)
        .map_err(|why| Fail::Failed(format!("{}: {why}", swh.display())))?;
    for line in output.text().lines() {
        out.line(&format!("  {line}"));
    }
    if output.success {
        return Ok(());
    }
    let why = output.stderr.lines().last().unwrap_or("it gave no reason");
    Err(Fail::Failed(why.to_owned()))
}

/// Downloads the release of `version`, checks it as C9 4 says, unpacks it and gives its folder.
fn fetch(
    host: &dyn Host,
    tools: &dyn Tools,
    into: &Path,
    version: &str,
    processor: &str,
    out: &mut Report<'_>,
) -> Result<PathBuf, Fail> {
    let refused = |why: sw_release::Refusal| Fail::Failed(why.to_string());
    out.line(&format!("Downloading v{version}."));
    let signed = sw_release::download(into, version, processor, tools).map_err(refused)?;
    if signed == Signature::Verified {
        out.line("The checksums and the signature match.");
    } else if host.env("SW_REQUIRE_SIGNATURE").as_deref() == Some("1") {
        return Err(Fail::Failed(
            "SW_REQUIRE_SIGNATURE=1, and cosign is not installed: nothing was changed".to_owned(),
        ));
    } else {
        out.line("The checksums match. The signature is not checked: cosign is not installed.");
    }
    let list = sw_release::list(into).map_err(refused)?;
    let name = format!("starwalk-{version}-{processor}.tar.gz");
    sw_release::listed(into, &list, &name, MOST_ARCHIVE).map_err(refused)?;
    let archive = into.join(&name);
    must(
        host,
        "/usr/bin/tar",
        &[
            "-xzf",
            text(&archive)?,
            "-C",
            text(into)?,
            "--no-same-owner",
        ],
    )
    .map_err(Fail::Failed)?;
    let release = into.join(format!("starwalk-{version}-{processor}"));
    let said = host
        .run(text(&release.join("bin/swh"))?, &["version"], None)
        .is_ok_and(|said| said.success && said.text() == format!("swh {version}"));
    if !said {
        return Err(Fail::Failed(format!(
            "the release holds no swh of v{version} that runs here: nothing was changed"
        )));
    }
    Ok(release)
}

/// Whether the doctor finds what it did not find before. What it found before an upgrade is not the new
/// release's doing.
fn check_again(
    paths: &Paths,
    host: &dyn Host,
    was_well: bool,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    match run_swh(host, &paths.programs().join("swh"), &["doctor"], out) {
        Err(_) if was_well => Err(Fail::Failed(
            "swh doctor finds what was not wrong before".to_owned(),
        )),
        Err(_) => {
            out.line("swh doctor found something wrong before this too. See above.");
            Ok(())
        }
        Ok(()) => Ok(()),
    }
}

fn was_well(paths: &Paths, host: &dyn Host) -> bool {
    let mut unseen = Vec::new();
    doctor::doctor(paths, host, &mut Report::new(&mut unseen, false)).is_ok()
}

/// Stops what writes, takes a snapshot of this release's data and leaves everything stopped.
fn take_snapshot(
    paths: &Paths,
    host: &dyn Host,
    here: &str,
    stop: &AtomicBool,
    out: &mut Report<'_>,
) -> Result<PathBuf, Fail> {
    let ran = data::stop_writers(host)?;
    let taken = restore::stop_issuer(host).and_then(|()| data::snapshot(paths, host, here, stop));
    match taken {
        Ok(path) => {
            out.line(&format!("A snapshot is in {}.", path.display()));
            Ok(path)
        }
        Err(why) => {
            let _ = restore::start_issuer(host).and_then(|()| data::start(host, &ran));
            Err(why)
        }
    }
}

fn open_snapshot(path: &Path) -> Result<(File, SnapshotHeader), Fail> {
    let what = path.display().to_string();
    let mut file = File::open(path).map_err(failed(&what))?;
    let why = |e: sw_backup::Error| Fail::Failed(format!("{what}: {e}"));
    let header = read_header(&mut file).map_err(why)?;
    let header = SnapshotHeader::parse(&header).map_err(why)?;
    Ok((file, header))
}

/// Whether the release that took this snapshot reads the databases as they are now.
fn reads_todays_data(paths: &Paths, then: &SnapshotHeader) -> Result<bool, Fail> {
    let view = data::schema_at(&paths.layout.view_db())?;
    // A view database is made when first needed: none, or a first version where there was none, is readable.
    let view_read = view == 0 || view == then.view_schema || (view == 1 && then.view_schema == 0);
    Ok(view_read && data::schema_at(&paths.layout.app_db())? == then.app_schema)
}

/// Puts the data of a snapshot back, keeping every removal. The writers and the issuer are stopped.
fn put_data_back(
    paths: &Paths,
    host: &dyn Host,
    snapshot: &Path,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    let (mut file, _) = open_snapshot(snapshot)?;
    let staging = Staging::new(paths)?;
    let contents = restore::read_contents(&mut file, Kind::Snapshot, Some(&staging.0))?;
    let kept = restore::kept(paths, out)?;
    let now = data::now();
    let list = restore::merged(&contents.denylist, kept.denylist.as_ref(), now)?;
    restore::apply(paths, host, &contents, &kept, &list, now)
}

/// Puts release `version`, which is on this host, back in use, with the data of its snapshot when it cannot
/// read what is there.
fn put_back(
    paths: &Paths,
    host: &dyn Host,
    version: &str,
    snapshot: &Path,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    data::stop_writers(host)?;
    restore::stop_issuer(host)?;
    let (_, then) = open_snapshot(snapshot)?;
    if !reads_todays_data(paths, &then)? {
        put_data_back(paths, host, snapshot, out)?;
    }
    let release = paths.opt.join("releases").join(version);
    apply(paths, host, &release, version, out)
}

/// Removes the releases but these.
fn keep_only(paths: &Paths, versions: &[&str]) {
    let Ok(entries) = fs::read_dir(paths.opt.join("releases")) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !versions.iter().any(|kept| name.to_str() == Some(*kept)) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

fn parsed(version: &str) -> Result<Version, Fail> {
    Version::parse(version).ok_or_else(|| Fail::Failed(format!("{version} is not a version")))
}

/// `swh upgrade [version]`.
///
/// # Errors
/// Not root, setup not finished, an older version, a release that does not check, or an upgrade that did not
/// work, after which the release before is back.
pub fn upgrade(
    paths: &Paths,
    host: &dyn Host,
    tools: &dyn Tools,
    wanted: Option<&str>,
    stop: &AtomicBool,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    upgrade_from(paths, host, tools, HERE, wanted, stop, out)
}

/// [`upgrade`], with the version that is in use.
///
/// # Errors
/// As [`upgrade`].
pub fn upgrade_from(
    paths: &Paths,
    host: &dyn Host,
    tools: &dyn Tools,
    here: &str,
    wanted: Option<&str>,
    stop: &AtomicBool,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    ready(paths, host)?;
    let installed = parsed(here)?;
    let processor = host.arch();
    if !PROCESSORS.contains(&processor.as_str()) {
        return Err(Fail::Unusable(format!(
            "there is no release for {processor}"
        )));
    }
    let download = Download::new(paths)?;
    let version = match wanted {
        Some(version) => version.strip_prefix('v').unwrap_or(version).to_owned(),
        None => sw_release::latest(&download.0, tools).map_err(|why| {
            Fail::Failed(format!(
                "{why} Or name a version: sudo swh upgrade <version>"
            ))
        })?,
    };
    let target = parsed(&version)?;
    if target == installed {
        out.line(&format!("v{here} is installed already."));
        return Ok(());
    }
    if target < installed {
        return Err(Fail::Failed(format!(
            "v{version} is older than v{here}, which is installed. To go back to the release before: sudo swh \
             upgrade --rollback"
        )));
    }
    out.line(&format!(
        "v{here} is installed, and this upgrades it to v{version}. Horizon is away for a short while. Apps keep \
         running."
    ));
    confirm(host, "Type yes to upgrade: ")?;
    let release = fetch(host, tools, &download.0, &version, &processor, out)?;
    stopped(stop)?;
    let was_well = was_well(paths, host);
    let snapshot = take_snapshot(paths, host, here, stop, out)?;
    let folder = text(&release)?;
    let done = run_swh(host, &release.join("bin/swh"), &["apply", folder], out)
        .and_then(|()| check_again(paths, host, was_well, out));
    if let Err(why) = done {
        out.line(&format!(
            "v{version} did not come up: {why}. Putting v{here} back."
        ));
        put_back(paths, host, here, &snapshot, out).map_err(|also| {
            Fail::Failed(format!(
                "v{here} is not back: {also}. The data from before is in {}",
                snapshot.display()
            ))
        })?;
        // Nothing uses the release that did not come up.
        let _ = fs::remove_dir_all(paths.opt.join("releases").join(&version));
        return Err(Fail::Failed(format!(
            "the upgrade did not work, and v{here} runs again"
        )));
    }
    keep_only(paths, &[&version, here]);
    out.line(&format!(
        "Upgraded to v{version}. To go back: sudo swh upgrade --rollback"
    ));
    Ok(())
}

/// The newest release on this host that is older than `here`.
fn release_before(paths: &Paths, here: &Version) -> Option<String> {
    let entries = fs::read_dir(paths.opt.join("releases")).ok()?;
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter_map(|name| Version::parse(&name).map(|version| (version, name)))
        .filter(|(version, _)| version < here)
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, name)| name)
}

/// The newest snapshot that release `version` took.
fn snapshot_of(paths: &Paths, version: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(&paths.backups).ok()?;
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let (time, of) = name.strip_prefix("snapshot-")?.split_once('-')?;
            (of == version).then(|| (time.parse::<u64>().ok(), entry.path()))
        })
        .max_by_key(|(time, _)| *time)
        .map(|(_, path)| path)
}

/// `swh upgrade --rollback`.
///
/// # Errors
/// Not root, setup not finished, no release to go back to, or a rollback that did not work, after which this
/// release is back.
pub fn rollback(
    paths: &Paths,
    host: &dyn Host,
    stop: &AtomicBool,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    rollback_from(paths, host, HERE, stop, out)
}

/// [`rollback`], with the version that is in use.
///
/// # Errors
/// As [`rollback`].
pub fn rollback_from(
    paths: &Paths,
    host: &dyn Host,
    here: &str,
    stop: &AtomicBool,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    ready(paths, host)?;
    let before = release_before(paths, &parsed(here)?)
        .ok_or_else(|| Fail::Failed("there is no earlier release here to go back to".to_owned()))?;
    let snapshot = snapshot_of(paths, &before).ok_or_else(|| {
        Fail::Failed(format!(
            "there is no snapshot that v{before} took, so it is not known whether it can read today's data. \
             Nothing was changed"
        ))
    })?;
    let (_, then) = open_snapshot(&snapshot)?;
    let keeps = reads_todays_data(paths, &then)?;
    out.line(&format!("This goes back from v{here} to v{before}."));
    out.line(&if keeps {
        "Today's data is kept.".to_owned()
    } else {
        format!(
            "v{before} cannot read today's data, so it goes back to {}. What was added or changed since is lost. \
             What was removed stays removed.",
            data::utc(then.created)
        )
    });
    confirm(host, "Type yes to go back: ")?;
    stopped(stop)?;
    let was_well = was_well(paths, host);
    let today = take_snapshot(paths, host, here, stop, out)?;
    let release = paths.opt.join("releases").join(&before);
    let data = if keeps {
        Ok(())
    } else {
        put_data_back(paths, host, &snapshot, out)
    };
    let done = data
        .and_then(|()| {
            let folder = text(&release)?;
            run_swh(host, &release.join("bin/swh"), &["apply", folder], out)
        })
        .and_then(|()| check_again(paths, host, was_well, out));
    if let Err(why) = done {
        out.line(&format!(
            "v{before} did not come up: {why}. Putting v{here} back."
        ));
        put_back(paths, host, here, &today, out).map_err(|also| {
            Fail::Failed(format!(
                "v{here} is not back: {also}. The data from before is in {}",
                today.display()
            ))
        })?;
        return Err(Fail::Failed(format!(
            "going back did not work, and v{here} runs again"
        )));
    }
    out.line(&format!(
        "v{before} is in use. To go forward again: sudo swh upgrade {here}"
    ));
    Ok(())
}
