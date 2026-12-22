//! `swh uninstall` (C9 10.3). The software and its units go. The data stays, with the users that own it, unless
//! `--purge` is given. A node on this machine and its apps are never touched.

use std::fs;
use std::io;
use std::path::Path;

use crate::data::failed;
use crate::host::{Host, must, systemctl};
use crate::install::{GROUPS, USERS, horizon_units};
use crate::paths::Paths;
use crate::report::Report;
use crate::{Fail, confirm};

/// The drop-in folder of the issuer's unit, which golive writes.
const DROP_IN: &str = "starwalk-horizon-issuer.service.d";

/// Removes a folder without following a link, if it is there.
fn folder_gone(path: &Path) -> Result<(), Fail> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(failed(&path.display().to_string())(e)),
    }
}

fn say(paths: &Paths, units: usize, purge: bool, out: &mut Report<'_>) {
    out.line("This removes:");
    out.line("  - the programs in /opt/starwalk, and /usr/bin/swh");
    out.line(&format!("  - the {units} units of Horizon"));
    if purge {
        out.line(
            "  - its data in /etc/starwalk and /var/lib/starwalk, with the CA keys, and its users",
        );
    }
    out.line("It leaves:");
    if !purge {
        out.line("  - the data in /etc/starwalk and /var/lib/starwalk, and the users that own it.");
        out.line("    Run get.sh again and Horizon is back on it.");
        out.line("    For a copy first: sudo swh backup --output FILE. To remove it too: --purge.");
    }
    if paths.backups.is_dir() {
        out.line("  - the snapshots in /var/backups/starwalk, which hold its data");
    }
    out.line("  - a node on this machine and its apps, which keep running");
}

/// `swh uninstall [--dry-run] [--purge]`.
///
/// # Errors
/// Not root, not confirmed, or a step did not work.
pub fn uninstall(
    paths: &Paths,
    host: &dyn Host,
    dry_run: bool,
    purge: bool,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run it with sudo".to_owned()));
    }
    let units = horizon_units(paths)?;
    say(paths, units.len(), purge, out);
    if dry_run {
        out.line("Nothing was changed.");
        return Ok(());
    }
    confirm(
        host,
        if purge {
            "This cannot be undone. Type yes to remove Horizon and its data: "
        } else {
            "Type yes to remove Horizon: "
        },
    )?;
    for unit in &units {
        // One that is not loaded is stopped already.
        let _ = systemctl(host, &["disable", "--now", unit]);
    }
    for unit in &units {
        fs::remove_file(paths.units.join(unit)).map_err(failed(unit))?;
    }
    folder_gone(&paths.units.join(DROP_IN))?;
    systemctl(host, &["daemon-reload"]).map_err(Fail::Failed)?;
    let link = paths.bin.join("swh");
    if fs::symlink_metadata(&link).is_ok_and(|found| found.file_type().is_symlink()) {
        fs::remove_file(&link).map_err(failed("/usr/bin/swh"))?;
    }
    folder_gone(&paths.opt)?;
    folder_gone(&paths.layout.run)?;
    if !purge {
        out.line("Horizon is removed. Its data is kept: run get.sh again to put it back.");
        return Ok(());
    }
    if let Some(etc) = paths.layout.config.parent() {
        folder_gone(etc)?;
    }
    folder_gone(&paths.layout.state)?;
    for user in USERS {
        if host.user(user).is_some() {
            must(host, "/usr/sbin/userdel", &[user]).map_err(Fail::Failed)?;
        }
    }
    for (group, _) in GROUPS {
        if host.group(group).is_some() {
            must(host, "/usr/sbin/groupdel", &[group]).map_err(Fail::Failed)?;
        }
    }
    out.line("Horizon and its data are removed.");
    Ok(())
}
