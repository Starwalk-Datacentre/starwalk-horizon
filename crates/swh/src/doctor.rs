//! `swh doctor` (C9 10): the units, ports, files and their modes, certificate dates, the denylist, the clock and
//! the disk, each with what to do when it is wrong.

use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sw_docs::icall::{Icall, Op};
use sw_docs::{Config, Denylist};
use sw_horizon::issuer;

use crate::host::{Host, active};
use crate::install::{FOLDERS, SETUP_ONLY, numbers};
use crate::paths::Paths;
use crate::report::Report;
use crate::{Fail, data, files, golive};

/// A certificate with this many days left, or fewer, is a warning.
const DAYS: i64 = 30;
/// Past this many entries the denylist is a warning (C7 10: at most 300).
const DENIED: usize = 250;
const GIB: u64 = 1024 * 1024 * 1024;

struct Doctor<'a, 'b> {
    out: &'a mut Report<'b>,
    wrong: u32,
}

impl Doctor<'_, '_> {
    fn check(&mut self, ok: bool, what: &str, fix: &str) {
        if ok {
            self.out.line(&format!("ok      {what}"));
        } else {
            self.wrong += 1;
            self.out.line(&format!("wrong   {what}"));
            if !fix.is_empty() {
                self.out.line(&format!("        {fix}"));
            }
        }
    }

    fn warn(&mut self, what: &str) {
        self.out.line(&format!("warning {what}"));
    }

    /// The days that the certificate in a file has left: wrong once it has run out, a warning near the end
    /// (C9 10). `renew` renews it, and is empty for a CA root, which nothing renews yet.
    fn dated(&mut self, what: &str, path: &Path, renew: &str) {
        let said = |days: i64| format!("the certificate of {what}, {days} days left");
        match seconds_left(path) {
            None => self.check(
                false,
                &format!("the certificate of {what}"),
                "it cannot be read",
            ),
            Some(left) if left <= 0 => {
                self.check(
                    false,
                    &format!("the certificate of {what} has run out"),
                    renew,
                );
            }
            Some(left) if left / 86_400 <= DAYS => {
                self.warn(&said(left / 86_400));
                if !renew.is_empty() {
                    self.out.line(&format!("        {renew}"));
                }
            }
            Some(left) => self.check(true, &said(left / 86_400), ""),
        }
    }
}

fn listening(port: u16) -> bool {
    let address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
    TcpStream::connect_timeout(&address, Duration::from_secs(2)).is_ok()
}

/// The seconds that the certificate in a file has left, less than none when it has run out.
fn seconds_left(path: &Path) -> Option<i64> {
    let text = String::from_utf8(sw_files::read(path, 16 * 1024).ok()??).ok()?;
    let from = text.find("-----BEGIN CERTIFICATE-----")?;
    let der = sw_pki::pem_decode(text.get(from..)?, "CERTIFICATE").ok()?;
    let ends = sw_pki::inspect(&der).ok()?.not_after;
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    Some(ends - now)
}

/// A file or folder that has not the owner, group and mode of C9 6, with how to set them. One that is not there
/// is not looked at.
fn misplaced(
    host: &dyn Host,
    path: &Path,
    owner: &str,
    group: &str,
    mode: u32,
) -> Option<(String, String)> {
    let shown = path.display().to_string();
    let found = match fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => return Some((shown, e.to_string())),
    };
    if found.file_type().is_symlink() {
        return Some((shown, "it is a link: move it away".to_owned()));
    }
    let owned = numbers(host, owner, group)
        .ok()
        .is_some_and(|wanted| host.owner(path).is_none_or(|now| now == wanted));
    if owned && found.permissions().mode() & 0o7777 == mode {
        return None;
    }
    let fix = format!("sudo chown {owner}:{group} {shown} && sudo chmod {mode:o} {shown}");
    Some((shown, fix))
}

/// Whether the issuer that runs says that it has no keys. It is asked for what it gives out only once, at setup: one
/// that has its keys refuses that, and no key leaves it.
fn without_keys(paths: &Paths) -> bool {
    let call = Icall {
        reason: Some("seal".to_owned()),
        ..Icall::default()
    };
    matches!(
        issuer::call(&paths.layout.issuer_root_socket(), Op::ExportKeys, &call),
        Err(issuer::Error::Refused { code, .. }) if code == "not_ready"
    )
}

/// The folders, data and keys of C9 6, those that are not as it says.
fn files_and_modes(paths: &Paths, host: &dyn Host, finished: bool) -> Vec<(String, String)> {
    let mut wrong = Vec::new();
    let state = &paths.layout.state;
    for (name, owner, group, mode) in FOLDERS {
        if finished && SETUP_ONLY.contains(&name) {
            continue;
        }
        let folder = if name.is_empty() {
            state.clone()
        } else {
            state.join(name)
        };
        if !files::there(&folder) {
            wrong.push((folder.display().to_string(), "it is missing".to_owned()));
        }
        wrong.extend(misplaced(host, &folder, owner, group, mode));
    }
    let listed = data::held(paths).unwrap_or_default();
    for place in listed.iter().filter_map(|item| data::place(paths, item)) {
        wrong.extend(misplaced(
            host,
            &place.path,
            place.owner,
            place.group,
            place.mode,
        ));
    }
    for (path, owner, group) in [
        (paths.layout.web_identity(), "swh-issuer", "swh-web"),
        (paths.layout.agent_identity(), "swh-issuer", "swh-agent"),
    ] {
        wrong.extend(misplaced(host, &path, owner, group, 0o640));
    }
    if let Ok(entries) = fs::read_dir(paths.sealed()) {
        for entry in entries.flatten() {
            wrong.extend(misplaced(host, &entry.path(), "root", "root", 0o600));
        }
    }
    wrong
}

/// `swh doctor`.
///
/// # Errors
/// [`Fail::Failed`] when something is wrong, and [`Fail::Unusable`] when not run by root.
pub fn doctor(paths: &Paths, host: &dyn Host, out: &mut Report<'_>) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run it with sudo".to_owned()));
    }
    let mut doctor = Doctor { out, wrong: 0 };
    let finished = paths.layout.setup_done().exists();
    doctor.out.line(if finished {
        "Setup has finished."
    } else {
        "Setup has not finished: sudo swh setup gives a new link."
    });
    let mut units = vec![
        "starwalk-horizon-issuer.socket",
        "starwalk-horizon-issuer.service",
    ];
    let config = sw_files::read(&paths.layout.config, 2048)
        .ok()
        .flatten()
        .and_then(|bytes| Config::parse(&bytes).ok());
    if config.is_some() {
        units.extend([
            "starwalk-horizon-web.service",
            "starwalk-horizon-agent.service",
            "starwalk-horizon-parse.path",
        ]);
    }
    for unit in units {
        doctor.check(
            active(host, unit),
            unit,
            &format!("sudo journalctl -u {unit} -n 20"),
        );
    }
    match &config {
        Some(config) => {
            for (what, port) in [
                ("people", config.people_port),
                ("servers", config.agent_port),
            ] {
                doctor.check(
                    listening(port),
                    &format!("port {port} for {what} answers"),
                    "another program may hold it: sudo ss -ltnp",
                );
            }
        }
        None if finished => doctor.check(false, "horizon.conf", "it is missing or damaged"),
        None => doctor.warn("Horizon is not live yet: setup step 5 does that"),
    }
    if finished {
        // The issuer runs without its keys too, so its unit being up says nothing about them.
        let fix = if golive::keys_kept(paths) {
            "sudo swh uninstall, which keeps the data, then run get.sh again"
        } else {
            // `uninstall` would be no help here: `get.sh` refuses data without its keys.
            "a key file is missing: sudo swh restore --input FILE, with your last backup"
        };
        let given = golive::keys_given(paths);
        if given && without_keys(paths) {
            doctor.check(
                false,
                "the CA keys for the issuer",
                "it runs without them: sudo systemctl restart starwalk-horizon-issuer.service, then sudo journalctl -u starwalk-horizon-issuer.service -n 20",
            );
        } else {
            doctor.check(given, "the CA keys for the issuer", fix);
        }
    }
    for (what, path) in [
        ("the access CA root", paths.layout.access_ca()),
        ("the agent CA root", paths.layout.agent_ca()),
    ] {
        // One that is there is told by its date, below.
        if config.is_some() && !files::there(&path) {
            doctor.check(false, what, "setup makes it at step 5");
        }
    }
    if files::there(&paths.layout.denylist()) {
        let list = sw_files::read(&paths.layout.denylist(), 128 * 1024)
            .ok()
            .flatten()
            .and_then(|bytes| Denylist::parse(&bytes).ok());
        match list {
            Some(list) if list.entries.len() >= DENIED => doctor.warn(&format!(
                "the denylist has {} of its 300 entries",
                list.entries.len()
            )),
            Some(_) => doctor.check(true, "the denylist", ""),
            None => doctor.check(
                false,
                "the denylist",
                "while it is damaged every certificate is refused",
            ),
        }
    }
    for (what, path, renew) in [
        (
            "the people listener",
            paths.layout.web_identity(),
            "sudo systemctl restart starwalk-horizon-issuer",
        ),
        (
            "the agent listener",
            paths.layout.agent_identity(),
            "sudo systemctl restart starwalk-horizon-issuer",
        ),
        ("the access CA root", paths.layout.access_ca(), ""),
        ("the agent CA root", paths.layout.agent_ca(), ""),
    ] {
        if !files::there(&path) {
            continue;
        }
        doctor.dated(what, &path, renew);
    }
    let wrong = files_and_modes(paths, host, finished);
    if wrong.is_empty() {
        doctor.check(true, "files and folders have their owners and modes", "");
    }
    for (what, fix) in wrong {
        doctor.check(false, &what, &fix);
    }
    let synced = host
        .run(
            "/usr/bin/timedatectl",
            &["show", "--property=NTPSynchronized", "--value"],
            None,
        )
        .is_ok_and(|o| o.success && o.text() == "yes");
    doctor.check(
        synced,
        "the clock is synchronised",
        "sudo timedatectl set-ntp true",
    );
    let free = host.free_bytes(&paths.layout.state);
    doctor.check(
        free.is_none_or(|f| f >= GIB),
        "1 GiB or more is free for Horizon",
        "free some space",
    );
    let wrong = doctor.wrong;
    if wrong == 0 {
        Ok(())
    } else {
        Err(Fail::Failed(if wrong == 1 {
            "1 thing is wrong".to_owned()
        } else {
            format!("{wrong} things are wrong")
        }))
    }
}
