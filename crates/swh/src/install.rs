//! The installer's work, once `get.sh` has checked and unpacked the release (C9 5): the host checks, the users
//! and folders of C9 6, the programs and units, and setup. It starts nothing that listens on the network, it
//! changes no firewall, it installs no package, and it can be run again.

use std::fs;
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::host::{Host, active, must, systemctl};
use crate::paths::Paths;
use crate::report::Report;
use crate::{Fail, data, doctor, files, finish, golive, restore};

/// The users of C9 6.
pub const USERS: [&str; 5] = [
    "swh-web",
    "swh-agent",
    "swh-parse",
    "swh-issuer",
    "swh-setup",
];

/// The groups of C9 6 and their members.
pub const GROUPS: [(&str, [&str; 2]); 4] = [
    ("swh-issuer-clients", ["swh-web", "swh-agent"]),
    ("swh-inbox", ["swh-agent", "swh-parse"]),
    ("swh-view", ["swh-parse", "swh-web"]),
    ("swh-outbox", ["swh-web", "swh-agent"]),
];

/// The folders under `/var/lib/starwalk`, their owners, groups and modes (C9 6 with revision 9).
pub const FOLDERS: [(&str, &str, &str, u32); 15] = [
    ("", "root", "root", 0o755),
    ("issuer", "swh-issuer", "swh-issuer", 0o700),
    ("sealed", "root", "root", 0o700),
    ("public", "swh-issuer", "swh-issuer", 0o755),
    ("issued", "root", "root", 0o755),
    ("issued/web", "swh-issuer", "swh-web", 0o2750),
    ("issued/agent", "swh-issuer", "swh-agent", 0o2750),
    ("web", "swh-web", "swh-web", 0o700),
    ("agent", "swh-web", "swh-inbox", 0o2750),
    ("listener", "swh-agent", "swh-agent", 0o700),
    ("inbox", "swh-agent", "swh-inbox", 0o2770),
    ("outbox", "swh-web", "swh-outbox", 0o2750),
    ("view", "swh-parse", "swh-view", 0o2750),
    ("bootstrap", "swh-setup", "swh-web", 0o2770),
    ("setup", "swh-setup", "swh-setup", 0o700),
];

/// The units, as `packaging/horizon/` holds them.
pub const UNITS: [(&str, &str); 11] = [
    (
        "starwalk-horizon-issuer.socket",
        include_str!("../../../packaging/horizon/starwalk-horizon-issuer.socket"),
    ),
    (
        "starwalk-horizon-issuer-root.socket",
        include_str!("../../../packaging/horizon/starwalk-horizon-issuer-root.socket"),
    ),
    (
        "starwalk-horizon-issuer-setup.socket",
        include_str!("../../../packaging/horizon/starwalk-horizon-issuer-setup.socket"),
    ),
    (
        "starwalk-horizon-issuer.service",
        include_str!("../../../packaging/horizon/starwalk-horizon-issuer.service"),
    ),
    (
        "starwalk-horizon-setup.service",
        include_str!("../../../packaging/horizon/starwalk-horizon-setup.service"),
    ),
    (
        "starwalk-horizon-live.path",
        include_str!("../../../packaging/horizon/starwalk-horizon-live.path"),
    ),
    (
        "starwalk-horizon-live.service",
        include_str!("../../../packaging/horizon/starwalk-horizon-live.service"),
    ),
    (
        "starwalk-horizon-web.service",
        include_str!("../../../packaging/horizon/starwalk-horizon-web.service"),
    ),
    (
        "starwalk-horizon-agent.service",
        include_str!("../../../packaging/horizon/starwalk-horizon-agent.service"),
    ),
    (
        "starwalk-horizon-parse.path",
        include_str!("../../../packaging/horizon/starwalk-horizon-parse.path"),
    ),
    (
        "starwalk-horizon-parse.service",
        include_str!("../../../packaging/horizon/starwalk-horizon-parse.service"),
    ),
];

/// The programs of the release.
pub const PROGRAMS: [&str; 9] = [
    "starwalk-horizon-web",
    "starwalk-horizon-agent",
    "starwalk-horizon-parse",
    "starwalk-horizon-issuer",
    "starwalk-horizon-setup",
    "swh",
    "starwalk-node",
    "starwalk-node-priv",
    "starwalk-node-lookup",
];

/// Setup's port, on the loopback, and the two ports people and servers use unless setup changes them.
/// Where the last line of the installer leads (C9 5.3).
const GUIDE: &str =
    "https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/main/docs/guide/quick-start.md";
const SETUP_PORT: u16 = 7443;
const PEOPLE_PORT: u16 = 8443;
const AGENT_PORT: u16 = 9443;
const GIB: u64 = 1024 * 1024 * 1024;
/// The longest setup takes to write its code.
const CODE_WITHIN: Duration = Duration::from_secs(10);

/// What `/etc/os-release` says.
#[derive(Debug, Default)]
struct Release {
    id: String,
    version: String,
    name: String,
}

fn os_release(text: &str) -> Release {
    let mut release = Release::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"').to_owned();
        match key {
            "ID" => release.id = value,
            "VERSION_ID" => release.version = value,
            "PRETTY_NAME" => release.name = value,
            _ => {}
        }
    }
    release
}

/// Whether Horizon runs on this distribution (C9 5.2).
fn supported(release: &Release) -> bool {
    let major: u32 = release
        .version
        .split('.')
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    match release.id.as_str() {
        "debian" => major >= 12,
        "ubuntu" => {
            let minor: u32 = release
                .version
                .split('.')
                .nth(1)
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            (major, minor) >= (22, 4)
        }
        "rhel" | "rocky" | "almalinux" => major >= 9,
        "fedora" => major >= 42,
        "arch" => true,
        _ => false,
    }
}

/// The version that `systemctl --version` names first.
fn systemd_version(host: &dyn Host) -> Option<u32> {
    let output = host.run("/usr/bin/systemctl", &["--version"], None).ok()?;
    output.text().split_whitespace().nth(1)?.parse().ok()
}

/// What the host checks found that the installer says later.
#[derive(Debug, Default)]
struct Found {
    detail: String,
    notes: Vec<String>,
}

fn unusable(why: impl Into<String>) -> Fail {
    Fail::Unusable(why.into())
}

/// The nearest folder above `path` that is there, to ask its free space.
fn existing(path: &Path) -> PathBuf {
    path.ancestors()
        .find(|p| p.exists())
        .map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
}

/// Step 1: the host (C9 5.2).
fn check_host(paths: &Paths, host: &dyn Host) -> Result<Found, Fail> {
    if !host.root() {
        return Err(unusable("run it with sudo"));
    }
    let release = os_release(&fs::read_to_string(&paths.os_release).unwrap_or_default());
    if !supported(&release) {
        let name = if release.name.is_empty() {
            "this system"
        } else {
            &release.name
        };
        return Err(unusable(format!(
            "{name} is not supported: Debian 12, Ubuntu 22.04, RHEL, Rocky or Alma 9, a current Fedora, or Arch"
        )));
    }
    let arch = host.arch();
    if arch != "x86_64" && arch != "aarch64" {
        return Err(unusable(format!(
            "{arch} is not supported: x86_64 or aarch64"
        )));
    }
    if !paths.systemd.exists() {
        return Err(unusable("systemd is not running this machine"));
    }
    let version = systemd_version(host).ok_or_else(|| unusable("systemctl does not answer"))?;
    if version < 247 {
        return Err(unusable(format!(
            "systemd {version} is too old: 247 or later"
        )));
    }
    let mut found = Found {
        detail: format!("{}, {arch}, systemd {version}", release.name),
        notes: Vec::new(),
    };
    if version < 250 {
        found.notes.push(
            "This systemd cannot seal keys: the CA keys are kept in files that only root can read."
                .to_owned(),
        );
    }
    for folder in [&paths.opt, &paths.layout.state] {
        if host
            .free_bytes(&existing(folder))
            .is_some_and(|free| free < GIB)
        {
            return Err(unusable(format!(
                "less than 1 GiB is free for {}",
                folder.display()
            )));
        }
    }
    if host.memory_bytes().is_some_and(|memory| memory < GIB) {
        found
            .notes
            .push("Warning: this machine has less than 1 GiB of memory.".to_owned());
    }
    Ok(found)
}

/// Step 2: the clock.
fn check_clock(host: &dyn Host) -> Result<String, Fail> {
    let synced = host
        .run(
            "/usr/bin/timedatectl",
            &["show", "--property=NTPSynchronized", "--value"],
            None,
        )
        .is_ok_and(|o| o.success && o.text() == "yes");
    if synced {
        Ok("in sync".to_owned())
    } else {
        Err(unusable(
            "this host has no time daemon: its clock is not synchronised",
        ))
    }
}

fn failed(what: &str) -> impl Fn(io::Error) -> Fail {
    let what = what.to_owned();
    move |e| Fail::Failed(format!("{what}: {e}"))
}

fn accounts(host: &dyn Host) -> Result<(), Fail> {
    let shell = if Path::new("/usr/sbin/nologin").exists() {
        "/usr/sbin/nologin"
    } else {
        "/sbin/nologin"
    };
    for (group, _) in GROUPS {
        if host.group(group).is_none() {
            must(host, "/usr/sbin/groupadd", &["--system", group]).map_err(Fail::Failed)?;
        }
    }
    for user in USERS {
        if host.user(user).is_none() {
            must(
                host,
                "/usr/sbin/useradd",
                &[
                    "--system",
                    "--user-group",
                    "--no-create-home",
                    "--home-dir",
                    "/var/lib/starwalk",
                    "--shell",
                    shell,
                    user,
                ],
            )
            .map_err(Fail::Failed)?;
        }
    }
    for (group, members) in GROUPS {
        for member in members {
            must(host, "/usr/sbin/usermod", &["-a", "-G", group, member]).map_err(Fail::Failed)?;
        }
    }
    Ok(())
}

/// The numbers of an owner and a group of C9 6. A group with no name of its own is its user's.
pub(crate) fn numbers(host: &dyn Host, owner: &str, group: &str) -> Result<(u32, u32), Fail> {
    let uid = if owner == "root" {
        0
    } else {
        host.user(owner)
            .ok_or_else(|| Fail::Failed(format!("there is no user {owner}")))?
            .0
    };
    let gid = if group == "root" {
        0
    } else {
        host.group(group)
            .or_else(|| host.user(group).map(|u| u.1))
            .ok_or_else(|| Fail::Failed(format!("there is no group {group}")))?
    };
    Ok((uid, gid))
}

/// Makes a folder with its owner and mode. The owner is set first: the mode carries the setgid bit.
pub(crate) fn folder(
    host: &dyn Host,
    path: &Path,
    owner: &str,
    group: &str,
    mode: u32,
) -> Result<(), Fail> {
    let what = path.display().to_string();
    fs::create_dir_all(path).map_err(failed(&what))?;
    let (uid, gid) = numbers(host, owner, group)?;
    host.chown(path, uid, gid).map_err(failed(&what))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(failed(&what))
}

/// The folders that only setup uses, which go when it has finished.
pub(crate) const SETUP_ONLY: [&str; 2] = ["bootstrap", "setup"];

fn folders(paths: &Paths, host: &dyn Host, set_up: bool) -> Result<(), Fail> {
    for (name, owner, group, mode) in FOLDERS {
        if set_up && SETUP_ONLY.contains(&name) {
            continue;
        }
        let path = if name.is_empty() {
            paths.layout.state.clone()
        } else {
            paths.layout.state.join(name)
        };
        folder(host, &path, owner, group, mode)?;
    }
    if let Some(etc) = paths.layout.config.parent() {
        folder(host, etc, "root", "root", 0o755)?;
    }
    Ok(())
}

/// Puts `link` to `target` in place of an earlier link, never of a file.
fn link(target: &Path, link: &Path) -> Result<(), Fail> {
    let what = link.display().to_string();
    if let Ok(found) = fs::symlink_metadata(link)
        && !found.file_type().is_symlink()
    {
        return Err(Fail::Failed(format!(
            "{what} is there and is not a link: move it away first"
        )));
    }
    let next = link.with_extension("new");
    let _ = fs::remove_file(&next);
    symlink(target, &next).map_err(failed(&what))?;
    fs::rename(&next, link).map_err(failed(&what))
}

/// The programs into `releases/<version>`, whole, and `current` and `swh` pointing there.
fn programs(paths: &Paths, release_dir: &Path, version: &str) -> Result<(), Fail> {
    let releases = paths.opt.join("releases");
    let next = releases.join(format!("{version}.new"));
    let what = next.display().to_string();
    let _ = fs::remove_dir_all(&next);
    fs::create_dir_all(next.join("bin")).map_err(failed(&what))?;
    for name in PROGRAMS {
        let from = release_dir.join("bin").join(name);
        let to = next.join("bin").join(name);
        fs::copy(&from, &to).map_err(failed(&from.display().to_string()))?;
        fs::set_permissions(&to, fs::Permissions::from_mode(0o755)).map_err(failed(&what))?;
    }
    for folder in [&paths.opt, &releases, &next, &next.join("bin")] {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).map_err(failed(&what))?;
    }
    let place = releases.join(version);
    let old = releases.join(format!("{version}.old"));
    let _ = fs::remove_dir_all(&old);
    if place.exists() {
        fs::rename(&place, &old).map_err(failed(&what))?;
    }
    fs::rename(&next, &place).map_err(failed(&what))?;
    let _ = fs::remove_dir_all(&old);
    link(&place, &paths.opt.join("current"))?;
    fs::create_dir_all(&paths.bin).map_err(failed("/usr/bin"))?;
    link(&paths.programs().join("swh"), &paths.bin.join("swh"))
}

fn units(paths: &Paths, host: &dyn Host) -> Result<(), Fail> {
    fs::create_dir_all(&paths.units).map_err(failed("the unit folder"))?;
    for (name, text) in UNITS {
        let path = paths.units.join(name);
        files::write(&path, text.as_bytes(), 0o644).map_err(failed(&path.display().to_string()))?;
    }
    systemctl(host, &["daemon-reload"]).map_err(Fail::Failed)?;
    Ok(())
}

/// The unit files of Horizon that are on this host.
pub(crate) fn horizon_units(paths: &Paths) -> Result<Vec<String>, Fail> {
    let entries = match fs::read_dir(&paths.units) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(failed("the unit folder")(e)),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(failed("the unit folder"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // The drop-ins are folders.
        if name.starts_with("starwalk-horizon-")
            && entry.file_type().is_ok_and(|kind| !kind.is_dir())
        {
            found.push(name);
        }
    }
    found.sort();
    Ok(found)
}

/// Puts a release in place on a host that is set up, for `swh upgrade` (C9 10.3): its users, folders, programs
/// and units. The units of another release that this one does not have go. Nothing is started.
pub(crate) fn bring(
    paths: &Paths,
    host: &dyn Host,
    release_dir: &Path,
    version: &str,
) -> Result<(), Fail> {
    accounts(host)?;
    folders(paths, host, true)?;
    programs(paths, release_dir, version)?;
    for name in horizon_units(paths)? {
        if !UNITS.iter().any(|(kept, _)| *kept == name) {
            systemctl(host, &["disable", "--now", &name]).map_err(Fail::Failed)?;
            fs::remove_file(paths.units.join(&name)).map_err(failed(&name))?;
        }
    }
    units(paths, host)?;
    // `uninstall` removes the drop-in that loads the CA keys: an install that has them gets it again.
    if golive::keys_kept(paths) {
        golive::load_keys(paths, host)?;
    }
    Ok(())
}

/// The program that holds a port, if `ss` can tell.
fn holder(host: &dyn Host, port: u16) -> Option<String> {
    let filter = format!("sport = :{port}");
    let output = host.run("/usr/bin/ss", &["-Hltnp", &filter], None).ok()?;
    let text = output.text();
    let from = text.find("((\"")? + 3;
    text.get(from..)?.split('"').next().map(str::to_owned)
}

/// The note for a machine that cannot run apps, which setup then does not offer as a server.
fn apps_note(host: &dyn Host, release_dir: &Path) -> Option<String> {
    let node = release_dir.join("bin/starwalk-node-priv");
    let found = host.run(node.to_str()?, &["check"], None);
    found.is_ok_and(|o| !o.success).then(|| {
        "Apps cannot run here yet: setup offers another server, and names what is missing."
            .to_owned()
    })
}

/// Step 5: the ports are free, or held by Horizon from an earlier run. The port of setup counts only while
/// there is a setup.
fn check_ports(host: &dyn Host, people: u16, agent: u16, setup: bool) -> Result<String, Fail> {
    let ports = [
        (people, false, "starwalk-horizon-web.service"),
        (agent, false, "starwalk-horizon-agent.service"),
        (SETUP_PORT, true, "starwalk-horizon-setup.service"),
    ];
    for (port, loopback, unit) in ports.into_iter().take(if setup { 3 } else { 2 }) {
        if !host.port_free(port, loopback) && !active(host, unit) {
            let by = holder(host, port).map_or_else(String::new, |name| format!(" ({name})"));
            return Err(unusable(format!("another program uses port {port}{by}")));
        }
    }
    Ok(format!("{people} and {agent} are free"))
}

/// Starts the issuer's sockets and setup, and gives the code that setup wrote.
fn start_setup(paths: &Paths, host: &dyn Host) -> Result<String, Fail> {
    let fail = Fail::Failed;
    systemctl(
        host,
        &[
            "enable",
            "--now",
            "starwalk-horizon-issuer.socket",
            "starwalk-horizon-issuer-root.socket",
        ],
    )
    .map_err(fail)?;
    systemctl(host, &["start", "starwalk-horizon-issuer-setup.socket"]).map_err(fail)?;
    systemctl(host, &["enable", "starwalk-horizon-issuer.service"]).map_err(fail)?;
    // A running issuer takes the setup socket only when it starts again.
    systemctl(host, &["restart", "starwalk-horizon-issuer.service"]).map_err(fail)?;
    systemctl(
        host,
        &[
            "enable",
            "--now",
            "starwalk-horizon-live.path",
            "starwalk-horizon-parse.path",
        ],
    )
    .map_err(fail)?;
    let code = paths.layout.setup().join("code");
    let _ = fs::remove_file(&code);
    systemctl(host, &["restart", "starwalk-horizon-setup.service"]).map_err(fail)?;
    let started = Instant::now();
    loop {
        if let Ok(Some(text)) = sw_files::read(&code, 64) {
            let text = String::from_utf8_lossy(&text).trim().to_owned();
            if !text.is_empty() {
                return Ok(text);
            }
        }
        if started.elapsed() > CODE_WITHIN {
            return Err(Fail::Failed(
                "setup did not start. Look with: sudo journalctl -u starwalk-horizon-setup"
                    .to_owned(),
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The address for the tunnel: the one the SSH session came to, or the one on the default route.
fn reach(host: &dyn Host) -> String {
    host.env("SSH_CONNECTION")
        .and_then(|c| c.split_whitespace().nth(2).map(str::to_owned))
        .or_else(|| host.address())
        .unwrap_or_else(|| "this-server".to_owned())
}

/// The lines that end an install (C9 5.3).
fn ready(host: &dyn Host, code: &str, out: &mut Report<'_>) {
    let user = host
        .env("SUDO_USER")
        .filter(|u| !u.is_empty() && u != "root")
        .unwrap_or_else(|| "you".to_owned());
    out.line("");
    out.line("Setup is ready. Finish it now. If you have to leave, stop this machine.");
    out.line("");
    out.line("  1  On your own computer, run:");
    out.line(&format!(
        "       ssh -L {SETUP_PORT}:127.0.0.1:{SETUP_PORT} {user}@{}",
        reach(host)
    ));
    out.line("  2  Then open this link:");
    out.line(&format!(
        "       http://localhost:{SETUP_PORT}/setup?code={code}"
    ));
    out.line("");
    out.line("  On this machine's own screen? Open the link there. No tunnel needed.");
    out.line("");
    out.line(&format!("  Stuck? {GUIDE}"));
    firewall(host, out);
}

fn firewall(host: &dyn Host, out: &mut Report<'_>) {
    let ufw = fs::read_to_string("/etc/ufw/ufw.conf")
        .is_ok_and(|conf| conf.lines().any(|l| l.trim() == "ENABLED=yes"));
    let firewalld = !ufw && active(host, "firewalld");
    if !ufw && !firewalld {
        return;
    }
    out.line("");
    out.line("A firewall is active, and nothing in it was changed. Allow the two ports before you finish:");
    if ufw {
        out.line(&format!("  sudo ufw allow {PEOPLE_PORT}/tcp"));
        out.line(&format!("  sudo ufw allow {AGENT_PORT}/tcp"));
    } else {
        out.line(&format!("  sudo firewall-cmd --permanent --add-port={PEOPLE_PORT}/tcp --add-port={AGENT_PORT}/tcp"));
        out.line("  sudo firewall-cmd --reload");
    }
}

/// Runs a step: says when it starts, and whether it worked.
fn step<T>(
    out: &mut Report<'_>,
    number: u32,
    name: &str,
    work: impl FnOnce() -> Result<(T, String), Fail>,
) -> Result<T, Fail> {
    out.begin(number, name);
    match work() {
        Ok((value, detail)) => {
            out.done(number, name, &detail);
            Ok(value)
        }
        Err(why) => {
            out.failed(number, name);
            Err(why)
        }
    }
}

/// The installer on a host that `swh uninstall` left: setup has finished and the programs are not there. It
/// puts Horizon back over the data that was kept, without asking, and changes nothing before that data is seen
/// to be one this release can use (C9 5.5).
fn over_kept_data(
    paths: &Paths,
    host: &dyn Host,
    release_dir: &Path,
    checked: &str,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    let version = env!("CARGO_PKG_VERSION");
    out.line("Setup finished here before, and the data was kept. Horizon goes back on it.");
    let found = step(out, 1, "Checking this host", || {
        let found = check_host(paths, host)?;
        data::readable(paths)?;
        if !golive::keys_kept(paths) {
            return Err(unusable(
                "a CA key file is missing, so the data that was kept cannot be used. With a backup: move \
                 /etc/starwalk and /var/lib/starwalk aside, run get.sh, then sudo swh restore --input FILE",
            ));
        }
        let detail = found.detail.clone();
        Ok((found, detail))
    })?;
    for note in &found.notes {
        out.line(&format!("      {note}"));
    }
    step(out, 2, "Checking the clock", || {
        check_clock(host).map(|d| ((), d))
    })?;
    let downloading = format!("Downloading v{version}");
    step(out, 3, &downloading, || Ok(((), checked.to_owned())))?;
    step(out, 4, "Installing the software", || {
        bring(paths, host, release_dir, version)?;
        Ok(((), "the data is as it was".to_owned()))
    })?;
    let (people, agent) = finish::config(paths).map_or((PEOPLE_PORT, AGENT_PORT), |config| {
        (config.people_port, config.agent_port)
    });
    step(out, 5, "Checking ports", || {
        check_ports(host, people, agent, false)
            .map(|d| ((), d))
            .map_err(|why| match why {
                Fail::Unusable(why) => Fail::Unusable(format!(
                    "{why}. Horizon is installed and not started: free the port, run sudo swh uninstall, \
                     and run get.sh again"
                )),
                other => other,
            })
    })?;
    step(out, 6, "Starting Horizon", || {
        restore::start_issuer(host)?;
        restore::start_horizon(host)?;
        Ok(((), format!("ports {people} and {agent}")))
    })?;
    out.line("");
    out.line("Horizon is back, on the data that was kept. People sign in as before.");
    doctor::doctor(paths, host, out)
}

/// `swh install <release folder>`, run by `get.sh`, which says what it checked.
///
/// # Errors
/// [`Fail::Unusable`] for a host that cannot run Horizon or data it cannot use, [`Fail::SetUp`] when it is set
/// up and installed already, and [`Fail::Failed`] for a step that did not work.
pub fn install(
    paths: &Paths,
    host: &dyn Host,
    release_dir: &Path,
    checked: &str,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    if paths.layout.setup_done().exists() {
        // The programs are not there after `swh uninstall`, which keeps the data.
        if files::there(&paths.opt.join("current")) {
            return Err(Fail::SetUp);
        }
        return over_kept_data(paths, host, release_dir, checked, out);
    }
    let version = env!("CARGO_PKG_VERSION");
    let found = step(out, 1, "Checking this host", || {
        check_host(paths, host).map(|found| {
            let detail = found.detail.clone();
            (found, detail)
        })
    })?;
    for note in found.notes.iter().chain(&apps_note(host, release_dir)) {
        out.line(&format!("      {note}"));
    }
    step(out, 2, "Checking the clock", || {
        check_clock(host).map(|d| ((), d))
    })?;
    let downloading = format!("Downloading v{version}");
    step(out, 3, &downloading, || Ok(((), checked.to_owned())))?;
    step(out, 4, "Installing the software", || {
        accounts(host)?;
        folders(paths, host, false)?;
        programs(paths, release_dir, version)?;
        units(paths, host)?;
        Ok(((), "nothing is started yet".to_owned()))
    })?;
    step(out, 5, "Checking ports", || {
        check_ports(host, PEOPLE_PORT, AGENT_PORT, true).map(|d| ((), d))
    })?;
    let code = step(out, 6, "Starting setup", || {
        start_setup(paths, host).map(|code| {
            (
                code,
                format!("on this machine only, 127.0.0.1:{SETUP_PORT}"),
            )
        })
    })?;
    ready(host, &code, out);
    Ok(())
}

/// `swh setup`: starts setup again, with a new code, while it is unfinished.
///
/// # Errors
/// As [`install`].
pub fn setup_again(paths: &Paths, host: &dyn Host, out: &mut Report<'_>) -> Result<(), Fail> {
    if paths.layout.setup_done().exists() {
        return Err(Fail::SetUp);
    }
    if !host.root() {
        return Err(unusable("run it with sudo"));
    }
    let code = start_setup(paths, host)?;
    ready(host, &code, out);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Release, UNITS, os_release, supported};

    /// A path unit gives up for good once its service has reached the limit for starts, and the parse process starts
    /// several times for one click.
    #[test]
    fn the_parse_process_has_no_limit_for_starts() {
        let (_, text) = UNITS
            .iter()
            .find(|(name, _)| *name == "starwalk-horizon-parse.service")
            .unwrap();
        let head = text.split("[Service]").next().unwrap();
        assert!(head.lines().any(|line| line == "StartLimitIntervalSec=0"));
    }

    #[test]
    fn the_distributions_of_c9_5_2() {
        let parsed = os_release(
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n",
        );
        assert!(supported(&parsed));
        assert_eq!(parsed.name, "Debian GNU/Linux 13 (trixie)");
        for (id, version, ok) in [
            ("debian", "11", false),
            ("ubuntu", "22.04", true),
            ("ubuntu", "21.10", false),
            ("ubuntu", "24.04", true),
            ("rocky", "9.4", true),
            ("rhel", "8.10", false),
            ("fedora", "43", true),
            ("arch", "", true),
            ("alpine", "3.20", false),
        ] {
            let release = Release {
                id: id.to_owned(),
                version: version.to_owned(),
                name: String::new(),
            };
            assert_eq!(supported(&release), ok, "{id} {version}");
        }
    }

    #[test]
    fn every_unit_has_the_hardening_of_c9_6() {
        for (name, unit) in UNITS {
            if !name.ends_with(".service") {
                continue;
            }
            for line in [
                "NoNewPrivileges=yes",
                "ProtectSystem=strict",
                "ProtectHome=yes",
                "PrivateTmp=yes",
                "PrivateDevices=yes",
                "ProtectKernelTunables=yes",
                "ProtectKernelModules=yes",
                "ProtectControlGroups=yes",
                "RestrictNamespaces=yes",
                "RestrictSUIDSGID=yes",
                "LockPersonality=yes",
                "MemoryDenyWriteExecute=yes",
                "SystemCallFilter=@system-service",
                "CapabilityBoundingSet=\n",
                "UMask=0077",
                "ExecStart=/opt/starwalk/current/bin/",
            ] {
                assert!(unit.contains(line), "{name}: {line}");
            }
        }
        let unit = |n: &str| UNITS.iter().find(|(name, _)| *name == n).unwrap().1;
        for name in [
            "starwalk-horizon-issuer.service",
            "starwalk-horizon-parse.service",
        ] {
            assert!(unit(name).contains("PrivateNetwork=yes"), "{name}");
        }
        for name in [
            "starwalk-horizon-web.service",
            "starwalk-horizon-agent.service",
        ] {
            assert!(unit(name).contains("Type=notify"), "{name}");
        }
        let setup = unit("starwalk-horizon-setup.service");
        assert!(setup.contains("IPAddressDeny=any") && setup.contains("IPAddressAllow=localhost"));
        assert!(setup.contains("ExecStopPost=+/usr/bin/nsenter --target 1 --mount "));
        // Only setup may call seccomp, which it needs to ask Podman whether this machine can run apps (C9 6).
        assert!(setup.contains("\nSystemCallFilter=seccomp\n"));
        for (name, text) in UNITS {
            assert!(
                name == "starwalk-horizon-setup.service"
                    || !text.contains("SystemCallFilter=seccomp"),
                "{name}"
            );
        }
    }
}
