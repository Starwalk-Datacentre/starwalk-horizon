//! Installing the node (contract C9 9): the checks of the host, the agent's user, the folders,
//! the programs and the units. It runs as root from a folder that holds a checked release, and it
//! installs no package: for each thing that is missing, it names the package.

use std::path::Path;

use crate::{container, unit};

/// The units of a node, as `packaging/node/` holds them.
pub const UNITS: [(&str, &str); 7] = [
    (
        "starwalk-node-priv.socket",
        include_str!("../../../packaging/node/starwalk-node-priv.socket"),
    ),
    (
        "starwalk-node-priv-root.socket",
        include_str!("../../../packaging/node/starwalk-node-priv-root.socket"),
    ),
    (
        "starwalk-node-priv.service",
        include_str!("../../../packaging/node/starwalk-node-priv.service"),
    ),
    (
        "starwalk-node-lookup.socket",
        include_str!("../../../packaging/node/starwalk-node-lookup.socket"),
    ),
    (
        "starwalk-node-lookup@.service",
        include_str!("../../../packaging/node/starwalk-node-lookup@.service"),
    ),
    (
        "starwalk-node-filter.service",
        include_str!("../../../packaging/node/starwalk-node-filter.service"),
    ),
    (
        "starwalk-node.service",
        include_str!("../../../packaging/node/starwalk-node.service"),
    ),
];

/// What holds for the unit of every app, also of one that an earlier version started: systemd reads the folder for each
/// unit whose name begins with `starwalk-`.
pub const APPS: (&str, &str) = (
    "/etc/systemd/user/starwalk-.service.d/starwalk.conf",
    include_str!("../../../packaging/node/starwalk-apps.conf"),
);

/// The programs of a node.
pub const PROGRAMS: [&str; 3] = [
    "starwalk-node-priv",
    "starwalk-node",
    "starwalk-node-lookup",
];

/// The users of a node's programs, and the folder that stands as their home. The lookup has none.
pub const USERS: [(&str, &str); 2] = [("swn-agent", AGENT_FOLDER), ("swn-lookup", "/nonexistent")];

/// Root's command on a server: the helper's program under a shorter name (C10 4.6).
pub const SWN: &str = "/usr/bin/swn";

/// The folders of a node and their modes. All are root's, but the agent's own.
pub const FOLDERS: [(&str, u32); 6] = [
    ("/etc/starwalk-node", 0o755),
    ("/var/lib/starwalk-node", 0o700),
    (AGENT_FOLDER, 0o700),
    ("/var/lib/starwalk-apps", 0o755),
    ("/usr/lib/starwalk-node", 0o755),
    ("/usr/lib/starwalk-node/templates", 0o755),
];

/// The agent's folder.
pub const AGENT_FOLDER: &str = "/var/lib/starwalk-agent";

/// The templates and container settings beside the programs (C9 9). The helper writes
/// `containers-policy.json` again from the node's policy before each pull.
#[must_use]
pub fn settings() -> [(&'static str, String); 6] {
    [
        ("templates/app.service", unit::APP_TEMPLATE.to_owned()),
        (
            "templates/app-canary.service",
            unit::CANARY_TEMPLATE.to_owned(),
        ),
        (
            "templates/container.service",
            container::TEMPLATE.to_owned(),
        ),
        ("registries.conf", unit::registries_conf(&[])),
        ("containers.conf", unit::CONTAINERS_CONF.to_owned()),
        ("containers-policy.json", unit::containers_policy(&[])),
    ]
}

/// Where Podman finds `catatonit`, the first program of a container with `init`: beside its other programs, or where
/// programs are.
pub const CATATONIT: [&str; 6] = [
    "/usr/local/libexec/podman/catatonit",
    "/usr/local/lib/podman/catatonit",
    "/usr/libexec/podman/catatonit",
    "/usr/lib/podman/catatonit",
    "/usr/local/bin/catatonit",
    "/usr/bin/catatonit",
];

/// What the host has, as the checks find it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Host {
    /// systemd is the init system.
    pub systemd: bool,
    /// It reports a synchronised clock.
    pub clock_synced: bool,
    /// The major version of Podman, if it is there.
    pub podman: Option<u32>,
    /// `newuidmap` is there.
    pub newuidmap: bool,
    /// A D-Bus for each user (`dbus-user-session`).
    pub user_bus: bool,
    /// `pasta` is there.
    pub pasta: bool,
    /// `slirp4netns` is there.
    pub slirp4netns: bool,
    /// The kernel allows user namespaces.
    pub user_namespaces: bool,
    /// The limits that the kernel offers. The settings of each app's user hand them on (C9 9.3), so it does not matter
    /// what this system hands on by itself.
    pub controllers: Vec<String>,
    /// `nft` is there.
    pub nftables: bool,
    /// Podman's network with names: `netavark` and `aardvark-dns`.
    pub names: bool,
    /// `catatonit` is there.
    pub catatonit: bool,
}

/// What a host lacks, one line each, with the package to install. An empty list means the node
/// can be enrolled.
#[must_use]
pub fn missing(host: &Host) -> Vec<String> {
    let mut lines = Vec::new();
    let mut need = |holds: bool, what: &str| {
        if !holds {
            lines.push(what.to_owned());
        }
    };
    need(host.systemd, "systemd as the init system");
    need(
        host.clock_synced,
        "a synchronised clock: turn on systemd-timesyncd or chrony",
    );
    need(host.podman.is_some(), "Podman: the package podman");
    need(host.newuidmap, "newuidmap: the package uidmap");
    need(
        host.user_bus,
        "a D-Bus for each user: the package dbus-user-session",
    );
    match host.podman {
        Some(major) if major >= 5 => need(host.pasta, "pasta: the package passt"),
        Some(_) => need(host.slirp4netns, "slirp4netns: the package slirp4netns"),
        None => {}
    }
    need(host.user_namespaces, "user namespaces in the kernel");
    let limits = ["cpu", "memory", "pids"]
        .iter()
        .all(|limit| host.controllers.iter().any(|there| there == limit));
    need(limits, "cgroup v2 with cpu, memory and pids in the kernel");
    lines
}

/// What a host lacks for the apps of this version, as [`missing`] says it. A server that 0.1.0 set up may lack it: its
/// apps run on, and it takes no other ones (C9 9.1).
#[must_use]
pub fn missing_for_apps(host: &Host) -> Vec<String> {
    let needs = [
        (host.nftables, "nft: the package nftables"),
        (
            host.names,
            "names in the network of an app: the packages netavark and aardvark-dns",
        ),
    ];
    let lacks = needs.iter().filter(|(there, _)| !there);
    lacks.map(|(_, what)| (*what).to_owned()).collect()
}

/// What a host lacks that only some apps ask for. It can be a node without it, and refuses such an app by itself.
#[must_use]
pub fn hint(host: &Host) -> Option<&'static str> {
    (!host.catatonit).then_some(
        "this server has no catatonit. Only an app that asks for a small first program (init) needs it: the package \
         catatonit",
    )
}

/// The users of apps in the text of `/etc/passwd`.
#[must_use]
pub fn app_users(passwd: &str) -> Vec<&str> {
    passwd
        .lines()
        .filter_map(|line| line.split(':').next())
        .filter(|name| {
            name.strip_prefix("swa-").is_some_and(|hash| {
                hash.len() == 16
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        })
        .collect()
}

/// Puts `link` to `target` in place of an earlier link, never of a file that somebody else put there.
///
/// # Errors
/// There is a file that is no link, or the file system failed.
pub fn link(target: &Path, link: &Path) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("{}: {e}", link.display());
    match std::fs::symlink_metadata(link) {
        Ok(found) if !found.file_type().is_symlink() => {
            return Err(format!(
                "{} is there and is not a link: move it away first",
                link.display()
            ));
        }
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(failed(error)),
        _ => {}
    }
    let next = link.with_extension("new");
    match std::fs::remove_file(&next) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(failed(error)),
        _ => {}
    }
    std::os::unix::fs::symlink(target, &next).map_err(failed)?;
    std::fs::rename(&next, link).map_err(failed)
}

#[cfg(target_os = "linux")]
pub use linux::{install, look};

#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;
    use std::process::Command;

    use sw_files::Owner;

    use super::{
        AGENT_FOLDER, APPS, CATATONIT, FOLDERS, Host, PROGRAMS, SWN, UNITS, USERS, app_users, hint,
        link, missing, missing_for_apps, settings,
    };
    use crate::filter::NFT;

    const MAX_PROGRAM: u64 = 64 * 1024 * 1024;

    fn output(program: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(program).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    fn run(program: &str, args: &[&str]) -> Result<(), String> {
        let status = Command::new(program)
            .args(args)
            .status()
            .map_err(|e| format!("{program}: {e}"))?;
        status
            .success()
            .then_some(())
            .ok_or_else(|| format!("{program} {} failed", args.join(" ")))
    }

    fn read(path: &str) -> String {
        std::fs::read_to_string(path).unwrap_or_default()
    }

    /// The host as it is.
    #[must_use]
    pub fn look() -> Host {
        let exists = |p: &str| Path::new(p).exists();
        Host {
            systemd: exists("/run/systemd/system"),
            clock_synced: output(
                "/usr/bin/timedatectl",
                &["show", "--property=NTPSynchronized", "--value"],
            )
            .is_some_and(|v| v == "yes"),
            podman: output("/usr/bin/podman", &["--version"]).and_then(|v| {
                v.strip_prefix("podman version ")?
                    .split('.')
                    .next()?
                    .parse()
                    .ok()
            }),
            newuidmap: exists("/usr/bin/newuidmap"),
            user_bus: exists("/usr/lib/systemd/user/dbus.socket"),
            pasta: exists("/usr/bin/pasta"),
            slirp4netns: exists("/usr/bin/slirp4netns"),
            user_namespaces: read("/proc/sys/user/max_user_namespaces")
                .trim()
                .parse()
                .is_ok_and(|n: u64| n > 0),
            controllers: read("/sys/fs/cgroup/cgroup.controllers")
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
            nftables: exists(NFT),
            names: ["/usr/lib/podman", "/usr/libexec/podman"]
                .iter()
                .any(|folder| {
                    let there = |name| Path::new(folder).join(name).exists();
                    there("netavark") && there("aardvark-dns")
                }),
            catatonit: CATATONIT.iter().any(|path| exists(path)),
        }
    }

    fn owner(user: &str) -> Option<Owner> {
        read("/etc/passwd").lines().find_map(|line| {
            let mut fields = line.split(':');
            if fields.next() != Some(user) {
                return None;
            }
            let uid = fields.nth(1)?.parse().ok()?;
            let gid = fields.next()?.parse().ok()?;
            Some(Owner { uid, gid })
        })
    }

    fn folder(path: &str, mode: u32, owner: Owner) -> Result<(), String> {
        let fail = |e: std::io::Error| format!("{path}: {e}");
        std::fs::create_dir_all(path).map_err(fail)?;
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .map_err(fail)?;
        std::os::unix::fs::chown(path, Some(owner.uid), Some(owner.gid)).map_err(fail)
    }

    /// Installs the node from a folder that holds its programs.
    ///
    /// # Errors
    /// The host lacks something, or a step failed.
    pub fn install(from: &Path, say: fn(&str)) -> Result<(), String> {
        let host = look();
        let enrolled = Path::new("/etc/starwalk-node/node.conf").exists();
        let mut lacking = missing(&host);
        let for_apps = missing_for_apps(&host);
        if enrolled {
            for line in &for_apps {
                say(&format!(
                    "apps that were added before run on. For new ones this server lacks {line}"
                ));
            }
        } else {
            lacking.extend(for_apps);
        }
        if !lacking.is_empty() {
            return Err(format!(
                "this host cannot be a node yet. It lacks:\n  {}",
                lacking.join("\n  ")
            ));
        }
        let root = Owner { uid: 0, gid: 0 };
        if rustix::process::geteuid().as_raw() != 0 {
            return Err("the node is installed by root".to_owned());
        }
        if let Some(hint) = hint(&host) {
            say(hint);
        }
        for (user, home) in USERS {
            if owner(user).is_none() {
                run(
                    "/usr/sbin/useradd",
                    &[
                        "--system",
                        "--user-group",
                        "--no-create-home",
                        "--home-dir",
                        home,
                        "--shell",
                        "/usr/sbin/nologin",
                        user,
                    ],
                )?;
                say(&format!("made the user {user}"));
            }
        }
        let agent = owner("swn-agent").ok_or("there is no user swn-agent")?;
        for (path, mode) in FOLDERS {
            let owner = if path == AGENT_FOLDER { agent } else { root };
            folder(path, mode, owner)?;
        }
        // All are read before one is replaced, so that a folder that lacks one changes nothing.
        let mut programs = Vec::new();
        for program in PROGRAMS {
            let path = from.join(program);
            let bytes = sw_files::read(&path, MAX_PROGRAM)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .ok_or_else(|| format!("{} is not there", path.display()))?;
            programs.push((program, bytes));
        }
        for (program, bytes) in programs {
            let to = Path::new("/usr/lib/starwalk-node").join(program);
            sw_files::replace(&to, None, &bytes, 0o755, root)
                .map_err(|e| format!("{}: {e}", to.display()))?;
        }
        link(
            &Path::new("/usr/lib/starwalk-node").join(PROGRAMS[0]),
            Path::new(SWN),
        )?;
        say("installed the programs in /usr/lib/starwalk-node, and the command swn");
        for (name, text) in settings() {
            let to = Path::new("/usr/lib/starwalk-node").join(name);
            sw_files::replace(&to, None, text.as_bytes(), 0o644, root)
                .map_err(|e| format!("{}: {e}", to.display()))?;
        }
        for (name, unit) in UNITS {
            let to = Path::new("/etc/systemd/system").join(name);
            sw_files::replace(&to, None, unit.as_bytes(), 0o644, root)
                .map_err(|e| format!("{}: {e}", to.display()))?;
        }
        let (path, text) = APPS;
        let to = Path::new(path);
        if let Some(parent) = to.parent().and_then(Path::to_str) {
            folder(parent, 0o755, root)?;
        }
        sw_files::replace(to, None, text.as_bytes(), 0o644, root)
            .map_err(|e| format!("{path}: {e}"))?;
        run("/usr/bin/systemctl", &["daemon-reload"])?;
        // The managers of the apps that run already read it now. One that does not answer reads it at its next start.
        for user in app_users(&read("/etc/passwd")) {
            let machine = format!("--machine={user}@.host");
            if output("/usr/bin/systemctl", &["--user", &machine, "daemon-reload"]).is_none() {
                say(&format!(
                    "the services of {user} could not be reloaded: that happens when this server starts again"
                ));
            }
        }
        run(
            "/usr/bin/systemctl",
            &[
                "enable",
                "--now",
                "starwalk-node-priv.socket",
                "starwalk-node-priv-root.socket",
                "starwalk-node-lookup.socket",
            ],
        )?;
        run(
            "/usr/bin/systemctl",
            &[
                "enable",
                "starwalk-node.service",
                "starwalk-node-priv.service",
            ],
        )?;
        // A node that is updated keeps its state, and runs the new programs from now. The helper goes first: a new
        // agent that still met the old one would be refused, and its first report would be lost.
        for unit in ["starwalk-node-priv.service", "starwalk-node.service"] {
            run("/usr/bin/systemctl", &["try-restart", unit])?;
        }
        say(if enrolled {
            "the node is updated. It is enrolled already, and its rules and apps are as they were"
        } else {
            "the node is installed. Enrol it from your own machine"
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{APPS, Host, UNITS, app_users, hint, link, missing, missing_for_apps};

    fn good() -> Host {
        Host {
            systemd: true,
            clock_synced: true,
            podman: Some(5),
            newuidmap: true,
            user_bus: true,
            pasta: true,
            slirp4netns: false,
            user_namespaces: true,
            controllers: ["cpu", "memory", "pids"].map(str::to_owned).to_vec(),
            nftables: true,
            names: true,
            catatonit: true,
        }
    }

    /// Only some apps ask for `catatonit`, so a server without it can be a node (C9 9.1), and is told of it.
    #[test]
    fn a_server_without_catatonit_is_told() {
        assert_eq!(hint(&good()), None);
        let without = Host {
            catatonit: false,
            ..good()
        };
        assert!(hint(&without).unwrap().ends_with("the package catatonit"));
        assert!(missing(&without).is_empty() && missing_for_apps(&without).is_empty());
    }

    #[test]
    fn each_missing_thing_is_named_with_its_package() {
        assert!(missing(&good()).is_empty());
        let old = Host {
            podman: Some(4),
            slirp4netns: true,
            pasta: false,
            ..good()
        };
        assert!(missing(&old).is_empty());
        let bare = missing(&Host::default());
        assert_eq!(bare.len(), 7);
        for package in ["podman", "uidmap", "dbus-user-session"] {
            assert!(bare.iter().any(|l| l.contains(package)), "{package}");
        }
        let no_pasta = Host {
            pasta: false,
            ..good()
        };
        assert_eq!(missing(&no_pasta), ["pasta: the package passt"]);
        let part = Host {
            controllers: vec!["memory".to_owned(), "pids".to_owned()],
            ..good()
        };
        assert_eq!(missing(&part).len(), 1);
        // What only the apps of this version need stands by itself: an older server goes on without it.
        assert!(missing_for_apps(&good()).is_empty());
        let older = Host {
            nftables: false,
            names: false,
            ..good()
        };
        assert!(missing(&older).is_empty());
        let lacks = missing_for_apps(&older);
        assert!(lacks.len() == 2 && lacks[0].contains("nftables") && lacks[1].contains("netavark"));
    }

    /// The command `swn` is a link, put in place of an earlier link and never of somebody's file (C9 9.1).
    #[test]
    fn the_short_name_is_a_link() {
        let folder = std::env::temp_dir().join(format!("swn-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let (program, name) = (folder.join("starwalk-node-priv"), folder.join("swn"));
        std::os::unix::fs::symlink("/nowhere", &name).unwrap();
        for _ in 0..2 {
            link(&program, &name).unwrap();
            assert_eq!(std::fs::read_link(&name).unwrap(), program);
        }
        std::fs::remove_file(&name).unwrap();
        std::fs::write(&name, "theirs").unwrap();
        assert!(link(&program, &name).unwrap_err().contains("not a link"));
        assert_eq!(std::fs::read(&name).unwrap(), b"theirs");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// The file with the container's id is gone before an app starts and after it stops: Podman before 4.4 leaves it,
    /// and then does not start the container again.
    #[test]
    fn the_id_of_a_container_does_not_stay() {
        let (path, text) = APPS;
        assert_eq!(path, "/etc/systemd/user/starwalk-.service.d/starwalk.conf");
        let app = include_str!("../../../packaging/node/templates/app.service");
        assert!(app.contains("--cidfile=%t/%N.cid"));
        for when in ["ExecStartPre", "ExecStopPost"] {
            assert!(text.contains(&format!("\n{when}=-/usr/bin/rm -f %t/%N.cid\n")));
        }
        let passwd = "root:x:0:0::/root:/bin/sh\nswa-2cf24dba5fb0a30e:x:996:996::/:/bin/false\nswa-me:x:1::/:/x\n\
                      swn-agent:x:998:998::/:/x\nswa-2CF24DBA5FB0A30E:x:5::/:/x\n";
        assert_eq!(app_users(passwd), ["swa-2cf24dba5fb0a30e"]);
    }

    /// Every unit names what the installer puts there.
    #[test]
    fn the_units_run_the_installed_programs() {
        for (name, unit) in UNITS {
            if name.ends_with(".service") {
                assert!(unit.contains("ExecStart=/usr/lib/starwalk-node/"), "{name}");
                assert!(unit.contains("NoNewPrivileges=yes"), "{name}");
            }
        }
    }
}
