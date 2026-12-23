//! Where things are on a Horizon host (contract C9 6). A test puts them all under one folder.

use std::path::{Path, PathBuf};

use sw_horizon::Layout;

#[derive(Clone, Debug)]
pub struct Paths {
    pub layout: Layout,
    /// `/opt/starwalk`: the releases and `current`.
    pub opt: PathBuf,
    /// `/etc/systemd/system`.
    pub units: PathBuf,
    /// `/usr/bin`, for the link to `swh`.
    pub bin: PathBuf,
    /// The node helper's root socket, for enrolling this machine.
    pub node_socket: PathBuf,
    /// `/etc/starwalk-node/policy`: the rules of this machine's node.
    pub policy: PathBuf,
    /// `/etc/os-release`.
    pub os_release: PathBuf,
    /// `/var/backups/starwalk`, root's: the snapshots that an upgrade and a restore take.
    pub backups: PathBuf,
    /// `/run/systemd/system`, which is there when systemd runs the machine.
    pub systemd: PathBuf,
}

impl Paths {
    /// The places on a host.
    #[must_use]
    pub fn system() -> Paths {
        Paths {
            layout: Layout::system(),
            opt: PathBuf::from("/opt/starwalk"),
            units: PathBuf::from("/etc/systemd/system"),
            bin: PathBuf::from("/usr/bin"),
            node_socket: PathBuf::from("/run/starwalk-node/root.sock"),
            policy: PathBuf::from("/etc/starwalk-node/policy"),
            os_release: PathBuf::from("/etc/os-release"),
            backups: PathBuf::from("/var/backups/starwalk"),
            systemd: PathBuf::from("/run/systemd/system"),
        }
    }

    /// The same places below another folder.
    #[must_use]
    pub fn under(base: &Path) -> Paths {
        Paths {
            layout: Layout::under(base),
            opt: base.join("opt"),
            units: base.join("units"),
            bin: base.join("bin"),
            node_socket: base.join("node.sock"),
            policy: base.join("policy"),
            os_release: base.join("os-release"),
            backups: base.join("backups"),
            systemd: base.join("systemd"),
        }
    }

    /// The programs of the release in use.
    #[must_use]
    pub fn programs(&self) -> PathBuf {
        self.opt.join("current/bin")
    }

    /// The folder of the sealed CA keys, root's.
    #[must_use]
    pub fn sealed(&self) -> PathBuf {
        self.layout.state.join("sealed")
    }

    /// The issuer unit's drop-in that loads the sealed keys.
    #[must_use]
    pub fn issuer_drop_in(&self) -> PathBuf {
        self.units
            .join("starwalk-horizon-issuer.service.d/keys.conf")
    }
}
