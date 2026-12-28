//! What the setup pages ask of this machine (C9 5.2), behind one trait so that the tests can answer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A firewall that is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Firewall {
    Ufw,
    Firewalld,
}

/// What the machine answers.
pub trait Probes: Send + Sync {
    /// Whether systemd reports a synchronised clock.
    fn clock_synced(&self) -> bool;
    /// The bytes free on the file system of a folder.
    fn free_bytes(&self, path: &Path) -> Option<u64>;
    /// Whether this port can be listened on.
    fn port_free(&self, port: u16) -> bool;
    /// What this machine lacks to run apps, in the words of the node's own check. Empty if nothing.
    fn node_lacks(&self) -> Vec<String>;
    /// The command that installs what a node needs on this distribution.
    fn install_command(&self) -> &'static str;
    /// `ufw` or `firewalld`, when one is on.
    fn firewall(&self) -> Option<Firewall>;
    /// The address of this machine on its default route, if it can be told.
    fn address(&self) -> Option<String>;
    /// Whether a systemd unit is active.
    fn active(&self, unit: &str) -> bool;
}

/// The machine itself.
#[derive(Clone, Debug)]
pub struct SystemProbes {
    /// Where the node programs of this release are: beside this program.
    pub programs: PathBuf,
}

fn run(program: &str, args: &[&str]) -> Option<(bool, String, String)> {
    run_in(program, args, &[])
}

/// Runs a program with an empty environment but for these.
fn run_in(program: &str, args: &[&str], env: &[(&str, &str)]) -> Option<(bool, String, String)> {
    let output = Command::new(program)
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .ok()?;
    Some((
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        String::from_utf8_lossy(&output.stderr).trim().to_owned(),
    ))
}

impl Probes for SystemProbes {
    fn clock_synced(&self) -> bool {
        run(
            "/usr/bin/timedatectl",
            &["show", "--property=NTPSynchronized", "--value"],
        )
        .is_some_and(|(ok, out, _)| ok && out == "yes")
    }

    fn free_bytes(&self, path: &Path) -> Option<u64> {
        let found = rustix::fs::statvfs(path).ok()?;
        Some(found.f_bavail.saturating_mul(found.f_frsize))
    }

    fn port_free(&self, port: u16) -> bool {
        // One after the other: on Linux the IPv6 socket takes IPv4 too, and would meet the first.
        let free = |ip: IpAddr| match TcpListener::bind(SocketAddr::new(ip, port)) {
            Ok(_) => true,
            Err(error) => error.kind() != std::io::ErrorKind::AddrInUse,
        };
        free(Ipv4Addr::UNSPECIFIED.into()) && free(Ipv6Addr::UNSPECIFIED.into())
    }

    fn node_lacks(&self) -> Vec<String> {
        let program = self.programs.join("starwalk-node-priv");
        let Some(program) = program.to_str() else {
            return vec!["the node software of this release".to_owned()];
        };
        // Rootless Podman wants a home to answer even its version, and the setup user has none: the unit's private
        // /tmp will do, and nothing is kept there.
        match run_in(program, &["check"], &[("HOME", "/tmp")]) {
            Some((true, _, _)) => Vec::new(),
            Some((false, _, said)) => said
                .lines()
                .skip_while(|line| !line.ends_with("It lacks:") && !line.ends_with("it lacks:"))
                .skip(1)
                .map(|line| line.trim().to_owned())
                .filter(|line| !line.is_empty())
                .collect(),
            None => vec!["the node software of this release".to_owned()],
        }
    }

    fn install_command(&self) -> &'static str {
        let release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        let id = release
            .lines()
            .find_map(|line| line.strip_prefix("ID="))
            .unwrap_or("")
            .trim_matches('"');
        match id {
            "debian" | "ubuntu" => {
                "sudo apt install podman uidmap dbus-user-session passt slirp4netns nftables netavark aardvark-dns catatonit"
            }
            // Without catatonit: not every version has a package of that name, and an unknown one stops the whole command.
            "fedora" | "rhel" | "rocky" | "almalinux" => {
                "sudo dnf install podman shadow-utils passt nftables netavark aardvark-dns"
            }
            "arch" => "sudo pacman -S podman passt nftables netavark aardvark-dns",
            _ => "install podman, newuidmap, passt, nftables, netavark, aardvark-dns and catatonit",
        }
    }

    fn firewall(&self) -> Option<Firewall> {
        let ufw = std::fs::read_to_string("/etc/ufw/ufw.conf")
            .is_ok_and(|conf| conf.lines().any(|line| line.trim() == "ENABLED=yes"));
        if ufw {
            return Some(Firewall::Ufw);
        }
        run("/usr/bin/systemctl", &["is-active", "firewalld"])
            .is_some_and(|(ok, _, _)| ok)
            .then_some(Firewall::Firewalld)
    }

    fn address(&self) -> Option<String> {
        // Connecting a UDP socket sends nothing: it only asks which address the default route would use.
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
        let ip = socket.local_addr().ok()?.ip();
        (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
    }

    fn active(&self, unit: &str) -> bool {
        run("/usr/bin/systemctl", &["is-active", "--quiet", unit]).is_some_and(|(ok, _, _)| ok)
    }
}
