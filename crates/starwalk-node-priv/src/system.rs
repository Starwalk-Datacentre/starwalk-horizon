//! What the helper asks of the system: the clock, the peer of a socket, the numbers in a report
//! and the start of the agent. It is one trait, so that everything else runs and is tested on any
//! Unix. The Linux answers are in [`Linux`].

use std::io;
use std::os::unix::net::UnixStream;

/// The numbers and names of a report that come from the node itself (C6 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeFacts {
    /// Seconds since start.
    pub uptime: u32,
    /// The operating system, printable ASCII.
    pub os: String,
    /// The kernel.
    pub kernel: String,
    /// The machine.
    pub arch: String,
    /// The container runtime.
    pub runtime: String,
    /// 0 to 100.
    pub cpu_percent: u32,
    /// 0 to 100.
    pub memory_percent: u32,
    /// 0 to 100.
    pub disk_percent: u32,
}

/// What the helper asks of the system it runs on.
pub trait System: Send + Sync + 'static {
    /// Seconds since 1970, UTC.
    fn now(&self) -> u64;
    /// Whether systemd says the clock is synchronised (C2 5).
    fn clock_synced(&self) -> bool;
    /// The user of the other end of a socket, or `None` if it cannot be told.
    fn peer_uid(&self, stream: &UnixStream) -> Option<u32>;
    /// The node's facts, read by the monitor every 10 seconds.
    fn facts(&self) -> NodeFacts;
    /// Starts or restarts the agent, after an enrolment.
    ///
    /// # Errors
    /// The unit did not start.
    fn start_agent(&self) -> io::Result<()>;
}

/// A value of a report: printable ASCII with no space at either end, at most 200 characters, and
/// `?` if nothing is left (C1 3.4 `text`, C6 6).
#[must_use]
pub fn clean_text(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .take(200)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "?".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(target_os = "linux")]
pub use linux::Linux;

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::os::unix::net::UnixStream;
    use std::process::Command;
    use std::sync::Mutex;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use super::{NodeFacts, System, clean_text};

    /// How long Podman's version is kept before it is asked for again. A failed look is tried
    /// again after a minute.
    const PODMAN_KEPT: Duration = Duration::from_secs(3600);
    const PODMAN_RETRY: Duration = Duration::from_secs(60);

    /// The answers of a Linux node.
    #[derive(Debug, Default)]
    pub struct Linux {
        /// The CPU times at the last look: busy and total.
        cpu: Mutex<(u64, u64)>,
        /// Until when the runtime below holds, and what it is.
        runtime: Mutex<Option<(Instant, String)>>,
    }

    impl Linux {
        /// The system of this node.
        #[must_use]
        pub fn new() -> Linux {
            Linux::default()
        }

        fn cpu_percent(&self) -> u32 {
            let text = std::fs::read_to_string("/proc/stat").unwrap_or_default();
            let fields: Vec<u64> = text
                .lines()
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .skip(1)
                .filter_map(|f| f.parse().ok())
                .collect();
            // user nice system idle iowait irq softirq steal: idle and iowait are not busy.
            let total: u64 = fields.iter().take(8).sum();
            let idle = fields.get(3).copied().unwrap_or(0) + fields.get(4).copied().unwrap_or(0);
            let busy = total.saturating_sub(idle);
            let Ok(mut last) = self.cpu.lock() else {
                return 0;
            };
            let (was_busy, was_total) = *last;
            *last = (busy, total);
            percent(
                busy.saturating_sub(was_busy),
                total.saturating_sub(was_total),
            )
        }
    }

    impl Linux {
        /// The container runtime. Podman is never run as the helper's own child (C9 9): systemd
        /// runs it, as a throwaway user and outside the helper's sandbox, whose system call
        /// filter stops Podman 4.9.3.
        fn runtime(&self) -> String {
            if !std::path::Path::new("/usr/bin/podman").exists() {
                return "no Podman".to_owned();
            }
            let Ok(mut held) = self.runtime.lock() else {
                return "Podman, version unknown".to_owned();
            };
            if let Some((until, text)) = &*held
                && Instant::now() < *until
            {
                return text.clone();
            }
            let found = output(
                "/usr/bin/systemd-run",
                &[
                    "--quiet",
                    "--wait",
                    "--pipe",
                    "--collect",
                    // A throwaway user with a home, which Podman wants, and a limit on time.
                    "-p",
                    "DynamicUser=yes",
                    "-p",
                    "PrivateTmp=yes",
                    "-p",
                    "RuntimeMaxSec=10",
                    "-E",
                    "HOME=/tmp",
                    "/usr/bin/podman",
                    "--version",
                ],
            )
            .and_then(|v| v.strip_prefix("podman version ").map(str::to_owned));
            let (kept, text) = match found {
                Some(version) => (PODMAN_KEPT, format!("Podman {version}, rootless")),
                None => (PODMAN_RETRY, "Podman, version unknown".to_owned()),
            };
            *held = Some((Instant::now() + kept, text.clone()));
            text
        }
    }

    fn percent(part: u64, whole: u64) -> u32 {
        if whole == 0 {
            return 0;
        }
        u32::try_from(part.saturating_mul(100) / whole)
            .unwrap_or(100)
            .min(100)
    }

    fn read(path: &str) -> String {
        std::fs::read_to_string(path).unwrap_or_default()
    }

    fn output(program: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(program).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    fn os_name() -> String {
        read("/etc/os-release")
            .lines()
            .find_map(|line| line.strip_prefix("PRETTY_NAME="))
            .map(|v| v.trim_matches('"').to_owned())
            .unwrap_or_default()
    }

    fn memory_percent() -> u32 {
        let info = read("/proc/meminfo");
        let value = |key: &str| {
            info.lines()
                .find_map(|l| l.strip_prefix(key))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let total = value("MemTotal:");
        percent(total.saturating_sub(value("MemAvailable:")), total)
    }

    /// As `df` counts: the used blocks against the used and the ones a user could still take.
    fn disk_percent() -> u32 {
        rustix::fs::statvfs("/var/lib").map_or(0, |s| {
            let used = s.f_blocks.saturating_sub(s.f_bfree);
            percent(used, used.saturating_add(s.f_bavail))
        })
    }

    impl System for Linux {
        fn now(&self) -> u64 {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        }

        fn clock_synced(&self) -> bool {
            output(
                "/usr/bin/timedatectl",
                &["show", "--property=NTPSynchronized", "--value"],
            )
            .is_some_and(|v| v == "yes")
        }

        fn peer_uid(&self, stream: &UnixStream) -> Option<u32> {
            rustix::net::sockopt::socket_peercred(stream)
                .ok()
                .map(|cred| cred.uid.as_raw())
        }

        fn facts(&self) -> NodeFacts {
            let uptime = read("/proc/uptime")
                .split('.')
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let runtime = self.runtime();
            NodeFacts {
                uptime,
                os: clean_text(&os_name()),
                kernel: clean_text(&read("/proc/sys/kernel/osrelease")),
                arch: std::env::consts::ARCH.to_owned(),
                runtime: clean_text(&runtime),
                cpu_percent: self.cpu_percent(),
                memory_percent: memory_percent(),
                disk_percent: disk_percent(),
            }
        }

        fn start_agent(&self) -> io::Result<()> {
            // `restart` starts it too. A running agent reads its new identity only when it starts.
            let status = Command::new("/usr/bin/systemctl")
                .args(["restart", "--no-block", "starwalk-node.service"])
                .status()?;
            status
                .success()
                .then_some(())
                .ok_or_else(|| io::Error::other("starwalk-node.service did not start"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::clean_text;

    #[test]
    fn a_name_is_made_fit_for_a_report() {
        assert_eq!(clean_text("  6.12.48-amd64\n"), "6.12.48-amd64");
        assert_eq!(clean_text("Ubuntu\u{e9}"), "Ubuntu?");
        assert_eq!(clean_text("   "), "?");
        assert_eq!(clean_text(&"x".repeat(300)).len(), 200);
    }
}
