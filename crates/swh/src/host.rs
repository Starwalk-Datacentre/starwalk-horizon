//! What `swh` asks of the machine: programs, users, ownership and a few facts. A test answers instead.

use std::fs::File;
use std::io::{self, BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};

use rustix::termios::{self, LocalModes, OptionalActions};
use zeroize::Zeroizing;

/// What a program answered.
#[derive(Clone, Debug, Default)]
pub struct Output {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

impl Output {
    /// The standard output as text, without space at its ends.
    #[must_use]
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim().to_owned()
    }
}

pub trait Host {
    /// Runs a program with these arguments and this standard input.
    ///
    /// # Errors
    /// The program could not be started.
    fn run(&self, program: &str, args: &[&str], stdin: Option<&[u8]>) -> io::Result<Output>;
    /// Whether this process is root.
    fn root(&self) -> bool;
    /// A user's numbers.
    fn user(&self, name: &str) -> Option<(u32, u32)>;
    /// A group's number.
    fn group(&self, name: &str) -> Option<u32>;
    /// Changes who owns a file or a folder, without following a link.
    ///
    /// # Errors
    /// As the file system says.
    fn chown(&self, path: &Path, uid: u32, gid: u32) -> io::Result<()>;
    fn free_bytes(&self, path: &Path) -> Option<u64>;
    fn memory_bytes(&self) -> Option<u64>;
    /// Whether a port can be listened on, on every address or on the loopback only.
    fn port_free(&self, port: u16, loopback: bool) -> bool;
    /// The address on the default route.
    fn address(&self) -> Option<String>;
    /// `x86_64` or `aarch64`, or what else this machine is.
    fn arch(&self) -> String;
    /// A variable of the environment.
    fn env(&self, name: &str) -> Option<String>;
    /// A passphrase typed at the terminal, not shown as it is typed and wiped when dropped. There is no other
    /// way to give one (C9 10.3).
    ///
    /// # Errors
    /// There is no terminal, or it failed.
    fn secret(&self, prompt: &str) -> io::Result<Zeroizing<String>>;
    /// A line typed at the terminal, in answer to a question.
    ///
    /// # Errors
    /// There is no terminal, or it failed.
    fn answer(&self, prompt: &str) -> io::Result<String>;
    /// Whether an open file is this user's.
    ///
    /// # Errors
    /// As the file system says.
    fn owned_by(&self, file: &File, path: &Path, uid: u32) -> io::Result<bool>;
    /// The numbers of the owner and the group of what is at `path`, not following a link, or `None` where it
    /// cannot be told.
    fn owner(&self, path: &Path) -> Option<(u32, u32)>;
}

/// The machine itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct System;

fn entry(file: &str, name: &str) -> Option<Vec<String>> {
    std::fs::read_to_string(file)
        .ok()?
        .lines()
        .find(|line| line.split(':').next() == Some(name))
        .map(|line| line.split(':').map(str::to_owned).collect())
}

impl Host for System {
    fn run(&self, program: &str, args: &[&str], stdin: Option<&[u8]>) -> io::Result<Output> {
        let mut child = Command::new(program)
            .args(args)
            // A Ctrl-C at the terminal is swh's to act on: what it runs is let finish.
            .process_group(0)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(bytes) = stdin
            && let Some(mut pipe) = child.stdin.take()
        {
            pipe.write_all(bytes)?;
        }
        let output = child.wait_with_output()?;
        Ok(Output {
            success: output.status.success(),
            stdout: output.stdout,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }

    fn root(&self) -> bool {
        rustix::process::geteuid().is_root()
    }

    fn user(&self, name: &str) -> Option<(u32, u32)> {
        let fields = entry("/etc/passwd", name)?;
        Some((fields.get(2)?.parse().ok()?, fields.get(3)?.parse().ok()?))
    }

    fn group(&self, name: &str) -> Option<u32> {
        entry("/etc/group", name)?.get(2)?.parse().ok()
    }

    fn chown(&self, path: &Path, uid: u32, gid: u32) -> io::Result<()> {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))
    }

    fn free_bytes(&self, path: &Path) -> Option<u64> {
        let found = rustix::fs::statvfs(path).ok()?;
        Some(found.f_bavail.saturating_mul(found.f_frsize))
    }

    fn memory_bytes(&self) -> Option<u64> {
        let info = std::fs::read_to_string("/proc/meminfo").ok()?;
        let line = info.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
        let kib: u64 = line.trim().trim_end_matches(" kB").parse().ok()?;
        Some(kib.saturating_mul(1024))
    }

    fn port_free(&self, port: u16, loopback: bool) -> bool {
        let free = |ip: IpAddr| match TcpListener::bind(SocketAddr::new(ip, port)) {
            Ok(_) => true,
            Err(error) => error.kind() != io::ErrorKind::AddrInUse,
        };
        if loopback {
            free(Ipv4Addr::LOCALHOST.into())
        } else {
            free(Ipv4Addr::UNSPECIFIED.into()) && free(Ipv6Addr::UNSPECIFIED.into())
        }
    }

    fn address(&self) -> Option<String> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
        let ip = socket.local_addr().ok()?.ip();
        (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
    }

    fn arch(&self) -> String {
        std::env::consts::ARCH.to_owned()
    }

    fn env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn secret(&self, prompt: &str) -> io::Result<Zeroizing<String>> {
        let stdin = terminal()?;
        let mut err = io::stderr().lock();
        write!(err, "{prompt}")?;
        err.flush()?;
        let before = termios::tcgetattr(stdin)?;
        let mut quiet = before.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        termios::tcsetattr(stdin, OptionalActions::Flush, &quiet)?;
        // Room for any passphrase at once, so that the buffer never grows and leaves a copy.
        let mut line = Zeroizing::new(String::with_capacity(1024));
        let read = io::stdin().lock().take(1024).read_line(&mut line);
        termios::tcsetattr(stdin, OptionalActions::Flush, &before)?;
        writeln!(err)?;
        read?;
        let kept = line.trim_end_matches(['\n', '\r']).len();
        line.truncate(kept);
        Ok(line)
    }

    fn answer(&self, prompt: &str) -> io::Result<String> {
        terminal()?;
        let mut err = io::stderr().lock();
        write!(err, "{prompt}")?;
        err.flush()?;
        let mut line = String::new();
        io::stdin().lock().take(512).read_line(&mut line)?;
        Ok(line.trim().to_owned())
    }

    fn owned_by(&self, file: &File, _path: &Path, uid: u32) -> io::Result<bool> {
        Ok(file.metadata()?.uid() == uid)
    }

    fn owner(&self, path: &Path) -> Option<(u32, u32)> {
        let found = std::fs::symlink_metadata(path).ok()?;
        Some((found.uid(), found.gid()))
    }
}

/// The terminal to ask at. A pipe or a file in its place is refused.
fn terminal() -> io::Result<std::os::fd::BorrowedFd<'static>> {
    if io::stdin().is_terminal() {
        Ok(rustix::stdio::stdin())
    } else {
        Err(io::Error::other(
            "run it at a terminal: what it asks is typed, never piped",
        ))
    }
}

/// Runs a program that must succeed.
///
/// # Errors
/// What it said, or that it could not run.
pub fn must(host: &dyn Host, program: &str, args: &[&str]) -> Result<Output, String> {
    let output = host
        .run(program, args, None)
        .map_err(|e| format!("{program}: {e}"))?;
    if output.success {
        Ok(output)
    } else {
        let said = if output.stderr.is_empty() {
            output.text()
        } else {
            output.stderr.clone()
        };
        Err(format!("{program} {}: {said}", args.join(" ")))
    }
}

/// `systemctl` with these arguments.
///
/// # Errors
/// As [`must`].
pub fn systemctl(host: &dyn Host, args: &[&str]) -> Result<Output, String> {
    must(host, "/usr/bin/systemctl", args)
}

/// Whether a unit is active.
#[must_use]
pub fn active(host: &dyn Host, unit: &str) -> bool {
    host.run("/usr/bin/systemctl", &["is-active", "--quiet", unit], None)
        .is_ok_and(|o| o.success)
}
