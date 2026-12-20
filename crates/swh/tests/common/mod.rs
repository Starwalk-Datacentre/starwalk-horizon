//! A stand-in machine for `swh`: it records what would run, answers as the test says, and owns nothing for
//! real. The issuer is the real one.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write as _};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use starwalk_horizon_issuer as issuer;
use sw_docs::{Icall, Op};
use swh::host::{Host, Output};
use swh::paths::Paths;
use swh::report::Report;

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn quiet(_: &str) {}

#[derive(Default)]
pub(crate) struct State {
    pub root: bool,
    pub arch: String,
    pub systemd: String,
    pub synced: bool,
    pub seals: bool,
    pub free: u64,
    pub busy: BTreeSet<u16>,
    pub env: BTreeMap<String, String>,
    pub users: BTreeMap<String, u32>,
    pub groups: BTreeMap<String, u32>,
    pub active: BTreeSet<String>,
    /// Units that do not start.
    pub failing: BTreeSet<String>,
    /// The node installer refuses this host.
    pub node_refuses: bool,
    pub owners: BTreeMap<PathBuf, (u32, u32)>,
    pub ran: Vec<String>,
}

/// The stand-in machine.
pub(crate) struct Machine {
    pub paths: Paths,
    pub state: RefCell<State>,
}

impl Machine {
    pub(crate) fn new(paths: Paths) -> Machine {
        let mut state = State {
            root: true,
            arch: "x86_64".to_owned(),
            systemd: "systemd 257 (257.9)".to_owned(),
            synced: true,
            seals: true,
            free: 41 << 30,
            ..State::default()
        };
        state.users.insert("root".to_owned(), 0);
        state.groups.insert("root".to_owned(), 0);
        state.env.insert("SUDO_USER".to_owned(), "admin".to_owned());
        Machine {
            paths,
            state: RefCell::new(state),
        }
    }

    pub(crate) fn ran(&self) -> Vec<String> {
        self.state.borrow().ran.clone()
    }

    pub(crate) fn clear(&self) {
        self.state.borrow_mut().ran.clear();
    }

    fn systemctl(&self, args: &[&str]) -> Output {
        let mut state = self.state.borrow_mut();
        let ok = |text: &str| Output {
            success: true,
            stdout: text.as_bytes().to_vec(),
            stderr: String::new(),
        };
        let units = |args: &[&str]| {
            args.iter()
                .filter(|a| !a.starts_with('-'))
                .map(|a| (*a).to_owned())
                .collect::<Vec<_>>()
        };
        let args: Vec<&str> = args
            .iter()
            .copied()
            .filter(|a| *a != "--no-block")
            .collect();
        match args.first().copied() {
            Some("--version") => ok(&state.systemd.clone()),
            Some("is-active") => Output {
                success: units(&args[1..]).iter().all(|u| state.active.contains(u)),
                ..Output::default()
            },
            Some("restart" | "start") => {
                for unit in units(&args[1..]) {
                    if unit == "starwalk-horizon-setup.service" {
                        std::fs::write(self.paths.layout.setup().join("code"), "7K2F9QXM\n")
                            .unwrap();
                    }
                    if !state.failing.contains(&unit) {
                        state.active.insert(unit);
                    }
                }
                ok("")
            }
            Some("enable") => {
                if args.contains(&"--now") {
                    for unit in units(&args[1..]) {
                        state.active.insert(unit);
                    }
                }
                ok("")
            }
            Some("stop" | "disable") => {
                for unit in units(&args[1..]) {
                    state.active.remove(&unit);
                }
                ok("")
            }
            _ => ok(""),
        }
    }
}

impl Host for Machine {
    fn run(&self, program: &str, args: &[&str], stdin: Option<&[u8]>) -> io::Result<Output> {
        let name = Path::new(program)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        self.state
            .borrow_mut()
            .ran
            .push(format!("{name} {}", args.join(" ")));
        let done = Output {
            success: true,
            ..Output::default()
        };
        let next = |map: &BTreeMap<String, u32>| map.values().max().map_or(990, |v| v + 1).max(990);
        Ok(match name.as_str() {
            "systemctl" => self.systemctl(args),
            "timedatectl" => Output {
                success: true,
                stdout: if self.state.borrow().synced {
                    b"yes".to_vec()
                } else {
                    b"no".to_vec()
                },
                stderr: String::new(),
            },
            "systemd-creds" if args.first() == Some(&"--version") => Output {
                success: self.state.borrow().seals,
                ..Output::default()
            },
            "systemd-creds" => {
                let to = args.last().unwrap();
                let mut sealed = b"SEALED:".to_vec();
                sealed.extend_from_slice(stdin.unwrap_or_default());
                std::fs::write(to, sealed)?;
                done
            }
            "groupadd" => {
                let mut state = self.state.borrow_mut();
                let id = next(&state.groups);
                state.groups.insert((*args.last().unwrap()).to_owned(), id);
                done
            }
            "useradd" => {
                let mut state = self.state.borrow_mut();
                let user = (*args.last().unwrap()).to_owned();
                let id = next(&state.users).max(next(&state.groups));
                state.users.insert(user.clone(), id);
                state.groups.insert(user, id);
                done
            }
            "starwalk-node-priv"
                if args.first() == Some(&"install") && self.state.borrow().node_refuses =>
            {
                Output {
                    success: false,
                    stderr: "this host cannot be a node yet".to_owned(),
                    ..Output::default()
                }
            }
            _ => done,
        })
    }

    fn root(&self) -> bool {
        self.state.borrow().root
    }

    fn user(&self, name: &str) -> Option<(u32, u32)> {
        let state = self.state.borrow();
        state.users.get(name).map(|id| (*id, *id))
    }

    fn group(&self, name: &str) -> Option<u32> {
        self.state.borrow().groups.get(name).copied()
    }

    fn chown(&self, path: &Path, uid: u32, gid: u32) -> io::Result<()> {
        self.state
            .borrow_mut()
            .owners
            .insert(path.to_path_buf(), (uid, gid));
        Ok(())
    }

    fn free_bytes(&self, _path: &Path) -> Option<u64> {
        Some(self.state.borrow().free)
    }

    fn memory_bytes(&self) -> Option<u64> {
        Some(4 << 30)
    }

    fn port_free(&self, port: u16, _loopback: bool) -> bool {
        !self.state.borrow().busy.contains(&port)
    }

    fn address(&self) -> Option<String> {
        Some("10.0.0.5".to_owned())
    }

    fn arch(&self) -> String {
        self.state.borrow().arch.clone()
    }

    fn env(&self, name: &str) -> Option<String> {
        self.state.borrow().env.get(name).cloned()
    }
}

/// A folder for one test, gone when it is dropped.
pub(crate) struct Base(pub PathBuf);

impl Base {
    pub(crate) fn new(name: &str) -> Base {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "swh-h{}-{}-{name}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        Base(base)
    }

    /// The places of a host under this folder, with systemd running a supported system.
    pub(crate) fn paths(&self) -> Paths {
        let paths = Paths::under(&self.0);
        std::fs::create_dir_all(&paths.systemd).unwrap();
        std::fs::write(
            &paths.os_release,
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n",
        )
        .unwrap();
        paths
    }

    /// An unpacked release: programs that stand for themselves.
    pub(crate) fn release(&self) -> PathBuf {
        let release = self.0.join("release");
        std::fs::create_dir_all(release.join("bin")).unwrap();
        for name in swh::install::PROGRAMS {
            std::fs::write(release.join("bin").join(name), format!("#!{name}\n")).unwrap();
        }
        release
    }
}

impl Drop for Base {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The text a command printed, and its result.
pub(crate) fn printed<T>(work: impl FnOnce(&mut Report<'_>) -> T) -> (T, String) {
    let mut out = Vec::new();
    let result = work(&mut Report::new(&mut out, false));
    (result, String::from_utf8(out).unwrap())
}

/// The layout's folders, without an installer: for the tests of what runs after it.
pub(crate) fn folders(paths: &Paths) {
    for folder in [
        "issuer",
        "public",
        "issued/web",
        "issued/agent",
        "web",
        "agent",
        "bootstrap",
        "setup",
    ] {
        std::fs::create_dir_all(paths.layout.state.join(folder)).unwrap();
    }
    std::fs::create_dir_all(&paths.layout.run).unwrap();
    std::fs::create_dir_all(&paths.units).unwrap();
}

/// An issuer that serves root's socket, as `swh` uses it.
pub(crate) struct Issuer {
    pub inner: Arc<issuer::Issuer>,
    served: Option<issuer::Handle>,
}

impl Issuer {
    pub(crate) fn start(paths: &Paths) -> Issuer {
        let inner = issuer::Issuer::start(issuer::StartOptions {
            layout: issuer::Layout::under(&paths.layout.state),
            credentials: None,
            clock: Arc::new(issuer::ManualClock::new(i64::try_from(now()).unwrap() - 5)),
            words: Arc::new(issuer::Words::parse(issuer::words::EMBEDDED).unwrap()),
            log: quiet,
        })
        .unwrap();
        let inner = Arc::new(inner);
        let me = std::fs::metadata(&paths.layout.run).unwrap().uid();
        let users = issuer::Users {
            root: me,
            web: me.wrapping_add(1),
            agent: me.wrapping_add(2),
            setup: me.wrapping_add(3),
        };
        let socket = UnixListener::bind(paths.layout.issuer_root_socket()).unwrap();
        let served = issuer::serve(
            inner.clone(),
            users,
            Arc::new(issuer::FixedPeer::new(me)),
            vec![(issuer::Door::Root, socket)],
            issuer::Timing::default(),
            quiet,
        )
        .unwrap();
        Issuer {
            inner,
            served: Some(served),
        }
    }

    /// `init`, as setup does it.
    pub(crate) fn init(&self, address: &str) {
        let call = Icall {
            org: Some("example-org".to_owned()),
            address: Some(address.to_owned()),
            ..Icall::default()
        };
        self.inner
            .handle(issuer::Door::Setup, issuer::Who::Setup, Op::Init, &call)
            .unwrap();
    }

    pub(crate) fn root(&self, op: Op, call: &Icall) -> issuer::Reply {
        self.inner
            .handle(issuer::Door::Root, issuer::Who::Root, op, call)
            .unwrap()
    }
}

impl Drop for Issuer {
    fn drop(&mut self) {
        if let Some(served) = self.served.take() {
            served.stop();
        }
    }
}

/// Writes a line to the test's output, so that a failing test shows what the command said.
pub(crate) fn note(text: &str) {
    let _ = writeln!(io::stderr(), "{text}");
}

/// A mutex of bytes that a helper thread fills.
pub(crate) type Held = Arc<Mutex<Vec<Vec<Vec<u8>>>>>;
