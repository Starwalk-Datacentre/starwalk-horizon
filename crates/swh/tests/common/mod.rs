//! A stand-in machine for `swh`: it records what would run, answers as the test says, and owns nothing for
//! real. The issuer is the real one.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::io::{self, Write as _};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use starwalk_horizon_issuer as issuer;
use sw_docs::hcall::Direction;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::{Enrol, ErrorDoc, Icall, Op};
use sw_frame::{ERROR_TYPE, Frame, OK_TYPE};
use sw_sig::{Namespace, Signer};
use sw_text::PublicKey;
use swh::host::{Host, Output};
use swh::paths::Paths;
use swh::report::Report;
use zeroize::Zeroizing;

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
    /// Units whose start systemd refuses.
    pub refused: BTreeSet<String>,
    /// The node installer refuses this host.
    pub node_refuses: bool,
    pub owners: BTreeMap<PathBuf, (u32, u32)>,
    pub ran: Vec<String>,
    /// What is typed at the terminal, one line for each question.
    pub typed: VecDeque<String>,
    /// Releases whose `apply` fails after it has done its work, as one that does not come up.
    pub broken: BTreeSet<String>,
    /// Releases that change the database when they start, as a migration does.
    pub migrates: BTreeSet<String>,
    /// Releases whose doctor finds something wrong.
    pub sick: BTreeSet<String>,
    /// Files that are not their owner's.
    pub foreign: BTreeSet<PathBuf>,
}

/// The stand-in machine.
pub(crate) struct Machine {
    /// The issuer of this host, started again with the sealed keys when its unit is.
    pub issuer: RefCell<Option<Issuer>>,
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
            issuer: RefCell::new(None),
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

    /// What systemd does when the issuer's unit starts again: it unseals the keys into the credentials that the
    /// drop-in names. The stand-in's seal is the key behind `SEALED:`.
    fn restart_issuer(&self) {
        if self.issuer.borrow().is_none() {
            return;
        }
        let credentials = self.paths.layout.run.join("credentials");
        let _ = std::fs::remove_dir_all(&credentials);
        std::fs::create_dir_all(&credentials).unwrap();
        let drop_in = std::fs::read_to_string(self.paths.issuer_drop_in()).unwrap_or_default();
        for line in drop_in.lines().filter_map(|l| l.split_once('=')) {
            let Some((name, path)) = line.1.split_once(':') else {
                continue;
            };
            let kept = std::fs::read(path).unwrap();
            let key = kept.strip_prefix(b"SEALED:").unwrap_or(&kept);
            std::fs::write(credentials.join(name), key).unwrap();
        }
        // The old one goes first: it holds the socket.
        drop(self.issuer.borrow_mut().take());
        *self.issuer.borrow_mut() = Some(Issuer::start_with(&self.paths, Some(credentials)));
    }

    /// What `tar` does with a release archive: its folder, with the programs.
    fn unpack(&self, args: &[&str]) {
        let ["-xzf", archive, "-C", into, "--no-same-owner"] = args else {
            panic!("tar {args:?}");
        };
        let name = Path::new(archive).file_name().unwrap().to_string_lossy();
        let bin = Path::new(into)
            .join(name.strip_suffix(".tar.gz").unwrap())
            .join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for program in swh::install::PROGRAMS {
            std::fs::write(bin.join(program), format!("#!{program} of {name}\n")).unwrap();
        }
    }

    /// The `swh` of a release, which its folder names, doing what that release would do.
    fn release_swh(&self, program: &str, args: &[&str]) -> Output {
        let real = std::fs::canonicalize(program).unwrap();
        let folder = real.parent().and_then(Path::parent).unwrap();
        let folder = folder.file_name().unwrap().to_string_lossy();
        let version = sw_release::archive(&format!("{folder}.tar.gz"))
            .map_or_else(|| folder.to_string(), |(version, _)| version.to_owned());
        let failed = |why: &str| Err(swh::Fail::Failed(why.to_owned()));
        let (result, said) = match args {
            ["version"] => (Ok(()), format!("swh {version}\n")),
            ["apply", release] => {
                let (result, said) = printed(|out| {
                    swh::upgrade::apply(&self.paths, self, Path::new(release), &version, out)
                });
                if self.state.borrow().migrates.contains(&version) {
                    migrate(&self.paths);
                }
                if self.state.borrow().broken.contains(&version) {
                    (failed("not up: starwalk-horizon-web.service"), said)
                } else {
                    (result, said)
                }
            }
            ["doctor"] if self.state.borrow().sick.contains(&version) => {
                (failed("1 thing is wrong"), String::new())
            }
            ["doctor"] => printed(|out| swh::doctor::doctor(&self.paths, self, out)),
            _ => panic!("swh {args:?}"),
        };
        Output {
            success: result.is_ok(),
            stdout: said.into_bytes(),
            stderr: result.err().map_or_else(String::new, |why| why.to_string()),
        }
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
            Some("restart" | "start")
                if units(&args[1..]).iter().any(|u| state.refused.contains(u)) =>
            {
                Output {
                    success: false,
                    stderr: "Job failed.".to_owned(),
                    ..Output::default()
                }
            }
            Some("restart" | "start") => {
                if args.contains(&"starwalk-horizon-issuer.service") && args[0] == "restart" {
                    self.restart_issuer();
                }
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
            "tar" => {
                self.unpack(args);
                done
            }
            "swh" => self.release_swh(program, args),
            "userdel" => {
                let mut state = self.state.borrow_mut();
                state.users.remove(args[0]);
                state.groups.remove(args[0]);
                done
            }
            "groupdel" => {
                self.state.borrow_mut().groups.remove(args[0]);
                done
            }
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

    fn secret(&self, _prompt: &str) -> io::Result<Zeroizing<String>> {
        self.answer("").map(Zeroizing::new)
    }

    fn answer(&self, _prompt: &str) -> io::Result<String> {
        self.state
            .borrow_mut()
            .typed
            .pop_front()
            .ok_or_else(|| io::Error::other("there is no terminal"))
    }

    fn owned_by(&self, _file: &File, path: &Path, _uid: u32) -> io::Result<bool> {
        Ok(!self.state.borrow().foreign.contains(path))
    }

    fn owner(&self, path: &Path) -> Option<(u32, u32)> {
        self.state.borrow().owners.get(path).copied()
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
        Issuer::start_with(paths, None)
    }

    /// Starts an issuer that loads its keys from these credentials.
    pub(crate) fn start_with(paths: &Paths, credentials: Option<PathBuf>) -> Issuer {
        let _ = std::fs::remove_file(paths.layout.issuer_root_socket());
        let inner = issuer::Issuer::start(issuer::StartOptions {
            layout: issuer::Layout::under(&paths.layout.state),
            credentials,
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

/// The node's helper, as far as enrolment and its key go. It keeps what it is given to enrol with.
pub(crate) fn helper(paths: &Paths) -> (Held, PublicKey) {
    let taken: Held = Arc::new(Mutex::new(Vec::new()));
    let report = Signer::from_seed(&[5; 32]).unwrap().public().clone();
    let listener = UnixListener::bind(&paths.node_socket).unwrap();
    let (keep, report_key) = (taken.clone(), report.clone());
    let (rules, refuses) = (paths.policy.clone(), paths.policy.with_extension("refused"));
    let mut enrolled = false;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let Ok(frame) = sw_frame::read_frame(&mut stream, &sw_frame::v2::ROOT_DOOR) else {
                continue;
            };
            let verb = Verb::from_type(frame.ftype).unwrap();
            let call = Hcall::parse(&frame.parts[0], verb, Direction::Request).unwrap();
            let empty = || {
                let call = Hcall::default().to_bytes(verb, Direction::Answer);
                call.unwrap()
            };
            if verb == Verb::Key {
                // As the helper answers: its report key, or that it is not enrolled.
                let (ftype, parts) = if enrolled {
                    let line = format!("{report_key}\n").into_bytes();
                    (OK_TYPE, vec![empty(), line])
                } else {
                    let error = ErrorDoc::new("not_enrolled").to_bytes().unwrap();
                    (ERROR_TYPE, vec![error])
                };
                let bytes = Frame::new(ftype, parts).to_bytes().unwrap();
                stream.write_all(&bytes).unwrap();
                continue;
            }
            let answer = if verb == Verb::Reload {
                // A file it cannot use, or any file while a test has it refuse.
                let good =
                    sw_docs::v2::policy::Policy::read(&std::fs::read(&rules).unwrap()).is_ok();
                let refused = !good || std::fs::remove_file(&refuses).is_ok();
                let call = Hcall {
                    invalid: refused.then(|| "line 5: a comment".to_owned()),
                    ..Hcall::default()
                };
                vec![call.to_bytes(verb, Direction::Answer).unwrap()]
            } else if verb == Verb::EnrolBegin {
                let tls = Signer::from_seed(&[9; 32]).unwrap();
                let enrol = Enrol {
                    node: call.node.unwrap(),
                    public_key: tls.public().clone(),
                    report_key: report_key.clone(),
                    time: now(),
                }
                .to_bytes()
                .unwrap();
                let signature = tls.sign(Namespace::Csr, &enrol).unwrap();
                vec![empty(), enrol, signature]
            } else {
                keep.lock().unwrap().push(frame.parts.clone());
                enrolled = true;
                vec![empty()]
            };
            let bytes = Frame::new(OK_TYPE, answer).to_bytes().unwrap();
            stream.write_all(&bytes).unwrap();
        }
    });
    (taken, report)
}

/// Gives `app.db` the next version, as a release with a new schema would when it starts.
pub(crate) fn migrate(paths: &Paths) {
    let mut bytes = std::fs::read(paths.layout.app_db()).unwrap();
    let version = u32::from_be_bytes(bytes[60..64].try_into().unwrap()) + 1;
    bytes[60..64].copy_from_slice(&version.to_be_bytes());
    std::fs::write(paths.layout.app_db(), bytes).unwrap();
}

/// A host that the installer has run on.
pub(crate) fn installed(name: &str) -> (Base, Machine) {
    let base = Base::new(name);
    let paths = base.paths();
    let release = base.release();
    let machine = Machine::new(paths.clone());
    printed(|out| swh::install::install(&paths, &machine, &release, "checked", out))
        .0
        .unwrap();
    std::fs::create_dir_all(&paths.layout.run).unwrap();
    (base, machine)
}
