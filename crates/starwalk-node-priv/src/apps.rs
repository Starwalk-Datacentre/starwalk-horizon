//! The actions of an accepted intent with rootless Podman (C2 3.1, C9 9): a deploy with its two
//! checks and its rollback, a removal, what runs, and what an app printed.
//!
//! Every step is a fixed program with fixed arguments, made from typed fields of the signed intent
//! and the node's policy. Podman runs only through the app user's own systemd manager, never as
//! the helper's child. The programs that change users or delete an app's files run through the
//! system's manager, outside the helper's sandbox.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sw_docs::intent::DEFAULT_HEALTH_WAIT;
use sw_docs::v2::policy::Mirror;
use sw_docs::{Action, Deploy};
use sw_files::Owner;
use sw_text::{Health, Image};

use crate::actions::{Actions, Job, Outcome, Running};
use crate::bounds;
use crate::commands::{Commands, Failed, podman_version};
use crate::logs::READING;
use crate::seen::{Seen, Spot};
use crate::unit::{self, Limits, Network, Values};
use crate::walls::Filter;

/// The whole of one action. It is under the 1800 seconds of C10 5 rule 4, so that the helper
/// never gives up on an action whose programs still run.
const BUDGET: Duration = Duration::from_secs(1700);
pub(crate) const SHORT: Duration = Duration::from_secs(30);
const PULL: Duration = Duration::from_secs(600);
pub(crate) const START: Duration = Duration::from_secs(120);
/// Between the two passes of the second check (C2 3.1 step 4).
const BETWEEN_PASSES: Duration = Duration::from_secs(2);
/// What the second check may take beyond what the first took.
const SECOND_MARGIN: Duration = Duration::from_secs(10);
/// The first subordinate id an app's user may be given, and how many it gets.
const SUBID_FLOOR: u32 = 100_000;
const SUBID_COUNT: u32 = 65_536;
/// The most bytes of a file with settings of the container tools.
const SETTINGS_MAX: u64 = 256 * 1024;
/// The most bytes of a unit file. An approval has up to 128 KiB, and a letter of it can become four.
const UNIT_MAX: u64 = 1024 * 1024;

/// Where the files of the apps are (C9 9).
#[derive(Clone, Debug)]
pub struct Folders {
    /// The units of every user: `/etc/systemd/user`.
    pub units: PathBuf,
    /// The programs, templates and container settings: `/usr/lib/starwalk-node`.
    pub lib: PathBuf,
    /// One home for each app user: `/var/lib/starwalk-apps`.
    pub homes: PathBuf,
    /// `/etc`, for the lists of users and subordinate ids.
    pub etc: PathBuf,
    /// The kernel's groups of programs: `/sys/fs/cgroup`.
    pub groups: PathBuf,
    /// The units of the system: `/etc/systemd/system`.
    pub system: PathBuf,
    /// The programs of Horizon, when it runs on this machine too: `/opt/starwalk/current`.
    pub horizon: PathBuf,
}

impl Folders {
    /// The folders of an installed node.
    #[must_use]
    pub fn system() -> Folders {
        Folders {
            units: PathBuf::from("/etc/systemd/user"),
            lib: PathBuf::from("/usr/lib/starwalk-node"),
            homes: PathBuf::from("/var/lib/starwalk-apps"),
            etc: PathBuf::from("/etc"),
            groups: PathBuf::from("/sys/fs/cgroup"),
            system: PathBuf::from("/etc/systemd/system"),
            horizon: PathBuf::from("/opt/starwalk/current"),
        }
    }
}

/// How the second check of a switch ended.
enum Switched {
    Passed,
    Unhealthy,
    NotStarted,
}

/// Why an action ended early: how, and a line for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stop {
    /// How the action ends.
    pub outcome: Outcome,
    /// What happened.
    pub why: String,
}

pub(crate) fn internal(why: impl Into<String>) -> Stop {
    Stop {
        outcome: Outcome::STOPPED,
        why: why.into(),
    }
}

/// A program's failure in one line that is safe to log: what it printed is cut and cleaned.
pub(crate) fn brief(what: &str, failed: &Failed) -> String {
    let said: String = failed
        .said
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or_default()
        .chars()
        .take(160)
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .collect();
    match failed.status {
        Some(status) => format!("{what} ended with {status}: {said}"),
        None => format!("{what} did not start or did not end in time: {said}"),
    }
}

/// Whether a name is one that the helper gives an app's user (C9 9): `swa-` and 16 hex
/// characters. Nothing is made, changed or removed for any other.
pub(crate) fn is_app_user(user: &str) -> bool {
    user.strip_prefix("swa-").is_some_and(|hex| {
        hex.len() == 16
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A line of `/etc/subuid` or `/etc/subgid`.
struct Range {
    owner: String,
    start: u32,
    count: u32,
}

impl Range {
    fn holds(&self, id: u32) -> bool {
        id >= self.start && id - self.start < self.count
    }

    fn meets(&self, other: &Range) -> bool {
        self.holds(other.start) || other.holds(self.start)
    }
}

/// The lowest block of 65536 ids, from 100000 on, that meets no other block and holds no
/// account's id.
fn free_block(ranges: &[Range], ids: &[u32]) -> Option<u32> {
    let mut start = SUBID_FLOOR;
    loop {
        let block = Range {
            owner: String::new(),
            start,
            count: SUBID_COUNT,
        };
        let taken = ranges.iter().any(|r| block.meets(r)) || ids.iter().any(|&id| block.holds(id));
        if !taken {
            return Some(start);
        }
        start = start.checked_add(SUBID_COUNT)?;
    }
}

/// The actions of a node, with the programs they run.
#[derive(Debug)]
pub struct Apps<C> {
    commands: C,
    pub(crate) folders: Folders,
    pub(crate) root: Owner,
    pub(crate) filter: Mutex<Filter>,
    major: Mutex<Option<u32>>,
    /// Held while the settings that all apps share are written.
    shared: Mutex<()>,
    pub(crate) log: fn(&str),
    /// How long an app has to run without a restart to count as healthy (C2 3.10).
    pub(crate) steady: Duration,
}

impl<C: Commands> Apps<C> {
    /// The actions over these programs and folders. The files they write belong to `root`.
    #[must_use]
    pub fn new(commands: C, folders: Folders, root: Owner, log: fn(&str)) -> Apps<C> {
        Apps {
            commands,
            folders,
            root,
            filter: Mutex::default(),
            major: Mutex::new(None),
            shared: Mutex::new(()),
            log,
            steady: Duration::from_secs(10),
        }
    }

    /// With another time that an app has to run without a restart: for tests.
    #[must_use]
    pub fn steady_after(mut self, steady: Duration) -> Apps<C> {
        self.steady = steady;
        self
    }

    /// A program with bytes for its standard input.
    pub(crate) fn program_with(
        &self,
        program: &str,
        args: &[&str],
        input: &[u8],
        within: Duration,
    ) -> Result<Vec<u8>, Failed> {
        self.commands.run_with(program, args, input, within)
    }

    /// The list of users.
    pub(crate) fn passwd(&self) -> Option<String> {
        std::fs::read_to_string(self.folders.etc.join("passwd")).ok()
    }

    pub(crate) fn run_program(
        &self,
        until: Instant,
        limit: Duration,
        program: &str,
        args: &[&str],
    ) -> Result<Vec<u8>, Failed> {
        let left = until.saturating_duration_since(Instant::now());
        self.commands.run(program, args, limit.min(left))
    }

    /// `systemctl` towards the app user's own manager.
    pub(crate) fn manager(
        &self,
        until: Instant,
        limit: Duration,
        user: &str,
        args: &[&str],
    ) -> Result<Vec<u8>, Failed> {
        let machine = format!("--machine={user}@.host");
        let mut all = vec!["--user", machine.as_str()];
        all.extend_from_slice(args);
        self.run_program(until, limit, "/usr/bin/systemctl", &all)
    }

    /// A Podman command as the app's user, through its manager (C9 9 item 3), with the root
    /// owned settings.
    pub(crate) fn podman(
        &self,
        until: Instant,
        limit: Duration,
        user: &str,
        args: &[&str],
    ) -> Result<Vec<u8>, Failed> {
        self.podman_with(until, limit, user, &[], args, b"")
    }

    /// As [`Apps::podman`], with more options for the unit around it, and bytes for Podman's standard input.
    pub(crate) fn podman_with(
        &self,
        until: Instant,
        limit: Duration,
        user: &str,
        around: &[&str],
        args: &[&str],
        input: &[u8],
    ) -> Result<Vec<u8>, Failed> {
        let setting = |name: &str, file: &str| {
            let path = self.folders.lib.join(file);
            format!("--setenv={name}={}", path.display())
        };
        let conf = setting("CONTAINERS_CONF", "containers.conf");
        let registries = setting("CONTAINERS_REGISTRIES_CONF", "registries.conf");
        let mut options = vec![conf.as_str(), registries.as_str()];
        options.extend_from_slice(around);
        let mut all = vec!["/usr/bin/podman"];
        all.extend_from_slice(args);
        self.as_user_with(until, limit, user, &options, &all, input)
    }

    /// A program as the app's user, through its manager.
    pub(crate) fn as_user(
        &self,
        until: Instant,
        limit: Duration,
        user: &str,
        command: &[&str],
    ) -> Result<Vec<u8>, Failed> {
        self.as_user_with(until, limit, user, &[], command, b"")
    }

    fn as_user_with(
        &self,
        until: Instant,
        limit: Duration,
        user: &str,
        options: &[&str],
        command: &[&str],
        input: &[u8],
    ) -> Result<Vec<u8>, Failed> {
        // The unit ends by itself, also when the helper does not live to see it.
        let limit = limit.min(until.saturating_duration_since(Instant::now()));
        let machine = format!("--machine={user}@.host");
        let runtime = format!("RuntimeMaxSec={}", limit.as_secs().max(1));
        let mut all = vec![
            "--user",
            machine.as_str(),
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "--working-directory=/",
            // Short of memory, the kernel takes the helper's own command before the app.
            "-p",
            "OOMScoreAdjust=1000",
            "-p",
            runtime.as_str(),
        ];
        all.extend_from_slice(options);
        all.push("--");
        // The user's manager would put a variable of its own in the place of a `$`. Two of them are one.
        let command: Vec<String> = command.iter().map(|word| word.replace('$', "$$")).collect();
        all.extend(command.iter().map(String::as_str));
        let limit = limit + Duration::from_secs(5);
        self.commands
            .run_with("/usr/bin/systemd-run", &all, input, limit)
    }

    /// A program that changes users or deletes files, run by the system's manager, outside the
    /// helper's sandbox.
    fn system(&self, until: Instant, program: &str, args: &[&str]) -> Result<Vec<u8>, Failed> {
        let runtime = format!("RuntimeMaxSec={}", SHORT.as_secs() * 4);
        let mut all = vec![
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "-p",
            runtime.as_str(),
            program,
        ];
        all.extend_from_slice(args);
        self.run_program(until, SHORT * 4, "/usr/bin/systemd-run", &all)
    }

    /// The uid and gid of a user, from the local list.
    pub(crate) fn account(&self, name: &str) -> Option<(u32, u32)> {
        self.passwd()?.lines().find_map(|line| {
            let mut fields = line.split(':');
            if fields.next()? != name {
                return None;
            }
            let uid = fields.nth(1)?.parse().ok()?;
            let gid = fields.next()?.parse().ok()?;
            Some((uid, gid))
        })
    }

    /// The program of the helper itself, started as the app's user by that user's manager, to read a log (C6 7.1). It
    /// has the lowest priority for processor and disk, and no right of the helper.
    pub(crate) fn read_log(
        &self,
        user: &str,
        form: u32,
        containers: &[&str],
        question: &[u8],
    ) -> Result<Vec<u8>, Failed> {
        let limit = READING + Duration::from_secs(1);
        let machine = format!("--machine={user}@.host");
        let runtime = format!("RuntimeMaxSec={}", limit.as_secs());
        let program = self.folders.lib.join("starwalk-node-priv");
        let home = self.folders.homes.join(user);
        let (program, home) = (program.display().to_string(), home.display().to_string());
        let form = form.to_string();
        let mut args = vec![
            "--user",
            machine.as_str(),
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "--working-directory=/",
        ];
        for property in [
            "Nice=19",
            "IOSchedulingClass=idle",
            "CPUWeight=1",
            "OOMScoreAdjust=1000",
            "NoNewPrivileges=yes",
            runtime.as_str(),
        ] {
            args.extend(["-p", property]);
        }
        args.extend([
            "--",
            program.as_str(),
            "read-log",
            form.as_str(),
            home.as_str(),
        ]);
        args.extend_from_slice(containers);
        self.commands
            .run_with("/usr/bin/systemd-run", &args, question, limit)
    }

    /// Where the kernel's group of a unit of an app can be: in the manager of the app's user, which stands in the slice
    /// of all apps, or in the user's own when 0.1.0 started it. It is worked out here and not asked from that manager,
    /// which belongs to the user.
    pub(crate) fn groups(&self, unit: &str, uid: u32) -> [PathBuf; 2] {
        [
            format!("starwalk.slice/{}", bounds::SLICE),
            format!("user.slice/user-{uid}.slice"),
        ]
        .map(|slice| {
            self.folders.groups.join(format!(
                "{slice}/user@{uid}.service/app.slice/{unit}.service"
            ))
        })
    }

    /// Every uid and gid of an account or a group.
    fn ids(&self) -> Vec<u32> {
        ["passwd", "group"]
            .iter()
            .filter_map(|file| std::fs::read_to_string(self.folders.etc.join(file)).ok())
            .flat_map(|list| {
                list.lines()
                    .filter_map(|line| line.split(':').nth(2)?.parse().ok())
                    .collect::<Vec<u32>>()
            })
            .collect()
    }

    fn ranges(&self, file: &str) -> Vec<Range> {
        std::fs::read_to_string(self.folders.etc.join(file))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let mut fields = line.split(':');
                Some(Range {
                    owner: fields.next()?.to_owned(),
                    start: fields.next()?.parse().ok()?,
                    count: fields.next()?.parse().ok()?,
                })
            })
            .collect()
    }

    /// Whether a user's block can serve: large enough, high enough, its own, and holding no
    /// account's id (C9 9 item 1).
    fn usable(&self, file: &str, user: &str) -> Option<bool> {
        let ranges = self.ranges(file);
        let mine = ranges.iter().find(|r| r.owner == user)?;
        let ids = self.ids();
        Some(
            mine.count >= SUBID_COUNT
                && mine.start >= SUBID_FLOOR
                && !ids.iter().any(|&id| mine.holds(id))
                && !ranges.iter().any(|r| r.owner != user && r.meets(mine)),
        )
    }

    /// The blocks of subordinate ids that rootless Podman needs. `useradd` gives them, or this
    /// does.
    fn subids(&self, until: Instant, user: &str) -> Result<(), Stop> {
        for (file, option) in [("subuid", "--add-subuids"), ("subgid", "--add-subgids")] {
            if self.usable(file, user).is_none() {
                let start = free_block(&self.ranges(file), &self.ids())
                    .ok_or_else(|| internal(format!("no block of ids is free in {file}")))?;
                let block = format!("{start}-{}", start + (SUBID_COUNT - 1));
                self.system(until, "/usr/sbin/usermod", &[option, &block, user])
                    .map_err(|f| internal(brief("usermod", &f)))?;
            }
            if self.usable(file, user) != Some(true) {
                return Err(internal(format!("the {file} block of {user} cannot serve")));
            }
        }
        Ok(())
    }

    /// The app's user, its home and its manager, as 0.1.0 made them (C9 9 item 1). Running it again changes nothing.
    fn user(&self, until: Instant, user: &str) -> Result<u32, Stop> {
        let uid = self.own_account(until, user)?;
        self.start_manager(until, user)?;
        Ok(uid)
    }

    /// The app's user and its home.
    pub(crate) fn own_account(&self, until: Instant, user: &str) -> Result<u32, Stop> {
        if !is_app_user(user) {
            return Err(internal("not the name of an app's user"));
        }
        let home = self.folders.homes.join(user);
        let home_text = home.display().to_string();
        if self.account(user).is_none() {
            let mut args = vec![
                "--system",
                "--user-group",
                "--add-subids-for-system",
                "--home-dir",
                &home_text,
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                user,
            ];
            if self.system(until, "/usr/sbin/useradd", &args).is_err() {
                // An older `useradd` has no option for the ids. They are added below.
                args.retain(|a| *a != "--add-subids-for-system");
                self.system(until, "/usr/sbin/useradd", &args)
                    .map_err(|f| internal(brief("useradd", &f)))?;
            }
        }
        let (uid, gid) = self
            .account(user)
            .ok_or_else(|| internal("useradd made no user"))?;
        self.subids(until, user)?;
        self.home(&home, uid, gid)
            .map_err(|e| internal(format!("cannot make the home of {user}: {e}")))?;
        Ok(uid)
    }

    /// The manager of the app's user, now and with each start of the server. It waits until the manager answers.
    pub(crate) fn start_manager(&self, until: Instant, user: &str) -> Result<(), Stop> {
        self.run_program(until, SHORT, "/usr/bin/loginctl", &["enable-linger", user])
            .map_err(|f| internal(brief("loginctl", &f)))?;
        let soon = Instant::now() + SHORT;
        while let Err(failed) = self.manager(until, SHORT, user, &["show", "-p", "Version"]) {
            if Instant::now() >= soon {
                return Err(internal(brief("the user's manager", &failed)));
            }
            sleep(Duration::from_millis(200));
        }
        Ok(())
    }

    /// The home, which the user owns: Podman stops if it cannot write there. A new one is closed
    /// to others before it is given away: after that, only its owner may change its mode, and
    /// the helper has no capability that would let it.
    fn home(&self, home: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
        match std::fs::create_dir(home) {
            Ok(()) => std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700))?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let found = std::fs::symlink_metadata(home)?;
        if !found.is_dir() {
            return Err(std::io::Error::other("not a folder"));
        }
        if found.uid() != uid || found.gid() != gid {
            std::os::unix::fs::chown(home, Some(uid), Some(gid))?;
        }
        Ok(())
    }

    /// Root's bound on the user's slice, which the app cannot raise (C9 9 item 5): the memory and
    /// CPU of the containers it is for, one, or two while a new version is checked beside the one
    /// that serves.
    fn bound(&self, until: Instant, uid: u32, containers: &[Limits]) -> Result<(), Stop> {
        let slice = format!("user-{uid}.slice");
        let memory: u64 = containers.iter().map(|&(mb, _)| u64::from(mb)).sum();
        let memory = format!("MemoryMax={}M", memory + 64);
        let tasks = format!("TasksMax={}", 320 * containers.len());
        let cpu = containers
            .iter()
            .try_fold(0u64, |sum, &(_, millis)| Some(sum + u64::from(millis?)))
            .map_or_else(
                || "CPUQuota=".to_owned(),
                |millis| format!("CPUQuota={}%", millis.div_ceil(10)),
            );
        let args = [
            "set-property",
            &slice,
            &memory,
            "MemorySwapMax=0",
            &tasks,
            &cpu,
        ];
        self.run_program(until, SHORT, "/usr/bin/systemctl", &args)
            .map_err(|f| internal(brief("set-property", &f)))?;
        Ok(())
    }

    /// The root owned settings of the container tools (C9 9 item 4).
    pub(crate) fn settings(&self, registries: &[String], mirrors: &[Mirror]) -> Result<(), Stop> {
        let _one_at_a_time = self.shared.lock().map_err(|_| internal("lock"))?;
        for (name, text) in [
            (
                "containers-policy.json",
                unit::containers_policy(registries),
            ),
            ("registries.conf", unit::registries_conf(mirrors)),
            ("containers.conf", unit::CONTAINERS_CONF.to_owned()),
        ] {
            let path = self.folders.lib.join(name);
            let there = sw_files::read(&path, SETTINGS_MAX).ok().flatten();
            if there.as_deref() == Some(text.as_bytes()) {
                continue;
            }
            sw_files::replace(&path, None, text.as_bytes(), 0o644, self.root)
                .map_err(|e| internal(format!("cannot write {name}: {e}")))?;
        }
        Ok(())
    }

    fn network(&self, until: Instant) -> Result<Network, Stop> {
        let mut major = self.major.lock().map_err(|_| internal("lock"))?;
        if let Some(major) = *major {
            return Ok(Network::of(major));
        }
        let left = until.saturating_duration_since(Instant::now());
        let found = podman_version(&self.commands, left)
            .and_then(|version| version.split('.').next()?.parse().ok())
            .ok_or_else(|| internal("cannot tell the version of Podman"))?;
        *major = Some(found);
        Ok(Network::of(found))
    }

    fn pull(&self, until: Instant, user: &str, image: &Image) -> Result<(), Stop> {
        let reference = image.to_string();
        let policy = self.folders.lib.join("containers-policy.json");
        let policy = policy.display().to_string();
        self.podman(
            until,
            PULL,
            user,
            &["pull", "--quiet", "--signature-policy", &policy, &reference],
        )
        .map_err(|f| Stop {
            outcome: Outcome::PULL_FAILED,
            why: brief("podman pull", &f),
        })?;
        let mismatch = |why: String| Stop {
            outcome: Outcome::DIGEST_MISMATCH,
            why,
        };
        let said = self
            .podman(
                until,
                SHORT,
                user,
                &[
                    "image",
                    "inspect",
                    "--format",
                    "{{.Digest}} {{.RepoDigests}}",
                    &reference,
                ],
            )
            .map_err(|f| mismatch(brief("podman image inspect", &f)))?;
        // C2 3.1: what came has the digest that was signed.
        let digest = reference.rsplit_once('@').map_or("", |(_, d)| d);
        if digest.is_empty() || !String::from_utf8_lossy(&said).contains(digest) {
            return Err(mismatch(
                "the image that came has another digest".to_owned(),
            ));
        }
        Ok(())
    }

    fn render(&self, template: &str, values: &Values<'_>) -> Result<String, Stop> {
        let path = self.folders.lib.join("templates").join(template);
        let bytes = sw_files::read(&path, UNIT_MAX)
            .map_err(|e| internal(format!("{}: {e}", path.display())))?
            .ok_or_else(|| internal(format!("{} is not there", path.display())))?;
        let text = String::from_utf8(bytes).map_err(|_| internal("a template is not text"))?;
        unit::render(&text, values).map_err(internal)
    }

    pub(crate) fn read_unit(&self, name: &str) -> Result<Option<String>, Stop> {
        let path = self.folders.units.join(name);
        let bytes = sw_files::read(&path, UNIT_MAX)
            .map_err(|e| internal(format!("{}: {e}", path.display())))?;
        Ok(bytes.map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    /// Writes a unit of this app, and never over another's. An app may be named like another
    /// app's first check.
    fn write_unit(&self, name: &str, user: &str, text: &str) -> Result<(), Stop> {
        if let Some(old) = self.read_unit(name)?
            && !unit::belongs_to(&old, user)
        {
            return Err(internal(format!("{name} belongs to another app")));
        }
        let path = self.folders.units.join(name);
        sw_files::replace(&path, None, text.as_bytes(), 0o644, self.root)
            .map_err(|e| internal(format!("cannot write {name}: {e}")))
    }

    /// Removes a unit of this app, if it is there.
    pub(crate) fn delete_unit(&self, name: &str, user: &str) {
        if let Ok(Some(text)) = self.read_unit(name)
            && unit::belongs_to(&text, user)
            && let Err(error) = std::fs::remove_file(self.folders.units.join(name))
        {
            (self.log)(&format!("cannot remove {name}: {error}"));
        }
    }

    pub(crate) fn reload(&self, until: Instant, user: &str) -> Result<(), Stop> {
        self.manager(until, SHORT, user, &["daemon-reload"])
            .map_err(|f| internal(brief("daemon-reload", &f)))?;
        Ok(())
    }

    /// The health check, run as a program of its own and as a throwaway user (C9 9). `false`
    /// when the app did not pass in time.
    fn healthy(
        &self,
        until: Instant,
        port: u16,
        uid: u32,
        check: &Health,
        within: Duration,
    ) -> Result<bool, Stop> {
        let program = self.folders.lib.join("starwalk-node-priv");
        let program = program.display().to_string();
        let seconds = within.as_secs();
        let runtime = format!("RuntimeMaxSec={}", seconds + 15);
        let (port, uid, check, seconds) = (
            port.to_string(),
            uid.to_string(),
            check.to_string(),
            seconds.to_string(),
        );
        let args = [
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "-p",
            "DynamicUser=yes",
            "-p",
            &runtime,
            &program,
            "health",
            &port,
            &uid,
            &check,
            &seconds,
        ];
        let limit = within + SHORT;
        match self.run_program(until, limit, "/usr/bin/systemd-run", &args) {
            Ok(_) => Ok(true),
            Err(failed) if failed.status == Some(1) => {
                (self.log)(&brief("the health check", &failed));
                Ok(false)
            }
            Err(failed) => Err(internal(brief("the health check", &failed))),
        }
    }

    /// Stops and takes away the first check's unit, if there is one.
    fn clear_canary(&self, until: Instant, user: &str, canary: &str) {
        if !matches!(self.read_unit(canary), Ok(Some(ref t)) if unit::belongs_to(t, user)) {
            return;
        }
        let _ = self.manager(until, START, user, &["stop", canary]);
        let _ = self.manager(until, SHORT, user, &["reset-failed", canary]);
        self.delete_unit(canary, user);
        let _ = self.manager(until, SHORT, user, &["daemon-reload"]);
    }

    /// Removes an image that no unit runs any more.
    fn forget(&self, until: Instant, user: &str, image: &Image, keep: Option<&Image>) {
        if keep != Some(image) {
            let _ = self.podman(until, SHORT, user, &["rmi", &image.to_string()]);
        }
    }

    /// C2 3.1 step 4: the new unit on the app's own port, which passes only if it passes twice
    /// and did not restart in between.
    #[allow(clippy::too_many_arguments)]
    fn switch(
        &self,
        until: Instant,
        user: &str,
        unit: &str,
        first: bool,
        port: u16,
        uid: u32,
        check: &Health,
        within: Duration,
    ) -> Result<Switched, Stop> {
        self.reload(until, user)?;
        if first {
            let args = ["--global", "enable", unit];
            self.run_program(until, SHORT, "/usr/bin/systemctl", &args)
                .map_err(|f| internal(brief("systemctl enable", &f)))?;
        }
        if let Err(failed) = self.manager(until, START, user, &["restart", unit]) {
            (self.log)(&brief("systemctl restart", &failed));
            // A port that someone else holds is the likely cause: one look puts that in the log.
            let _ = self.healthy(until, port, uid, check, Duration::ZERO);
            return Ok(Switched::NotStarted);
        }
        if !self.healthy(until, port, uid, check, within)? {
            return Ok(Switched::Unhealthy);
        }
        sleep(BETWEEN_PASSES);
        if !self.healthy(until, port, uid, check, Duration::ZERO)? {
            return Ok(Switched::Unhealthy);
        }
        let shown = ["show", unit, "-p", "NRestarts", "--value"];
        let restarts = self
            .manager(until, SHORT, user, &shown)
            .map_err(|f| internal(brief("systemctl show", &f)))?;
        Ok(if String::from_utf8_lossy(&restarts).trim() == "0" {
            Switched::Passed
        } else {
            Switched::Unhealthy
        })
    }

    /// Brings back what ran before the switch, or takes away what a first deploy wrote.
    fn restore(
        &self,
        until: Instant,
        user: &str,
        unit: &str,
        previous: Option<&str>,
    ) -> Result<(), Stop> {
        if let Some(text) = previous {
            self.write_unit(unit, user, text)?;
            self.reload(until, user)?;
            self.manager(until, START, user, &["restart", unit])
                .map_err(|f| internal(brief("restart of the old version", &f)))?;
        } else {
            let _ = self.manager(until, START, user, &["stop", unit]);
            let args = ["--global", "disable", unit];
            let _ = self.run_program(until, SHORT, "/usr/bin/systemctl", &args);
            self.delete_unit(unit, user);
            self.reload(until, user)?;
        }
        Ok(())
    }

    /// C2 3.1 `deploy`.
    fn deploy(&self, job: &Job, deploy: &Deploy) -> Result<Outcome, Stop> {
        let until = Instant::now() + BUDGET;
        let image = &deploy.image;
        // The decision checked the registry (C2 5 step 9). It is checked again before anything
        // is done (C9 9 item 4).
        if !job.registries.contains(&image.registry) {
            return Err(internal("the registry is not in the policy"));
        }
        let (Some(port), Some(check_port)) = (job.port, job.check_port) else {
            return Err(internal("no port for the app or for its first check"));
        };
        let wait = deploy.health_wait.unwrap_or(DEFAULT_HEALTH_WAIT);
        let wait = Duration::from_secs(u64::from(wait));
        let network = self.network(until)?;
        let uid = self.user(until, &job.user)?;
        // No dot can be in a name, so no app's unit is another's first check.
        let stable = format!("starwalk-{}.service", job.app);
        let canary = format!("starwalk-{}.canary.service", job.app);
        let previous = self
            .read_unit(&stable)?
            .filter(|text| unit::belongs_to(text, &job.user));
        let before = previous.as_deref().and_then(unit::image_of);
        // The bound follows what serves (C9 9 item 5): the running version's until the check,
        // both for the check, and then whichever serves.
        let new = (job.memory_mb, job.cpu_millis);
        let old = previous
            .as_deref()
            .map(|text| unit::limits_of(text).unwrap_or(new));
        self.settings(&job.registries, &[])?;
        self.pull(until, &job.user, image)?;
        // A first deploy has nothing running: its bound comes once the image is here, so that a
        // small limit cannot starve the pull.
        if old.is_none() {
            self.bound(until, uid, &[new])?;
        }
        let values = Values {
            app: &job.app,
            user: &job.user,
            image,
            port: check_port,
            container_port: deploy.port,
            memory_mb: job.memory_mb,
            cpu_millis: job.cpu_millis,
            network,
        };

        // Step 2, the first check: on a port of its own, so that what runs is not touched.
        self.clear_canary(until, &job.user, &canary);
        if let Some(old) = old {
            self.bound(until, uid, &[old, new])?;
        }
        let began = Instant::now();
        let first = self.first_check(until, &canary, &values, uid, &deploy.health, wait);
        let took = began.elapsed();
        self.clear_canary(until, &job.user, &canary);
        if let Some(old) = old {
            let serves = if matches!(first, Ok(true)) { new } else { old };
            self.bound(until, uid, &[serves])?;
        }
        if !matches!(first, Ok(true)) {
            self.forget(until, &job.user, image, before.as_ref());
        }
        if !first? {
            return Ok(Outcome::UNHEALTHY);
        }

        // Step 3, the switch, and step 4, the second check.
        let text = self.render("app.service", &Values { port, ..values })?;
        self.write_unit(&stable, &job.user, &text)?;
        let within = (took + SECOND_MARGIN).min(wait);
        let switched = self.switch(
            until,
            &job.user,
            &stable,
            previous.is_none(),
            port,
            uid,
            &deploy.health,
            within,
        );
        let outcome = match switched {
            Ok(Switched::Passed) => {
                if let Some(old) = &before {
                    self.forget(until, &job.user, old, Some(image));
                }
                return Ok(Outcome::APPLIED);
            }
            Ok(Switched::Unhealthy) => Outcome::UNHEALTHY,
            Ok(Switched::NotStarted) => Outcome::NOT_RUNNING,
            Err(stop) => {
                (self.log)(&format!("{}: {}", job.app, stop.why));
                Outcome::UNDONE
            }
        };
        // The old version serves again, under its own bound.
        if let Some(old) = old
            && let Err(stop) = self.bound(until, uid, &[old])
        {
            (self.log)(&format!("{}: {}", job.app, stop.why));
        }
        self.restore(until, &job.user, &stable, previous.as_deref())?;
        self.forget(until, &job.user, image, before.as_ref());
        Ok(outcome)
    }

    fn first_check(
        &self,
        until: Instant,
        canary: &str,
        values: &Values<'_>,
        uid: u32,
        check: &Health,
        within: Duration,
    ) -> Result<bool, Stop> {
        let text = self.render("app-canary.service", values)?;
        self.write_unit(canary, values.user, &text)?;
        self.reload(until, values.user)?;
        self.manager(until, START, values.user, &["start", canary])
            .map_err(|f| Stop {
                outcome: Outcome::NOT_STARTED,
                why: brief("the start of the new version", &f),
            })?;
        self.healthy(until, values.port, uid, check, within)
    }

    /// C2 3.1 `remove`, and C9 9 item 6.
    fn remove(&self, job: &Job) -> Result<Outcome, Stop> {
        let until = Instant::now() + BUDGET;
        let user = job.user.as_str();
        if !is_app_user(user) {
            return Err(internal("not the name of an app's user"));
        }
        let stable = format!("starwalk-{}.service", job.app);
        let canary = format!("starwalk-{}.canary.service", job.app);
        let Some((uid, _)) = self.account(user) else {
            // Never deployed, or gone already. No unit of it may be left.
            self.delete_unit(&stable, user);
            self.delete_unit(&canary, user);
            return Ok(Outcome::APPLIED);
        };
        let _ = self.manager(until, START, user, &["stop", &stable, &canary]);
        let args = ["--global", "disable", &stable];
        let _ = self.run_program(until, SHORT, "/usr/bin/systemctl", &args);
        self.delete_unit(&stable, user);
        self.delete_unit(&canary, user);
        let _ = self.manager(until, SHORT, user, &["daemon-reload"]);
        let _ = self.podman(until, SHORT, user, &["rm", "--all", "--force", "--time=0"]);
        for verb in ["disable-linger", "terminate-user"] {
            let _ = self.run_program(until, SHORT, "/usr/bin/loginctl", &[verb, user]);
        }
        let service = format!("user@{uid}.service");
        let soon = Instant::now() + SHORT;
        while self
            .run_program(
                until,
                SHORT,
                "/usr/bin/systemctl",
                &["is-active", "--quiet", &service],
            )
            .is_ok()
            && Instant::now() < soon
        {
            sleep(Duration::from_millis(200));
        }
        let slice = format!("user-{uid}.slice");
        let _ = self.run_program(until, SHORT, "/usr/bin/systemctl", &["revert", &slice]);
        // A process of the user that is still ending keeps `userdel` from it for a moment.
        let mut tries = 0;
        while let Err(failed) = self.system(until, "/usr/sbin/userdel", &[user]) {
            tries += 1;
            if tries == 5 {
                return Err(internal(brief("userdel", &failed)));
            }
            sleep(Duration::from_secs(1));
        }
        let home = self.folders.homes.join(user).display().to_string();
        self.system(until, "/usr/bin/rm", &["-rf", "--one-file-system", &home])
            .map_err(|f| internal(brief("rm", &f)))?;
        Ok(Outcome::APPLIED)
    }
}

fn seconds_of(text: &str) -> Option<u64> {
    text.strip_prefix('@')?.parse().ok().filter(|&s| s > 0)
}

impl<C: Commands> Actions for Apps<C> {
    fn run(&self, job: &Job) -> Outcome {
        let done = match &job.action {
            Action::Deploy(deploy) => self.deploy(job, deploy),
            Action::Remove => self.remove(job),
        };
        done.unwrap_or_else(|stop| {
            (self.log)(&format!("{}: {}", job.app, stop.why));
            stop.outcome
        })
    }

    fn settle(&self, app: &str, user: &str) {
        let unit = format!("starwalk-{app}.service");
        let Ok(Some(text)) = self.read_unit(&unit) else {
            return;
        };
        let (true, Some(limits), Some((uid, _))) = (
            unit::belongs_to(&text, user),
            unit::limits_of(&text),
            self.account(user),
        ) else {
            return;
        };
        if let Err(stop) = self.bound(Instant::now() + SHORT, uid, &[limits]) {
            (self.log)(&format!("{app}: {}", stop.why));
        }
    }
}

impl<C: Commands> Apps<C> {
    /// How the containers of an app are, all with one question to its user's manager.
    pub(crate) fn observe_all(&self, spot: &Spot) -> Seen {
        let user = spot.user.as_str();
        let mut units: Vec<(&String, String)> = spot
            .units()
            .map(|(container, unit)| (container, format!("{unit}.service")))
            .collect();
        units.retain(|(_, unit)| {
            let text = self.read_unit(unit).ok().flatten();
            text.is_some_and(|text| unit::belongs_to(&text, user))
        });
        if units.is_empty() || self.account(user).is_none() {
            return Seen::new();
        }
        let until = Instant::now() + SHORT;
        let mut args = vec!["show"];
        args.extend(units.iter().map(|(_, unit)| unit.as_str()));
        args.push("--timestamp=unix");
        for key in [
            "Id",
            "ActiveState",
            "NRestarts",
            "ActiveEnterTimestamp",
            "InactiveEnterTimestamp",
        ] {
            args.extend(["-p", key]);
        }
        let said = self.manager(until, SHORT, user, &args).unwrap_or_default();
        let said = String::from_utf8_lossy(&said);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| d.as_secs());
        units
            .iter()
            .map(|(container, unit)| {
                let id = format!("Id={unit}");
                let mut blocks = said.split("\n\n");
                let block = blocks.find(|block| block.lines().any(|line| line == id));
                ((*container).clone(), running_of(block, now))
            })
            .collect()
    }
}

/// How a unit is by what its user's manager says of it. One of whom the manager says nothing does not run: it is not
/// left out.
fn running_of(block: Option<&str>, now: u64) -> Running {
    let value = |key: &str| {
        block
            .unwrap_or_default()
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or_default()
    };
    let (state, since) = match value("ActiveState") {
        _ if block.is_none() => ("failed", ""),
        "active" => ("running", "ActiveEnterTimestamp"),
        "activating" | "reloading" => ("starting", "InactiveEnterTimestamp"),
        "failed" => ("failed", "InactiveEnterTimestamp"),
        _ => ("stopped", "InactiveEnterTimestamp"),
    };
    Running {
        state,
        since: seconds_of(value(since)).unwrap_or(now),
        restarts: value("NRestarts").parse().unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::{Range, free_block, is_app_user};

    #[test]
    fn a_block_of_ids_meets_no_other_and_no_account() {
        let range = |owner: &str, start, count| Range {
            owner: owner.to_owned(),
            start,
            count,
        };
        assert_eq!(free_block(&[], &[]), Some(100_000));
        assert_eq!(
            free_block(&[range("a", 100_000, 65_536)], &[]),
            Some(165_536)
        );
        // An account or a group inside a block takes the whole of it.
        assert_eq!(free_block(&[], &[0, 100_005]), Some(165_536));
        // A login user's large block, as a VM image has it.
        let login = [range("me", 524_288, 1_073_741_824)];
        assert_eq!(free_block(&login, &[]), Some(100_000));
        let low = [range("a", 0, u32::MAX)];
        assert_eq!(free_block(&low, &[]), None);
    }

    #[test]
    fn only_an_app_user_is_touched() {
        assert!(is_app_user("swa-0123456789abcdef"));
        for other in [
            "root",
            "swa-0123456789abcde",
            "swa-0123456789abcdefg",
            "swa-0123456789ABCDEF",
            "swa-../../etc",
        ] {
            assert!(!is_app_user(other), "{other}");
        }
    }
}
