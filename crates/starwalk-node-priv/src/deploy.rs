//! A change to an app without data (contract C2 3.1 and 3.9): the new version starts beside the old one, and only when
//! it is healthy does it take the old one's place. When it is not healthy there either, the old one comes back.
//!
//! The way back is one function, [`Apps::way_back`]. A deploy that fails takes it, and so does the helper after a crash.
//! It needs nothing from the version that failed: it looks at what is there, makes it what was there before, and can be
//! run again. So it does not matter at which command the power went.
//!
//! Everything is worked out anew from what people approved and from what the state says. No unit is read to find out what
//! an app of today may do. An app of 0.1.0 keeps its one unit until [`Apps::tidy`], so going back to it means starting that
//! again.
//!
//! An update and an undo are the same change, within the approval that is in force: other contents, and nothing else.
//! `start`, `stop` and `restart` of an app of today are here too ([`Apps::daily`]), because they need the same steps.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sw_docs::v2::approval::{Container, Deploy, Health, Need, Until};
use sw_docs::v2::policy::Policy;
use sw_docs::v2::{Action, Published, Step};
use sw_files::Owner;

use crate::actions::Outcome;
use crate::apps::{Apps, SHORT, START, Stop, brief, internal, is_app_user};
use crate::bounds::{self, Bound};
use crate::commands::{Commands, Failed};
use crate::container::{self, Cannot, HEALTH_WAIT, NETWORK, Place};
use crate::filter::Order;
use crate::logfiles::{CHECK, FAILED};
use crate::prepare::{DOWNLOADS, Wanted, hex, is_among};
use crate::runs::Now;
use crate::unit;

/// The time of an action, but for its downloads and the wait for its containers (C10 4.5). It is under the 1800 seconds
/// of the writer, so that the writer never gives up on an action whose programs still run.
const STEPS: Duration = Duration::from_secs(1100);

/// What the way back has on top, but for the wait for its containers.
const BACK: Duration = Duration::from_secs(600);

/// The longest that systemd takes to start or stop a unit: a container has at most 1800 seconds for either (C2 3.3), and
/// systemd ends it by force soon after.
const UNIT: Duration = Duration::from_secs(1900);

/// The longest that one question about the health of a container takes (C2 3.10).
const ONE_CHECK: Duration = Duration::from_secs(60);

/// What people approved, with everything that the server adds to it.
#[derive(Clone, Debug)]
pub struct Version {
    /// The number of its approval. Its settings have it in their names.
    pub generation: u32,
    /// The approval.
    pub deploy: Deploy,
    /// The content that each container starts.
    pub digests: BTreeMap<String, [u8; 32]>,
    /// The app's own ports on the server.
    pub ports: Vec<Published>,
}

/// What there was before a change.
#[derive(Clone, Debug)]
pub enum Before {
    /// No app, or one that never ran.
    Nothing,
    /// An app that 0.1.0 started, with its one unit.
    Of010,
    /// A version of today.
    Version(Box<Version>),
}

/// An app as it was before a change: all that the way back needs.
#[derive(Clone, Debug)]
pub struct Held {
    /// Its name.
    pub app: String,
    /// Its user.
    pub user: String,
    /// The rules of the server.
    pub policy: Policy,
    /// What there was.
    pub before: Before,
    /// Somebody had stopped it.
    pub stopped: bool,
    /// The contents that an `undo` may still need. Their images stay, whatever happens.
    pub undo: Vec<[u8; 32]>,
}

/// A change to an app.
#[derive(Clone, Debug)]
pub struct Change {
    /// How it was.
    pub held: Held,
    /// What it becomes.
    pub new: Version,
    /// Ports for the moment, for the first check.
    pub check_ports: Vec<Published>,
    /// The versions that the lookup had found, by their container. Such an image is fetched by its name, so that it is
    /// what the registry gives under that name now (C2 3.8).
    pub by_name: BTreeMap<String, String>,
    /// An app that somebody stopped stays stopped: the new version is checked and put in its place, and does not run.
    /// Else an update would start an app where only `start` may.
    pub rests: bool,
}

/// What a worker reaches of the writer and of the monitor.
pub struct Around<'a> {
    /// Has the name of a step written down, before the step.
    pub step: &'a dyn Fn(Step),
    /// What the filter has to hold, as it is now.
    pub order: &'a dyn Fn() -> Order,
}

impl From<Outcome> for Ended {
    fn from(outcome: Outcome) -> Ended {
        Ended {
            outcome,
            container: None,
        }
    }
}

impl fmt::Debug for Around<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Around").finish_non_exhaustive()
    }
}

/// How a change ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ended {
    /// The result and the code.
    pub outcome: Outcome,
    /// The container that did not start or did not get healthy.
    pub container: Option<String>,
}

/// What an approval asks for that this way of changing an app cannot do yet. It is refused by name, before anything is
/// written down.
#[must_use]
pub fn not_built(deploy: &Deploy) -> Option<&'static str> {
    let mounts = || deploy.containers.iter().flat_map(|one| &one.mounts);
    if mounts().any(|mount| !matches!(mount.what, container::What::Memory(_))) {
        return Some("data, files or lent folders");
    }
    deploy.containers.iter().find_map(|one| {
        if one.image_id.is_some() || one.from_docker.is_some() {
            return Some("a move from Docker");
        }
        match container::not_built(one) {
            Err(Cannot::NotBuilt(what)) => Some(what),
            _ => None,
        }
    })
}

/// Why a version does not run.
enum Trouble {
    /// One of its containers: which one, and the code.
    With(String, &'static str),
    /// Something else.
    Else(Stop),
}

impl From<Stop> for Trouble {
    fn from(stop: Stop) -> Trouble {
        Trouble::Else(stop)
    }
}

/// A container when it got healthy.
#[derive(Clone, Copy)]
struct Well {
    /// How long that took since its start.
    took: Duration,
    /// How often it had been restarted by then.
    restarts: u32,
}

/// How a version is started.
#[derive(Clone, Copy)]
struct Run<'a> {
    held: &'a Held,
    version: &'a Version,
    /// Beside what runs, on ports for the moment.
    trial: bool,
    /// How long each container took in the first check.
    took: Option<&'a BTreeMap<String, Well>>,
    /// Those that run once run too: with a new version, and not at `start` (C2 3.3).
    once: bool,
}

impl<'a> Run<'a> {
    fn unit(&self, container: &str) -> String {
        let name = container::unit_name(&self.held.app, container, self.trial);
        format!("{name}.service")
    }

    fn deploy(&self) -> &'a Deploy {
        &self.version.deploy
    }

    /// Those that stay, in the order in which they start.
    fn staying(&self) -> Result<Vec<&'a Container>, Stop> {
        let mut all = self.order()?;
        all.retain(|one| !one.once);
        Ok(all)
    }

    fn order(&self) -> Result<Vec<&'a Container>, Stop> {
        let order = self.version.deploy.start_order();
        order.ok_or_else(|| internal("the containers wait for each other in a circle"))
    }
}

/// The longest wait for the containers of a version: each may have to wait for the one before.
fn waits(deploy: &Deploy) -> Duration {
    let each = deploy.containers.iter();
    let each = each.map(|one| u64::from(one.health_wait.unwrap_or(HEALTH_WAIT)));
    Duration::from_secs(each.sum())
}

/// The bound while two versions stand beside each other: twice the greater one, and none when one of them has none.
fn beside(old: Bound, new: Bound) -> Bound {
    let twice = |old: Option<u64>, new: Option<u64>| Some(old?.max(new?).saturating_mul(2));
    Bound {
        memory_mb: twice(old.memory_mb, new.memory_mb),
        cpu_millis: twice(old.cpu_millis, new.cpu_millis),
    }
}

impl Change {
    /// The longest that all of it takes, the way back included.
    #[must_use]
    pub fn limit(&self) -> Duration {
        self.forward() + self.held.limit()
    }

    fn forward(&self) -> Duration {
        // The first check and the second one.
        STEPS + DOWNLOADS + waits(&self.new.deploy) * 2
    }
}

impl Held {
    /// The longest that the way back takes.
    #[must_use]
    pub fn limit(&self) -> Duration {
        match &self.before {
            Before::Version(version) => BACK + waits(&version.deploy),
            Before::Nothing | Before::Of010 => BACK,
        }
    }

    /// The longest that `start`, `stop` or `restart` takes, the way back included.
    #[must_use]
    pub fn daily_limit(&self) -> Duration {
        self.daily_steps() + self.limit()
    }

    fn daily_steps(&self) -> Duration {
        match &self.before {
            Before::Version(version) => STEPS + waits(&version.deploy),
            Before::Nothing | Before::Of010 => STEPS,
        }
    }

    fn digests(&self) -> Vec<[u8; 32]> {
        match &self.before {
            Before::Version(version) => version.digests.values().copied().collect(),
            Before::Nothing | Before::Of010 => Vec::new(),
        }
    }
}

impl<C: Commands> Apps<C> {
    /// Carries out a change, and goes back when it does not work. After one that worked, everything of the old version is
    /// still there, but it does not run: [`Apps::tidy`] takes it away.
    pub fn deploy_version(&self, change: &Change, around: &Around<'_>) -> Ended {
        let until = Instant::now() + change.forward();
        let mut switched = false;
        let trouble = match self.forward(until, change, around, &mut switched) {
            Ok(()) => {
                return Ended {
                    outcome: Outcome::APPLIED,
                    container: None,
                };
            }
            Err(trouble) => trouble,
        };
        if switched {
            (around.step)(Step::Back);
        }
        let back = self.way_back(&change.held, switched, around);
        let (code, container) = self.told(&change.held.app, trouble);
        // `failed` says that nothing was there before, or that it is not there again (C6 5).
        let result = if back && !matches!(change.held.before, Before::Nothing) {
            "rolled_back"
        } else {
            "failed"
        };
        Ended {
            outcome: Outcome { result, code },
            container,
        }
    }

    fn forward(
        &self,
        until: Instant,
        change: &Change,
        around: &Around<'_>,
        switched: &mut bool,
    ) -> Result<(), Trouble> {
        let Change { held, new, .. } = change;
        let user = held.user.as_str();
        self.can_begin(&held.app, new.deploy.containers.iter())?;
        // What an earlier try left goes first, so that it holds no port and no name.
        if self.account(user).is_some() {
            self.no_trial(until, held)?;
            // The lines of the last try that failed are there until this one.
            self.drop_logs(user, |name| name.ends_with(FAILED));
        }
        self.lay_down(until, change, around)?;

        // C2 3.1 step 2. What runs is not touched.
        let trial = Version {
            ports: change.check_ports.clone(),
            ..new.clone()
        };
        let took = self.make_network(until, user, true).map_err(Trouble::from);
        let took = took.and_then(|()| {
            let run = Run {
                held,
                version: &trial,
                trial: true,
                took: None,
                once: true,
            };
            let units = self.write_units(run)?;
            self.reload(until, user)?;
            (self.log)(&format!(
                "{}: the first check, {} units",
                held.app,
                units.len()
            ));
            self.start_all(until, run, &|| {})
        });
        self.keep_lines(held, &took, true, 0);
        let gone = self.no_trial(until, held);
        let took = took?;
        gone?;

        // Step 3. From here on the way back starts the old version again.
        (around.step)(Step::Start);
        *switched = true;
        self.end_old(until, change, around)?;
        let run = Run {
            held,
            version: new,
            trial: false,
            took: Some(&took),
            once: true,
        };
        self.put_in_place(until, run)?;
        self.guard(run, around)?;
        if change.rests {
            return Ok(self.rest(until, run)?);
        }
        // The version before wrote into the same files.
        let from = SystemTime::now().duration_since(UNIX_EPOCH);
        let from = from.map_or(0, |from| from.as_millis());
        let well = self.start_all(until, run, &|| (around.step)(Step::Check));
        // Step 4.
        let done = well.and_then(|well| self.once_more(until, run, &well));
        self.keep_lines(held, &done, false, from);
        done
    }

    /// C2 3.9: when a container did not get healthy, its last lines are kept, until the next try. It is done while that
    /// container is still there, so that its lines are not those of its end. When it does not work, the way back is the
    /// same.
    fn keep_lines<T>(&self, held: &Held, done: &Result<T, Trouble>, check: bool, from: u128) {
        let Err(Trouble::With(container, _)) = done else {
            return;
        };
        let program = self.folders.lib.join("starwalk-node-priv");
        let home = self.folders.homes.join(&held.user);
        let (program, home) = (program.display().to_string(), home.display().to_string());
        let (which, from) = (if check { "check" } else { "own" }, from.to_string());
        let words = [&program, "keep-log", &home, container, which, &from];
        // The time of the change itself may be over.
        let until = Instant::now() + SHORT;
        if let Err(failed) = self.as_user(until, SHORT, &held.user, &words) {
            (self.log)(&brief("keep-log", &failed));
        }
    }

    /// Whether this server has the first program that a container with `init` starts with. Podman would only say so when
    /// it starts the container.
    fn can_begin<'a>(
        &self,
        app: &str,
        mut containers: impl Iterator<Item = &'a Container>,
    ) -> Result<(), Trouble> {
        let there = || self.folders.catatonit.iter().any(|path| path.is_file());
        let Some(one) = containers.find(|one| one.init && !there()) else {
            return Ok(());
        };
        (self.log)(&format!(
            "{app}: {} asks for a small first program (init), and this server has none: install the package catatonit",
            one.name
        ));
        Err(Trouble::With(one.name.clone(), "start_failed"))
    }

    /// Everything that a version needs before it can start, while the old one runs.
    fn lay_down(&self, until: Instant, change: &Change, around: &Around<'_>) -> Result<(), Stop> {
        let Change { held, new, .. } = change;
        let (user, policy) = (held.user.as_str(), &held.policy);
        let own = bounds::of(policy, &new.deploy, false);
        let old = self.bound_of(held)?;
        let bound = old.map_or(own, |old| beside(old, own));
        let uid = self.make_user(until, user, bound, &(around.order)())?;
        if matches!(held.before, Before::Of010) {
            // The bound of its manager holds for both versions now. That of 0.1.0 has room for one.
            self.open_slice(until, uid)?;
        }
        for container in &new.deploy.containers {
            let digest = digest_of(new, container)?;
            let source = &container.image;
            let reference = format!("{source}@sha256:{}", hex(digest));
            // What is here already is not asked for again: a change of a setting needs no registry.
            let here = ["image", "exists", &reference];
            let allowed = policy.registries.contains(&source.registry);
            let tag = change.by_name.get(&container.name).map(String::as_str);
            if tag.is_none() && allowed && self.podman(until, SHORT, user, &here).is_ok() {
                continue;
            }
            let wanted = Wanted {
                source,
                tag,
                digest,
            };
            self.fetch(until, user, policy, wanted)?;
        }
        self.make_network(until, user, false)?;
        // Within one approval the settings are the same, and what runs has them.
        if matches!(&held.before, Before::Version(old) if old.generation == new.generation) {
            return Ok(());
        }
        self.hand_settings(until, user, new.generation, &new.deploy)
    }

    /// The bound of what ran before.
    fn bound_of(&self, held: &Held) -> Result<Option<Bound>, Stop> {
        Ok(match &held.before {
            Before::Nothing => None,
            Before::Version(version) => Some(bounds::of(&held.policy, &version.deploy, false)),
            Before::Of010 => {
                let name = self.own_unit(&held.app, &held.user)?;
                let text = self.read_unit(&name)?.unwrap_or_default();
                let limits = unit::limits_of(&text);
                Some(limits.map_or_else(Bound::default, |(mb, cpu)| Bound {
                    memory_mb: Some(u64::from(mb) + 64),
                    cpu_millis: cpu.map(u64::from),
                }))
            }
        })
    }

    /// Lifts the bound that 0.1.0 set for its app. That of [`Apps::limit`] holds inside it.
    fn open_slice(&self, until: Instant, uid: u32) -> Result<(), Stop> {
        let slice = format!("user-{uid}.slice");
        // It lasts, as the one of 0.1.0 does, which would be back otherwise when systemd reads its files again.
        let args = [
            "set-property",
            &slice,
            "MemoryMax=infinity",
            "MemorySwapMax=infinity",
            "TasksMax=infinity",
            "CPUQuota=",
        ];
        self.run_program(until, SHORT, "/usr/bin/systemctl", &args)
            .map_err(|failed| internal(brief("set-property", &failed)))?;
        Ok(())
    }

    /// The units of this app that are on disk, but for the one of 0.1.0: those of its containers and of first checks.
    pub(crate) fn units_of(&self, app: &str, user: &str) -> Result<Vec<String>, Stop> {
        let cannot = |error: std::io::Error| internal(format!("cannot read the units: {error}"));
        // No name of an app has a dot in it, so these are no other app's.
        let prefix = format!("starwalk-{app}.");
        let mut found = Vec::new();
        for entry in std::fs::read_dir(&self.folders.units).map_err(cannot)? {
            let Ok(name) = entry.map_err(cannot)?.file_name().into_string() else {
                continue;
            };
            let ours = name
                .strip_prefix(&prefix)
                .is_some_and(|rest| rest != "service" && rest.ends_with(".service"));
            if ours
                && self
                    .read_unit(&name)?
                    .is_some_and(|text| unit::belongs_to(&text, user))
            {
                found.push(name);
            }
        }
        found.sort();
        Ok(found)
    }

    pub(crate) fn stop_units(
        &self,
        until: Instant,
        user: &str,
        names: &[String],
    ) -> Result<(), Stop> {
        if names.is_empty() {
            return Ok(());
        }
        let mut args = vec!["stop"];
        args.extend(names.iter().map(String::as_str));
        self.manager(until, UNIT, user, &args)
            .map_err(|failed| internal(brief("systemctl stop", &failed)))?;
        Ok(())
    }

    /// Stops units, and takes them away, now and for the next start of the server.
    fn drop_units(&self, until: Instant, user: &str, names: &[String]) -> Result<(), Stop> {
        if names.is_empty() {
            return Ok(());
        }
        self.stop_units(until, user, names)?;
        let all: Vec<&str> = names.iter().map(String::as_str).collect();
        self.all_at_boot(until, &all, false)?;
        // A unit that failed is remembered, also when its file is gone.
        let mut args = vec!["reset-failed"];
        args.extend_from_slice(&all);
        let _ = self.manager(until, SHORT, user, &args);
        for name in names {
            self.delete_unit(name, user);
        }
        self.reload(until, user)
    }

    /// Takes away what belongs to a first check.
    fn no_trial(&self, until: Instant, held: &Held) -> Result<(), Stop> {
        let mut units = self.units_of(&held.app, &held.user)?;
        // A container can have the name `check`, or `canary`. That of 0.1.0's first check has only one word there.
        let canary = format!("starwalk-{}.canary.service", held.app);
        let today = matches!(held.before, Before::Version(_));
        units.retain(|name| is_trial(&held.app, name) || (!today && *name == canary));
        self.drop_units(until, &held.user, &units)?;
        self.drop_logs(&held.user, |name| name.ends_with(CHECK));
        self.drop_trial_network(until, &held.user);
        Ok(())
    }

    /// Writes the units of a version. Only root and the app's user can read them.
    fn write_units(&self, run: Run<'_>) -> Result<Vec<String>, Stop> {
        let Run { held, version, .. } = run;
        let (_, gid) = self
            .account(&held.user)
            .ok_or_else(|| internal("the app has no user"))?;
        let place = Place {
            app: &held.app,
            user: &held.user,
            generation: version.generation,
            policy: &held.policy,
            ports: &version.ports,
            trial: run.trial,
        };
        let mut names = Vec::new();
        for one in &version.deploy.containers {
            let text = container::unit(&place, &version.deploy, one, digest_of(version, one)?)
                .map_err(|why| internal(format!("no unit for {}: {why:?}", one.name)))?;
            let name = run.unit(&one.name);
            if let Some(there) = self.read_unit(&name)?
                && !unit::belongs_to(&there, &held.user)
            {
                return Err(internal(format!("{name} belongs to another app")));
            }
            let owner = Owner { gid, ..self.root };
            let path = self.folders.units.join(&name);
            sw_files::replace(&path, None, text.as_bytes(), 0o640, owner)
                .map_err(|error| internal(format!("cannot write {name}: {error}")))?;
            names.push(name);
        }
        Ok(names)
    }

    /// Makes the units of a version the only ones of the app, and has them start with the server. Nothing of the app may
    /// run.
    fn put_in_place(&self, until: Instant, run: Run<'_>) -> Result<(), Stop> {
        let user = run.held.user.as_str();
        let mut gone = self.units_of(&run.held.app, user)?;
        gone.retain(|name| {
            let mut all = run.deploy().containers.iter();
            !all.any(|one| run.unit(&one.name) == *name)
        });
        self.drop_units(until, user, &gone)?;
        self.write_units(run)?;
        self.reload(until, user)?;
        let units = |once: bool| -> Vec<String> {
            let all = run.deploy().containers.iter().filter(|c| c.once == once);
            all.map(|one| run.unit(&one.name)).collect()
        };
        // One that runs once now may have been one that stays.
        let (once, staying) = (units(true), units(false));
        let once: Vec<&str> = once.iter().map(String::as_str).collect();
        self.all_at_boot(until, &once, false)?;
        let staying: Vec<&str> = staying.iter().map(String::as_str).collect();
        self.all_at_boot(until, &staying, true)
    }

    /// The port of a page that opens in the home network is in the filter before anybody listens there (C9 9.4). The
    /// filter reads it from the unit, so this comes after [`Apps::put_in_place`] and before the start.
    fn guard(&self, run: Run<'_>, around: &Around<'_>) -> Result<(), Stop> {
        if !run.deploy().open_home || self.keep_filter(&(around.order)()) {
            return Ok(());
        }
        Err(Stop {
            outcome: Outcome::NO_FILTER,
            why: "the port of the page cannot be guarded".to_owned(),
        })
    }

    /// Ends the old version, so that its ports are free.
    fn end_old(&self, until: Instant, change: &Change, around: &Around<'_>) -> Result<(), Stop> {
        let Held {
            app, user, before, ..
        } = &change.held;
        self.stop_units(until, user, &self.units_of(app, user)?)?;
        if matches!(before, Before::Of010) {
            let name = self.own_unit(app, user)?;
            self.take_down(until, user, &name)?;
            // From now on it is an app of today: behind the filter, and in the slice of all apps.
            if !self.keep_filter(&(around.order)()) {
                return Err(Stop {
                    outcome: Outcome::NO_FILTER,
                    why: "the filter between the apps and this server is not there".to_owned(),
                });
            }
            self.anew(until, user)?;
        }
        Ok(())
    }

    /// Starts the manager of an app's user anew, with root's settings as they are now.
    fn anew(&self, until: Instant, user: &str) -> Result<(), Stop> {
        let (uid, _) = self
            .account(user)
            .ok_or_else(|| internal("the app has no user"))?;
        let service = format!("user@{uid}.service");
        self.run_program(
            until,
            START,
            "/usr/bin/systemctl",
            &["restart", service.as_str()],
        )
        .map_err(|failed| internal(brief("restart of the user's manager", &failed)))?;
        self.start_manager(until, user)
    }

    /// Starts the containers of a version in their order and waits until each is healthy. It says how each one was then.
    /// `started` is called when all have been started.
    fn start_all(
        &self,
        until: Instant,
        run: Run<'_>,
        started: &dyn Fn(),
    ) -> Result<BTreeMap<String, Well>, Trouble> {
        let mut since: BTreeMap<&str, Instant> = BTreeMap::new();
        let mut well = BTreeMap::new();
        let mut order = run.order()?;
        order.retain(|one| run.once || !one.once);
        for one in order {
            for Need {
                container,
                until: what,
            } in &one.needs
            {
                // One that runs once has ended when its start is over.
                if *what != Until::Healthy || well.contains_key(container) {
                    continue;
                }
                let needed = run.deploy().container(container);
                if let (Some(needed), Some(from)) = (needed, since.get(container.as_str())) {
                    well.insert(container.clone(), self.get_well(until, run, needed, *from)?);
                }
            }
            since.insert(&one.name, Instant::now());
            if let Err(failed) = self.start_unit(until, &run.held.user, &run.unit(&one.name)) {
                (self.log)(&brief("systemctl start", &failed));
                return Err(Trouble::With(one.name.clone(), "start_failed"));
            }
        }
        started();
        for one in run.staying()? {
            if let Some(from) = since.get(one.name.as_str())
                && !well.contains_key(&one.name)
            {
                well.insert(one.name.clone(), self.get_well(until, run, one, *from)?);
            }
        }
        Ok(well)
    }

    fn start_unit(&self, until: Instant, user: &str, name: &str) -> Result<(), Failed> {
        let _ = self.manager(until, SHORT, user, &["reset-failed", name]);
        self.manager(until, UNIT, user, &["start", name])?;
        Ok(())
    }

    /// Waits until a container is healthy. One that ended is seen at once.
    fn get_well(
        &self,
        until: Instant,
        run: Run<'_>,
        one: &Container,
        from: Instant,
    ) -> Result<Well, Trouble> {
        let bad = || Trouble::With(one.name.clone(), "health_failed");
        let user = run.held.user.as_str();
        let name = run.unit(&one.name);
        let wait = Duration::from_secs(u64::from(one.health_wait.unwrap_or(HEALTH_WAIT)));
        // C2 3.1 step 4: a failure of the second check is found quickly.
        let known = run.took.and_then(|took| took.get(&one.name));
        let within = known.map_or(wait, |well| (well.took + self.steady).min(wait));
        let last = until.min(from + within);
        let mut steady: Option<(Instant, u32)> = None;
        let mut asks = None;
        loop {
            match self.now(until, user, &name) {
                Ok(Now::Runs(restarts)) => {
                    if steady.is_none_or(|(_, before)| before != restarts) {
                        steady = Some((Instant::now(), restarts));
                    }
                    if asks.is_none() {
                        asks = self.asks(until, run, one);
                    }
                    let well = match asks {
                        Some(true) => self.is_well(last, run, one),
                        Some(false) => {
                            steady.is_some_and(|(from, _)| from.elapsed() >= self.steady)
                        }
                        None => false,
                    };
                    if well {
                        let took = from.elapsed();
                        return Ok(Well { took, restarts });
                    }
                }
                Ok(Now::Starts) => steady = None,
                Ok(Now::Ended) => return Err(bad()),
                Err(failed) => {
                    (self.log)(&brief("systemctl show", &failed));
                    steady = None;
                }
            }
            // One that only has to run for a while needs that while, whatever the approval says.
            let last = match asks {
                Some(false) => last.max(from + self.steady * 2).min(until),
                _ => last,
            };
            if Instant::now() + self.pause() >= last {
                return Err(bad());
            }
            sleep(self.pause());
        }
    }

    /// Between two checks while a container starts: 2 seconds (C2 3.10).
    fn pause(&self) -> Duration {
        self.steady / 5
    }

    /// Whether there is something to ask of a container. If not, it only has to run for a while. `None` when nobody can
    /// say it now.
    fn asks(&self, until: Instant, run: Run<'_>, one: &Container) -> Option<bool> {
        match one.health {
            None | Some(Health::Running) => Some(false),
            Some(Health::Image) => {
                let format = "{{if .Config.Healthcheck}}{{.Config.Healthcheck.Test}}{{end}}";
                let name = container::name_of(one, run.trial);
                let args = ["container", "inspect", "--format", format, &name];
                let said = self.podman(until, SHORT, &run.held.user, &args).ok()?;
                let said = String::from_utf8_lossy(&said);
                let said = said.trim();
                Some(!matches!(said, "" | "[]" | "[NONE]"))
            }
            Some(_) => Some(true),
        }
    }

    /// One question to a container.
    fn is_well(&self, until: Instant, run: Run<'_>, one: &Container) -> bool {
        let user = run.held.user.as_str();
        let name = container::name_of(one, run.trial);
        let done = match &one.health {
            Some(Health::Image) => {
                let args = ["healthcheck", "run", &name];
                self.podman(until, ONE_CHECK, user, &args).map(|_| ())
            }
            Some(Health::Run(words)) => {
                let mut args = vec!["exec", name.as_str()];
                args.extend(words.iter().map(String::as_str));
                self.podman(until, ONE_CHECK, user, &args).map(|_| ())
            }
            Some(Health::Tcp(port)) => self.ask(until, run, one, *port, None),
            Some(Health::Http(port, path)) => self.ask(until, run, one, *port, Some(path)),
            None | Some(Health::Running) => Ok(()),
            // Refused before anything began.
            Some(Health::Kept) => return false,
        };
        done.is_ok()
    }

    /// Asks a port of a container in the app's own network. The program that asks runs as the app's user.
    fn ask(
        &self,
        until: Instant,
        run: Run<'_>,
        one: &Container,
        port: u16,
        path: Option<&str>,
    ) -> Result<(), Failed> {
        let user = run.held.user.as_str();
        let owner = container::owner_of(run.deploy(), one).unwrap_or(one);
        let name = container::name_of(owner, run.trial);
        let format = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}";
        let args = ["container", "inspect", "--format", format, &name];
        let said = self.podman(until, SHORT, user, &args)?;
        // It is from the app's user, so it is an address or nothing.
        let address = String::from_utf8_lossy(&said).trim().parse::<Ipv4Addr>();
        let address = address.map_err(|_| Failed {
            status: None,
            said: "the container has no address".to_owned(),
        })?;
        let program = self.folders.lib.join("starwalk-node-priv");
        let (program, address) = (program.display().to_string(), address.to_string());
        let port = port.to_string();
        let mut args = vec![
            "unshare",
            "--rootless-netns",
            &program,
            "ask",
            &address,
            &port,
        ];
        args.extend(path);
        self.podman(until, ONE_CHECK, user, &args).map(|_| ())
    }

    /// C2 3.1 step 4: each container is healthy a second time, and none has restarted since the first.
    fn once_more(
        &self,
        until: Instant,
        run: Run<'_>,
        first: &BTreeMap<String, Well>,
    ) -> Result<(), Trouble> {
        let user = run.held.user.as_str();
        let staying = run.staying()?;
        let restarts = |one: &Container| match self.now(until, user, &run.unit(&one.name)) {
            Ok(Now::Runs(restarts)) => Some(restarts),
            _ => None,
        };
        sleep(self.pause());
        for one in &staying {
            let before = first.get(&one.name).map(|well| well.restarts);
            let asks = self.asks(until, run, one);
            let well = asks.is_some_and(|asks| !asks || self.is_well(until, run, one));
            if !well || before.is_none() || restarts(one) != before {
                return Err(Trouble::With(one.name.clone(), "health_failed"));
            }
        }
        Ok(())
    }

    /// Nothing of a version that was just put in place starts, now or with the server.
    fn rest(&self, until: Instant, run: Run<'_>) -> Result<(), Stop> {
        let units: Vec<String> = run.staying()?.iter().map(|c| run.unit(&c.name)).collect();
        let units: Vec<&str> = units.iter().map(String::as_str).collect();
        self.all_at_boot(until, &units, false)
    }

    /// `start`, `stop` or `restart` of an app of today. The version is the one that is there.
    pub fn daily(&self, held: &Held, verb: Action, around: &Around<'_>) -> Ended {
        let until = Instant::now() + held.daily_steps();
        let trouble = match self.daily_steps(until, held, verb, around) {
            Ok(()) => return Outcome::APPLIED.into(),
            Err(trouble) => trouble,
        };
        let (code, container) = self.told(&held.app, trouble);
        // An app that nobody had stopped has nothing to go back to: it is this version that should run. All of it is
        // started, and systemd goes on trying.
        let result = if verb != Action::Stop && !held.stopped {
            self.start_rest(until, held);
            "failed"
        } else {
            (around.step)(Step::Back);
            if self.way_back(held, true, around) {
                "rolled_back"
            } else {
                "failed"
            }
        };
        Ended {
            outcome: Outcome { result, code },
            container,
        }
    }

    fn daily_steps(
        &self,
        until: Instant,
        held: &Held,
        verb: Action,
        around: &Around<'_>,
    ) -> Result<(), Trouble> {
        let Held { app, user, .. } = held;
        let run = daily_run(held)?;
        if verb != Action::Stop {
            // Before the stop: a restart does not end an app that could not start again.
            self.can_begin(app, run.staying()?.into_iter())?;
        }
        self.start_manager(until, user)?;
        if verb == Action::Stop {
            // Off for the next start of the server first: a crash in between leaves it as people want it.
            self.rest(until, run)?;
        }
        self.stop_units(until, user, &self.units_of(app, user)?)?;
        match verb {
            Action::Stop => return Ok(()),
            Action::Start | Action::Restart => {}
            _ => return Err(internal("an action that is not known here").into()),
        }
        // Written anew from what people approved, with the templates of this build.
        self.put_in_place(until, run)?;
        self.guard(run, around)?;
        let well = self.start_all(until, run, &|| (around.step)(Step::Check))?;
        self.once_more(until, run, &well)
    }

    /// Starts what a start that failed has not reached.
    fn start_rest(&self, until: Instant, held: &Held) {
        let staying = daily_run(held).and_then(|run| Ok((run, run.staying()?)));
        let Ok((run, staying)) = staying else {
            return;
        };
        for one in staying {
            let unit = run.unit(&one.name);
            if matches!(self.now(until, &held.user, &unit), Ok(Now::Ended))
                && let Err(failed) = self.start_unit(until, &held.user, &unit)
            {
                (self.log)(&brief("systemctl start", &failed));
            }
        }
    }

    /// Stops everything of an app whose approval nobody can read, now and for the next start of the server.
    pub(crate) fn stop_by_units(&self, until: Instant, app: &str, user: &str) -> Result<(), Stop> {
        if !is_app_user(user) {
            return Err(internal("not the name of an app's user"));
        }
        let units = self.units_of(app, user)?;
        if units.is_empty() {
            return Err(internal(format!("{app} has no unit")));
        }
        let names: Vec<&str> = units.iter().map(String::as_str).collect();
        self.all_at_boot(until, &names, false)?;
        self.stop_units(until, user, &units)
    }

    /// What went wrong, in the log and for the receipt.
    fn told(&self, app: &str, trouble: Trouble) -> (&'static str, Option<String>) {
        match trouble {
            Trouble::With(container, code) => {
                (self.log)(&format!("{app}: {container}: {code}"));
                (code, Some(container))
            }
            Trouble::Else(stop) => {
                (self.log)(&format!("{app}: {}", stop.why));
                (stop.outcome.code, None)
            }
        }
    }

    /// After a change that worked: takes away what only the old version needed. The new one runs, so nothing here can make
    /// the change fail. The images of `undo` stay.
    ///
    /// It comes after the receipt is on the disk, and never before: without a receipt a crash brings the old version
    /// back, and that needs all of this. It can be run again, and it also takes away what an earlier one left.
    pub fn tidy(&self, app: &str, user: &str, policy: &Policy, new: &Version, undo: &[[u8; 32]]) {
        let until = Instant::now() + BACK;
        let say = |done: Result<(), Stop>| {
            if let Err(stop) = done {
                (self.log)(&format!("{app}: {}", stop.why));
            }
        };
        if !is_app_user(user) {
            return;
        }
        if let Some((uid, _)) = self.account(user) {
            if let Ok(old) = self.own_unit(app, user) {
                let slice = format!("user-{uid}.slice");
                let args = ["revert", slice.as_str()];
                let done = self.run_program(until, SHORT, "/usr/bin/systemctl", &args);
                say(done
                    .map(|_| ())
                    .map_err(|failed| internal(brief("systemctl revert", &failed))));
                // The last of 0.1.0, because it says that there was something of it.
                self.delete_unit(&old, user);
                say(self.reload(until, user));
            }
            say(self.limit(until, uid, bounds::of(policy, &new.deploy, false)));
        }
        say(self.drop_containers(until, user, &new.deploy));
        // Nobody can ask for the log of a container that the app does not have any more. No container has a dot in its
        // name.
        self.drop_logs(user, |name| {
            let container = name.split('.').next().unwrap_or(name);
            new.deploy.container(container).is_none()
        });
        say(self.drop_settings(until, user, &[new.generation]));
        let digests = new.digests.values().chain(undo);
        let digests: Vec<[u8; 32]> = digests.copied().collect();
        say(self.keep_images(until, user, &digests));
    }

    /// Removes the containers that are none of this version. Each goes when it ends, but one that a power cut left behind
    /// stays when nothing starts under its name again, and holds its image.
    fn drop_containers(&self, until: Instant, user: &str, deploy: &Deploy) -> Result<(), Stop> {
        let failed = |failed: Failed| internal(brief("podman ps", &failed));
        let list = [
            "ps",
            "--all",
            "--no-trunc",
            "--format",
            "{{.ID}} {{.Names}}",
        ];
        let said = self.podman(until, SHORT, user, &list).map_err(failed)?;
        let said = String::from_utf8_lossy(&said);
        let all = said.lines().filter_map(|line| line.trim().split_once(' '));
        for (id, name) in all {
            if !is_id(id) || deploy.container(name).is_some() {
                continue;
            }
            let args = ["rm", "--force", "--time=0", id];
            if let Err(failed) = self.podman(until, SHORT, user, &args) {
                (self.log)(&brief("podman rm", &failed));
            }
        }
        Ok(())
    }

    /// Removes the images of this app that are none of these. Podman refuses it for one that a container runs.
    fn keep_images(&self, until: Instant, user: &str, keep: &[[u8; 32]]) -> Result<(), Stop> {
        let failed = |failed: Failed| internal(brief("podman image", &failed));
        let list = ["image", "ls", "--quiet", "--no-trunc"];
        let said = self.podman(until, SHORT, user, &list).map_err(failed)?;
        let said = String::from_utf8_lossy(&said);
        let ids: BTreeSet<&str> = said.lines().map(str::trim).filter(|id| is_id(id)).collect();
        for id in ids {
            let look = [
                "image",
                "inspect",
                "--format",
                "{{.Digest}} {{.RepoDigests}}",
                id,
            ];
            let said = self.podman(until, SHORT, user, &look).map_err(failed)?;
            let said = String::from_utf8_lossy(&said);
            let mut keep = keep.iter();
            if keep.any(|digest| is_among(&said, &format!("sha256:{}", hex(digest)))) {
                continue;
            }
            if let Err(failed) = self.podman(until, SHORT, user, &["image", "rm", id]) {
                (self.log)(&brief("podman image rm", &failed));
            }
        }
        Ok(())
    }

    /// Brings an app back to how it was before a change, from any point of it, and says whether it is so now. Before the
    /// switch the old version was not touched, and only what the change made is taken away.
    pub fn way_back(&self, held: &Held, switched: bool, around: &Around<'_>) -> bool {
        let until = Instant::now() + held.limit();
        self.go_back(until, held, switched, around)
            .unwrap_or_else(|stop| {
                (self.log)(&format!("{}: {}", held.app, stop.why));
                false
            })
    }

    fn go_back(
        &self,
        until: Instant,
        held: &Held,
        switched: bool,
        around: &Around<'_>,
    ) -> Result<bool, Stop> {
        let Held { app, user, .. } = held;
        if !is_app_user(user) {
            return Err(internal("not the name of an app's user"));
        }
        let Some((uid, _)) = self.account(user) else {
            // It was not even made. An app that ran has a user.
            return Ok(matches!(held.before, Before::Nothing));
        };
        if matches!(held.before, Before::Nothing) {
            // Its manager may not have started yet, and it starts below root's limits.
            self.limit(until, uid, Bound::default())?;
            // Without the filter it does not start at all, so there is nothing in it to take away.
            let service = format!("user@{uid}.service");
            let args = ["is-active", "--quiet", service.as_str()];
            let runs = self.run_program(until, SHORT, "/usr/bin/systemctl", &args);
            if runs.is_err() && !self.keep_filter(&(around.order)()) {
                return Ok(true);
            }
        }
        self.start_manager(until, user)?;
        self.no_trial(until, held)?;
        if let Before::Version(_) = held.before {
            if switched {
                self.stop_units(until, user, &self.units_of(app, user)?)?;
            }
            // Only now, when nothing of the new version runs: the lower limit could end the old one otherwise.
            let old = self.bound_of(held)?.unwrap_or_default();
            self.limit(until, uid, old)?;
        }
        let back = match &held.before {
            Before::Nothing => {
                self.drop_units(until, user, &self.units_of(app, user)?)?;
                true
            }
            Before::Version(version) if switched => {
                self.old_version(until, held, version, around)?
            }
            Before::Version(_) => true,
            Before::Of010 => self.old_app(until, held, uid, switched, around)?,
        };
        let keep: Vec<u32> = match &held.before {
            Before::Version(version) => vec![version.generation],
            Before::Nothing | Before::Of010 => Vec::new(),
        };
        self.drop_settings(until, user, &keep)?;
        let mut images = held.digests();
        images.extend_from_slice(&held.undo);
        if matches!(held.before, Before::Of010) {
            let name = self.own_unit(app, user)?;
            let image = unit::image_of(&self.read_unit(&name)?.unwrap_or_default());
            images.extend(image.map(|image| image.digest));
        }
        if keep.is_empty() {
            // No version of today is left that could be in it.
            let _ = self.podman(until, SHORT, user, &["network", "rm", "--force", NETWORK]);
        }
        self.keep_images(until, user, &images)?;
        Ok(back)
    }

    /// The version of today that ran before, from its approval. Nothing of the app runs.
    fn old_version(
        &self,
        until: Instant,
        held: &Held,
        version: &Version,
        around: &Around<'_>,
    ) -> Result<bool, Stop> {
        let user = held.user.as_str();
        let run = Run {
            held,
            version,
            trial: false,
            took: None,
            once: false,
        };
        self.put_in_place(until, run)?;
        // It ran before, and that nobody can guard its port is said. It is better than no app.
        let _ = self.guard(run, around);
        if held.stopped {
            self.rest(until, run)?;
            return Ok(true);
        }
        let staying = run.staying()?;
        let mut back = true;
        let mut since: BTreeMap<&str, Instant> = BTreeMap::new();
        for one in &staying {
            for need in one.needs.iter().filter(|need| need.until == Until::Healthy) {
                let needed = run.deploy().container(&need.container);
                if let (Some(needed), Some(from)) = (needed, since.get(need.container.as_str())) {
                    // It waits for it as always, and starts all the same: people approved this version.
                    let _ = self.get_well(until, run, needed, *from);
                }
            }
            since.insert(&one.name, Instant::now());
            if let Err(failed) = self.start_unit(until, user, &run.unit(&one.name)) {
                (self.log)(&brief("systemctl start", &failed));
                back = false;
            }
        }
        sleep(self.pause());
        let ended = |one: &&Container| {
            let now = self.now(until, user, &run.unit(&one.name));
            matches!(now, Ok(Now::Ended) | Err(_))
        };
        Ok(back && !staying.iter().any(ended))
    }

    /// The app of 0.1.0, with its own unit, its own slice and its own bound.
    fn old_app(
        &self,
        until: Instant,
        held: &Held,
        uid: u32,
        switched: bool,
        around: &Around<'_>,
    ) -> Result<bool, Stop> {
        let Held { app, user, .. } = held;
        self.drop_units(until, user, &self.units_of(app, user)?)?;
        let path = self.folders.system.join(bounds::manager_file(uid));
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(internal(format!(
                    "cannot remove the limits of user {uid}: {error}"
                )));
            }
        }
        self.run_program(until, SHORT, "/usr/bin/systemctl", &["daemon-reload"])
            .map_err(|failed| internal(brief("daemon-reload", &failed)))?;
        let service = format!("user@{uid}.service");
        let mut args = vec!["set-property", "--runtime", &service];
        let none = bounds::now(Bound::default());
        args.extend(none.iter().map(String::as_str));
        self.run_program(until, SHORT, "/usr/bin/systemctl", &args)
            .map_err(|failed| internal(brief("set-property", &failed)))?;
        crate::actions::Actions::settle(self, app, user);
        // It was let through before, and an app of 0.1.0 may need that to start.
        let mut order = (around.order)();
        order.let_through.push(user.clone());
        // It ran without a filter before. When there is none, that is said, and it comes back all the same.
        let _ = self.keep_filter(&order);
        // After a restart of the server its manager stands in the slice of all apps, also when nothing was switched.
        let moved = self.folders.groups.join(format!(
            "starwalk.slice/{}/user@{uid}.service",
            bounds::SLICE
        ));
        if !switched && !moved.exists() {
            return Ok(true);
        }
        self.anew(until, user)?;
        self.bring_back(app, user, held.stopped)
    }
}

/// The version that is there, as `start`, `stop` and `restart` see it.
fn daily_run(held: &Held) -> Result<Run<'_>, Stop> {
    let Before::Version(version) = &held.before else {
        return Err(internal("nobody said what this app is"));
    };
    Ok(Run {
        held,
        version,
        trial: false,
        took: None,
        once: false,
    })
}

/// Whether a unit of this app is the first check of a container: `starwalk-<app>.<container>.check.service`.
fn is_trial(app: &str, unit: &str) -> bool {
    let rest = unit.strip_prefix("starwalk-");
    let rest = rest.and_then(|rest| rest.strip_prefix(app)?.strip_prefix('.'));
    let container = rest.and_then(|rest| rest.strip_suffix(".check.service"));
    container.is_some_and(|container| !container.is_empty())
}

fn digest_of<'a>(version: &'a Version, one: &Container) -> Result<&'a [u8; 32], Stop> {
    let digest = version.digests.get(&one.name);
    digest.ok_or_else(|| internal(format!("nobody said what {} starts", one.name)))
}

/// The id of an image as Podman writes it. The list comes from the app's user, and a word of it becomes an argument.
fn is_id(word: &str) -> bool {
    let hex = word.strip_prefix("sha256:").unwrap_or(word);
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
