//! A server in a folder of its own, for the tests of the helper: real sockets and real files, with the clock, the
//! system and what runs under the test's control. It is a new one, or one that had 0.1.0 before.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    dead_code,
    unreachable_pub
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

use starwalk_node_priv::actions::{Outcome, Running};
use starwalk_node_priv::client::{self, AGENT_SOCKET, ROOT_SOCKET};
use starwalk_node_priv::deploy::{self, Ended, Held, Version};
use starwalk_node_priv::filter::Order;
use starwalk_node_priv::layout::{Layout, Owner};
use starwalk_node_priv::load::Reading;
use starwalk_node_priv::logs::{self, Places};
use starwalk_node_priv::runs::{Job, Runs};
use starwalk_node_priv::seen::{Readings, Seen, Spot};
use starwalk_node_priv::server::{self, Handle, Options, Timing};
use starwalk_node_priv::system::{NodeFacts, System};
use starwalk_node_priv::unit::{APP_TEMPLATE, Network, Values, render};
use starwalk_node_priv::versions::Registry;
use starwalk_node_priv::walls::Walls;
use sw_docs::hcall::Direction;
use sw_docs::policy::{Environment as OldEnvironment, Policy as OldPolicy, Signer, Star};
use sw_docs::v2::approval::{Approval, Ask, Change, OfApp};
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::click::{Click, Target};
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::lookup::{About, Ask as Question, Lookup, Miss, Outcome as Ending, Said};
use sw_docs::v2::nodestate::NodeState;
use sw_docs::v2::policy::{Click as Allowed, Policy};
use sw_docs::v2::receipt::{Kind, Receipt};
use sw_docs::v2::report::{App, Report};
use sw_docs::v2::wire::Parts;
use sw_docs::v2::{Action, Step};
use sw_docs::{OwnerFile, nodestate::app_user};
use sw_sig::{Namespace, Require, sha256, verify};
use sw_testkit::TestKey;
use sw_testkit::before::{App as OldApp, Before};
use sw_text::InnerPort;

pub const NODE: &str = "app-1";
pub const START: u64 = 1_800_000_000;
/// The apps that 0.1.0 leaves, with their ports.
pub const APPS: [&str; 3] = ["blog", "shop", "wiki"];

/// Written over a file the next time the clock is asked and the file holds this.
pub struct Meanwhile {
    pub file: PathBuf,
    pub holds: Vec<u8>,
    pub new: Vec<u8>,
}

pub struct TestSystem {
    pub now: AtomicU64,
    pub synced: AtomicBool,
    /// The hour of the day where the server stands.
    pub hour: AtomicU32,
    /// The user that every caller has.
    pub peer: AtomicU32,
    pub agent_starts: AtomicUsize,
    /// What somebody does to a file while the helper works.
    pub meanwhile: Mutex<Option<Meanwhile>>,
}

impl System for TestSystem {
    fn now(&self) -> u64 {
        let mut meanwhile = self.meanwhile.lock().unwrap();
        if let Some(change) = &*meanwhile
            && fs::read(&change.file).is_ok_and(|bytes| bytes == change.holds)
        {
            fs::write(&change.file, &change.new).unwrap();
            *meanwhile = None;
        }
        self.now.load(Ordering::SeqCst)
    }

    fn clock_synced(&self) -> bool {
        self.synced.load(Ordering::SeqCst)
    }

    fn hour(&self) -> Option<u32> {
        Some(self.hour.load(Ordering::SeqCst))
    }

    fn peer_uid(&self, _stream: &UnixStream) -> Option<u32> {
        Some(self.peer.load(Ordering::SeqCst))
    }

    fn facts(&self) -> NodeFacts {
        NodeFacts {
            uptime: 100,
            os: "Debian GNU/Linux 13 (trixie)".to_owned(),
            kernel: "6.12.48-amd64".to_owned(),
            arch: "x86_64".to_owned(),
            runtime: "Podman 5.4.2, rootless".to_owned(),
            cpu_percent: 3,
            memory_percent: 40,
            disk_percent: 12,
            cores: 4,
            memory_mb: 7941,
            disk_free_mb: 41_000,
            docker: true,
        }
    }

    fn start_agent(&self) -> std::io::Result<()> {
        self.agent_starts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// What runs on the server: it outlives every helper, as the apps do.
#[derive(Default)]
pub struct Ground {
    pub up: Mutex<BTreeMap<String, bool>>,
    /// Everything the helpers asked of it, in order.
    pub asked: Mutex<Vec<String>>,
    /// The step before which an action waits, until the gate opens.
    pub shut: Mutex<Option<Step>>,
    pub opened: Condvar,
    /// How many actions wait at the gate.
    pub waiting: AtomicUsize,
    /// Apps that do not start.
    pub broken: Mutex<BTreeSet<String>>,
    /// What the kernel has counted for the container of an app.
    pub loads: Mutex<BTreeMap<String, Reading>>,
    /// The homes of the apps' users, for their logs.
    pub homes: Mutex<PathBuf>,
    /// The apps whose log files were looked after, each time.
    pub named: Mutex<Vec<String>>,
    /// What the reader of a log says instead of what is in the files.
    pub said: Mutex<Option<Vec<u8>>>,
    /// The filter cannot be loaded.
    pub no_filter: AtomicBool,
    /// What was asked last for what stands around the apps: the memory, and the users that are let through.
    pub walls: Mutex<(u32, Vec<String>)>,
    /// The card of the home network that was asked for last.
    pub home_card: Mutex<Option<String>>,
    /// The address at home, the pages that open there, and another firewall.
    pub stands: Mutex<Walls>,
    /// Apps whose next version fails in the first check, beside what runs.
    pub broken_beside: Mutex<BTreeSet<String>>,
    /// Apps that do not come back.
    pub lost: Mutex<BTreeSet<String>>,
    /// Every change that the helpers asked for, with the users that were let through at each moment that asks for them.
    pub changes: Mutex<Vec<deploy::Change>>,
    pub let_through: Mutex<Vec<Vec<String>>>,
    /// What each app was brought back to, and whether it had been switched.
    pub brought_back: Mutex<Vec<(Held, bool)>>,
    /// The versions for which the old things were taken away.
    pub tidied: Mutex<Vec<Version>>,
    /// The contents that were kept for `undo` each time.
    pub kept_for_undo: Mutex<Vec<Vec<[u8; 32]>>>,
    /// The registry gives something else under a name than it says.
    pub other_content: AtomicBool,
    /// The users of apps that have data on the server.
    pub data: Mutex<BTreeSet<String>>,
    /// The gate before the old things are taken away.
    pub shut_tidy: AtomicBool,
    /// One more for each helper that died. Its workers do nothing after that.
    pub lives: AtomicUsize,
}

/// The containers of an app, each with its unit as the stand-in names it.
fn parts(spot: &Spot) -> Vec<(String, String)> {
    let unit = |container: &String| match spot.form {
        1 => spot.app.clone(),
        _ => format!("{}.{container}", spot.app),
    };
    let containers = spot.containers.iter();
    containers.map(|one| (one.clone(), unit(one))).collect()
}

impl Ground {
    pub fn shut(&self, at: Step) {
        *self.shut.lock().unwrap() = Some(at);
    }

    pub fn open(&self) {
        *self.shut.lock().unwrap() = None;
        self.opened.notify_all();
    }

    pub fn pass(&self, step: Step) {
        let mut shut = self.shut.lock().unwrap();
        if *shut == Some(step) {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            while *shut == Some(step) {
                shut = self.opened.wait(shut).unwrap();
            }
            self.waiting.fetch_sub(1, Ordering::SeqCst);
        }
    }

    pub fn is_up(&self, app: &str) -> bool {
        self.up.lock().unwrap().get(app) == Some(&true)
    }

    pub fn set(&self, app: &str, up: bool) {
        self.up.lock().unwrap().insert(app.to_owned(), up);
    }

    /// Nothing of this app is there any more, not even a unit.
    pub fn forget(&self, app: &str) {
        self.up.lock().unwrap().remove(app);
    }

    pub fn note(&self, what: String) {
        self.asked.lock().unwrap().push(what);
    }

    pub fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }

    /// How a unit is, by its name without `starwalk-`: the app, or the app and the container.
    pub fn see(&self, unit: &str) -> Option<Running> {
        let up = *self.up.lock().unwrap().get(unit)?;
        Some(Running {
            state: if up { "running" } else { "failed" },
            since: START - 50,
            restarts: 0,
        })
    }
}

/// The units of a version, and whether each of them stays.
fn units(app: &str, version: &Version) -> Vec<(String, bool)> {
    let containers = version.deploy.containers.iter();
    containers
        .map(|one| (format!("{app}.{}", one.name), !one.once))
        .collect()
}

impl Ground {
    /// Puts what there was before in the place of whatever is there.
    fn put_back(&self, held: &Held, tried: Option<&Version>) {
        let mut up = self.up.lock().unwrap();
        let is_part = |unit: &String| {
            unit.strip_prefix(&held.app)
                .is_some_and(|r| r.starts_with('.'))
        };
        if tried.is_none() || !matches!(held.before, deploy::Before::Version(_)) {
            up.retain(|unit, _| !is_part(unit));
        }
        match &held.before {
            deploy::Before::Nothing => {}
            deploy::Before::Of010 => {
                up.insert(held.app.clone(), !held.stopped);
            }
            deploy::Before::Version(version) => {
                up.retain(|unit, _| !is_part(unit));
                for (unit, stays) in units(&held.app, version) {
                    up.insert(unit, stays && !held.stopped);
                }
            }
        }
    }

    fn change(&self, change: &deploy::Change, around: &deploy::Around<'_>) -> Ended {
        let life = self.lives.load(Ordering::SeqCst);
        // A helper that died does nothing any more.
        let dead = |step| {
            self.pass(step);
            self.lives.load(Ordering::SeqCst) != life
        };
        let deploy::Change { held, new, .. } = change;
        let app = held.app.as_str();
        self.note(format!("deploy {app} {}", new.generation));
        self.changes.lock().unwrap().push(change.clone());
        let ask = || {
            let open = (around.order)().let_through;
            self.let_through.lock().unwrap().push(open);
        };
        ask();
        let fails = |code| Ended {
            outcome: Outcome {
                result: match held.before {
                    deploy::Before::Nothing => "failed",
                    _ => "rolled_back",
                },
                code,
            },
            container: Some(new.deploy.containers[0].name.clone()),
        };
        if dead(Step::Fetch) {
            return Outcome::STOPPED.into();
        }
        if !change.by_name.is_empty() && self.other_content.load(Ordering::SeqCst) {
            return Ended {
                container: None,
                ..fails("digest_mismatch")
            };
        }
        if self.broken_beside.lock().unwrap().contains(app) {
            return fails("health_failed");
        }
        (around.step)(Step::Start);
        if dead(Step::Start) {
            return Outcome::STOPPED.into();
        }
        let part = format!("{app}.");
        for (unit, up) in self.up.lock().unwrap().iter_mut() {
            if unit == app || unit.starts_with(&part) {
                *up = false;
            }
        }
        for (unit, stays) in units(app, new) {
            self.set(&unit, stays && !change.rests);
        }
        if change.rests {
            return Outcome::APPLIED.into();
        }
        (around.step)(Step::Check);
        if dead(Step::Check) {
            return Outcome::STOPPED.into();
        }
        if !self.broken.lock().unwrap().contains(app) {
            return Outcome::APPLIED.into();
        }
        (around.step)(Step::Back);
        ask();
        if dead(Step::Back) {
            return Outcome::STOPPED.into();
        }
        self.put_back(held, Some(new));
        fails("start_failed")
    }
}

impl Runs for Ground {
    fn deploy(&self, change: &deploy::Change, around: &deploy::Around<'_>) -> Ended {
        self.change(change, around)
    }

    fn way_back(&self, held: &Held, switched: bool, around: &deploy::Around<'_>) -> bool {
        let life = self.lives.load(Ordering::SeqCst);
        self.note(format!("way back {} switched={switched}", held.app));
        self.let_through
            .lock()
            .unwrap()
            .push((around.order)().let_through);
        self.pass(Step::Back);
        if self.lives.load(Ordering::SeqCst) != life
            || self.lost.lock().unwrap().contains(&held.app)
        {
            return false;
        }
        let mut back = self.brought_back.lock().unwrap();
        back.push((held.clone(), switched));
        self.put_back(held, None);
        true
    }

    fn daily(&self, held: &Held, verb: Action, around: &deploy::Around<'_>) -> Ended {
        let life = self.lives.load(Ordering::SeqCst);
        let dead = |step| {
            self.pass(step);
            self.lives.load(Ordering::SeqCst) != life
        };
        let app = held.app.as_str();
        self.note(format!("{} {app}", verb.as_str()));
        let deploy::Before::Version(version) = &held.before else {
            unreachable!("{app} is no app of today");
        };
        if dead(Step::Start) {
            return Outcome::STOPPED.into();
        }
        let up = verb != Action::Stop;
        let works = !self.broken.lock().unwrap().contains(app);
        for (unit, stays) in units(app, version) {
            self.set(&unit, stays && up && works);
        }
        if !up {
            return Outcome::APPLIED.into();
        }
        (around.step)(Step::Check);
        if dead(Step::Check) {
            return Outcome::STOPPED.into();
        }
        if works {
            return Outcome::APPLIED.into();
        }
        let outcome = if held.stopped {
            (around.step)(Step::Back);
            if dead(Step::Back) {
                return Outcome::STOPPED.into();
            }
            self.put_back(held, None);
            Outcome::NOT_RUNNING
        } else {
            Outcome::NOT_STARTED
        };
        Ended {
            outcome,
            container: Some(version.deploy.containers[0].name.clone()),
        }
    }

    fn tidy(&self, app: &str, _user: &str, _policy: &Policy, new: &Version, undo: &[[u8; 32]]) {
        let life = self.lives.load(Ordering::SeqCst);
        self.note(format!("tidy {app} {}", new.generation));
        while self.shut_tidy.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(2));
        }
        if self.lives.load(Ordering::SeqCst) != life {
            return;
        }
        self.kept_for_undo.lock().unwrap().push(undo.to_vec());
        self.tidied.lock().unwrap().push(new.clone());
        self.forget(app);
    }

    fn remove(&self, app: &str, user: &str, delete: bool) -> Outcome {
        let life = self.lives.load(Ordering::SeqCst);
        self.note(format!("remove {app} delete={delete}"));
        self.pass(Step::Start);
        if self.lives.load(Ordering::SeqCst) != life {
            return Outcome::STOPPED;
        }
        let part = format!("{app}.");
        let mut up = self.up.lock().unwrap();
        up.retain(|unit, _| unit != app && !unit.starts_with(&part));
        if self.lost.lock().unwrap().contains(app) {
            return Outcome::STOPPED;
        }
        if delete {
            self.data.lock().unwrap().remove(user);
        }
        Outcome::APPLIED
    }

    fn has_data(&self, user: &str) -> bool {
        self.data.lock().unwrap().contains(user)
    }

    fn act(&self, job: &Job, step: &dyn Fn(Step)) -> Outcome {
        self.note(format!("{} {}", job.verb.as_str(), job.app));
        self.pass(Step::Start);
        let up = job.verb != Action::Stop;
        let works = !self.broken.lock().unwrap().contains(&job.app);
        self.set(&job.app, up && works);
        if !up {
            return Outcome::APPLIED;
        }
        step(Step::Check);
        self.pass(Step::Check);
        if works {
            return Outcome::APPLIED;
        }
        if !job.stopped {
            return Outcome::NOT_STARTED;
        }
        step(Step::Back);
        self.pass(Step::Back);
        self.set(&job.app, false);
        Outcome::NOT_RUNNING
    }

    fn back(&self, app: &str, _user: &str, stopped: bool) -> bool {
        self.note(format!("back {app} stopped={stopped}"));
        self.set(app, !stopped);
        true
    }

    fn look(&self, spot: &Spot) -> Seen {
        let seen = parts(spot).into_iter();
        seen.filter_map(|(container, unit)| Some((container, self.see(&unit)?)))
            .collect()
    }

    fn load(&self, spot: &Spot) -> Readings {
        let loads = self.loads.lock().unwrap();
        let running = parts(spot).into_iter().filter(|(_, unit)| self.is_up(unit));
        running
            .filter_map(|(container, unit)| Some((container, loads.get(&unit)?.clone())))
            .collect()
    }

    fn read_log(
        &self,
        user: &str,
        form: u32,
        containers: &[&str],
        question: &[u8],
    ) -> Option<Vec<u8>> {
        self.note(format!("read-log {user} {form} {}", containers.join(" ")));
        self.pass(Step::Fetch);
        if let Some(said) = self.said.lock().unwrap().clone() {
            return Some(said);
        }
        let homes = self.homes.lock().unwrap().clone();
        let places = Places {
            home: homes.join(user),
            runtime: homes.join(format!("{user}.run")),
        };
        logs::answer(question, &places, form, containers, logs::READING).ok()
    }

    fn name_logs(&self, spot: &Spot) {
        self.named.lock().unwrap().push(spot.app.clone());
    }

    fn failed_ones(&self, user: &str) -> Vec<String> {
        let logs = self.homes.lock().unwrap().join(user).join("logs");
        let Ok(files) = fs::read_dir(logs) else {
            return Vec::new();
        };
        let names = files.map(|file| file.unwrap().file_name().into_string().unwrap());
        names
            .filter_map(|name| Some(name.strip_suffix(".failed")?.to_owned()))
            .collect()
    }

    fn settle(&self, app: &str, _user: &str) {
        self.note(format!("settle {app}"));
    }

    fn walls(&self, memory_mb: u32, order: &Order) -> Walls {
        *self.walls.lock().unwrap() = (memory_mb, order.let_through.clone());
        self.home_card.lock().unwrap().clone_from(&order.home_card);
        Walls {
            filter: !self.no_filter.load(Ordering::SeqCst),
            ..self.stands.lock().unwrap().clone()
        }
    }
}

/// The registries, as the lookup would tell of them.
#[derive(Default)]
pub struct Shelf {
    /// The content of each tag, by the source and the tag.
    pub tags: Mutex<BTreeMap<(String, String), u8>>,
    /// The ports that a content wants. One that is not here wants none.
    pub ports: Mutex<BTreeMap<u8, Vec<u16>>>,
    /// What a content says about itself, beside those ports.
    pub about: Mutex<BTreeMap<u8, About>>,
    /// What a registry says instead of an answer.
    pub trouble: Mutex<BTreeMap<String, Miss>>,
    /// The lists are too long.
    pub no_list: AtomicBool,
    /// Nobody can say which content this one has.
    pub no_digest: Mutex<Option<(String, String)>>,
    /// Every question, in order.
    pub asked: Mutex<Vec<String>>,
    /// While this is held, no question gets its answer.
    pub gate: Mutex<()>,
}

impl Shelf {
    pub fn put(&self, source: &str, tag: &str, content: u8) {
        let at = (source.to_owned(), tag.to_owned());
        self.tags.lock().unwrap().insert(at, content);
    }

    pub fn fails(&self, registry: &str, outcome: Ending, retry: Option<u32>) {
        let miss = Miss { outcome, retry };
        self.trouble
            .lock()
            .unwrap()
            .insert(registry.to_owned(), miss);
    }

    pub fn works(&self) {
        self.trouble.lock().unwrap().clear();
    }

    pub fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }
}

impl Registry for Shelf {
    fn ask(&self, question: &Lookup, _: Duration) -> Result<Said, Miss> {
        let source = question.source.to_string();
        let what = match &question.ask {
            Question::About(digest) => format!("about {source} {}", digest[0]),
            Question::Digest(tag) => format!("digest {source} {tag}"),
            Question::Tags(from) => format!("tags {source} {}", from.as_deref().unwrap_or("-")),
        };
        assert!(!question.private);
        self.asked.lock().unwrap().push(what);
        drop(self.gate.lock().unwrap());
        if let Some(miss) = self.trouble.lock().unwrap().get(&question.source.registry) {
            return Err(*miss);
        }
        let not_found = Miss {
            outcome: Ending::NotFound,
            retry: None,
        };
        let miss = |outcome| Miss {
            outcome,
            retry: None,
        };
        let tags = self.tags.lock().unwrap();
        match &question.ask {
            Question::Tags(_) if self.no_list.load(Ordering::SeqCst) => Err(miss(Ending::TooLarge)),
            Question::Digest(tag)
                if *self.no_digest.lock().unwrap() == Some((source.clone(), tag.clone())) =>
            {
                Err(miss(Ending::Unreachable))
            }
            Question::About(digest) => {
                let ports = self.ports.lock().unwrap();
                let ports = ports.get(&digest[0]).cloned().unwrap_or_default();
                let port = |port| InnerPort { port, udp: false };
                let mut about = self.about.lock().unwrap().get(&digest[0]).cloned();
                let about = about.get_or_insert_default();
                about.ports.extend(ports.into_iter().map(port));
                Ok(Said::About(Box::new(about.clone())))
            }
            Question::Digest(tag) => {
                let content = tags.get(&(source, tag.clone()));
                content.map(|c| Said::Digest([*c; 32])).ok_or(not_found)
            }
            Question::Tags(_) => {
                let of = tags.keys().filter(|(from, _)| *from == source);
                let tags: Vec<String> = of.map(|(_, tag)| tag.clone()).collect();
                let said = Said::Tags { left_out: 0, tags };
                Some(said).ok_or(not_found)
            }
        }
    }
}

pub fn quiet(_: &str) {}

pub fn owner_key() -> TestKey {
    TestKey::new(10).unwrap()
}

pub fn lead() -> TestKey {
    TestKey::new(1).unwrap()
}

pub fn user(app: &str) -> String {
    app_user(&sha256(app.as_bytes()).unwrap())
}

pub fn old_policy() -> OldPolicy {
    OldPolicy {
        policy_version: 1,
        applies_to: Star::Only(vec![NODE.to_owned()]),
        max_validity: 3600,
        registries: vec!["registry.example.com".to_owned()],
        memory_mb_per_app: 512,
        cpu_millis_per_app: None,
        apps_max: 20,
        app_ports_first: None,
        app_ports_last: None,
        power_config: false,
        power_self_update: false,
        power_software_keys: false,
        environments: vec![OldEnvironment {
            name: "production".to_owned(),
            signers: 1,
            verify_required: None,
        }],
        apps: Vec::new(),
        signers: vec![Signer {
            person: "admin-lead".to_owned(),
            keys: vec![lead().hardware().unwrap()],
            apps: Star::All,
            actions: Star::Only(vec!["deploy".to_owned(), "remove".to_owned()]),
        }],
    }
}

/// The same rules as [`old_policy`], as a person writes them today: with the daily clicks.
pub fn policy() -> Policy {
    let mut policy = Policy::read(&old_policy().to_bytes().unwrap()).unwrap();
    policy.policy_version = 2;
    for environment in &mut policy.environments {
        environment.clicks = vec![Allowed::Restart, Allowed::Start, Allowed::Stop];
    }
    policy
}

/// A server in a folder of its own.
pub struct World {
    pub base: PathBuf,
    pub layout: Layout,
    pub system: Arc<TestSystem>,
    pub ground: Arc<Ground>,
    pub shelf: Arc<Shelf>,
    pub handle: Option<Handle>,
    pub clicks: u32,
    pub timing: Timing,
}

impl Drop for World {
    fn drop(&mut self) {
        self.ground.open();
        self.ground.shut_tidy.store(false, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            handle.stop();
        }
        let _ = fs::remove_dir_all(&self.base);
    }
}

pub static NEXT: AtomicUsize = AtomicUsize::new(0);

impl World {
    /// An empty folder, and nothing that runs.
    pub fn empty() -> World {
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        // Short, as a socket's path is.
        let base = std::env::temp_dir().join(format!("sw2{}-{number}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("run")).unwrap();
        fs::create_dir_all(base.join("units")).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        let me = Owner::current();
        let layout = Layout::under(&base, me);
        for (folder, mode) in [
            (&layout.etc_dir, 0o755),
            (&layout.state_dir, 0o700),
            (&layout.agent_dir, 0o700),
        ] {
            fs::create_dir_all(folder).unwrap();
            fs::set_permissions(folder, fs::Permissions::from_mode(mode)).unwrap();
        }
        World {
            base,
            layout,
            system: Arc::new(TestSystem {
                now: AtomicU64::new(START),
                synced: AtomicBool::new(true),
                hour: AtomicU32::new(12),
                peer: AtomicU32::new(me.uid),
                agent_starts: AtomicUsize::new(0),
                meanwhile: Mutex::new(None),
            }),
            ground: Arc::default(),
            shelf: Arc::default(),
            handle: None,
            clicks: 0,
            timing: Timing::default(),
        }
    }

    /// A new server, enrolled, with [`policy`] as its rules.
    pub fn enrolled() -> World {
        let mut world = World::empty();
        world.start();
        world.enrol(&policy().to_bytes().unwrap()).unwrap();
        world
    }

    /// A server of 0.1.0 with [`APPS`] running, stopped for the update.
    pub fn of_0_1_0() -> World {
        let apps: Vec<_> = APPS
            .iter()
            .zip(1..)
            .map(|(app, n)| OldApp::running(app, n))
            .collect();
        World::before(&apps)
    }

    /// A server of 0.1.0 with these apps, stopped for the update. The enrolment is that of today: 0.1.0 made the same
    /// keys and files, and what it wrote about its apps is put over them.
    pub fn before(apps: &[OldApp<'_>]) -> World {
        let mut world = World::empty();
        world.start();
        let rules = old_policy().to_bytes().unwrap();
        world.enrol(&rules).unwrap();
        world.stop();
        let before = Before {
            node: NODE,
            time: START,
            policy: &rules,
            signer: ("admin-lead", &lead()),
            apps,
        };
        before.leave(&world.layout.state_dir).unwrap();
        for (port, app) in (20_000..).zip(apps) {
            world.write_unit(app, port);
            if app.ended {
                world.ground.set(app.name, true);
            }
        }
        world
    }

    /// The unit that 0.1.0 wrote for an app.
    fn write_unit(&self, app: &OldApp<'_>, port: u16) {
        let values = Values {
            app: app.name,
            user: &user(app.name),
            image: &app.image(),
            port,
            container_port: 8080,
            memory_mb: 256,
            cpu_millis: Some(500),
            network: Network::Pasta,
        };
        let unit = self
            .base
            .join(format!("units/starwalk-{}.service", app.name));
        fs::write(unit, render(APP_TEMPLATE, &values).unwrap()).unwrap();
    }

    /// The same with the helper of today, and the daily clicks in its rules.
    pub fn updated() -> World {
        let mut world = World::of_0_1_0();
        world.write_policy(&policy());
        world.start();
        world.ground.asked();
        world
    }

    pub fn listen(&self, name: &str) -> UnixListener {
        let path = self.layout.run_dir.join(name);
        let _ = fs::remove_file(&path);
        UnixListener::bind(path).unwrap()
    }

    pub fn options(&self) -> Options {
        Options {
            layout: self.layout.clone(),
            units: self.base.join("units"),
            system: self.system.clone(),
            runs: self.ground.clone(),
            registry: self.shelf.clone(),
            version: (0, 2, 0),
            log: quiet,
            timing: self.timing,
        }
    }

    pub fn start(&mut self) {
        let (agent, root) = (self.listen(AGENT_SOCKET), self.listen(ROOT_SOCKET));
        self.handle = Some(server::serve(self.options(), agent, root).unwrap());
    }

    /// As a crash would: what is open stays open, and a worker that waits at the gate says nothing any more.
    pub fn stop(&mut self) {
        self.ground.lives.fetch_add(1, Ordering::SeqCst);
        self.handle.take().unwrap().stop();
    }

    pub fn restart(&mut self) {
        self.stop();
        self.start();
    }

    pub fn enrol_begin(&self, replace: bool) -> Result<Vec<Vec<u8>>, String> {
        let call = Hcall {
            node: Some(NODE.to_owned()),
            replace: replace.then_some(true),
            ..Hcall::default()
        };
        self.root(Verb::EnrolBegin, &call, Vec::new())
    }

    pub fn enrol_finish(&self, parts: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, String> {
        let call = Hcall {
            owner: Some(true),
            ..Hcall::default()
        };
        self.root(Verb::EnrolFinish, &call, parts)
    }

    /// Enrols a server that is new, with these rules.
    pub fn enrol(&self, rules: &[u8]) -> Result<(), String> {
        self.enrol_begin(false)?;
        self.enrol_finish(enrol_parts(rules.to_vec())).map(|_| ())
    }

    /// Enrols an enrolled server again.
    pub fn enrol_again(&self) -> Result<(), String> {
        self.enrol_begin(true)?;
        let rules = policy().to_bytes().unwrap();
        self.enrol_finish(enrol_parts(rules)).map(|_| ())
    }

    pub fn write_policy(&self, policy: &Policy) {
        fs::write(
            self.layout.etc_dir.join("policy"),
            policy.to_bytes().unwrap(),
        )
        .unwrap();
    }

    pub fn agent(
        &self,
        verb: Verb,
        call: &Hcall,
        parts: Vec<Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>, String> {
        client::call(&self.layout.run_dir.join(AGENT_SOCKET), verb, call, parts)
    }

    pub fn root(
        &self,
        verb: Verb,
        call: &Hcall,
        parts: Vec<Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>, String> {
        client::call(&self.layout.run_dir.join(ROOT_SOCKET), verb, call, parts)
    }

    pub fn report_key(&self) -> sw_text::PublicKey {
        let key = fs::read(self.layout.state_dir.join("report-key")).unwrap();
        sw_docs::NodeKey::parse(&key).unwrap().public
    }

    /// The signed part of an answer, after its signature.
    pub fn signed(&self, parts: &[Vec<u8>]) -> Vec<u8> {
        let keys = [self.report_key().blob().to_vec()];
        verify(&parts[2], &parts[1], Namespace::Report, &keys, Require::Any)
            .expect("signed by the server");
        parts[1].clone()
    }

    /// Has an item decided, `intent` or `bundle`, with these signature files.
    pub fn decide(
        &self,
        kind: &str,
        item: &[u8],
        signatures: Vec<Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>, String> {
        self.decide_with(kind, item, None, signatures, None)
    }

    /// The same with the contents of its files, and with a list and the signatures over that.
    pub fn decide_with(
        &self,
        kind: &str,
        item: &[u8],
        files: Option<&[u8]>,
        signatures: Vec<Vec<u8>>,
        list: Option<(&[u8], Vec<Vec<u8>>)>,
    ) -> Result<Vec<Vec<u8>>, String> {
        let count = |all: &[Vec<u8>]| u32::try_from(all.len()).unwrap();
        let call = Hcall {
            kind: Some(kind.to_owned()),
            parts: Some(Parts {
                files: files.map(|files| u32::try_from(files.len()).unwrap()),
                list: list
                    .as_ref()
                    .map(|(list, over)| (sha256(list).unwrap(), count(over))),
                signatures: count(&signatures),
            }),
            ..Hcall::default()
        };
        let mut parts = vec![item.to_vec()];
        parts.extend(files.map(<[u8]>::to_vec));
        let (list, over_list) = list.unzip();
        parts.extend(list.map(<[u8]>::to_vec));
        parts.extend(signatures);
        parts.extend(over_list.unwrap_or_default());
        self.agent(Verb::Decide, &call, parts)
    }

    /// A new approval, an hour long, of this thing.
    pub fn approval(&mut self, ask: Ask) -> Approval {
        self.clicks += 1;
        let created = self.system.now();
        Approval {
            id: format!("7k2f9qxm4a8b6c3d5e1g0h{:04}", self.clicks),
            node: NODE.to_owned(),
            created,
            expires: created + 3600,
            proposer: "admin-lead".to_owned(),
            reason: None,
            ask,
        }
    }

    /// A new approval that changes an app of 0.1.0.
    pub fn changes(&mut self, app: &str, generation: u32, change: Change) -> Approval {
        let of = OfApp {
            name: app.to_owned(),
            environment: "production".to_owned(),
            generation,
            base: None,
        };
        self.approval(Ask::App(of, change))
    }

    /// Has an approval decided that this key signed.
    pub fn signed_by(&self, key: &TestKey, approval: &Approval) -> Result<Vec<Vec<u8>>, String> {
        let bytes = approval.to_bytes().unwrap();
        let signature = key
            .sign_hardware(Namespace::Intent, &bytes, 0x01, 7)
            .unwrap();
        self.decide("intent", &bytes, vec![signature])
    }

    /// The receipt of a bundle that this key signed.
    pub fn bundle(&self, bytes: &[u8], key: &TestKey) -> Receipt {
        let signature = key
            .sign_hardware(Namespace::Policy, bytes, 0x01, 1)
            .unwrap();
        self.receipt(&self.decide("bundle", bytes, vec![signature]).unwrap())
    }

    pub fn find(&self, digest: [u8; 32]) -> Result<Receipt, String> {
        let call = Hcall {
            digest: Some(digest),
            ..Hcall::default()
        };
        let parts = self.agent(Verb::Find, &call, Vec::new())?;
        Ok(self.receipt(&parts))
    }

    pub fn receipt(&self, parts: &[Vec<u8>]) -> Receipt {
        Receipt::parse(&self.signed(parts)).expect("a receipt")
    }

    pub fn report(&self) -> Report {
        let call = Hcall {
            cert_expires: Some(START + 90 * 86_400),
            ..Hcall::default()
        };
        let parts = self.agent(Verb::Report, &call, Vec::new()).unwrap();
        Report::parse(&self.signed(&parts)).expect("a report")
    }

    pub fn reported(&self, app: &str) -> App {
        let apps = self.report().apps;
        apps.into_iter().find(|a| a.name == app).expect(app)
    }

    pub fn click(&mut self, verb: Action, app: &str) -> Click {
        self.clicks += 1;
        Click {
            id: format!("6k2f9qxm4a8b6c3d5e1g0h{:04}", self.clicks),
            node: NODE.to_owned(),
            created: self.system.now(),
            verb,
            target: match verb {
                Action::Lock => Target::Server,
                _ => Target::App(app.to_owned()),
            },
            by: "admin-lead".to_owned(),
        }
    }

    pub fn send(&self, click: &Click) -> Result<Vec<Vec<u8>>, String> {
        let bytes = click.to_bytes().unwrap();
        self.agent(Verb::Click, &Hcall::default(), vec![bytes])
    }

    pub fn press(&mut self, verb: Action, app: &str) -> Result<Vec<Vec<u8>>, String> {
        let click = self.click(verb, app);
        self.send(&click)
    }

    pub fn act(&self, verb: Action, target: Target) -> Result<Receipt, String> {
        let call = Hcall {
            verb: Some(verb),
            target,
            ..Hcall::default()
        };
        let parts = self.root(Verb::Act, &call, Vec::new())?;
        Ok(self.receipt(&parts))
    }

    /// Every receipt of the journal's newest epoch, as its bytes, in order.
    pub fn journal(&self) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        let mut at = (0, 0);
        loop {
            let call = Hcall {
                epoch: Some(at.0),
                rseq: Some(at.1),
                ..Hcall::default()
            };
            let parts = self.agent(Verb::Receipts, &call, Vec::new()).unwrap();
            let newest = Hcall::parse(&parts[0], Verb::Receipts, Direction::Answer).unwrap();
            let pairs: Vec<_> = parts[1..].chunks(2).map(|pair| pair[0].clone()).collect();
            if pairs.is_empty() {
                return all;
            }
            all.extend(pairs);
            at = (newest.epoch.unwrap(), u32::try_from(all.len()).unwrap());
        }
    }

    pub fn newest(&self) -> Receipt {
        Receipt::parse(self.journal().last().unwrap()).unwrap()
    }

    /// The receipt about this approval.
    pub fn newest_of(&self, digest: [u8; 32]) -> Receipt {
        let all = self.journal().into_iter().rev();
        let mut all = all.map(|bytes| Receipt::parse(&bytes).unwrap());
        all.find(|receipt| receipt.digest == digest).unwrap()
    }

    pub fn app(&self, name: &str) -> AppState {
        let file = self.layout.state_dir.join("apps").join(name);
        AppState::parse(&fs::read(file).unwrap()).unwrap()
    }

    pub fn state(&self) -> NodeState {
        NodeState::parse(&fs::read(self.layout.state_dir.join("state")).unwrap()).unwrap()
    }

    /// The epoch in the state that 0.1.0 left.
    pub fn old_epoch(&self) -> u32 {
        let state = fs::read(self.layout.state_dir.join("state")).unwrap();
        sw_docs::NodeState::parse(&state).unwrap().epoch
    }

    pub fn ends(&self, app: &str) {
        until("the action did not end", || self.app(app).open.is_none());
    }

    pub fn waits_at_the_gate(&self) {
        until("nothing came to the gate", || {
            self.ground.waiting.load(Ordering::SeqCst) == 1
        });
    }
}

pub fn enrol_parts(policy: Vec<u8>) -> Vec<Vec<u8>> {
    let conf = format!(
        "format = starwalk-nodeconf\nversion = 1\nnode = {NODE}\nhorizon = 10.0.0.5\nagent_port = 9443\n"
    );
    let certificate = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    let owner = OwnerFile {
        required: 1,
        keys: vec![owner_key().hardware().unwrap()],
    };
    vec![
        conf.into_bytes(),
        certificate.to_vec(),
        certificate.to_vec(),
        owner.to_bytes().unwrap(),
        policy,
    ]
}

pub fn until(what: &str, mut is: impl FnMut() -> bool) {
    let last = Instant::now() + Duration::from_secs(10);
    while !is() {
        assert!(Instant::now() < last, "{what}");
        sleep(Duration::from_millis(5));
    }
}

pub fn says(receipt: &Receipt) -> (Kind, &str, &str) {
    (receipt.kind, &receipt.result, &receipt.code)
}
