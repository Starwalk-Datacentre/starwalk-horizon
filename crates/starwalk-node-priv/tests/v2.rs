#![cfg(test)]
//! The helper of version 2 on real sockets and real files, in a temporary folder. The server before it is one of
//! 0.1.0, made by the helper of 0.1.0 itself. The clock, the system and what runs are under the test's control.
//!
//! What needs root and Linux, such as systemd and the callers' users, runs on a virtual machine, and not here.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

use starwalk_node_priv::actions::{self, Actions, Outcome, Running};
use starwalk_node_priv::client::{self as old_client, AGENT_SOCKET, ROOT_SOCKET};
use starwalk_node_priv::layout::{Layout, Owner};
use starwalk_node_priv::server::{self as old_server, Handle, Timing};
use starwalk_node_priv::system::{NodeFacts, System};
use starwalk_node_priv::unit::{APP_TEMPLATE, Network, Values, render};
use starwalk_node_priv::v2::client;
use starwalk_node_priv::v2::runs::{Job, Runs};
use starwalk_node_priv::v2::server::{self, Options};
use sw_docs::policy::{Environment as OldEnvironment, Policy as OldPolicy, Signer, Star};
use sw_docs::v2::appstate::{AppState, Open};
use sw_docs::v2::click::{Click, Target};
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::nodestate::NodeState;
use sw_docs::v2::policy::{Click as Allowed, Policy};
use sw_docs::v2::receipt::{Kind, Receipt};
use sw_docs::v2::report::{App, Docker, Report};
use sw_docs::v2::wire::Parts;
use sw_docs::v2::{Action, State, Step};
use sw_docs::{Deploy, Intent, OwnerFile, hcall, nodestate::app_user};
use sw_sig::{Namespace, Require, sha256, verify};
use sw_testkit::TestKey;
use sw_text::{Health, Image};

const NODE: &str = "app-1";
const START: u64 = 1_800_000_000;
/// The apps that 0.1.0 leaves, with their ports.
const APPS: [&str; 3] = ["blog", "shop", "wiki"];

struct TestSystem {
    now: AtomicU64,
    peer: u32,
}

impl System for TestSystem {
    fn now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn clock_synced(&self) -> bool {
        true
    }

    fn peer_uid(&self, _stream: &UnixStream) -> Option<u32> {
        Some(self.peer)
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
        Ok(())
    }
}

/// What runs on the server: it outlives every helper, as the apps do.
#[derive(Default)]
struct Ground {
    up: Mutex<BTreeMap<String, bool>>,
    /// Everything the helpers asked of it, in order.
    asked: Mutex<Vec<String>>,
    /// The step before which an action waits, until the gate opens.
    shut: Mutex<Option<Step>>,
    opened: Condvar,
    /// How many actions wait at the gate.
    waiting: AtomicUsize,
    /// Apps that do not start.
    broken: Mutex<BTreeSet<String>>,
}

impl Ground {
    fn shut(&self, at: Step) {
        *self.shut.lock().unwrap() = Some(at);
    }

    fn open(&self) {
        *self.shut.lock().unwrap() = None;
        self.opened.notify_all();
    }

    fn pass(&self, step: Step) {
        let mut shut = self.shut.lock().unwrap();
        if *shut == Some(step) {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            while *shut == Some(step) {
                shut = self.opened.wait(shut).unwrap();
            }
            self.waiting.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn is_up(&self, app: &str) -> bool {
        self.up.lock().unwrap().get(app) == Some(&true)
    }

    fn set(&self, app: &str, up: bool) {
        self.up.lock().unwrap().insert(app.to_owned(), up);
    }

    fn note(&self, what: String) {
        self.asked.lock().unwrap().push(what);
    }

    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }

    fn see(&self, app: &str) -> Option<Running> {
        let up = *self.up.lock().unwrap().get(app)?;
        Some(Running {
            image: Image {
                registry: "registry.example.com".to_owned(),
                path: format!("team/{app}"),
                digest: [1; 32],
            },
            state: if up { "running" } else { "failed" },
            since: START - 50,
            restarts: 0,
        })
    }
}

impl Runs for Ground {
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

    fn look(&self, app: &str, _user: &str) -> Option<Running> {
        self.see(app)
    }

    fn settle(&self, app: &str, _user: &str) {
        self.note(format!("settle {app}"));
    }
}

/// The actions of 0.1.0 on the same ground.
struct Before(Arc<Ground>);

impl Actions for Before {
    fn run(&self, job: &actions::Job) -> Outcome {
        self.0.pass(Step::Fetch);
        self.0.set(&job.app, true);
        Outcome::APPLIED
    }

    fn observe(&self, app: &str, _user: &str) -> Option<Running> {
        self.0.see(app)
    }

    fn logs(&self, _app: &str, _user: &str, _lines: u32, _since: u64) -> Vec<u8> {
        b"started\n".to_vec()
    }
}

fn quiet(_: &str) {}

fn owner_key() -> TestKey {
    TestKey::new(10).unwrap()
}

fn lead() -> TestKey {
    TestKey::new(1).unwrap()
}

fn user(app: &str) -> String {
    app_user(&sha256(app.as_bytes()).unwrap())
}

fn old_policy() -> OldPolicy {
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
fn policy() -> Policy {
    let mut policy = Policy::read(&old_policy().to_bytes().unwrap()).unwrap();
    policy.policy_version = 2;
    for environment in &mut policy.environments {
        environment.clicks = vec![Allowed::Restart, Allowed::Start, Allowed::Stop];
    }
    policy
}

/// A server in a folder of its own.
struct World {
    base: PathBuf,
    layout: Layout,
    system: Arc<TestSystem>,
    ground: Arc<Ground>,
    handle: Option<Handle>,
    clicks: u32,
}

impl Drop for World {
    fn drop(&mut self) {
        self.ground.open();
        if let Some(handle) = self.handle.take() {
            handle.stop();
        }
        let _ = fs::remove_dir_all(&self.base);
    }
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

impl World {
    /// An empty folder, and nothing that runs.
    fn empty() -> World {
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
                peer: me.uid,
            }),
            ground: Arc::default(),
            handle: None,
            clicks: 0,
        }
    }

    /// A server of 0.1.0 with [`APPS`] running, stopped for the update.
    fn of_0_1_0() -> World {
        let mut world = World::empty();
        world.start_old();
        world.enrol_old();
        for (number, app) in (1..).zip(APPS) {
            world.deploy_old(number, app);
            world.old_ends();
        }
        world.stop();
        world
    }

    /// The same with the helper of today, and the daily clicks in its rules.
    fn updated() -> World {
        let mut world = World::of_0_1_0();
        world.write_policy(&policy());
        world.start();
        world.ground.asked();
        world
    }

    fn listen(&self, name: &str) -> UnixListener {
        let path = self.layout.run_dir.join(name);
        let _ = fs::remove_file(&path);
        UnixListener::bind(path).unwrap()
    }

    fn start_old(&mut self) {
        let options = old_server::Options {
            layout: self.layout.clone(),
            system: self.system.clone(),
            actions: Arc::new(Before(self.ground.clone())),
            version: (0, 1, 0),
            log: quiet,
            timing: Timing::default(),
        };
        let (agent, root) = (self.listen(AGENT_SOCKET), self.listen(ROOT_SOCKET));
        self.handle = Some(old_server::serve(options, agent, root).unwrap());
    }

    fn start(&mut self) {
        let options = Options {
            layout: self.layout.clone(),
            units: self.base.join("units"),
            system: self.system.clone(),
            runs: self.ground.clone(),
            version: (0, 2, 0),
            log: quiet,
            timing: Timing::default(),
        };
        let (agent, root) = (self.listen(AGENT_SOCKET), self.listen(ROOT_SOCKET));
        self.handle = Some(server::serve(options, agent, root).unwrap());
    }

    /// As a crash would: what is open stays open, and a worker that waits at the gate says nothing any more.
    fn stop(&mut self) {
        self.handle.take().unwrap().stop();
    }

    fn call_old(&self, verb: hcall::Verb, call: &hcall::Hcall, parts: Vec<Vec<u8>>) {
        let door = match verb {
            hcall::Verb::Decide => AGENT_SOCKET,
            _ => ROOT_SOCKET,
        };
        old_client::call(&self.layout.run_dir.join(door), verb, call, parts).unwrap();
    }

    fn enrol_old(&self) {
        let begin = hcall::Hcall {
            node: Some(NODE.to_owned()),
            ..hcall::Hcall::default()
        };
        self.call_old(hcall::Verb::EnrolBegin, &begin, Vec::new());
        let finish = hcall::Hcall {
            owner: Some(true),
            ..hcall::Hcall::default()
        };
        let parts = enrol_parts(old_policy().to_bytes().unwrap());
        self.call_old(hcall::Verb::EnrolFinish, &finish, parts);
    }

    /// A deploy that 0.1.0 accepts, and the unit that it writes.
    fn deploy_old(&self, number: u32, app: &str) {
        let image = Image {
            registry: "registry.example.com".to_owned(),
            path: format!("team/{app}"),
            digest: [u8::try_from(number).unwrap(); 32],
        };
        let item = Intent {
            id: format!("7k2f9qxm4a8b6c3d5e1g0h2{number:03}"),
            node: NODE.to_owned(),
            app: app.to_owned(),
            environment: "production".to_owned(),
            generation: 1,
            created: START - 10,
            expires: START + 3590,
            proposer: "admin-lead".to_owned(),
            action: sw_docs::Action::Deploy(Deploy {
                image: image.clone(),
                port: 8080,
                health: Health::Tcp,
                health_wait: None,
                memory_mb: None,
                cpu_millis: None,
            }),
            reason: "A test".to_owned(),
        }
        .to_bytes()
        .unwrap();
        let signature = lead()
            .sign_hardware(Namespace::Intent, &item, 0x01, 1)
            .unwrap();
        let call = hcall::Hcall {
            kind: Some("intent".to_owned()),
            ..hcall::Hcall::default()
        };
        self.call_old(hcall::Verb::Decide, &call, vec![item, signature]);
        let values = Values {
            app,
            user: &user(app),
            image: &image,
            port: 20_000,
            container_port: 8080,
            memory_mb: 256,
            cpu_millis: Some(500),
            network: Network::Pasta,
        };
        let unit = self.base.join(format!("units/starwalk-{app}.service"));
        fs::write(unit, render(APP_TEMPLATE, &values).unwrap()).unwrap();
    }

    fn old_ends(&self) {
        let path = self.layout.state_dir.join("state");
        until("the deploy did not end", || {
            let state = sw_docs::NodeState::parse(&fs::read(&path).unwrap()).unwrap();
            state.apps.iter().all(|app| app.open.is_none())
        });
    }

    fn write_policy(&self, policy: &Policy) {
        fs::write(
            self.layout.etc_dir.join("policy"),
            policy.to_bytes().unwrap(),
        )
        .unwrap();
    }

    fn agent(&self, verb: Verb, call: &Hcall, parts: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, String> {
        client::call(&self.layout.run_dir.join(AGENT_SOCKET), verb, call, parts)
    }

    fn root(&self, verb: Verb, call: &Hcall, parts: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, String> {
        client::call(&self.layout.run_dir.join(ROOT_SOCKET), verb, call, parts)
    }

    /// The signed part of an answer, after its signature.
    fn signed(&self, parts: &[Vec<u8>]) -> Vec<u8> {
        let key = fs::read(self.layout.state_dir.join("report-key")).unwrap();
        let key = sw_docs::NodeKey::parse(&key).unwrap().public;
        let keys = [key.blob().to_vec()];
        verify(&parts[2], &parts[1], Namespace::Report, &keys, Require::Any)
            .expect("signed by the server");
        parts[1].clone()
    }

    fn receipt(&self, parts: &[Vec<u8>]) -> Receipt {
        Receipt::parse(&self.signed(parts)).expect("a receipt")
    }

    fn report(&self) -> Report {
        let call = Hcall {
            cert_expires: Some(START + 90 * 86_400),
            ..Hcall::default()
        };
        let parts = self.agent(Verb::Report, &call, Vec::new()).unwrap();
        Report::parse(&self.signed(&parts)).expect("a report")
    }

    fn reported(&self, app: &str) -> App {
        let apps = self.report().apps;
        apps.into_iter().find(|a| a.name == app).expect(app)
    }

    fn click(&mut self, verb: Action, app: &str) -> Click {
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

    fn send(&self, click: &Click) -> Result<Vec<Vec<u8>>, String> {
        let bytes = click.to_bytes().unwrap();
        self.agent(Verb::Click, &Hcall::default(), vec![bytes])
    }

    fn press(&mut self, verb: Action, app: &str) -> Result<Vec<Vec<u8>>, String> {
        let click = self.click(verb, app);
        self.send(&click)
    }

    fn act(&self, verb: Action, target: Target) -> Result<Receipt, String> {
        let call = Hcall {
            verb: Some(verb),
            target,
            ..Hcall::default()
        };
        let parts = self.root(Verb::Act, &call, Vec::new())?;
        Ok(self.receipt(&parts))
    }

    /// Every receipt of the journal's newest epoch, as its bytes, in order.
    fn journal(&self) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        let mut at = (0, 0);
        loop {
            let call = Hcall {
                epoch: Some(at.0),
                rseq: Some(at.1),
                ..Hcall::default()
            };
            let parts = self.agent(Verb::Receipts, &call, Vec::new()).unwrap();
            let newest = Hcall::parse(&parts[0], Verb::Receipts, hcall::Direction::Answer).unwrap();
            let pairs: Vec<_> = parts[1..].chunks(2).map(|pair| pair[0].clone()).collect();
            if pairs.is_empty() {
                return all;
            }
            all.extend(pairs);
            at = (newest.epoch.unwrap(), u32::try_from(all.len()).unwrap());
        }
    }

    fn newest(&self) -> Receipt {
        Receipt::parse(self.journal().last().unwrap()).unwrap()
    }

    fn app(&self, name: &str) -> AppState {
        let file = self.layout.state_dir.join("apps").join(name);
        AppState::parse(&fs::read(file).unwrap()).unwrap()
    }

    fn state(&self) -> NodeState {
        NodeState::parse(&fs::read(self.layout.state_dir.join("state")).unwrap()).unwrap()
    }

    fn ends(&self, app: &str) {
        until("the action did not end", || self.app(app).open.is_none());
    }

    fn waits_at_the_gate(&self) {
        until("nothing came to the gate", || {
            self.ground.waiting.load(Ordering::SeqCst) == 1
        });
    }
}

fn enrol_parts(policy: Vec<u8>) -> Vec<Vec<u8>> {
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

fn until(what: &str, mut is: impl FnMut() -> bool) {
    let last = Instant::now() + Duration::from_secs(10);
    while !is() {
        assert!(Instant::now() < last, "{what}");
        sleep(Duration::from_millis(5));
    }
}

fn says(receipt: &Receipt) -> (Kind, &str, &str) {
    (receipt.kind, &receipt.result, &receipt.code)
}

/// The number, the epoch and `prev` of a receipt of either version.
fn place(bytes: &[u8]) -> (u32, u32, [u8; 32]) {
    match Receipt::parse(bytes) {
        Ok(new) => (new.epoch, new.rseq, new.prev),
        Err(_) => {
            let old = sw_docs::Receipt::parse(bytes).expect("a receipt of either version");
            (old.epoch, old.rseq, old.prev)
        }
    }
}

/// An update of the helper touches no app, and the first report says how each of them runs.
#[test]
fn the_apps_of_0_1_0_are_there_after_the_update() {
    let mut world = World::of_0_1_0();
    let units = |world: &World| -> Vec<(Vec<u8>, i64)> {
        APPS.iter()
            .map(|app| world.base.join(format!("units/starwalk-{app}.service")))
            .map(|unit| {
                (
                    fs::read(&unit).unwrap(),
                    fs::metadata(&unit).unwrap().mtime_nsec(),
                )
            })
            .collect()
    };
    let before = units(&world);
    world.start();
    assert_eq!(world.ground.asked(), Vec::<String>::new());
    assert_eq!(units(&world), before);
    let report = world.report();
    let names: Vec<_> = report.apps.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, APPS);
    for (number, app) in (1..).zip(&report.apps) {
        assert_eq!(
            (app.form, app.generation, app.state),
            (1, 1, State::Running)
        );
        assert_eq!(app.containers[0].digest, [number; 32]);
        assert_eq!(app.containers[0].name, app.name);
        assert_eq!(app.ports.len(), 1);
        assert!(app.fits && app.approval.is_none() && app.doing.is_none());
    }
    assert_eq!(report.agent_version, (0, 2, 0));
    assert_eq!(
        (report.cores, report.memory_mb, report.disk_free_mb),
        (4, 7941, 41_000)
    );
    assert_eq!((report.state.as_str(), report.locked), ("ok", None));
    assert_eq!((report.docker, report.cut), (Docker::Found, false));
    // The rules of 0.1.0 allow no click, and nobody adds one on the way.
    assert!(report.environments.iter().all(|e| e.clicks.is_empty()));
    assert_eq!(
        world.press(Action::Stop, "shop").unwrap_err(),
        "click_denied"
    );
    assert_eq!(world.report().clicks_refused, 1);
    assert!(world.ground.is_up("shop"));
}

/// The receipts of 0.1.0 stay as they are, and the first one of today hangs on the last of them.
#[test]
fn chain_across_two_versions() {
    let mut world = World::updated();
    world.press(Action::Restart, "blog").unwrap();
    world.ends("blog");
    let journal = world.journal();
    let old = journal
        .iter()
        .take_while(|r| sw_docs::Receipt::parse(r).is_ok())
        .count();
    // The rules at the enrolment and three deploys, then the new rules and the click.
    assert_eq!((old, journal.len()), (4, 6));
    assert!(journal[old..].iter().all(|r| Receipt::parse(r).is_ok()));
    let mut before = [0; 32];
    let epoch = place(&journal[0]).0;
    for (number, receipt) in (1..).zip(&journal) {
        assert_eq!(place(receipt), (epoch, number, before));
        before = sha256(receipt).unwrap();
    }
    let report = world.report();
    assert_eq!((report.epoch, report.rseq), (epoch, 6));
    assert_eq!(report.rdigest, before);
    // The same after another start.
    world.stop();
    world.start();
    assert_eq!(world.journal(), journal);
    world.act(Action::Lock, Target::Server).unwrap();
    assert_eq!(world.newest().prev, before);
}

/// A click: the answer comes at once, the receipt at the end, and the report says both.
#[test]
fn a_click_stops_and_starts_an_app() {
    let mut world = World::updated();
    world.ground.shut(Step::Start);
    let stop = world.click(Action::Stop, "shop");
    assert_eq!(world.send(&stop).unwrap().len(), 1);
    world.waits_at_the_gate();
    let doing = world.reported("shop").doing.expect("it is at work");
    assert_eq!(
        (doing.action, doing.step),
        (Action::Stop, Some(Step::Start))
    );
    // One action for an app, and the other apps are free.
    assert_eq!(world.press(Action::Restart, "shop").unwrap_err(), "busy");
    assert_eq!(world.send(&stop).unwrap_err(), "replayed");
    world.ground.open();
    world.ends("shop");
    let receipt = world.newest();
    assert_eq!(says(&receipt), (Kind::Click, "applied", "ok"));
    assert_eq!(receipt.action, Some(Action::Stop));
    assert_eq!(receipt.reference.as_ref(), Some(&stop.id));
    assert_eq!(receipt.by.as_deref(), Some("admin-lead"));
    assert_eq!(receipt.digest, sha256(&stop.to_bytes().unwrap()).unwrap());
    assert_eq!(receipt.target, Target::App("shop".to_owned()));
    assert_eq!(receipt.images.len(), 1);
    assert_eq!((receipt.generation, receipt.policy_version), (None, 2));
    assert!(receipt.signatures.is_empty());
    let shop = world.reported("shop");
    assert_eq!((shop.state, shop.doing), (State::Stopped, None));
    assert!(world.app("shop").stopped);
    // It stays stopped over a start of the helper, and nothing is asked of the app.
    world.stop();
    world.ground.asked();
    world.start();
    assert_eq!(world.reported("shop").state, State::Stopped);
    assert_eq!(world.ground.asked(), Vec::<String>::new());
    assert_eq!(
        world.press(Action::Stop, "shop").unwrap_err(),
        "nothing_to_do"
    );
    assert_eq!(world.send(&stop).unwrap_err(), "replayed");

    world.press(Action::Start, "shop").unwrap();
    world.ends("shop");
    assert_eq!(world.reported("shop").state, State::Running);
    // An app that does not come up is `failed`, and stays what it was before: not stopped by anybody.
    world
        .ground
        .broken
        .lock()
        .unwrap()
        .insert("shop".to_owned());
    world.press(Action::Restart, "shop").unwrap();
    world.ends("shop");
    assert_eq!(
        says(&world.newest()),
        (Kind::Click, "failed", "start_failed")
    );
    assert_eq!(world.reported("shop").state, State::Failed);
    // One that somebody had stopped is stopped again.
    world.press(Action::Stop, "shop").unwrap();
    world.ends("shop");
    world.press(Action::Start, "shop").unwrap();
    world.ends("shop");
    assert_eq!(
        says(&world.newest()),
        (Kind::Click, "rolled_back", "start_failed")
    );
    assert_eq!(world.reported("shop").state, State::Stopped);
    // A click has no receipt that `find` gives out (C10 4.2).
    let call = Hcall {
        digest: Some(sha256(&stop.to_bytes().unwrap()).unwrap()),
        ..Hcall::default()
    };
    assert_eq!(
        world.agent(Verb::Find, &call, Vec::new()).unwrap_err(),
        "not_found"
    );
}

/// The lock: Horizon can set it, and only root here can end it. Root's own commands go on.
#[test]
fn the_lock_holds_and_root_goes_on() {
    let mut world = World::updated();
    let parts = world.press(Action::Lock, "").unwrap();
    let receipt = world.receipt(&parts);
    assert_eq!(says(&receipt), (Kind::Click, "applied", "ok"));
    assert_eq!(
        (receipt.action, &receipt.target),
        (Some(Action::Lock), &Target::Server)
    );
    assert_eq!(world.report().locked, Some(START));
    for verb in [Action::Stop, Action::Restart] {
        assert_eq!(world.press(verb, "shop").unwrap_err(), "locked");
    }
    // Over a start too.
    world.stop();
    world.start();
    assert_eq!(world.press(Action::Stop, "shop").unwrap_err(), "locked");

    let shop = || Target::App("shop".to_owned());
    let stopped = world.act(Action::Stop, shop()).unwrap();
    assert_eq!(says(&stopped), (Kind::Local, "applied", "ok"));
    assert_eq!((stopped.reference, stopped.by), (None, None));
    assert_eq!(
        stopped.digest,
        sha256(&policy().to_bytes().unwrap()).unwrap()
    );
    assert!(!world.ground.is_up("shop"));
    assert_eq!(
        world.act(Action::Stop, shop()).unwrap_err(),
        "nothing_to_do"
    );
    assert_eq!(
        world.act(Action::Restart, shop()).unwrap_err(),
        "nothing_to_do"
    );
    let nobody = Target::App("nobody".to_owned());
    assert_eq!(world.act(Action::Stop, nobody).unwrap_err(), "unknown_app");
    let unlocked = world.act(Action::Unlock, Target::Server).unwrap();
    assert_eq!(unlocked.action, Some(Action::Unlock));
    assert_eq!(
        world.act(Action::Unlock, Target::Server).unwrap_err(),
        "nothing_to_do"
    );
    assert_eq!(world.report().locked, None);
    world.press(Action::Start, "shop").unwrap();
    world.ends("shop");
    assert!(world.ground.is_up("shop"));
    // Root waits for the end, and hears that it went wrong.
    world
        .ground
        .broken
        .lock()
        .unwrap()
        .insert("blog".to_owned());
    let failed = world
        .act(Action::Restart, Target::App("blog".to_owned()))
        .unwrap();
    assert_eq!(says(&failed), (Kind::Local, "failed", "start_failed"));
}

/// The helper stops in each step of each action. After the next start the app is as it was before, there is one
/// receipt, and the app takes clicks again.
#[test]
fn a_crash_in_each_step_brings_the_app_back() {
    let steps = [
        (Action::Stop, Step::Start, false),
        (Action::Restart, Step::Start, false),
        (Action::Restart, Step::Check, false),
        (Action::Start, Step::Start, true),
        (Action::Start, Step::Check, true),
        (Action::Start, Step::Back, true),
    ];
    std::thread::scope(|scope| {
        for (verb, step, stopped) in steps {
            for by_root in [false, true] {
                scope.spawn(move || crash_at(verb, step, stopped, by_root));
            }
        }
    });
}

fn crash_at(verb: Action, step: Step, stopped: bool, by_root: bool) {
    let what = format!("{verb:?} at {step:?}, by root: {by_root}");
    let mut world = World::updated();
    if stopped {
        world.press(Action::Stop, "shop").unwrap();
        world.ends("shop");
    }
    if step == Step::Back {
        world
            .ground
            .broken
            .lock()
            .unwrap()
            .insert("shop".to_owned());
    }
    let before = world.journal().len();
    world.ground.shut(step);
    let click = world.click(verb, "shop");
    if by_root {
        let door = world.layout.run_dir.join(ROOT_SOCKET);
        let call = Hcall {
            verb: Some(verb),
            target: Target::App("shop".to_owned()),
            ..Hcall::default()
        };
        // It waits for the end, which never comes.
        std::thread::spawn(move || client::call(&door, Verb::Act, &call, Vec::new()));
    } else {
        world.send(&click).unwrap();
    }
    world.waits_at_the_gate();
    world.stop();
    let open = world.app("shop").open.expect(&what);
    assert_eq!((open.action, open.step), (verb, step), "{what}");
    world.ground.open();
    until("the worker did not end", || {
        world.ground.waiting.load(Ordering::SeqCst) == 0
    });
    world.ground.broken.lock().unwrap().clear();
    world.ground.asked();
    world.start();
    world.ends("shop");
    assert_eq!(
        world.ground.asked(),
        [format!("back shop stopped={stopped}")],
        "{what}"
    );
    assert_eq!(world.ground.is_up("shop"), !stopped, "{what}");
    assert_eq!(world.app("shop").stopped, stopped, "{what}");
    assert_eq!(world.journal().len(), before + 1, "{what}");
    let receipt = world.newest();
    let kind = if by_root { Kind::Local } else { Kind::Click };
    assert_eq!(
        says(&receipt),
        (kind, "rolled_back", "interrupted"),
        "{what}"
    );
    assert_eq!(receipt.action, Some(verb), "{what}");
    assert_eq!(receipt.reference, (!by_root).then_some(click.id), "{what}");
    let other = if stopped { Action::Start } else { Action::Stop };
    world.press(other, "shop").unwrap();
    world.ends("shop");
    assert_eq!(world.newest().result, "applied", "{what}");
}

/// The crash came after the receipt: nothing is done again, and the file takes over what the receipt says.
#[test]
fn a_receipt_that_is_there_only_clears_the_record() {
    let mut world = World::updated();
    let before = world.app("shop");
    let rseq = world.report().rseq;
    let click = world.click(Action::Stop, "shop");
    world.send(&click).unwrap();
    world.ends("shop");
    world.stop();
    let file = world.layout.state_dir.join("apps/shop");
    let open = AppState {
        open: Some(Open {
            id: Some(click.id.clone()),
            digest: sha256(&click.to_bytes().unwrap()).unwrap(),
            action: Action::Stop,
            step: Step::Start,
            rseq,
            copy: None,
        }),
        ..before
    };
    fs::write(&file, open.to_bytes().unwrap()).unwrap();
    let journal = fs::read(world.layout.state_dir.join("journal")).unwrap();
    world.ground.asked();
    world.start();
    assert_eq!(
        fs::read(world.layout.state_dir.join("journal")).unwrap(),
        journal
    );
    let shop = world.app("shop");
    assert!(shop.stopped && shop.open.is_none());
    assert_eq!(world.ground.asked(), Vec::<String>::new());
    assert_eq!(world.reported("shop").state, State::Stopped);
}

/// 0.1.0 was stopped for the update in the middle of a deploy. The receipt that it owed is written, once.
#[test]
fn an_action_that_0_1_0_left_open_gets_its_receipt() {
    let mut world = World::of_0_1_0();
    world.start_old();
    world.ground.shut(Step::Fetch);
    world.deploy_old(9, "notes");
    world.waits_at_the_gate();
    world.stop();
    world.start();
    world.ends("notes");
    until("the bound was not set back", || {
        world
            .ground
            .asked
            .lock()
            .unwrap()
            .contains(&"settle notes".to_owned())
    });
    let journal = world.journal();
    assert_eq!(journal.len(), 5);
    let receipt = world.newest();
    assert_eq!(says(&receipt), (Kind::Intent, "failed", "interrupted"));
    assert_eq!(receipt.action, Some(Action::Deploy));
    assert_eq!(
        receipt.reference.as_deref(),
        Some("7k2f9qxm4a8b6c3d5e1g0h2009")
    );
    assert_eq!(receipt.generation, Some(1));
    // The approval's digest finds it, as Horizon will ask.
    let call = Hcall {
        digest: Some(receipt.digest),
        ..Hcall::default()
    };
    let found = world.agent(Verb::Find, &call, Vec::new()).unwrap();
    assert_eq!(world.receipt(&found), receipt);
    world.stop();
    world.start();
    assert_eq!(world.journal(), journal);
}

/// One app's file is damaged. It runs on, a click can only stop it, and the others are as they were.
#[test]
fn one_damaged_app_leaves_the_others() {
    type Harm = fn(&[u8]) -> Vec<u8>;
    let harms: [(&str, Harm); 3] = [
        ("empty", |_| Vec::new()),
        ("cut in the middle", |bytes| {
            bytes[..bytes.len() / 2].to_vec()
        }),
        ("of a version to come", |bytes| {
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            text.replacen("version = 1", "version = 9", 1).into_bytes()
        }),
    ];
    for (what, harm) in harms {
        let mut world = World::updated();
        world.stop();
        let file = world.layout.state_dir.join("apps/shop");
        let harmed = harm(&fs::read(&file).unwrap());
        fs::write(&file, &harmed).unwrap();
        let others = |world: &World| ["blog", "wiki"].map(|app| world.app(app));
        let before = others(&world);
        let locked = world.state().locked;
        world.ground.asked();
        world.start();
        assert_eq!(world.ground.asked(), Vec::<String>::new(), "{what}");
        assert_eq!(others(&world), before, "{what}");
        assert_eq!(world.state().locked, locked, "{what}");
        let report = world.report();
        assert_eq!(report.state, "ok", "{what}");
        let names: Vec<_> = report.apps.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["blog", "wiki"], "{what}");
        assert!(world.ground.is_up("shop"), "{what}");

        // Another app works as before.
        world.press(Action::Restart, "blog").unwrap();
        world.ends("blog");
        assert_eq!(
            says(&world.newest()),
            (Kind::Click, "applied", "ok"),
            "{what}"
        );
        // The damaged one can be stopped, by a click and by root, and nothing else.
        for verb in [Action::Start, Action::Restart] {
            assert_eq!(world.press(verb, "shop").unwrap_err(), "policy_denied");
            let refused = world.act(verb, Target::App("shop".to_owned()));
            assert_eq!(refused.unwrap_err(), "policy_denied");
        }
        let receipts = world.journal().len();
        world.press(Action::Stop, "shop").unwrap();
        until("the stop did not end", || world.journal().len() > receipts);
        assert!(!world.ground.is_up("shop"), "{what}");
        let receipt = world.newest();
        assert_eq!(says(&receipt), (Kind::Click, "applied", "ok"), "{what}");
        assert_eq!(receipt.target, Target::App("shop".to_owned()));
        assert!(receipt.images.is_empty());
        // Nobody wrote over what a person may still want to look at.
        assert_eq!(fs::read(&file).unwrap(), harmed, "{what}");
    }
}

/// The whole state is lost: the server is locked and waits, and the apps are still known.
#[test]
fn a_lost_state_locks_the_server() {
    let mut world = World::updated();
    let epoch = world.report().epoch;
    let seq = world.report().seq;
    world.stop();
    fs::write(world.layout.state_dir.join("state"), b"not a state\n").unwrap();
    world.start();
    let report = world.report();
    assert_eq!(
        (report.state.as_str(), report.locked),
        ("quarantine", Some(START))
    );
    assert_eq!(report.epoch, epoch);
    assert!(report.seq > seq);
    assert_eq!(report.apps.len(), 3);
    assert_eq!(world.press(Action::Stop, "shop").unwrap_err(), "locked");
    // The journal too: a new epoch, and its first receipt says so.
    world.stop();
    let journal = world.layout.state_dir.join("journal");
    let bytes = fs::read(&journal).unwrap();
    fs::write(&journal, &bytes[40..]).unwrap();
    world.start();
    assert!(world.report().epoch > epoch);
    let first = Receipt::parse(&world.journal()[0]).unwrap();
    assert_eq!(says(&first), (Kind::Local, "changed", "journal_reset"));
    assert_eq!((first.rseq, first.prev), (1, [0; 32]));
}

/// An approval gets a signed refusal: this build carries none out. A bundle narrows, and one that widens is refused.
#[test]
fn approvals_wait_and_bundles_narrow() {
    let mut world = World::updated();
    let decide = |world: &World, kind: &str, item: &[u8], signatures: Vec<Vec<u8>>| {
        let call = Hcall {
            kind: Some(kind.to_owned()),
            parts: Some(Parts {
                files: None,
                list: None,
                signatures: u32::try_from(signatures.len()).unwrap(),
            }),
            ..Hcall::default()
        };
        let mut parts = vec![item.to_vec()];
        parts.extend(signatures);
        world.agent(Verb::Decide, &call, parts)
    };
    let item = b"format = starwalk-intent\nversion = 2\n";
    let by = |key: TestKey| key.sign_hardware(Namespace::Intent, item, 0x01, 1).unwrap();
    let refused = world.receipt(&decide(&world, "intent", item, vec![by(lead())]).unwrap());
    assert_eq!(says(&refused), (Kind::Intent, "refused", "bad_version"));
    assert_eq!(refused.signatures[0].person.as_deref(), Some("admin-lead"));
    assert_eq!(refused.digest, sha256(item).unwrap());
    let stranger = world.receipt(&decide(&world, "intent", item, vec![by(owner_key())]).unwrap());
    assert_eq!(says(&stranger), (Kind::Intent, "refused", "unknown_signer"));
    // A count that is not the number of parts.
    let call = Hcall {
        kind: Some("intent".to_owned()),
        parts: Some(Parts {
            files: None,
            list: None,
            signatures: 2,
        }),
        ..Hcall::default()
    };
    let short = world.agent(Verb::Decide, &call, vec![item.to_vec(), by(lead())]);
    assert_eq!(short.unwrap_err(), "bad_format");

    let mut narrow = policy();
    narrow.policy_version = 3;
    narrow.environments[0].clicks = vec![Allowed::Restart];
    let bundle = |policy: &Policy| {
        let bytes = policy.to_bytes().unwrap();
        let signature = owner_key()
            .sign_hardware(Namespace::Policy, &bytes, 0x01, 1)
            .unwrap();
        (bytes, vec![signature])
    };
    let (bytes, signatures) = bundle(&narrow);
    let installed = world.receipt(&decide(&world, "bundle", &bytes, signatures.clone()).unwrap());
    assert_eq!(says(&installed), (Kind::Bundle, "installed", "ok"));
    assert_eq!(installed.policy_version, 3);
    assert_eq!(world.report().policy_source, "bundle");
    assert_eq!(
        world.press(Action::Stop, "shop").unwrap_err(),
        "click_denied"
    );
    // The same again gives the receipt of the first time.
    let again = world.receipt(&decide(&world, "bundle", &bytes, signatures).unwrap());
    assert_eq!(again, installed);
    let mut wide = policy();
    wide.policy_version = 4;
    let (bytes, signatures) = bundle(&wide);
    let refused = world.receipt(&decide(&world, "bundle", &bytes, signatures).unwrap());
    assert_eq!(refused.result, "refused");
    assert_eq!(world.report().policy_version, 3);
    // Root may widen, by hand.
    world.write_policy(&wide);
    let parts = world
        .root(Verb::Reload, &Hcall::default(), Vec::new())
        .unwrap();
    assert_eq!(
        says(&world.receipt(&parts)),
        (Kind::Local, "changed", "policy_changed")
    );
    world.press(Action::Stop, "shop").unwrap();
    // A file that cannot be used leaves the rules, and the answer says what is wrong.
    fs::write(
        world.layout.etc_dir.join("policy"),
        b"format = starwalk-policy\n",
    )
    .unwrap();
    let parts = world
        .root(Verb::Reload, &Hcall::default(), Vec::new())
        .unwrap();
    let answer = Hcall::parse(&parts[0], Verb::Reload, hcall::Direction::Answer).unwrap();
    assert!(answer.invalid.is_some() && parts.len() == 1);
    let report = world.report();
    assert_eq!(
        (report.state.as_str(), report.policy_version),
        ("policy_invalid", 4)
    );
}

/// A server that never ran 0.1.0 is enrolled by the helper of today. Enrolled again, it keeps its apps.
#[test]
fn a_new_server_is_enrolled() {
    let enrol = |world: &World, replace: bool| {
        let begin = Hcall {
            node: Some(NODE.to_owned()),
            replace: replace.then_some(true),
            ..Hcall::default()
        };
        world.root(Verb::EnrolBegin, &begin, Vec::new())?;
        let finish = Hcall {
            owner: Some(true),
            ..Hcall::default()
        };
        let parts = enrol_parts(policy().to_bytes().unwrap());
        world.root(Verb::EnrolFinish, &finish, parts)
    };
    let mut world = World::empty();
    world.start();
    assert_eq!(world.press(Action::Lock, "").unwrap_err(), "not_enrolled");
    enrol(&world, false).unwrap();
    let report = world.report();
    assert_eq!((report.rseq, report.seq, report.apps.len()), (1, 1, 0));
    assert_eq!(report.state, "ok");
    assert_eq!(enrol(&world, false).unwrap_err(), "already_enrolled");

    // Again, while an app stops, and the helper crashes: the receipt still comes, and once.
    let mut world = World::updated();
    let epoch = world.report().epoch;
    world.ground.shut(Step::Start);
    world.press(Action::Stop, "shop").unwrap();
    world.waits_at_the_gate();
    world.system.now.fetch_add(60, Ordering::SeqCst);
    enrol(&world, true).unwrap();
    assert_eq!(world.app("shop").open.unwrap().rseq, 0);
    world.ground.open();
    world.ends("shop");
    let report = world.report();
    assert!(report.epoch > epoch);
    assert_eq!((report.rseq, report.apps.len()), (2, 3));
    assert_eq!(says(&world.newest()), (Kind::Click, "applied", "ok"));
}

/// The doors: a verb of the other one, a call that breaks its form, and too many reports.
#[test]
fn the_doors_of_version_2() {
    let mut world = World::updated();
    let lock = Hcall {
        verb: Some(Action::Unlock),
        target: Target::Server,
        ..Hcall::default()
    };
    // Unlocking is root's alone: at the agent's door the verb is not known.
    assert_eq!(
        world.agent(Verb::Act, &lock, Vec::new()).unwrap_err(),
        "wrong_door"
    );
    let click = world.click(Action::Stop, "shop").to_bytes().unwrap();
    let wrong = world.root(Verb::Click, &Hcall::default(), vec![click]);
    assert_eq!(wrong.unwrap_err(), "wrong_door");
    let broken = world.agent(
        Verb::Click,
        &Hcall::default(),
        vec![b"stop shop\n".to_vec()],
    );
    assert_eq!(broken.unwrap_err(), "bad_format");
    let call = Hcall {
        cert_expires: Some(START),
        ..Hcall::default()
    };
    let answers: Vec<_> = (0..41)
        .map(|_| world.agent(Verb::Report, &call, Vec::new()))
        .collect();
    assert!(answers[..40].iter().all(Result::is_ok));
    assert_eq!(answers[40].as_ref().unwrap_err(), "busy");
    // Stopping an app is not held back by them.
    world.press(Action::Stop, "shop").unwrap();
}
