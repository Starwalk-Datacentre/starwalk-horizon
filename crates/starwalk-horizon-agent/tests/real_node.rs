//! The real node agent and root helper against the real listener, with the parse process behind it: C5
//! `delivery` and the session, renewal and report of the C5 and C6 lists, "again against the real listener and
//! parse process" (docs/phase1-plan.md step 1.4). The server had 0.1.0 before, and one test begins with it still
//! there. What runs the apps is a stand-in that only counts.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use common::{World, now, quick, quiet};
use starwalk_horizon_agent::{Handle, Options, Timing, start};
use starwalk_horizon_issuer as issuer;
use starwalk_node::config::{Paths, Timing as AgentTiming};
use starwalk_node::run::{Agent, Protocol};
use starwalk_node_priv::actions::{Actions, Job, Outcome, Running};
use starwalk_node_priv::client::{self, AGENT_SOCKET, ROOT_SOCKET};
use starwalk_node_priv::layout::{Layout, Owner};
use starwalk_node_priv::server::{self, Options as HelperOptions};
use starwalk_node_priv::system::{NodeFacts, System};
use starwalk_node_priv::unit::{APP_TEMPLATE, Network, Values, render};
use starwalk_node_priv::v2::runs::{Job as Job2, Runs};
use starwalk_node_priv::v2::server as server_2;
use sw_docs::hcall::{Hcall, Verb};
use sw_docs::nodestate::app_user;
use sw_docs::policy::{Environment, Policy, Signer, Star};
use sw_docs::v2::click::{Click, Target};
use sw_docs::v2::policy::{Click as Allowed, Policy as Policy2};
use sw_docs::v2::receipt::{Kind as About, Receipt};
use sw_docs::v2::report::Report;
use sw_docs::v2::wire::{Parts, Work};
use sw_docs::v2::{Action as Verb2, State, Step};
use sw_docs::wire::{Read, WorkKind};
use sw_docs::{Action, Deploy, Enrol, Icall, Intent, Op, OwnerFile};
use sw_frame::{Frame, Kind};
use sw_horizon::outbox::{self, Asks};
use sw_sig::{Namespace, sha256};
use sw_store::{Answered, View};
use sw_testkit::TestKey;
use sw_text::{Health, Image};

const NODE: &str = "app-1";
const SOON: Duration = Duration::from_secs(15);

#[derive(Debug)]
struct TestSystem {
    me: u32,
}

impl System for TestSystem {
    fn now(&self) -> u64 {
        now()
    }

    fn clock_synced(&self) -> bool {
        true
    }

    fn peer_uid(&self, _stream: &UnixStream) -> Option<u32> {
        Some(self.me)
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
            docker: false,
        }
    }

    fn start_agent(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What runs the apps, for the helpers of both versions. It waits while the gate is shut, and counts what it is
/// asked to do.
#[derive(Debug, Default)]
struct Gate {
    shut: Mutex<bool>,
    opened: Condvar,
    ran: AtomicUsize,
}

impl Gate {
    fn set(&self, shut: bool) {
        *self.shut.lock().unwrap() = shut;
        self.opened.notify_all();
    }

    fn act(&self) -> Outcome {
        self.ran.fetch_add(1, Ordering::SeqCst);
        let mut shut = self.shut.lock().unwrap();
        while *shut {
            shut = self.opened.wait(shut).unwrap();
        }
        Outcome::APPLIED
    }
}

impl Runs for Gate {
    fn act(&self, _job: &Job2, _step: &dyn Fn(Step)) -> Outcome {
        self.act()
    }

    fn back(&self, _app: &str, _user: &str, _stopped: bool) -> bool {
        true
    }

    fn look(&self, _app: &str, _user: &str) -> Option<Running> {
        Some(Running {
            image: image(),
            state: "running",
            since: now() - 50,
            restarts: 0,
        })
    }

    fn settle(&self, _app: &str, _user: &str) {}
}

impl Actions for Gate {
    fn run(&self, _job: &Job) -> Outcome {
        self.act()
    }

    fn observe(&self, _app: &str, _user: &str) -> Option<Running> {
        None
    }

    fn logs(&self, _app: &str, _user: &str, _lines: u32, _since: u64) -> Vec<u8> {
        b"one\ntwo\n".to_vec()
    }
}

fn key(seed: u8) -> TestKey {
    TestKey::new(seed).unwrap()
}

fn image() -> Image {
    Image {
        registry: "registry.example.com".to_owned(),
        path: "shop".to_owned(),
        digest: [7; 32],
    }
}

/// The rules of 0.1.0.
fn policy() -> Policy {
    let signer = |person: &str, seed: u8, apps: Star| Signer {
        person: person.to_owned(),
        keys: vec![key(seed).hardware().unwrap()],
        apps,
        actions: Star::Only(vec!["deploy".to_owned(), "remove".to_owned()]),
    };
    Policy {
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
        environments: vec![Environment {
            name: "production".to_owned(),
            signers: 2,
            verify_required: None,
        }],
        apps: Vec::new(),
        signers: vec![
            signer("admin-lead", 1, Star::All),
            signer("admin-dev", 2, Star::All),
            signer("admin-blog", 3, Star::Only(vec!["blog".to_owned()])),
        ],
    }
}

/// The rules after the update, with these clicks.
fn rules(version: u32, clicks: &[Allowed]) -> Policy2 {
    let mut policy = Policy2::read(&policy().to_bytes().unwrap()).unwrap();
    policy.policy_version = version;
    for environment in &mut policy.environments {
        environment.clicks = clicks.to_vec();
    }
    policy
}

fn intent(number: u32) -> Vec<u8> {
    Intent {
        id: format!("7k2f9qxm4a8b6c3d5e1g0h2{number:03}"),
        node: NODE.to_owned(),
        app: "shop".to_owned(),
        environment: "production".to_owned(),
        generation: number,
        created: now() - 5,
        expires: now() + 600,
        proposer: "admin-dev".to_owned(),
        action: Action::Deploy(Deploy {
            image: image(),
            port: 8080,
            health: Health::Tcp,
            health_wait: None,
            memory_mb: None,
            cpu_millis: None,
        }),
        reason: "A test".to_owned(),
    }
    .to_bytes()
    .unwrap()
}

/// The `WORK` frame of an item, signed with these keys.
fn work(kind: WorkKind, id: &str, item: &[u8], seeds: &[u8]) -> Vec<u8> {
    let namespace = match kind {
        WorkKind::Intent => Namespace::Intent,
        WorkKind::Bundle => Namespace::Policy,
    };
    let header = Work {
        kind,
        id: id.to_owned(),
        digest: sha256(item).unwrap(),
        parts: Parts {
            files: None,
            list: None,
            signatures: u32::try_from(seeds.len()).unwrap(),
        },
    };
    let mut parts = vec![header.to_bytes().unwrap(), item.to_vec()];
    for &seed in seeds {
        parts.push(key(seed).sign_hardware(namespace, item, 0x01, 1).unwrap());
    }
    Frame::new(Kind::Work.byte(), parts).to_bytes().unwrap()
}

fn click(number: u32, verb: Verb2) -> Click {
    Click {
        id: format!("6k2f9qxm4a8b6c3d5e1g0h{number:04}"),
        node: NODE.to_owned(),
        created: now(),
        verb,
        target: Target::App("shop".to_owned()),
        by: "admin-ops".to_owned(),
    }
}

/// A node on this machine, enrolled with the real Horizon. It has 0.1.0 and the app `shop`, until its update.
struct Node {
    base: PathBuf,
    paths: Paths,
    gate: Arc<Gate>,
    layout: Layout,
    helper: Option<server::Handle>,
    stop: Arc<AtomicBool>,
    agent: Option<std::thread::JoinHandle<()>>,
}

impl Node {
    fn new(world: &World, port: u16) -> Node {
        let base = std::env::temp_dir().join(format!("swr{}-{port}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for folder in ["", "run", "etc", "state", "agent", "units"] {
            std::fs::create_dir_all(base.join(folder)).unwrap();
            let mode = if folder == "state" { 0o700 } else { 0o755 };
            std::fs::set_permissions(base.join(folder), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        let meta = std::fs::metadata(&base).unwrap();
        let me = Owner {
            uid: meta.uid(),
            gid: meta.gid(),
        };
        let layout = Layout::under(&base, me);
        let gate = Arc::new(Gate::default());
        let options = HelperOptions {
            layout: layout.clone(),
            system: Arc::new(TestSystem { me: me.uid }),
            actions: gate.clone(),
            version: (0, 1, 0),
            log: quiet,
            timing: server::Timing::default(),
        };
        let listen = |name: &str| UnixListener::bind(layout.run_dir.join(name)).unwrap();
        let helper = server::serve(options, listen(AGENT_SOCKET), listen(ROOT_SOCKET)).unwrap();
        let call = |verb, call: &Hcall, parts| {
            client::call(&layout.run_dir.join(ROOT_SOCKET), verb, call, parts).unwrap()
        };
        let begun = call(
            Verb::EnrolBegin,
            &Hcall {
                node: Some(NODE.to_owned()),
                ..Hcall::default()
            },
            Vec::new(),
        );
        // What `sw node add` does: the certificate from the issuer, and the report key into the registry.
        let proof = Enrol::parse(&begun[1]).unwrap();
        let certificate = world.ask(
            issuer::Door::Clients,
            issuer::Who::Agent,
            Op::IssueNode,
            &Icall {
                node: Some(NODE.to_owned()),
                public_key: Some(proof.public_key.clone()),
                ..Icall::default()
            },
        );
        starwalk_horizon_web::nodes::enrol(
            &world.layout,
            NODE,
            proof.report_key,
            "admin-ops",
            now(),
        )
        .unwrap();
        let conf = format!(
            "format = starwalk-nodeconf\nversion = 1\nnode = {NODE}\nhorizon = 127.0.0.1\nagent_port = {port}\n"
        );
        let owner = OwnerFile {
            required: 1,
            keys: vec![key(10).hardware().unwrap()],
        };
        call(
            Verb::EnrolFinish,
            &Hcall {
                owner: Some(true),
                ..Hcall::default()
            },
            vec![
                conf.into_bytes(),
                certificate.parts[0].clone(),
                world.agent_ca().into_bytes(),
                owner.to_bytes().unwrap(),
                policy().to_bytes().unwrap(),
            ],
        );
        let node = Node {
            paths: Paths::under(&base),
            base,
            gate,
            layout,
            helper: Some(helper),
            stop: Arc::default(),
            agent: None,
        };
        node.deploy();
        node
    }

    /// The app `shop`, as 0.1.0 put it there.
    fn deploy(&self) {
        let item = intent(1);
        let mut parts = vec![item.clone()];
        for seed in [1, 2] {
            let signature = key(seed).sign_hardware(Namespace::Intent, &item, 0x01, 1);
            parts.push(signature.unwrap());
        }
        let call = Hcall {
            kind: Some("intent".to_owned()),
            ..Hcall::default()
        };
        let door = self.layout.run_dir.join(AGENT_SOCKET);
        client::call(&door, Verb::Decide, &call, parts).unwrap();
        let state = self.layout.state_dir.join("state");
        wait_for("the deploy ends", || {
            let state = sw_docs::NodeState::parse(&std::fs::read(&state).unwrap()).unwrap();
            state.apps.len() == 1 && state.apps.iter().all(|app| app.open.is_none())
        });
        let values = Values {
            app: "shop",
            user: &app_user(&sha256(b"shop").unwrap()),
            image: &image(),
            port: 20_000,
            container_port: 8080,
            memory_mb: 256,
            cpu_millis: Some(500),
            network: Network::Pasta,
        };
        let unit = self.base.join("units/starwalk-shop.service");
        std::fs::write(unit, render(APP_TEMPLATE, &values).unwrap()).unwrap();
    }

    /// The new helper takes over from that of 0.1.0. An agent that runs is stopped first.
    fn update(&mut self) {
        self.stop_agent();
        self.helper.take().unwrap().stop();
        let clicks = [Allowed::Restart, Allowed::Start, Allowed::Stop];
        let bytes = rules(2, &clicks).to_bytes().unwrap();
        std::fs::write(self.layout.etc_dir.join("policy"), bytes).unwrap();
        let options = server_2::Options {
            layout: self.layout.clone(),
            units: self.base.join("units"),
            system: Arc::new(TestSystem {
                me: Owner::current().uid,
            }),
            runs: self.gate.clone(),
            version: (0, 2, 0),
            log: quiet,
            timing: server::Timing::default(),
        };
        let listen = |name: &str| {
            let path = self.layout.run_dir.join(name);
            let _ = std::fs::remove_file(&path);
            UnixListener::bind(path).unwrap()
        };
        let (agent, root) = (listen(AGENT_SOCKET), listen(ROOT_SOCKET));
        self.helper = Some(server_2::serve(options, agent, root).unwrap());
    }

    fn updated(world: &World, port: u16) -> Node {
        let mut node = Node::new(world, port);
        node.update();
        node.start_agent(Protocol::Two);
        node
    }

    fn stop_agent(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(agent) = self.agent.take() {
            agent.join().unwrap();
        }
        self.stop = Arc::default();
    }

    fn ran(&self) -> usize {
        self.gate.ran.load(Ordering::SeqCst)
    }

    fn start_agent(&mut self, protocol: Protocol) {
        let version = if protocol == Protocol::Two {
            (0, 2, 0)
        } else {
            (0, 1, 0)
        };
        let agent = Agent {
            protocol,
            paths: self.paths.clone(),
            timing: AgentTiming {
                report_every: Duration::from_secs(1),
                poll: Duration::from_millis(100),
                connect: Duration::from_secs(5),
                welcome: Duration::from_secs(2),
                body: Duration::from_secs(2),
                first_wait: Duration::from_millis(100),
                longest: Duration::from_millis(400),
                settled: Duration::from_secs(60),
            },
            version,
            log: quiet,
        };
        let stop = self.stop.clone();
        self.agent = Some(std::thread::spawn(move || agent.run(&stop)));
    }

    fn queued(&self) -> usize {
        std::fs::read_dir(self.paths.agent_dir.join("queue")).map_or(0, |d| d.count())
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.gate.set(false);
        if let Some(agent) = self.agent.take() {
            let _ = agent.join();
        }
        if let Some(helper) = self.helper.take() {
            helper.stop();
        }
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn listener(world: &World, port: u16) -> Handle {
    let mut options = Options::new(
        world.layout.clone(),
        format!("127.0.0.1:{port}").parse().unwrap(),
        quiet,
    );
    options.timing = Timing {
        ping: Duration::from_secs(5),
        idle: Duration::from_secs(15),
        ..quick()
    };
    start(options).unwrap()
}

fn wait_for(what: &str, mut holds: impl FnMut() -> bool) {
    let until = Instant::now() + SOON;
    while !holds() {
        assert!(Instant::now() < until, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// What the parse process finds in the inbox, into the view.
fn parsed(world: &World) -> View {
    starwalk_horizon_parse::run(&world.layout, quiet).unwrap();
    View::open_read_only(&world.layout.view_db()).unwrap()
}

/// The result of each receipt of the node, in order.
fn receipts(world: &World) -> u64 {
    parsed(world).receipts(NODE).unwrap()
}

fn queue(world: &World, id: &str, frame: &[u8]) {
    outbox::queue(&world.layout, NODE, id, Asks::Work, frame, now())
        .unwrap()
        .unwrap();
}

/// Puts a click into the outbox, as the web process will.
fn press(world: &World, click: &Click) {
    let frame = Frame::new(Kind::Click.byte(), vec![click.to_bytes().unwrap()]);
    let frame = frame.to_bytes().unwrap();
    outbox::queue(&world.layout, NODE, &click.id, Asks::Click, &frame, now())
        .unwrap()
        .unwrap();
}

/// What the server answered to a click.
fn answer(world: &World, click: &Click) -> Answered {
    let mut answer = None;
    wait_for("the answer to a click", || {
        answer = parsed(world).answer(NODE, &click.id).unwrap();
        answer.is_some()
    });
    answer.unwrap()
}

fn received() -> Answered {
    Answered {
        status: "received".to_owned(),
        code: None,
    }
}

fn refused(code: &str) -> Answered {
    Answered {
        status: "refused".to_owned(),
        code: Some(code.to_owned()),
    }
}

/// The newest report in the view, read as the document that `parse` reads.
fn newest<T>(world: &World, parse: impl Fn(&[u8]) -> Option<T>) -> T {
    let mut found = None;
    wait_for("a report", || {
        let held = parsed(world).report(NODE).unwrap();
        found = held.and_then(|(_, document)| parse(&document));
        found.is_some()
    });
    found.unwrap()
}

/// The receipt of version 2 about an item.
fn decided(world: &World, item: &[u8]) -> Option<Receipt> {
    let digest = sha256(item).unwrap();
    parsed(world)
        .recent_receipts(100)
        .unwrap()
        .iter()
        .filter_map(|held| Receipt::parse(&held.document).ok())
        .find(|receipt| receipt.digest == digest)
}

fn set_aside(world: &World) -> Vec<String> {
    sw_horizon::files::names(&world.layout.inbox().join("bad"), 10).unwrap()
}

fn world(name: &str) -> World {
    let mut world = World::new(name);
    std::fs::create_dir_all(world.layout.state.join("view")).unwrap();
    world.serve_issuer();
    world
}

/// The click acts from the second after the session has opened.
fn a_second() {
    std::thread::sleep(Duration::from_millis(1100));
}

#[test]
fn delivery() {
    let world = world("real");
    let first = listener(&world, 0);
    let port = first.address().port();
    let node = Node::updated(&world, port);

    // The receipts of 0.1.0 and a report reach the view: the enrolment and the deploy.
    let report = newest(&world, |bytes| Report::parse(bytes).ok());
    assert_eq!((report.node.as_str(), report.apps.len()), (NODE, 1));
    assert_eq!(report.apps[0].state, State::Running);
    wait_for("the queue empties", || node.queued() == 0);
    let before = receipts(&world);
    assert!(before >= 2 && node.ran() == 1, "{before}");

    // A click, its answer and its receipt.
    a_second();
    let stop = click(1, Verb2::Stop);
    press(&world, &stop);
    assert_eq!(answer(&world, &stop), received());
    wait_for("the click's receipt", || receipts(&world) == before + 1);
    let done = decided(&world, &stop.to_bytes().unwrap()).unwrap();
    assert_eq!((done.kind, done.result.as_str()), (About::Click, "applied"));
    let clean = || starwalk_horizon_web::queue::clean(&world.layout, &parsed(&world), now());
    assert_eq!((clean().unwrap(), node.ran()), (1, 2));

    // An approval, decided on the node, and its receipt back through Horizon. The new helper takes none of version
    // 1, and those of version 2 come with adding an app.
    let one = intent(2);
    let id = "7k2f9qxm4a8b6c3d5e1g0h2002";
    let approval = work(WorkKind::Intent, id, &one, &[1, 2]);
    let queued_at = now();
    queue(&world, id, &approval);
    wait_for("the receipt of the work", || receipts(&world) == before + 2);
    assert_eq!(decided(&world, &one).unwrap().code, "bad_version");
    let item = sha256(&one).unwrap();
    assert!(
        parsed(&world)
            .answered(NODE, Some(id), &item, queued_at)
            .unwrap()
    );
    assert_eq!(clean().unwrap(), 1);

    // Horizon stops and starts again on the same port. The node comes back, and the same work delivered again
    // is a duplicate: decided once, so no new receipt. A click that was still there does nothing.
    press(&world, &click(2, Verb2::Start));
    wait_for("the second click", || node.ran() == 3);
    first.stop();
    let again = listener(&world, port);
    queue(&world, id, &approval);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!((receipts(&world), node.ran()), (before + 3, 3));

    // A bundle delivered twice is installed once.
    let clicks = [Allowed::Restart, Allowed::Stop];
    let bundle = rules(3, &clicks).to_bytes().unwrap();
    let bundle_id = "5k2f9qxm4a8b6c3d5e1g0h2j4n";
    let frame = work(WorkKind::Bundle, bundle_id, &bundle, &[10]);
    queue(&world, bundle_id, &frame);
    wait_for("the bundle's receipt", || receipts(&world) == before + 4);
    assert_eq!(decided(&world, &bundle).unwrap().result, "installed");
    a_second();
    queue(&world, bundle_id, &frame);

    // The app has something to do: the second click is refused at once, and not kept for later.
    node.gate.set(true);
    let (busy, late) = (click(3, Verb2::Restart), click(4, Verb2::Stop));
    press(&world, &busy);
    assert_eq!(answer(&world, &busy), received());
    press(&world, &late);
    assert_eq!(answer(&world, &late), refused("busy"));
    node.gate.set(false);
    wait_for("the receipt of the restart", || {
        receipts(&world) == before + 5
    });

    // Every receipt was confirmed, none refused to the parse process, and the node's queue is empty.
    wait_for("the queue empties", || node.queued() == 0);
    assert_eq!((receipts(&world), node.ran()), (before + 5, 4));
    assert!(set_aside(&world).is_empty(), "{:?}", set_aside(&world));

    // Cut off by the web process: the session ends, and the node is not let back.
    world.as_web();
    starwalk_horizon_web::nodes::revoke(&world.layout, NODE, now()).unwrap();
    std::thread::sleep(Duration::from_secs(1));
    let _ = std::fs::read_dir(world.layout.inbox()).map(|d| {
        d.flatten()
            .filter(|e| e.path().is_file())
            .for_each(|e| std::fs::remove_file(e.path()).unwrap())
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        sw_horizon::files::names(&world.layout.inbox(), 10)
            .unwrap()
            .is_empty(),
        "a cut off node still sends"
    );
    again.stop();
}

/// Horizon is updated first. The server still has the agent and the helper of 0.1.0: it is seen, it answers for its
/// logs, and nothing that Horizon could send makes it act. Then it is updated too, and its clicks work.
#[test]
fn a_server_of_0_1_0_and_its_update() {
    let world = world("both");
    let listener = listener(&world, 0);
    let mut node = Node::new(&world, listener.address().port());
    node.start_agent(Protocol::One);
    let report = newest(&world, |bytes| sw_docs::Report::parse(bytes).ok());
    assert_eq!(report.agent_version, (0, 1, 0));
    wait_for("the queue empties", || node.queued() == 0);
    assert_eq!((receipts(&world), node.ran()), (2, 1));

    // An approval that this server would carry out, in the words that it knows and in the new ones, and a click.
    a_second();
    let (id, item) = ("7k2f9qxm4a8b6c3d5e1g0h2002", intent(2));
    let frame = work(WorkKind::Intent, id, &item, &[1, 2]);
    queue(&world, id, &frame);
    let mut old = sw_frame::parse(&frame, &sw_frame::v2::from_horizon()).unwrap();
    let old_id = "7k2f9qxm4a8b6c3d5e1g0h2003";
    old.parts[0] = sw_docs::Work {
        kind: WorkKind::Intent,
        id: old_id.to_owned(),
        digest: sha256(&item).unwrap(),
        signatures: 2,
    }
    .to_bytes()
    .unwrap();
    queue(&world, old_id, &old.to_bytes().unwrap());
    let before = click(1, Verb2::Stop);
    press(&world, &before);

    // A read for logs in its own version, answered into the view.
    let read_id = "6k2f9qxm4a8b6c3d5e1g0h2j4n";
    let read = Read {
        id: read_id.to_owned(),
        logs: true,
        app: Some("shop".to_owned()),
        lines: Some(100),
        since: None,
    }
    .to_bytes()
    .unwrap();
    let frame = Frame::new(Kind::Read.byte(), vec![read])
        .to_bytes()
        .unwrap();
    outbox::queue(&world.layout, NODE, read_id, Asks::Read, &frame, now())
        .unwrap()
        .unwrap();
    wait_for("the logs", || {
        parsed(&world)
            .read_answered(NODE, Some(read_id), 0)
            .unwrap()
    });
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!((receipts(&world), node.ran()), (2, 1));
    assert_eq!(parsed(&world).answer(NODE, &before.id).unwrap(), None);

    // The update. The approval that waited is decided now, and the click from before does nothing.
    node.update();
    node.start_agent(Protocol::Two);
    newest(&world, |bytes| Report::parse(bytes).ok());
    wait_for("the approval is decided", || {
        decided(&world, &item).is_some()
    });
    assert_eq!(decided(&world, &item).unwrap().code, "bad_version");
    a_second();
    let stop = click(2, Verb2::Stop);
    press(&world, &stop);
    assert_eq!(answer(&world, &stop), received());
    wait_for("the click's receipt", || {
        decided(&world, &stop.to_bytes().unwrap()).is_some()
    });
    assert_eq!(node.ran(), 2);
    assert_eq!(parsed(&world).answer(NODE, &before.id).unwrap(), None);
    assert!(set_aside(&world).is_empty(), "{:?}", set_aside(&world));
    listener.stop();
}

/// Everything that Horizon could try beyond the clicks that the server allows, put straight into its outbox. The
/// server refuses each one, and runs nothing.
#[test]
fn refusals() {
    let world = world("refusals");
    let listener = listener(&world, 0);
    let node = Node::updated(&world, listener.address().port());
    newest(&world, |bytes| Report::parse(bytes).ok());
    wait_for("the queue empties", || node.queued() == 0);
    a_second();
    let ran = node.ran();

    // Clicks: a kind that the rules do not allow, an app that is not there, and another server's.
    let not_allowed = click(1, Verb2::Update);
    let unknown = Click {
        target: Target::App("wiki".to_owned()),
        ..click(2, Verb2::Stop)
    };
    let elsewhere = Click {
        node: "app-2".to_owned(),
        ..click(3, Verb2::Stop)
    };
    let old = Click {
        created: now() - 600,
        ..click(4, Verb2::Stop)
    };
    for (click, code) in [
        (not_allowed, "click_denied"),
        (unknown, "unknown_app"),
        (elsewhere, "wrong_node"),
        (old, "expired"),
    ] {
        press(&world, &click);
        assert_eq!(answer(&world, &click), refused(code), "{click:?}");
    }
    assert_eq!(node.ran(), ran);

    // Work: an approval that nobody signed whom the server knows, and bundles that give Horizon more.
    let held = receipts(&world);
    let more = rules(
        3,
        &[
            Allowed::Restart,
            Allowed::Start,
            Allowed::Stop,
            Allowed::Update,
        ],
    );
    let more = more.to_bytes().unwrap();
    let narrow = rules(4, &[Allowed::Restart]).to_bytes().unwrap();
    let work_id = |n: u32| format!("4k2f9qxm4a8b6c3d5e1g0h2{n:03}");
    for (n, kind, item, seeds, code) in [
        (
            1,
            WorkKind::Intent,
            &intent(5),
            &[98, 99][..],
            "unknown_signer",
        ),
        (2, WorkKind::Bundle, &more, &[10], "power_widened"),
        (3, WorkKind::Bundle, &narrow, &[1], "unknown_signer"),
    ] {
        queue(&world, &work_id(n), &work(kind, &work_id(n), item, seeds));
        wait_for(code, || receipts(&world) == held + u64::from(n));
        let receipt = decided(&world, item).unwrap();
        assert_eq!(
            (receipt.result.as_str(), receipt.code.as_str()),
            ("refused", code)
        );
    }

    // Unsigned: no such frame is a `WORK`. The outbox does not take it, and one written there by hand is not
    // sent. The node has nothing to decide, so there is no receipt.
    let item = rules(5, &[Allowed::Restart]).to_bytes().unwrap();
    let signed = work(WorkKind::Bundle, &work_id(8), &item, &[10]);
    let mut unsigned = sw_frame::parse(&signed, &sw_frame::v2::from_horizon()).unwrap();
    unsigned.parts.truncate(2);
    let unsigned = unsigned.to_bytes().unwrap();
    let put = outbox::queue(
        &world.layout,
        NODE,
        &work_id(8),
        Asks::Work,
        &unsigned,
        now(),
    );
    assert!(put.is_err());
    let name = outbox::Name {
        queued: now(),
        id: work_id(8),
        asks: Asks::Work,
    };
    let folder = world.layout.outbox().join(NODE);
    std::fs::write(folder.join(name.file_name()), &unsigned).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(receipts(&world), held + 3);
    assert!(decided(&world, &item).is_none());

    // A good click acts once. The same one under another time in the outbox is known.
    let good = click(9, Verb2::Restart);
    press(&world, &good);
    assert_eq!(answer(&world, &good), received());
    wait_for("its receipt", || receipts(&world) == held + 4);
    a_second();
    press(&world, &good);
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!((receipts(&world), node.ran()), (held + 4, ran + 1));
    // The first answer stands.
    assert_eq!(answer(&world, &good), received());
    listener.stop();
}
