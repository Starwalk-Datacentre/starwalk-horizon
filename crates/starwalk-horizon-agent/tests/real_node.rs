//! The real node agent and root helper against the real listener, with the parse process behind it: C5
//! `delivery` and the session, renewal and report of the C5 and C6 lists, "again against the real listener and
//! parse process" (docs/phase1-plan.md step 1.4). And the roadmap's line for step 1.5: each forged, replayed,
//! expired, out of scope or unsigned intent is refused through the whole system. The helper's actions are a
//! stand-in that only counts.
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
use starwalk_node_priv::client::{self, ROOT_SOCKET};
use starwalk_node_priv::layout::{Layout, Owner};
use starwalk_node_priv::server::{self, Options as HelperOptions};
use starwalk_node_priv::system::{NodeFacts, System};
use sw_docs::hcall::{Hcall, Verb};
use sw_docs::policy::{Environment, Policy, Signer, Star};
use sw_docs::wire::{Read, Work, WorkKind};
use sw_docs::{Action, Deploy, Enrol, Icall, Intent, Op, OwnerFile, Receipt, Report};
use sw_frame::{Frame, Kind};
use sw_horizon::outbox::{self, Asks};
use sw_sig::{Namespace, sha256};
use sw_store::View;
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

/// Actions that wait while the gate is shut, and count what they are asked to do.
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
}

impl Actions for Gate {
    fn run(&self, _job: &Job) -> Outcome {
        self.ran.fetch_add(1, Ordering::SeqCst);
        let mut shut = self.shut.lock().unwrap();
        while *shut {
            shut = self.opened.wait(shut).unwrap();
        }
        Outcome::APPLIED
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

fn policy(version: u32) -> Policy {
    let signer = |person: &str, seed: u8, apps: Star| Signer {
        person: person.to_owned(),
        keys: vec![key(seed).hardware().unwrap()],
        apps,
        actions: Star::Only(vec!["deploy".to_owned(), "remove".to_owned()]),
    };
    Policy {
        policy_version: version,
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

fn intent(number: u32) -> Vec<u8> {
    draft(number).to_bytes().unwrap()
}

fn draft(number: u32) -> Intent {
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
            image: Image {
                registry: "registry.example.com".to_owned(),
                path: "shop".to_owned(),
                digest: [7; 32],
            },
            port: 8080,
            health: Health::Tcp,
            health_wait: None,
            memory_mb: None,
            cpu_millis: None,
        }),
        reason: "A test".to_owned(),
    }
}

/// The `WORK` frame of an item, signed by the two admins (an intent) or the owner (a bundle).
fn work(kind: WorkKind, id: &str, item: &[u8]) -> Vec<u8> {
    let (namespace, seeds): (_, &[u8]) = match kind {
        WorkKind::Intent => (Namespace::Intent, &[1, 2]),
        WorkKind::Bundle => (Namespace::Policy, &[10]),
    };
    let header = Work {
        kind,
        id: id.to_owned(),
        digest: sha256(item).unwrap(),
        signatures: u32::try_from(seeds.len()).unwrap(),
    };
    let mut parts = vec![header.to_bytes().unwrap(), item.to_vec()];
    for &seed in seeds {
        parts.push(key(seed).sign_hardware(namespace, item, 0x01, 1).unwrap());
    }
    Frame::new(Kind::Work.byte(), parts).to_bytes().unwrap()
}

/// A `WORK` frame that carries `item`, with signatures made over `signed` by these keys. A control plane that
/// was taken over can put anything here.
fn crafted(id: &str, item: &[u8], signed: &[u8], seeds: &[u8]) -> Vec<u8> {
    let header = Work {
        kind: WorkKind::Intent,
        id: id.to_owned(),
        digest: sha256(item).unwrap(),
        signatures: u32::try_from(seeds.len()).unwrap(),
    };
    let mut parts = vec![header.to_bytes().unwrap(), item.to_vec()];
    for &seed in seeds {
        let signature = key(seed).sign_hardware(Namespace::Intent, signed, 0x01, 1);
        parts.push(signature.unwrap());
    }
    Frame::new(Kind::Work.byte(), parts).to_bytes().unwrap()
}

/// A node on this machine, enrolled with the real Horizon.
struct Node {
    base: PathBuf,
    paths: Paths,
    gate: Arc<Gate>,
    helper: Option<server::Handle>,
    stop: Arc<AtomicBool>,
    agent: Option<std::thread::JoinHandle<()>>,
}

impl Node {
    fn new(world: &World, port: u16) -> Node {
        let base = std::env::temp_dir().join(format!("swr{}-{port}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for folder in ["", "run", "etc", "state", "agent"] {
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
        let helper = server::serve(options, listen("priv.sock"), listen(ROOT_SOCKET)).unwrap();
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
                policy(1).to_bytes().unwrap(),
            ],
        );
        Node {
            paths: Paths::under(&base),
            base,
            gate,
            helper: Some(helper),
            stop: Arc::new(AtomicBool::new(false)),
            agent: None,
        }
    }

    fn start_agent(&mut self) {
        let agent = Agent {
            protocol: Protocol::One,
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
            version: (0, 1, 0),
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

#[test]
fn delivery() {
    let mut world = World::new("real");
    std::fs::create_dir_all(world.layout.state.join("view")).unwrap();
    world.serve_issuer();
    let first = listener(&world, 0);
    let port = first.address().port();
    let mut node = Node::new(&world, port);
    node.start_agent();
    let view_report = || parsed(&world).report(NODE).unwrap();

    // The enrolment receipt and a report reach the view.
    wait_for("the first receipt and a report", || {
        receipts(&world) == 1 && view_report().is_some()
    });
    let report = Report::parse(&view_report().unwrap().1).unwrap();
    assert_eq!((report.node.as_str(), report.rseq), (NODE, 1));
    wait_for("the queue empties", || node.queued() == 0);

    // Work from the outbox, decided on the node, and its receipt back through Horizon.
    let one = intent(1);
    let id = "7k2f9qxm4a8b6c3d5e1g0h2001";
    let queued_at = now();
    queue(&world, id, &work(WorkKind::Intent, id, &one));
    wait_for("the receipt of the work", || receipts(&world) == 2);
    let item = sha256(&one).unwrap();
    assert!(
        parsed(&world)
            .answered(NODE, Some(id), &item, queued_at)
            .unwrap()
    );
    let view = parsed(&world);
    assert_eq!(
        starwalk_horizon_web::queue::clean(&world.layout, &view, now()).unwrap(),
        1
    );

    // Horizon stops and starts again on the same port. The node comes back, and the same work delivered again
    // is a duplicate: decided once, so no new receipt.
    first.stop();
    let again = listener(&world, port);
    queue(&world, id, &work(WorkKind::Intent, id, &one));
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(receipts(&world), 2);

    // A bundle delivered twice is installed once.
    let bundle = policy(2).to_bytes().unwrap();
    let bundle_id = "5k2f9qxm4a8b6c3d5e1g0h2j4n";
    queue(
        &world,
        bundle_id,
        &work(WorkKind::Bundle, bundle_id, &bundle),
    );
    wait_for("the bundle's receipt", || receipts(&world) == 3);
    std::thread::sleep(Duration::from_millis(1100));
    queue(
        &world,
        bundle_id,
        &work(WorkKind::Bundle, bundle_id, &bundle),
    );

    // A busy helper: the second item waits and is sent again, and both are decided.
    node.gate.set(true);
    let (two, three) = (intent(2), intent(3));
    let (id2, id3) = ("7k2f9qxm4a8b6c3d5e1g0h2002", "7k2f9qxm4a8b6c3d5e1g0h2003");
    queue(&world, id2, &work(WorkKind::Intent, id2, &two));
    std::thread::sleep(Duration::from_millis(1100));
    queue(&world, id3, &work(WorkKind::Intent, id3, &three));
    std::thread::sleep(Duration::from_secs(1));
    node.gate.set(false);
    wait_for("both receipts", || receipts(&world) == 5);

    // A read for logs, answered into the view.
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

    // Every receipt was confirmed, none refused to the parse process, and the node's queue is empty.
    wait_for("the queue empties", || node.queued() == 0);
    assert_eq!(receipts(&world), 5);
    let bad = sw_horizon::files::names(&world.layout.inbox().join("bad"), 10).unwrap();
    assert!(bad.is_empty(), "{bad:?}");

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

/// What the node decided about an item: the result and the code of its receipt.
fn decided(world: &World, item: &[u8]) -> Option<(String, String)> {
    let digest = sha256(item).unwrap();
    parsed(world)
        .recent_receipts(100)
        .unwrap()
        .iter()
        .map(|held| Receipt::parse(&held.document).unwrap())
        .find(|receipt| receipt.digest == digest)
        .map(|receipt| (receipt.result, receipt.code))
}

/// Everything that Horizon could try without the people's keys, or with a signature that must not count, put
/// straight into its outbox. The node refuses each one, says why in a signed receipt, and runs nothing.
#[test]
fn refusals() {
    let mut world = World::new("refusals");
    std::fs::create_dir_all(world.layout.state.join("view")).unwrap();
    world.serve_issuer();
    let mut options = Options::new(world.layout.clone(), "127.0.0.1:0".parse().unwrap(), quiet);
    options.timing = Timing {
        ping: Duration::from_secs(5),
        idle: Duration::from_secs(15),
        // The node takes ten decisions a minute. The listener's own count is not what is tested here.
        work_a_minute: 100,
        ..quick()
    };
    let listener = start(options).unwrap();
    let mut node = Node::new(&world, listener.address().port());
    node.start_agent();
    wait_for("the first receipt", || receipts(&world) == 1);
    let work_id = |n: u32| format!("4k2f9qxm4a8b6c3d5e1g0h2{n:03}");
    let ran = || node.gate.ran.load(Ordering::SeqCst);
    let mut held = 1;
    let mut refuse = |n: u32, item: &[u8], frame: Vec<u8>, code: &str| {
        queue(&world, &work_id(n), &frame);
        held += 1;
        wait_for(code, || receipts(&world) == held);
        assert_eq!(
            decided(&world, item),
            Some(("refused".to_owned(), code.to_owned())),
            "{code}"
        );
        assert_eq!(ran(), 0, "{code}");
    };

    // Forged: the people signed one intent, and another is sent with their signatures.
    let signed = intent(1);
    let mut other = draft(1);
    other.reason = "Another".to_owned();
    let other = other.to_bytes().unwrap();
    let frame = crafted(&work_id(1), &other, &signed, &[1, 2]);
    refuse(1, &other, frame, "bad_signature");
    // Signed by keys that the node's policy does not name.
    let item = intent(2);
    let frame = crafted(&work_id(2), &item, &item, &[98, 99]);
    refuse(2, &item, frame, "unknown_signer");
    // One person where two are needed.
    let item = intent(3);
    let frame = crafted(&work_id(3), &item, &item, &[1]);
    refuse(3, &item, frame, "not_enough_signers");
    // A person who may sign for another app only.
    let item = intent(4);
    let frame = crafted(&work_id(4), &item, &item, &[3]);
    refuse(4, &item, frame, "scope_denied");
    // Past its end.
    let mut late = draft(5);
    (late.created, late.expires) = (now() - 700, now() - 100);
    let item = late.to_bytes().unwrap();
    let frame = crafted(&work_id(5), &item, &item, &[1, 2]);
    refuse(5, &item, frame, "expired");
    // Signed for another server.
    let mut elsewhere = draft(6);
    elsewhere.node = "app-2".to_owned();
    let item = elsewhere.to_bytes().unwrap();
    let frame = crafted(&work_id(6), &item, &item, &[1, 2]);
    refuse(6, &item, frame, "wrong_node");
    // Outside what the node's policy allows: an image from a registry that it does not name.
    let mut outside = draft(7);
    let Action::Deploy(deploy) = &mut outside.action else {
        unreachable!("the draft is a deploy");
    };
    deploy.image.registry = "other.example.com".to_owned();
    let item = outside.to_bytes().unwrap();
    let frame = crafted(&work_id(7), &item, &item, &[1, 2]);
    refuse(7, &item, frame, "policy_denied");

    // Unsigned: no such frame is a `WORK`. The outbox does not take it, and one written there by hand is not
    // sent. The node has nothing to decide, so there is no receipt.
    let item = intent(8);
    let header = Work {
        kind: WorkKind::Intent,
        id: work_id(8),
        digest: sha256(&item).unwrap(),
        signatures: 1,
    };
    let unsigned = Frame::new(
        Kind::Work.byte(),
        vec![header.to_bytes().unwrap(), item.clone()],
    )
    .to_bytes()
    .unwrap();
    assert!(
        outbox::queue(
            &world.layout,
            NODE,
            &work_id(8),
            Asks::Work,
            &unsigned,
            now()
        )
        .is_err()
    );
    let name = outbox::Name {
        queued: now(),
        id: work_id(8),
        ending: "work",
    };
    let folder = world.layout.outbox().join(NODE);
    std::fs::write(folder.join(name.file_name()), &unsigned).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        (receipts(&world), decided(&world, &item), ran()),
        (8, None, 0)
    );

    // A good one runs, once. Delivered again under another name it is known, and nothing happens.
    let good = intent(10);
    queue(
        &world,
        &work_id(10),
        &crafted(&work_id(10), &good, &good, &[1, 2]),
    );
    wait_for("the good one", || receipts(&world) == 9);
    assert_eq!(
        decided(&world, &good),
        Some(("applied".to_owned(), "ok".to_owned()))
    );
    queue(
        &world,
        &work_id(11),
        &crafted(&work_id(11), &good, &good, &[1, 2]),
    );
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!((receipts(&world), ran()), (9, 1));

    // Another intent under the id that was used, and one older than what runs.
    let mut again = draft(10);
    again.generation = 11;
    let item = again.to_bytes().unwrap();
    for (n, item, code) in [(12, item, "replayed"), (13, intent(9), "old_generation")] {
        queue(
            &world,
            &work_id(n),
            &crafted(&work_id(n), &item, &item, &[1, 2]),
        );
        let held = if n == 12 { 10 } else { 11 };
        wait_for(code, || receipts(&world) == held);
        assert_eq!(
            decided(&world, &item),
            Some(("refused".to_owned(), code.to_owned())),
            "{code}"
        );
    }
    assert_eq!(ran(), 1);
    listener.stop();
}
