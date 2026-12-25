#![cfg(test)]
//! The agent, with the real helper behind it, against the stand-in Horizon over TLS (C5 14 and
//! C10 12): `session_flow`, `delivery`, `renew`, `tls_profile` and `agent_dir`. Against the real
//! listener they run again in step 1.4.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use starwalk_node::config::{Paths, Timing};
use starwalk_node::run::{Agent, Protocol};
use starwalk_node_priv::actions::{Actions, Job, Outcome, Running};
use starwalk_node_priv::client::{self, ROOT_SOCKET};
use starwalk_node_priv::layout::{Layout, Owner};
use starwalk_node_priv::server::{self, Handle, Options};
use starwalk_node_priv::system::{NodeFacts, System};
use sw_docs::hcall::{Hcall, Verb};
use sw_docs::policy::{Environment, Policy, Signer, Star};
use sw_docs::wire::{Bye, Csr, Hello, Read, Stored, Welcome, Work, WorkAck, WorkKind, WorkStatus};
use sw_docs::{Action, Deploy, Enrol, Intent, OwnerFile, Receipt, Report};
use sw_frame::Kind;
use sw_sig::{Namespace, Require, claimed_key, sha256, verify};
use sw_testkit::TestKey;
use sw_testkit::horizon::{Ca, Came, Horizon, Listen, Session};
use sw_text::{Health, Image};

const NODE: &str = "app-1";
const SOON: Duration = Duration::from_secs(10);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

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

/// Actions that wait while the gate is shut.
#[derive(Debug, Default)]
struct Gate {
    shut: Mutex<bool>,
    opened: Condvar,
}

impl Gate {
    fn set(&self, shut: bool) {
        *self.shut.lock().unwrap() = shut;
        self.opened.notify_all();
    }
}

impl Actions for Gate {
    fn run(&self, _job: &Job) -> Outcome {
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

fn quiet(_: &str) {}

fn key(seed: u8) -> TestKey {
    TestKey::new(seed).unwrap()
}

fn policy(version: u32) -> Policy {
    let signer = |person: &str, seed: u8| Signer {
        person: person.to_owned(),
        keys: vec![key(seed).hardware().unwrap()],
        apps: Star::All,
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
        signers: vec![signer("admin-dev", 2), signer("admin-lead", 1)],
    }
}

fn intent(number: u32, generation: u32) -> Vec<u8> {
    Intent {
        id: format!("7k2f9qxm4a8b6c3d5e1g0h2{number:03}"),
        node: NODE.to_owned(),
        app: "shop".to_owned(),
        environment: "production".to_owned(),
        generation,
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
    .to_bytes()
    .unwrap()
}

/// A `WORK` frame's parts for an item signed by the given keys.
fn work(kind: WorkKind, item: &[u8], seeds: &[u8]) -> Vec<Vec<u8>> {
    let namespace = match kind {
        WorkKind::Intent => Namespace::Intent,
        WorkKind::Bundle => Namespace::Policy,
    };
    let header = Work {
        kind,
        id: "7k2f9qxm4a8b6c3d5e1g0h2j4n".to_owned(),
        digest: sha256(item).unwrap(),
        signatures: u32::try_from(seeds.len()).unwrap(),
    };
    let mut parts = vec![header.to_bytes().unwrap(), item.to_vec()];
    for &seed in seeds {
        parts.push(key(seed).sign_hardware(namespace, item, 0x01, 1).unwrap());
    }
    parts
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// An enrolled node with its helper serving, and a stand-in Horizon that it connects to.
struct Node {
    base: PathBuf,
    layout: Layout,
    paths: Paths,
    ca: Ca,
    horizon: Horizon,
    gate: Arc<Gate>,
    helper: Option<Handle>,
    stop: Arc<AtomicBool>,
    agent: Option<std::thread::JoinHandle<()>>,
    timing: Timing,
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

fn timing() -> Timing {
    Timing {
        report_every: Duration::from_secs(1),
        poll: Duration::from_millis(100),
        connect: Duration::from_secs(5),
        welcome: Duration::from_secs(2),
        body: Duration::from_secs(1),
        first_wait: Duration::from_millis(100),
        longest: Duration::from_millis(400),
        settled: Duration::from_secs(60),
    }
}

impl Node {
    fn new() -> Node {
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("swa{}-{number}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // Modes set by hand: a umask of 002 would leave them writable by the group, which the
        // helper rightly refuses (C3 4).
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
        let ca = Ca::new().unwrap();
        let horizon = Horizon::new(&ca, &Listen::default()).unwrap();
        let gate = Arc::new(Gate::default());
        let options = Options {
            layout: layout.clone(),
            system: Arc::new(TestSystem { me: me.uid }),
            actions: gate.clone(),
            version: (0, 1, 0),
            log: quiet,
            timing: server::Timing::default(),
        };
        let listen = |name: &str| UnixListener::bind(layout.run_dir.join(name)).unwrap();
        let helper = server::serve(options, listen("priv.sock"), listen(ROOT_SOCKET)).unwrap();
        let node = Node {
            paths: Paths::under(&base),
            base,
            layout,
            ca,
            horizon,
            gate,
            helper: Some(helper),
            stop: Arc::new(AtomicBool::new(false)),
            agent: None,
            timing: timing(),
        };
        node.enrol();
        node
    }

    fn root(&self, verb: Verb, call: &Hcall, parts: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        client::call(&self.layout.run_dir.join(ROOT_SOCKET), verb, call, parts).unwrap()
    }

    /// Enrols the node with the helper, with a certificate of the stand-in's CA.
    fn enrol(&self) {
        let begun = self.enrol_begin(false);
        self.enrol_finish(&begun);
    }

    fn enrol_begin(&self, again: bool) -> Vec<Vec<u8>> {
        let call = Hcall {
            node: Some(NODE.to_owned()),
            replace: again.then_some(true),
            ..Hcall::default()
        };
        self.root(Verb::EnrolBegin, &call, Vec::new())
    }

    fn enrol_finish(&self, begun: &[Vec<u8>]) {
        let proof = Enrol::parse(&begun[1]).unwrap();
        let certificate = self.ca.node_certificate(NODE, &proof.public_key).unwrap();
        let conf = format!(
            "format = starwalk-nodeconf\nversion = 1\nnode = {NODE}\nhorizon = 127.0.0.1\n\
             agent_port = {}\n",
            self.horizon.port().unwrap()
        );
        let owner = OwnerFile {
            required: 1,
            keys: vec![key(10).hardware().unwrap()],
        };
        let call = Hcall {
            owner: Some(true),
            ..Hcall::default()
        };
        let parts = vec![
            conf.into_bytes(),
            certificate.into_bytes(),
            self.ca.pem().as_bytes().to_vec(),
            owner.to_bytes().unwrap(),
            policy(1).to_bytes().unwrap(),
        ];
        self.root(Verb::EnrolFinish, &call, parts);
    }

    fn agent(&self) -> Agent {
        Agent {
            protocol: Protocol::One,
            paths: self.paths.clone(),
            timing: self.timing,
            version: (0, 1, 0),
            log: quiet,
        }
    }

    fn stop_agent(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.agent.take().unwrap().join().unwrap();
        self.stop.store(false, Ordering::SeqCst);
    }

    /// Stops the agent and starts it again, as a restart of its unit does.
    fn restart_agent(&mut self) {
        self.stop_agent();
        self.start_agent();
    }

    fn start_agent(&mut self) {
        let agent = self.agent();
        let stop = self.stop.clone();
        self.agent = Some(std::thread::spawn(move || agent.run(&stop)));
    }

    /// The next session, with its `HELLO`.
    fn session(&self) -> (Session, Hello) {
        let mut session = self.horizon.accept(SOON).unwrap();
        let frame = session.expect(Kind::Hello, SOON).unwrap();
        (session, Hello::parse(&frame.parts[0]).unwrap())
    }

    /// The next session, welcomed.
    fn welcomed(&self) -> (Session, Hello) {
        let (mut session, hello) = self.session();
        welcome(&mut session, 30, 90);
        (session, hello)
    }

    fn identity(&self) -> Vec<u8> {
        std::fs::read(self.paths.agent_dir.join("identity.pem")).unwrap()
    }
}

fn welcome(session: &mut Session, ping: u32, idle: u32) {
    let welcome = Welcome {
        protocol: 1,
        time: now(),
        ping,
        idle,
    };
    session
        .send(Kind::Welcome, vec![welcome.to_bytes().unwrap()])
        .unwrap();
}

fn receipt(session: &mut Session) -> Receipt {
    let frame = session.expect(Kind::Receipt, SOON).unwrap();
    Receipt::parse(&frame.parts[0]).unwrap()
}

fn stored(session: &mut Session, epoch: u32, rseq: u32) {
    let stored = Stored { epoch, rseq };
    session
        .send(Kind::Stored, vec![stored.to_bytes().unwrap()])
        .unwrap();
}

fn ack(session: &mut Session) -> WorkAck {
    let frame = session.expect(Kind::WorkAck, SOON).unwrap();
    WorkAck::parse(&frame.parts[0]).unwrap()
}

/// The frames of a session up to its end, and the code of its `BYE`.
fn bye(session: &mut Session) -> String {
    let seen = session.closed(SOON).unwrap();
    let last = seen.last().expect("a frame before closing");
    assert_eq!(last.ftype, Kind::Bye.byte(), "{seen:?}");
    Bye::parse(&last.parts[0]).unwrap().code
}

fn queued(paths: &Paths) -> usize {
    std::fs::read_dir(paths.agent_dir.join("queue")).map_or(0, |d| d.count())
}

fn wait_for(what: &str, holds: impl Fn() -> bool) {
    let until = Instant::now() + SOON;
    while !holds() {
        assert!(Instant::now() < until, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn session_flow() {
    let mut node = Node::new();
    node.start_agent();
    let (mut session, hello) = node.session();
    assert_eq!(
        (hello.node.as_str(), hello.protocols.clone()),
        (NODE, vec![1])
    );
    // The enrolment's receipt is the first of the journal, and nothing is stored yet.
    assert_eq!((hello.rseq, hello.stored), (1, 0));
    assert!(session.certificate.is_some(), "a client certificate");
    welcome(&mut session, 30, 90);
    let first = receipt(&mut session);
    assert_eq!((first.epoch, first.rseq), (hello.epoch, 1));
    let report = session.expect(Kind::Report, SOON).unwrap();
    let report = Report::parse(&report.parts[0]).unwrap();
    assert_eq!((report.node.as_str(), report.rseq), (NODE, 1));
    stored(&mut session, hello.epoch, 1);
    wait_for("the queue empties", || queued(&node.paths) == 0);
    session.send(Kind::Ping, Vec::new()).unwrap();
    session.expect(Kind::Pong, SOON).unwrap();
    let read = Read {
        id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
        logs: false,
        app: None,
        lines: None,
        since: None,
    };
    session
        .send(Kind::Read, vec![read.to_bytes().unwrap()])
        .unwrap();
    assert!(matches!(session.next(SOON), Ok(Came::Frame(f)) if f.ftype == Kind::Report.byte()));
    // A second welcome is out of order.
    welcome(&mut session, 30, 90);
    assert_eq!(bye(&mut session), "bad_format");

    // Work before the welcome, a version the node does not speak, a type it never gets, and no
    // welcome in time.
    let (mut session, hello) = node.session();
    assert_eq!(hello.stored, 1);
    session
        .send(Kind::Work, work(WorkKind::Intent, &intent(1, 1), &[1, 2]))
        .unwrap();
    assert_eq!(bye(&mut session), "bad_format");
    let (mut session, _) = node.session();
    let other = Welcome {
        protocol: 2,
        time: now(),
        ping: 30,
        idle: 90,
    };
    session
        .send(Kind::Welcome, vec![other.to_bytes().unwrap()])
        .unwrap();
    assert_eq!(bye(&mut session), "bad_version");
    let (mut session, _) = node.welcomed();
    session
        .send_bytes(&[0x20, 2, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0])
        .unwrap();
    assert_eq!(bye(&mut session), "bad_format");
    let (mut session, _) = node.session();
    assert_eq!(bye(&mut session), "timeout");
    // A header whose body never comes.
    let (mut session, _) = node.welcomed();
    session.send_bytes(&[0x22, 1, 0, 0, 0, 40]).unwrap();
    assert_eq!(bye(&mut session), "timeout");
    // Quiet: a ping, and then the end.
    let (mut session, _) = node.session();
    welcome(&mut session, 5, 15);
    let started = Instant::now();
    session.expect(Kind::Ping, Duration::from_secs(8)).unwrap();
    assert!(started.elapsed() >= Duration::from_secs(5));
    let seen = session.closed(Duration::from_secs(15)).unwrap();
    let last = seen.last().unwrap();
    assert_eq!(Bye::parse(&last.parts[0]).unwrap().code, "idle");
}

#[test]
fn delivery() {
    let mut node = Node::new();
    node.start_agent();
    let (mut session, hello) = node.welcomed();
    receipt(&mut session);
    stored(&mut session, hello.epoch, 1);

    // Work, its answer, and the receipt when the action ends.
    let item = intent(1, 1);
    session
        .send(Kind::Work, work(WorkKind::Intent, &item, &[1, 2]))
        .unwrap();
    assert_eq!(ack(&mut session).status, WorkStatus::Received);
    let second = receipt(&mut session);
    assert_eq!((second.rseq, second.result.as_str()), (2, "applied"));
    // The same work again, not yet stored: duplicate, and the receipt again.
    session
        .send(Kind::Work, work(WorkKind::Intent, &item, &[1, 2]))
        .unwrap();
    assert_eq!(ack(&mut session).status, WorkStatus::Duplicate);
    assert_eq!(receipt(&mut session), second);
    // Lost after the receipt: it comes again on the next session, until it is stored.
    drop(session);
    let (mut session, hello) = node.welcomed();
    assert_eq!((hello.rseq, hello.stored), (2, 1));
    assert_eq!(receipt(&mut session), second);
    stored(&mut session, hello.epoch, 2);
    wait_for("the queue empties", || queued(&node.paths) == 0);
    drop(session);
    let (mut session, _) = node.welcomed();
    session.expect(Kind::Report, SOON).unwrap();
    // Once stored, a duplicate is answered and the receipt is not sent again.
    session
        .send(Kind::Work, work(WorkKind::Intent, &item, &[1, 2]))
        .unwrap();
    assert_eq!(ack(&mut session).status, WorkStatus::Duplicate);
    // A lower STORED is believed, and what follows it is sent again.
    stored(&mut session, hello.epoch, 1);
    assert_eq!(receipt(&mut session), second);
    stored(&mut session, hello.epoch, 2);

    // Lost right after the work: the decision is made once, and its receipt arrives later.
    let third = intent(3, 3);
    session
        .send(Kind::Work, work(WorkKind::Intent, &third, &[1, 2]))
        .unwrap();
    drop(session);
    let (mut session, _) = node.welcomed();
    let got = receipt(&mut session);
    assert_eq!(got.generation, Some(3));
    stored(&mut session, got.epoch, got.rseq);

    // A bundle delivered twice.
    let bundle = policy(2).to_bytes().unwrap();
    session
        .send(Kind::Work, work(WorkKind::Bundle, &bundle, &[10]))
        .unwrap();
    assert_eq!(ack(&mut session).status, WorkStatus::Received);
    let installed = receipt(&mut session);
    assert_eq!(installed.result, "installed");
    session
        .send(Kind::Work, work(WorkKind::Bundle, &bundle, &[10]))
        .unwrap();
    assert_eq!(ack(&mut session).status, WorkStatus::Duplicate);
    assert_eq!(receipt(&mut session), installed);
    stored(&mut session, installed.epoch, installed.rseq);

    // A busy helper: the app has an action running.
    node.gate.set(true);
    session
        .send(Kind::Work, work(WorkKind::Intent, &intent(4, 4), &[1, 2]))
        .unwrap();
    assert_eq!(ack(&mut session).status, WorkStatus::Received);
    session
        .send(Kind::Work, work(WorkKind::Intent, &intent(5, 5), &[1, 2]))
        .unwrap();
    let busy = ack(&mut session);
    assert_eq!(
        (busy.status, busy.code.as_deref()),
        (WorkStatus::Refused, Some("busy"))
    );
    node.gate.set(false);
    assert_eq!(receipt(&mut session).generation, Some(4));

    // A header that promises another number of signatures.
    let mut parts = work(WorkKind::Intent, &intent(6, 6), &[1, 2]);
    parts.pop();
    session.send(Kind::Work, parts).unwrap();
    assert_eq!(bye(&mut session), "bad_format");
}

#[test]
fn renew() {
    let mut node = Node::new();
    // An identity installed 46 days ago is due.
    let identity = node.paths.agent_dir.join("identity.pem");
    let pending = node.paths.agent_dir.join("pending.pem");
    std::fs::rename(&pending, &identity).unwrap();
    let old = SystemTime::now() - Duration::from_secs(46 * 86_400);
    std::fs::File::options()
        .write(true)
        .open(&identity)
        .unwrap()
        .set_modified(old)
        .unwrap();
    node.start_agent();
    let (mut session, _) = node.welcomed();
    let first_certificate = session.certificate.clone();
    let frame = session.expect(Kind::Renew, SOON);
    let frame = match frame {
        Ok(frame) => frame,
        Err(_) => session.expect(Kind::Renew, SOON).unwrap(),
    };
    let csr = Csr::parse(&frame.parts[0]).unwrap();
    assert_eq!((csr.node.as_str(), csr.purpose.as_str()), (NODE, "renew"));
    let proof = [csr.public_key.blob().to_vec()];
    verify(
        &frame.parts[1],
        &frame.parts[0],
        Namespace::Csr,
        &proof,
        Require::Any,
    )
    .unwrap();
    // A certificate for another key is ignored.
    let other = key(50).software().unwrap();
    let wrong = node.ca.node_certificate(NODE, &other).unwrap();
    session.send(Kind::Cert, vec![wrong.into_bytes()]).unwrap();
    session.send(Kind::Ping, Vec::new()).unwrap();
    session.expect(Kind::Pong, SOON).unwrap();
    assert!(pending.exists());
    // So is one for the right key that another CA signed.
    let stranger = Ca::new().unwrap();
    let foreign = stranger.node_certificate(NODE, &csr.public_key).unwrap();
    session
        .send(Kind::Cert, vec![foreign.into_bytes()])
        .unwrap();
    session.send(Kind::Ping, Vec::new()).unwrap();
    session.expect(Kind::Pong, SOON).unwrap();
    assert!(pending.exists());
    let before = node.identity();
    let right = node.ca.node_certificate(NODE, &csr.public_key).unwrap();
    session.send(Kind::Cert, vec![right.into_bytes()]).unwrap();
    wait_for("the pair is installed", || {
        !pending.exists() && node.identity() != before
    });
    drop(session);
    let (session, _) = node.welcomed();
    assert_ne!(session.certificate, first_certificate);
}

#[test]
fn tls_profile() {
    let node = Node::new();
    let failing = |horizon: Horizon| {
        let conf = format!(
            "format = starwalk-nodeconf\nversion = 1\nnode = {NODE}\nhorizon = 127.0.0.1\n\
             agent_port = {}\n",
            horizon.port().unwrap()
        );
        std::fs::write(&node.paths.node_conf, conf).unwrap();
        let agent = node.agent();
        let accept = std::thread::spawn(move || horizon.accept(SOON).map(|_| ()));
        let result = agent.once(&AtomicBool::new(false), true);
        assert!(accept.join().unwrap().is_err(), "the handshake finished");
        result.expect_err("no session")
    };
    let old = Listen {
        versions: &[&rustls::version::TLS12],
        ..Listen::default()
    };
    let why = failing(Horizon::new(&node.ca, &old).unwrap());
    assert!(why.contains("handshake"), "{why}");
    let elsewhere = Listen {
        certificate_for: "10.0.0.9",
        ..Listen::default()
    };
    failing(Horizon::new(&node.ca, &elsewhere).unwrap());
    let stranger = Ca::new().unwrap();
    failing(Horizon::new(&stranger, &Listen::default()).unwrap());
    // And a good one is accepted, with the node's own certificate.
    let conf = format!(
        "format = starwalk-nodeconf\nversion = 1\nnode = {NODE}\nhorizon = 127.0.0.1\n\
         agent_port = {}\n",
        node.horizon.port().unwrap()
    );
    std::fs::write(&node.paths.node_conf, conf).unwrap();
    let mut node = node;
    node.start_agent();
    let (session, _) = node.session();
    assert!(session.certificate.is_some());
}

#[test]
fn agent_dir() {
    let mut node = Node::new();
    let dir = node.paths.agent_dir.clone();
    node.start_agent();
    let (mut session, hello) = node.welcomed();
    // Enrolment's pair was installed as one file: one key and the certificate.
    wait_for("the pair is installed", || {
        !dir.join("pending.pem").exists()
    });
    let identity = String::from_utf8(node.identity()).unwrap();
    assert_eq!(identity.matches("PRIVATE KEY").count(), 2, "one key");
    assert!(identity.contains("CERTIFICATE"));
    let first = receipt(&mut session);
    // A damaged queue file is deleted and asked for again.
    let queued = dir.join("queue").join(format!("{}-1", hello.epoch));
    wait_for("the receipt is queued", || queued.exists());
    std::fs::write(&queued, b"damaged").unwrap();
    drop(session);
    // A pending.pem with no certificate is left alone at a reconnect, where an enrolment may be
    // under way, and the identity in use stays.
    std::fs::write(dir.join("pending.pem"), b"half").unwrap();
    let (mut session, _) = node.welcomed();
    assert_eq!(receipt(&mut session), first);
    assert!(dir.join("pending.pem").exists());
    assert_eq!(node.identity(), identity.as_bytes());
    drop(session);
    // When the agent starts, it is deleted (C10 7).
    node.restart_agent();
    let (mut session, _) = node.welcomed();
    assert_eq!(receipt(&mut session), first);
    assert!(!dir.join("pending.pem").exists());
    assert_eq!(node.identity(), identity.as_bytes());
    // The stored position is kept in agent.state.
    stored(&mut session, hello.epoch, 1);
    wait_for("agent.state", || {
        std::fs::read(dir.join("agent.state")).is_ok_and(|b| {
            Stored::parse(&b)
                == Ok(Stored {
                    epoch: hello.epoch,
                    rseq: 1,
                })
        })
    });
}

/// Enrolling a running node again: the agent leaves the new key alone until it has its
/// certificate, also when it reconnects in between, and then connects with it.
#[test]
fn enrolled_again_while_running() {
    let mut node = Node::new();
    node.start_agent();
    let (session, _) = node.welcomed();
    let old = session.certificate.clone();
    let begun = node.enrol_begin(true);
    drop(session);
    let (session, _) = node.welcomed();
    assert_eq!(session.certificate, old);
    assert!(node.paths.agent_dir.join("pending.pem").exists());
    node.enrol_finish(&begun);
    drop(session);
    let (session, _) = node.welcomed();
    assert_ne!(session.certificate, old);
    assert!(!node.paths.agent_dir.join("pending.pem").exists());
}

/// A receipt that was never confirmed, then the node added again: Horizon holds only the new key,
/// so the agent sends what that key signed and nothing older (C5 7).
#[test]
fn enrolled_again_sends_nothing_the_old_key_signed() {
    let mut node = Node::new();
    node.start_agent();
    let (mut session, _) = node.welcomed();
    let unconfirmed = receipt(&mut session);
    node.stop_agent();
    drop(session);
    assert_eq!(queued(&node.paths), 1);

    let begun = node.enrol_begin(true);
    node.enrol_finish(&begun);
    let new_key = Enrol::parse(&begun[1]).unwrap().report_key;
    node.start_agent();
    let (mut session, hello) = node.welcomed();
    assert!(hello.epoch > unconfirmed.epoch);
    let frame = session.expect(Kind::Receipt, SOON).unwrap();
    assert_eq!(claimed_key(&frame.parts[1]), Some(new_key));
    let first = Receipt::parse(&frame.parts[0]).unwrap();
    assert_eq!((first.epoch, first.rseq), (hello.epoch, 1));
    stored(&mut session, hello.epoch, 1);
    wait_for("the queue empties", || queued(&node.paths) == 0);
}

/// A busy connection that always holds part of the next frame is not slow.
#[test]
fn steady_traffic_is_not_a_timeout() {
    let mut node = Node::new();
    node.start_agent();
    let (mut session, _) = node.welcomed();
    // A PING is the two bytes 0x04 0x00. Each write ends one and starts the next.
    session.send_bytes(&[0x04]).unwrap();
    for _ in 0..12 {
        std::thread::sleep(Duration::from_millis(200));
        session.send_bytes(&[0x00, 0x04]).unwrap();
    }
    session.send_bytes(&[0x00]).unwrap();
    let mut pongs = 0;
    while pongs < 13 {
        match session.next(SOON).unwrap() {
            Came::Frame(frame) if frame.ftype == Kind::Pong.byte() => pongs += 1,
            Came::Frame(frame) if frame.ftype == Kind::Bye.byte() => {
                panic!("said bye: {:?}", Bye::parse(&frame.parts[0]))
            }
            Came::Frame(_) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// A receipt that the helper wrote on its own reaches Horizon before the report that names it.
#[test]
fn receipts_go_before_the_report_that_names_them() {
    let mut node = Node::new();
    node.start_agent();
    let (mut session, hello) = node.welcomed();
    receipt(&mut session);
    stored(&mut session, hello.epoch, 1);
    std::fs::write(
        node.layout.etc_dir.join("policy"),
        policy(2).to_bytes().unwrap(),
    )
    .unwrap();
    let mut held = 1;
    loop {
        match session.next(SOON).unwrap() {
            Came::Frame(frame) if frame.ftype == Kind::Receipt.byte() => {
                let receipt = Receipt::parse(&frame.parts[0]).unwrap();
                assert_eq!(receipt.code, "policy_changed");
                held = receipt.rseq;
            }
            Came::Frame(frame) if frame.ftype == Kind::Report.byte() => {
                let report = Report::parse(&frame.parts[0]).unwrap();
                assert!(
                    report.rseq <= held,
                    "a report names {} too soon",
                    report.rseq
                );
                if report.rseq == 2 {
                    break;
                }
            }
            Came::Frame(_) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// A decision right after a receipt that the helper wrote on its own: Horizon takes receipts only in order (C10
/// 9.3), so the older one goes first. Sent the other way round, the newer one was refused, counted as sent and
/// never tried again, and everything after it was held back until the session ended.
#[test]
fn a_decision_does_not_overtake_an_older_receipt() {
    let mut node = Node::new();
    // A report brings every older receipt with it, so there is none between the change and the work.
    node.timing.report_every = Duration::from_secs(600);
    node.start_agent();
    let (mut session, hello) = node.welcomed();
    receipt(&mut session);
    stored(&mut session, hello.epoch, 1);
    session.expect(Kind::Report, SOON).unwrap();
    std::fs::write(
        node.layout.etc_dir.join("policy"),
        policy(2).to_bytes().unwrap(),
    )
    .unwrap();
    node.root(Verb::Reload, &Hcall::default(), Vec::new());
    // Nobody the policy knows signed it, so the server refuses it at once, with a receipt.
    session
        .send(Kind::Work, work(WorkKind::Intent, &intent(901, 1), &[9]))
        .unwrap();
    ack(&mut session);
    let (local, decided) = (receipt(&mut session), receipt(&mut session));
    assert_eq!((local.rseq, local.code.as_str()), (2, "policy_changed"));
    assert_eq!((decided.rseq, decided.result.as_str()), (3, "refused"));
    stored(&mut session, hello.epoch, 2);
    stored(&mut session, hello.epoch, 3);
    wait_for("the queue empties", || queued(&node.paths) == 0);
}
