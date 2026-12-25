#![cfg(test)]
//! The agent in version 2 of the protocol (C5), with the server program of version 2 behind it, against the stand-in
//! Horizon over TLS. The server had 0.1.0 before, and two apps from it. Where the server program is not written yet,
//! or has to be slow, a stand-in answers on its socket.

use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use starwalk_node::config::{Paths, Timing};
use starwalk_node::run::{Agent, Protocol};
use starwalk_node_priv::actions::{self, Actions, Outcome, Running};
use starwalk_node_priv::client::{self as old_client, AGENT_SOCKET, ROOT_SOCKET};
use starwalk_node_priv::layout::{Layout, Owner};
use starwalk_node_priv::server::{self as old_server, Handle};
use starwalk_node_priv::system::{NodeFacts, System};
use starwalk_node_priv::unit::{APP_TEMPLATE, Network, Values, render};
use starwalk_node_priv::v2::runs::{Job, Runs};
use starwalk_node_priv::v2::server::{self, Options};
use sw_docs::hcall::{self as old, Direction};
use sw_docs::nodestate::app_user;
use sw_docs::policy::{Environment, Policy as OldPolicy, Signer, Star};
use sw_docs::v2::click::{Click, Target};
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{Click as Allowed, Policy};
use sw_docs::v2::receipt::{Kind as About, Receipt};
use sw_docs::v2::report::Report;
use sw_docs::v2::wire::{Lines, Parts, Read, ReadKind, Work, WorkAck};
use sw_docs::v2::{Action, State, Step};
use sw_docs::wire::{Bye, Hello, Stored, Welcome, WorkKind, WorkStatus};
use sw_docs::{Deploy, Enrol, Intent, OwnerFile};
use sw_frame::{ERROR_TYPE, Frame, Kind, OK_TYPE};
use sw_sig::{Namespace, sha256};
use sw_testkit::TestKey;
use sw_testkit::horizon::{Ca, Came, Horizon, Listen, Session};
use sw_text::{Health, Image};

const NODE: &str = "app-1";
const SOON: Duration = Duration::from_secs(10);
const DELIVERY: &str = "7k2f9qxm4a8b6c3d5e1g0h2j4n";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn quiet(_: &str) {}

fn key(seed: u8) -> TestKey {
    TestKey::new(seed).unwrap()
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

/// What runs, for the helpers of both versions. An action waits while the gate is shut.
#[derive(Debug, Default)]
struct Ground {
    shut: Mutex<bool>,
    opened: Condvar,
    stopped: Mutex<Vec<String>>,
    /// What clicks did, in order.
    did: Mutex<Vec<String>>,
}

impl Ground {
    fn gate(&self, shut: bool) {
        *self.shut.lock().unwrap() = shut;
        self.opened.notify_all();
    }

    fn see(&self, app: &str) -> Running {
        let stopped = self.stopped.lock().unwrap().iter().any(|name| name == app);
        Running {
            image: image(app),
            state: if stopped { "failed" } else { "running" },
            since: now() - 50,
            restarts: 0,
        }
    }
}

impl Runs for Ground {
    fn act(&self, job: &Job, _step: &dyn Fn(Step)) -> Outcome {
        let mut shut = self.shut.lock().unwrap();
        while *shut {
            shut = self.opened.wait(shut).unwrap();
        }
        let mut stopped = self.stopped.lock().unwrap();
        stopped.retain(|name| *name != job.app);
        if job.verb == Action::Stop {
            stopped.push(job.app.clone());
        }
        let did = format!("{} {}", job.verb.as_str(), job.app);
        self.did.lock().unwrap().push(did);
        Outcome::APPLIED
    }

    fn back(&self, _app: &str, _user: &str, _stopped: bool) -> bool {
        true
    }

    fn look(&self, app: &str, _user: &str) -> Option<Running> {
        Some(self.see(app))
    }

    fn settle(&self, _app: &str, _user: &str) {}
}

struct Before;

impl Actions for Before {
    fn run(&self, _job: &actions::Job) -> Outcome {
        Outcome::APPLIED
    }

    fn observe(&self, _app: &str, _user: &str) -> Option<Running> {
        None
    }

    fn logs(&self, _app: &str, _user: &str, _lines: u32, _since: u64) -> Vec<u8> {
        Vec::new()
    }
}

fn image(app: &str) -> Image {
    Image {
        registry: "registry.example.com".to_owned(),
        path: format!("team/{app}"),
        digest: [7; 32],
    }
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
        environments: vec![Environment {
            name: "production".to_owned(),
            signers: 1,
            verify_required: None,
        }],
        apps: Vec::new(),
        signers: vec![Signer {
            person: "admin-lead".to_owned(),
            keys: vec![key(1).hardware().unwrap()],
            apps: Star::All,
            actions: Star::Only(vec!["deploy".to_owned(), "remove".to_owned()]),
        }],
    }
}

/// The rules after the update, with the daily clicks.
fn policy() -> Policy {
    let mut policy = Policy::read(&old_policy().to_bytes().unwrap()).unwrap();
    policy.policy_version = 2;
    for environment in &mut policy.environments {
        environment.clicks = vec![Allowed::Restart, Allowed::Start, Allowed::Stop];
    }
    policy
}

fn intent(number: u32, app: &str) -> Vec<u8> {
    Intent {
        id: format!("7k2f9qxm4a8b6c3d5e1g0h2{number:03}"),
        node: NODE.to_owned(),
        app: app.to_owned(),
        environment: "production".to_owned(),
        generation: 1,
        created: now() - 5,
        expires: now() + 600,
        proposer: "admin-lead".to_owned(),
        action: sw_docs::Action::Deploy(Deploy {
            image: image(app),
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

/// The parts of a `WORK` that has an item, and what else is given.
fn work(kind: WorkKind, sent: &[&[u8]], parts: Parts) -> Vec<Vec<u8>> {
    let header = Work {
        kind,
        id: DELIVERY.to_owned(),
        digest: sha256(sent[0]).unwrap(),
        parts,
    };
    let mut all = vec![header.to_bytes().unwrap()];
    all.extend(sent.iter().map(|part| part.to_vec()));
    all
}

const fn signatures(signatures: u32) -> Parts {
    Parts {
        files: None,
        list: None,
        signatures,
    }
}

fn click(number: u32, verb: Action, app: &str) -> Click {
    Click {
        id: format!("6k2f9qxm4a8b6c3d5e1g0h{number:04}"),
        node: NODE.to_owned(),
        created: now(),
        verb,
        target: Target::App(app.to_owned()),
        by: "admin-lead".to_owned(),
    }
}

fn read(kind: ReadKind) -> Read {
    Read {
        id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
        kind,
        app: None,
        container: None,
        docker: Vec::new(),
        image: None,
        lines: Lines::default(),
    }
}

/// What the stand-in for the server program answers to a call, or the code it refuses with, given the verb and what
/// came after the call.
type Answers = fn(Verb, &[Vec<u8>]) -> Result<Vec<Vec<u8>>, &'static str>;

fn parts(all: &[&[u8]]) -> Vec<Vec<u8>> {
    all.iter().map(|part| part.to_vec()).collect()
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Node {
    base: PathBuf,
    layout: Layout,
    ca: Ca,
    horizon: Horizon,
    ground: Arc<Ground>,
    helper: Option<Handle>,
    stop: Arc<AtomicBool>,
    agent: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.ground.gate(false);
        if let Some(agent) = self.agent.take() {
            let _ = agent.join();
        }
        if let Some(helper) = self.helper.take() {
            helper.stop();
        }
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

impl Node {
    /// A server of 0.1.0 with the apps `blog` and `shop`, updated. Its agent does not run yet.
    fn updated() -> Node {
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("swb{}-{number}", std::process::id()));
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
        let ca = Ca::new().unwrap();
        let listen = Listen {
            frames: sw_frame::v2::from_node(),
            ..Listen::default()
        };
        let mut node = Node {
            layout: Layout::under(&base, me),
            base,
            horizon: Horizon::new(&ca, &listen).unwrap(),
            ca,
            ground: Arc::default(),
            helper: None,
            stop: Arc::default(),
            agent: None,
        };
        node.of_0_1_0();
        node.write_policy(&policy());
        node.start_helper();
        node
    }

    fn system(&self) -> Arc<TestSystem> {
        Arc::new(TestSystem {
            me: Owner::current().uid,
        })
    }

    fn listen(&self, name: &str) -> UnixListener {
        let path = self.layout.run_dir.join(name);
        let _ = std::fs::remove_file(&path);
        UnixListener::bind(path).unwrap()
    }

    fn call_old(
        &self,
        door: &str,
        verb: old::Verb,
        call: &old::Hcall,
        parts: Vec<Vec<u8>>,
    ) -> Vec<Vec<u8>> {
        old_client::call(&self.layout.run_dir.join(door), verb, call, parts).unwrap()
    }

    /// The helper of 0.1.0 enrols the server and deploys two apps, and is stopped.
    fn of_0_1_0(&self) {
        let options = old_server::Options {
            layout: self.layout.clone(),
            system: self.system(),
            actions: Arc::new(Before),
            version: (0, 1, 0),
            log: quiet,
            timing: old_server::Timing::default(),
        };
        let (agent, root) = (self.listen(AGENT_SOCKET), self.listen(ROOT_SOCKET));
        let helper = old_server::serve(options, agent, root).unwrap();
        let begin = old::Hcall {
            node: Some(NODE.to_owned()),
            ..old::Hcall::default()
        };
        let begun = self.call_old(ROOT_SOCKET, old::Verb::EnrolBegin, &begin, Vec::new());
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
        let finish = old::Hcall {
            owner: Some(true),
            ..old::Hcall::default()
        };
        let parts = vec![
            conf.into_bytes(),
            certificate.into_bytes(),
            self.ca.pem().as_bytes().to_vec(),
            owner.to_bytes().unwrap(),
            old_policy().to_bytes().unwrap(),
        ];
        self.call_old(ROOT_SOCKET, old::Verb::EnrolFinish, &finish, parts);
        for (number, app) in (1..).zip(["blog", "shop"]) {
            self.deploy_old(number, app);
        }
        helper.stop();
    }

    fn deploy_old(&self, number: u32, app: &str) {
        let item = intent(number, app);
        let signature = key(1)
            .sign_hardware(Namespace::Intent, &item, 0x01, 1)
            .unwrap();
        let call = old::Hcall {
            kind: Some("intent".to_owned()),
            ..old::Hcall::default()
        };
        self.call_old(
            AGENT_SOCKET,
            old::Verb::Decide,
            &call,
            vec![item, signature],
        );
        let state = self.layout.state_dir.join("state");
        wait_for("the deploy ends", || {
            let state = sw_docs::NodeState::parse(&std::fs::read(&state).unwrap()).unwrap();
            state.apps.iter().all(|app| app.open.is_none())
        });
        let values = Values {
            app,
            user: &app_user(&sha256(app.as_bytes()).unwrap()),
            image: &image(app),
            port: 20_000,
            container_port: 8080,
            memory_mb: 256,
            cpu_millis: Some(500),
            network: Network::Pasta,
        };
        let unit = self.base.join(format!("units/starwalk-{app}.service"));
        std::fs::write(unit, render(APP_TEMPLATE, &values).unwrap()).unwrap();
    }

    fn write_policy(&self, policy: &Policy) {
        let bytes = policy.to_bytes().unwrap();
        std::fs::write(self.layout.etc_dir.join("policy"), bytes).unwrap();
    }

    fn start_helper(&mut self) {
        let options = Options {
            layout: self.layout.clone(),
            units: self.base.join("units"),
            system: self.system(),
            runs: self.ground.clone(),
            version: (0, 2, 0),
            log: quiet,
            timing: old_server::Timing::default(),
        };
        let (agent, root) = (self.listen(AGENT_SOCKET), self.listen(ROOT_SOCKET));
        self.helper = Some(server::serve(options, agent, root).unwrap());
    }

    /// Puts a stand-in in the place of the server program, which answers as it is told to.
    fn stand_in(&mut self, answers: Answers) {
        self.helper.take().unwrap().stop();
        let listener = self.listen(AGENT_SOCKET);
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                std::thread::spawn(move || {
                    let Ok(frame) = sw_frame::read_frame(&mut stream, &sw_frame::v2::AGENT_DOOR)
                    else {
                        return;
                    };
                    let verb = Verb::from_type(frame.ftype).unwrap();
                    let call = Hcall::parse(&frame.parts[0], verb, Direction::Request).unwrap();
                    let own = if verb == Verb::Receipts {
                        call
                    } else {
                        Hcall::default()
                    };
                    let answer = match answers(verb, &frame.parts[1..]) {
                        Ok(more) => {
                            let mut parts = vec![own.to_bytes(verb, Direction::Answer).unwrap()];
                            parts.extend(more);
                            Frame::new(OK_TYPE, parts)
                        }
                        Err(code) => {
                            let code = code.to_owned();
                            let error = sw_docs::ErrorDoc { code, retry: None }.to_bytes().unwrap();
                            Frame::new(ERROR_TYPE, vec![error])
                        }
                    };
                    let _ = stream.write_all(&answer.to_bytes().unwrap());
                });
            }
        });
    }

    fn start_agent(&mut self) {
        let agent = Agent {
            protocol: Protocol::Two,
            paths: Paths::under(&self.base),
            timing: Timing {
                report_every: Duration::from_secs(1),
                poll: Duration::from_millis(100),
                connect: Duration::from_secs(5),
                welcome: Duration::from_secs(5),
                body: Duration::from_secs(5),
                first_wait: Duration::from_millis(100),
                longest: Duration::from_millis(400),
                settled: Duration::from_secs(60),
            },
            version: (0, 2, 0),
            log: quiet,
        };
        let stop = self.stop.clone();
        self.agent = Some(std::thread::spawn(move || agent.run(&stop)));
    }

    fn session(&self) -> (Session, Hello) {
        let mut session = self.horizon.accept(SOON).unwrap();
        let frame = session.expect(Kind::Hello, SOON).unwrap();
        (session, Hello::parse(&frame.parts[0]).unwrap())
    }

    /// The next session, welcomed.
    fn welcomed(&self) -> (Session, Hello) {
        let (mut session, hello) = self.session();
        welcome(&mut session, 2);
        (session, hello)
    }

    /// The first session of an agent that starts now, after Horizon has stored everything from before.
    fn connected(&mut self) -> Session {
        self.start_agent();
        let (mut session, hello) = self.welcomed();
        for _ in 0..hello.rseq {
            session.expect(Kind::Receipt, SOON).unwrap();
        }
        stored(&mut session, hello.epoch, hello.rseq);
        session
    }
}

fn welcome(session: &mut Session, protocol: u32) {
    let welcome = Welcome {
        protocol,
        time: now(),
        ping: 30,
        idle: 90,
    };
    send(session, Kind::Welcome, welcome.to_bytes().unwrap());
}

fn send(session: &mut Session, kind: Kind, part: Vec<u8>) {
    session.send(kind, vec![part]).unwrap();
}

fn stored(session: &mut Session, epoch: u32, rseq: u32) {
    let stored = Stored { epoch, rseq };
    send(session, Kind::Stored, stored.to_bytes().unwrap());
}

fn receipt(session: &mut Session) -> Receipt {
    let frame = session.expect(Kind::Receipt, SOON).unwrap();
    Receipt::parse(&frame.parts[0]).unwrap()
}

/// The answer to work or to a click: the status and the code.
fn ack(session: &mut Session) -> (WorkStatus, Option<String>) {
    let frame = session.expect(Kind::WorkAck, SOON).unwrap();
    let ack = WorkAck::parse(&frame.parts[0]).unwrap();
    (ack.status, ack.code)
}

fn refused(code: &str) -> (WorkStatus, Option<String>) {
    (WorkStatus::Refused, Some(code.to_owned()))
}

const RECEIVED: (WorkStatus, Option<String>) = (WorkStatus::Received, None);

fn press(session: &mut Session, click: &Click) -> (WorkStatus, Option<String>) {
    send(session, Kind::Click, click.to_bytes().unwrap());
    let frame = session.expect(Kind::WorkAck, SOON).unwrap();
    let ack = WorkAck::parse(&frame.parts[0]).unwrap();
    assert_eq!(ack.id, click.id, "the answer names the click");
    (ack.status, ack.code)
}

fn bye(session: &mut Session) -> String {
    let seen = session.closed(SOON).unwrap();
    let last = seen.last().expect("a frame before closing");
    assert_eq!(last.ftype, Kind::Bye.byte(), "{seen:?}");
    Bye::parse(&last.parts[0]).unwrap().code
}

fn wait_for(what: &str, holds: impl Fn() -> bool) {
    let until = Instant::now() + SOON;
    while !holds() {
        assert!(Instant::now() < until, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The start of a session, a report of version 2, and an older Horizon on the other side.
#[test]
fn a_session_of_version_2() {
    let mut node = Node::updated();
    node.start_agent();
    // An older Horizon says that it does not know this version. The agent tries again, as after any lost connection.
    let (mut session, hello) = node.session();
    assert_eq!(hello.protocols, [2]);
    let bye_document = Bye {
        code: "bad_version".to_owned(),
    };
    send(&mut session, Kind::Bye, bye_document.to_bytes().unwrap());
    let (mut session, _) = node.session();
    welcome(&mut session, 1);
    assert_eq!(bye(&mut session), "bad_version");

    let (mut session, hello) = node.welcomed();
    // Everything that 0.1.0 wrote comes as it was, and then what the helper of today wrote.
    let mut versions = Vec::new();
    let report = loop {
        match session.next(SOON).unwrap() {
            Came::Frame(frame) if frame.ftype == Kind::Receipt.byte() => {
                versions.push(Receipt::parse(&frame.parts[0]).is_ok());
            }
            Came::Frame(frame) => break frame,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(versions.len(), hello.rseq as usize);
    assert!(versions.is_sorted() && !versions[0], "{versions:?}");
    assert_eq!(report.ftype, Kind::Report.byte());
    let report = Report::parse(&report.parts[0]).unwrap();
    let apps: Vec<_> = report
        .apps
        .iter()
        .map(|app| (app.name.as_str(), app.state))
        .collect();
    assert_eq!(apps, [("blog", State::Running), ("shop", State::Running)]);

    // A question in the words of version 1.
    let old = sw_docs::wire::Read {
        id: DELIVERY.to_owned(),
        logs: false,
        app: None,
        lines: None,
        since: None,
    };
    send(&mut session, Kind::Read, old.to_bytes().unwrap());
    assert_eq!(bye(&mut session), "bad_version");
    // A click before the welcome.
    let (mut session, _) = node.session();
    let early = click(1, Action::Stop, "shop");
    send(&mut session, Kind::Click, early.to_bytes().unwrap());
    assert_eq!(bye(&mut session), "bad_format");
    assert!(node.ground.did.lock().unwrap().is_empty());
}

#[test]
fn a_click_is_answered_and_its_receipt_follows() {
    let mut node = Node::updated();
    let mut session = node.connected();
    let stop = click(1, Action::Stop, "shop");
    assert_eq!(press(&mut session, &stop), RECEIVED);
    let done = receipt(&mut session);
    assert_eq!((done.kind, done.result.as_str()), (About::Click, "applied"));
    assert_eq!(done.digest, sha256(&stop.to_bytes().unwrap()).unwrap());
    stored(&mut session, done.epoch, done.rseq);

    // What the server refuses has its code, and no receipt.
    assert_eq!(press(&mut session, &stop), refused("replayed"));
    let unknown = click(2, Action::Stop, "wiki");
    assert_eq!(press(&mut session, &unknown), refused("unknown_app"));
    let other = Click {
        node: "app-2".to_owned(),
        ..click(3, Action::Stop, "blog")
    };
    assert_eq!(press(&mut session, &other), refused("wrong_node"));
    // One more key: the agent reads the id only, and the helper refuses the rest.
    let mut more = click(4, Action::Restart, "blog").to_bytes().unwrap();
    more.extend_from_slice(b"port = 22\n");
    send(&mut session, Kind::Click, more);
    assert_eq!(ack(&mut session), refused("bad_format"));
    assert_eq!(*node.ground.did.lock().unwrap(), ["stop shop"]);

    // Without an id there is nothing to answer.
    let nameless = b"format = starwalk-click\nversion = 1\nverb = stop\n".to_vec();
    send(&mut session, Kind::Click, nameless);
    assert_eq!(bye(&mut session), "bad_format");
}

/// The connection is lost while a click acts. The agent keeps nothing of the click, and its receipt still arrives.
#[test]
fn a_click_acts_once_when_the_connection_is_lost() {
    let mut node = Node::updated();
    let mut session = node.connected();
    node.ground.gate(true);
    let restart = click(1, Action::Restart, "shop");
    assert_eq!(press(&mut session, &restart), RECEIVED);
    // The app has something to do, so the next one is refused and not kept for later.
    let next = click(2, Action::Stop, "shop");
    assert_eq!(press(&mut session, &next), refused("busy"));
    drop(session);
    let (mut session, _) = node.welcomed();
    node.ground.gate(false);
    let done = receipt(&mut session);
    assert_eq!(done.reference.as_deref(), Some(restart.id.as_str()));
    stored(&mut session, done.epoch, done.rseq);
    drop(session);
    let (mut session, _) = node.welcomed();
    session.expect(Kind::Report, SOON).unwrap();
    assert_eq!(*node.ground.did.lock().unwrap(), ["restart shop"]);

    // With no helper behind it, the agent says so in a word that a click has.
    node.helper.take().unwrap().stop();
    let nobody = click(3, Action::Stop, "blog");
    assert_eq!(press(&mut session, &nobody), refused("busy"));
}

/// Approvals and bundles in the frames of version 2, and frames that do not hold what their header says.
#[test]
fn work_of_version_2() {
    let mut node = Node::updated();
    let mut session = node.connected();
    // This server carries no approval out yet, and says so with a receipt. Asked again, it is a duplicate.
    let item = intent(9, "wiki");
    let signature = key(1)
        .sign_hardware(Namespace::Intent, &item, 0x01, 1)
        .unwrap();
    let approval = work(WorkKind::Intent, &[&item, &signature], signatures(1));
    session.send(Kind::Work, approval.clone()).unwrap();
    assert_eq!(ack(&mut session), RECEIVED);
    let first = receipt(&mut session);
    assert_eq!(
        (first.result.as_str(), first.code.as_str()),
        ("refused", "bad_version")
    );
    session.send(Kind::Work, approval).unwrap();
    assert_eq!(ack(&mut session), (WorkStatus::Duplicate, None));
    assert_eq!(receipt(&mut session), first);
    stored(&mut session, first.epoch, first.rseq);

    let mut narrow = policy();
    narrow.policy_version = 3;
    narrow.environments[0].clicks = vec![Allowed::Restart];
    let bundle = narrow.to_bytes().unwrap();
    let signature = key(10)
        .sign_hardware(Namespace::Policy, &bundle, 0x01, 1)
        .unwrap();
    let sent = work(WorkKind::Bundle, &[&bundle, &signature], signatures(1));
    session.send(Kind::Work, sent).unwrap();
    assert_eq!(ack(&mut session), RECEIVED);
    assert_eq!(receipt(&mut session).result, "installed");
    let stop = click(1, Action::Stop, "shop");
    assert_eq!(press(&mut session, &stop), refused("click_denied"));

    // One signature too few, files of another length, a list without its signature, and a header of version 1.
    let files = Parts {
        files: Some(5),
        ..signatures(1)
    };
    let list = Parts {
        list: Some(([1; 32], 1)),
        ..signatures(1)
    };
    let old = sw_docs::wire::Work {
        kind: WorkKind::Intent,
        id: DELIVERY.to_owned(),
        digest: [1; 32],
        signatures: 1,
    };
    let old = vec![old.to_bytes().unwrap(), b"item".to_vec(), b"sig".to_vec()];
    for (wrong, code) in [
        (
            work(WorkKind::Intent, &[b"item", b"sig"], signatures(2)),
            "bad_format",
        ),
        (
            work(WorkKind::Intent, &[b"item", b"four", b"sig"], files),
            "bad_format",
        ),
        (
            work(WorkKind::Intent, &[b"item", b"list", b"sig"], list),
            "bad_format",
        ),
        (old, "bad_version"),
    ] {
        session.send(Kind::Work, wrong).unwrap();
        assert_eq!(bye(&mut session), code);
        (session, _) = node.welcomed();
    }
}

/// Everything after the header goes to the helper as it came, up to the largest that fits.
#[test]
fn files_and_a_list_reach_the_helper_as_they_came() {
    static CAME: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
    let mut node = Node::updated();
    node.stand_in(|verb, sent| match verb {
        Verb::Decide => {
            *CAME.lock().unwrap() = sent.to_vec();
            Ok(Vec::new())
        }
        Verb::Find => Err("not_found"),
        Verb::Report => Ok(parts(&[b"a report", b"signature"])),
        _ => Ok(Vec::new()),
    });
    node.start_agent();
    let (mut session, _) = node.welcomed();
    let files = vec![b'f'; 524_288];
    let list = b"a list".to_vec();
    let sent: [&[u8]; 5] = [b"item", &files, &list, b"over the item", b"over the list"];
    let named = Parts {
        files: Some(524_288),
        list: Some((sha256(&list).unwrap(), 1)),
        signatures: 1,
    };
    let all = work(WorkKind::Intent, &sent, named);
    session.send(Kind::Work, all).unwrap();
    assert_eq!(ack(&mut session), RECEIVED);
    assert!(*CAME.lock().unwrap() == parts(&sent), "as it came");
}

/// A question may take the server a minute. A click that comes meanwhile is answered within 2 seconds, and the
/// answers to the questions follow.
#[test]
fn a_slow_question_holds_up_no_click() {
    let mut node = Node::updated();
    node.stand_in(|verb, sent| match verb {
        Verb::Report => Ok(parts(&[b"a report", b"signature"])),
        Verb::Facts => {
            std::thread::sleep(Duration::from_secs(4));
            Ok(parts(&[&sent[0], b"signature"]))
        }
        Verb::Logs => Ok(parts(&[b"header", b"signature", b"lines"])),
        _ => Ok(Vec::new()),
    });
    node.start_agent();
    let (mut session, _) = node.welcomed();
    let writes = Read {
        app: Some("shop".to_owned()),
        ..read(ReadKind::Writes)
    };
    let writes = writes.to_bytes().unwrap();
    send(&mut session, Kind::Read, writes.clone());
    let started = Instant::now();
    assert_eq!(
        press(&mut session, &click(1, Action::Stop, "shop")),
        RECEIVED
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    let logs = Read {
        app: Some("shop".to_owned()),
        ..read(ReadKind::Logs)
    };
    send(&mut session, Kind::Read, logs.to_bytes().unwrap());
    let logs = session.expect(Kind::Logs, SOON).unwrap();
    assert_eq!(logs.parts, [&b"header"[..], b"signature", b"lines"]);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "before the facts"
    );
    // The question reaches the helper as it came.
    let facts = session.expect(Kind::Facts, SOON).unwrap();
    assert_eq!(facts.parts, [&writes[..], b"signature"]);
    // A look for new versions ends in a report.
    send(
        &mut session,
        Kind::Read,
        read(ReadKind::Look).to_bytes().unwrap(),
    );
    session.expect(Kind::Report, SOON).unwrap();
}
