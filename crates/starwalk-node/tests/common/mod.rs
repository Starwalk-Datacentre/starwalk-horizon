//! The real agent with the real helper behind it, against the stand-in Horizon over TLS. The server is a new one, or
//! one that had 0.1.0 and two apps before. Where the helper does not do something yet, or has to be slow, a stand-in
//! answers on its socket.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    dead_code,
    unreachable_pub
)]

use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use starwalk_node::config::{Paths, Timing};
use starwalk_node::run::Agent;
use starwalk_node_priv::actions::{Outcome, Running};
use starwalk_node_priv::client::{self, AGENT_SOCKET, ROOT_SOCKET};
use starwalk_node_priv::deploy::{self, Around, Ended, Held, Version};
use starwalk_node_priv::filter::Order;
use starwalk_node_priv::layout::{Layout, Owner};
use starwalk_node_priv::runs::{Job, Runs};
use starwalk_node_priv::seen::{Readings, Seen, Spot};
use starwalk_node_priv::server::{self, Handle, Options};
use starwalk_node_priv::system::{NodeFacts, System};
use starwalk_node_priv::unit::{APP_TEMPLATE, Network, Values, render};
use starwalk_node_priv::versions::Door;
use starwalk_node_priv::walls::Walls;
use sw_docs::hcall::Direction;
use sw_docs::nodestate::app_user;
use sw_docs::policy::{Environment, Policy as OldPolicy, Signer, Star};
use sw_docs::v2::approval::{Approval, Ask, Change, OfApp};
use sw_docs::v2::click::{Click, Target};
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{Click as Allowed, Policy};
use sw_docs::v2::receipt::Receipt;
use sw_docs::v2::wire::{Lines, Parts, Read, ReadKind, Work, WorkAck};
use sw_docs::v2::{Action, Step};
use sw_docs::wire::{Bye, Hello, Stored, Welcome, WorkKind, WorkStatus};
use sw_docs::{Enrol, OwnerFile};
use sw_frame::{ERROR_TYPE, Frame, Kind, OK_TYPE};
use sw_sig::{Namespace, sha256};
use sw_testkit::TestKey;
use sw_testkit::before::{App as OldApp, Before};
use sw_testkit::horizon::{Ca, Horizon, Listen, Session};
use sw_text::Image;

pub const NODE: &str = "app-1";
pub const SOON: Duration = Duration::from_secs(10);
pub const DELIVERY: &str = "7k2f9qxm4a8b6c3d5e1g0h2j4n";

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn quiet(_: &str) {}

pub fn key(seed: u8) -> TestKey {
    TestKey::new(seed).unwrap()
}

#[derive(Debug)]
pub struct TestSystem {
    pub me: u32,
}

impl System for TestSystem {
    fn now(&self) -> u64 {
        now()
    }

    fn clock_synced(&self) -> bool {
        true
    }

    fn hour(&self) -> Option<u32> {
        Some(12)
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
pub struct Ground {
    pub shut: Mutex<bool>,
    pub opened: Condvar,
    pub stopped: Mutex<Vec<String>>,
    /// What clicks did, in order.
    pub did: Mutex<Vec<String>>,
}

impl Ground {
    pub fn gate(&self, shut: bool) {
        *self.shut.lock().unwrap() = shut;
        self.opened.notify_all();
    }

    pub fn see(&self, app: &str) -> Running {
        let stopped = self.stopped.lock().unwrap().iter().any(|name| name == app);
        Running {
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

    fn daily(&self, _: &Held, _: Action, _: &Around<'_>) -> Ended {
        Outcome::STOPPED.into()
    }

    fn deploy(&self, _: &deploy::Change, _: &Around<'_>) -> Ended {
        Outcome::STOPPED.into()
    }

    fn way_back(&self, _: &Held, _: bool, _: &Around<'_>) -> bool {
        true
    }

    fn tidy(&self, _: &str, _: &str, _: &Policy, _: &Version, _: &[[u8; 32]]) {}

    fn remove(&self, _: &str, _: &str, _: bool) -> Outcome {
        Outcome::APPLIED
    }

    fn has_data(&self, _: &str) -> bool {
        false
    }

    fn look(&self, spot: &Spot) -> Seen {
        [(spot.app.clone(), self.see(&spot.app))].into()
    }

    fn load(&self, _: &Spot) -> Readings {
        Readings::new()
    }

    fn read_log(&self, _: &str, _: u32, _: &[&str], _: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn name_logs(&self, _: &Spot) {}

    fn failed_ones(&self, _: &str) -> Vec<String> {
        Vec::new()
    }

    fn settle(&self, _app: &str, _user: &str) {}

    fn walls(&self, _memory_mb: u32, _order: &Order) -> Walls {
        Walls {
            filter: true,
            ..Walls::default()
        }
    }
}

pub fn image(app: &str) -> Image {
    Image {
        registry: "registry.example.com".to_owned(),
        path: format!("team/{app}"),
        digest: [7; 32],
    }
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

/// The rules of a server today, with the daily clicks.
pub fn policy() -> Policy {
    let mut policy = Policy::read(&old_policy().to_bytes().unwrap()).unwrap();
    policy.policy_version = 2;
    for environment in &mut policy.environments {
        environment.clicks = vec![Allowed::Restart, Allowed::Start, Allowed::Stop];
    }
    policy
}

/// An approval that changes an app of 0.1.0, made now.
pub fn intent(number: u32, app: &str, change: Change) -> Vec<u8> {
    let created = now();
    let of = OfApp {
        name: app.to_owned(),
        environment: "production".to_owned(),
        generation: 2,
        base: None,
    };
    let approval = Approval {
        id: format!("7k2f9qxm4a8b6c3d5e1g0h2{number:03}"),
        node: NODE.to_owned(),
        created,
        expires: created + 3600,
        proposer: "admin-lead".to_owned(),
        reason: None,
        ask: Ask::App(of, change),
    };
    approval.to_bytes().unwrap()
}

/// The parts of a `WORK` that has an item, and what else is given.
pub fn work(kind: WorkKind, sent: &[&[u8]], parts: Parts) -> Vec<Vec<u8>> {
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

/// The parts of a `WORK` for an item that these keys signed.
pub fn signed_work(kind: WorkKind, item: &[u8], seeds: &[u8]) -> Vec<Vec<u8>> {
    let namespace = match kind {
        WorkKind::Intent => Namespace::Intent,
        WorkKind::Bundle => Namespace::Policy,
    };
    let sign = |&seed: &u8| key(seed).sign_hardware(namespace, item, 0x01, 1).unwrap();
    let made: Vec<Vec<u8>> = seeds.iter().map(sign).collect();
    let mut sent = vec![item];
    sent.extend(made.iter().map(Vec::as_slice));
    work(kind, &sent, signatures(u32::try_from(seeds.len()).unwrap()))
}

pub const fn signatures(signatures: u32) -> Parts {
    Parts {
        files: None,
        list: None,
        signatures,
    }
}

pub fn click(number: u32, verb: Action, app: &str) -> Click {
    Click {
        id: format!("6k2f9qxm4a8b6c3d5e1g0h{number:04}"),
        node: NODE.to_owned(),
        created: now(),
        verb,
        target: Target::App(app.to_owned()),
        by: "admin-lead".to_owned(),
    }
}

pub fn read(kind: ReadKind) -> Read {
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
pub type Answers = fn(Verb, &[Vec<u8>]) -> Result<Vec<Vec<u8>>, &'static str>;

pub fn parts(all: &[&[u8]]) -> Vec<Vec<u8>> {
    all.iter().map(|part| part.to_vec()).collect()
}

/// The file `node.conf` for a Horizon on this port.
pub fn conf(port: u16) -> Vec<u8> {
    format!(
        "format = starwalk-nodeconf\nversion = 1\nnode = {NODE}\nhorizon = 127.0.0.1\nagent_port = {port}\n"
    )
    .into_bytes()
}

pub fn timing() -> Timing {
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

static NEXT: AtomicUsize = AtomicUsize::new(0);

pub struct Node {
    pub base: PathBuf,
    pub layout: Layout,
    pub ca: Ca,
    pub horizon: Horizon,
    pub ground: Arc<Ground>,
    pub helper: Option<Handle>,
    pub stop: Arc<AtomicBool>,
    pub agent: Option<std::thread::JoinHandle<()>>,
    pub paths: Paths,
    pub timing: Timing,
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
    /// An empty folder with a Horizon beside it.
    fn empty() -> Node {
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
        Node {
            paths: Paths::under(&base),
            timing: timing(),
            layout: Layout::under(&base, me),
            base,
            horizon: Horizon::new(&ca, &listen).unwrap(),
            ca,
            ground: Arc::default(),
            helper: None,
            stop: Arc::default(),
            agent: None,
        }
    }

    /// A new server, enrolled, with [`policy`] as its rules. Its agent does not run yet.
    pub fn enrolled() -> Node {
        let mut node = Node::empty();
        node.start_helper();
        node.enrol(&policy().to_bytes().unwrap());
        node
    }

    /// A server of 0.1.0 with the apps `blog` and `shop`, updated. Its agent does not run yet.
    pub fn updated() -> Node {
        let mut node = Node::empty();
        // The enrolment is that of today: 0.1.0 made the same keys and files. What it wrote about its apps is put
        // over them.
        node.start_helper();
        let rules = old_policy().to_bytes().unwrap();
        node.enrol(&rules);
        node.helper.take().unwrap().stop();
        let apps = [OldApp::running("blog", 7), OldApp::running("shop", 8)];
        let before = Before {
            node: NODE,
            time: now(),
            policy: &rules,
            signer: ("admin-lead", &key(1)),
            apps: &apps,
        };
        before.leave(&node.layout.state_dir).unwrap();
        for (port, app) in (20_000..).zip(&apps) {
            let values = Values {
                app: app.name,
                user: &app_user(&sha256(app.name.as_bytes()).unwrap()),
                image: &app.image(),
                port,
                container_port: 8080,
                memory_mb: 256,
                cpu_millis: Some(500),
                network: Network::Pasta,
            };
            let unit = node
                .base
                .join(format!("units/starwalk-{}.service", app.name));
            std::fs::write(unit, render(APP_TEMPLATE, &values).unwrap()).unwrap();
        }
        node.write_policy(&policy());
        node.start_helper();
        node
    }

    pub fn system(&self) -> Arc<TestSystem> {
        Arc::new(TestSystem {
            me: Owner::current().uid,
        })
    }

    pub fn listen(&self, name: &str) -> UnixListener {
        let path = self.layout.run_dir.join(name);
        let _ = std::fs::remove_file(&path);
        UnixListener::bind(path).unwrap()
    }

    pub fn root(&self, verb: Verb, call: &Hcall, parts: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        client::call(&self.layout.run_dir.join(ROOT_SOCKET), verb, call, parts).unwrap()
    }

    fn enrol(&self, rules: &[u8]) {
        let begun = self.enrol_begin(false);
        self.enrol_finish(&begun, rules);
    }

    pub fn enrol_begin(&self, again: bool) -> Vec<Vec<u8>> {
        let call = Hcall {
            node: Some(NODE.to_owned()),
            replace: again.then_some(true),
            ..Hcall::default()
        };
        self.root(Verb::EnrolBegin, &call, Vec::new())
    }

    /// The end of an enrolment, with a certificate of the stand-in's CA.
    pub fn enrol_finish(&self, begun: &[Vec<u8>], rules: &[u8]) {
        let proof = Enrol::parse(&begun[1]).unwrap();
        let certificate = self.ca.node_certificate(NODE, &proof.public_key).unwrap();
        let owner = OwnerFile {
            required: 1,
            keys: vec![key(10).hardware().unwrap()],
        };
        let call = Hcall {
            owner: Some(true),
            ..Hcall::default()
        };
        let parts = vec![
            conf(self.horizon.port().unwrap()),
            certificate.into_bytes(),
            self.ca.pem().as_bytes().to_vec(),
            owner.to_bytes().unwrap(),
            rules.to_vec(),
        ];
        self.root(Verb::EnrolFinish, &call, parts);
    }

    pub fn write_policy(&self, policy: &Policy) {
        let bytes = policy.to_bytes().unwrap();
        std::fs::write(self.layout.etc_dir.join("policy"), bytes).unwrap();
    }

    pub fn start_helper(&mut self) {
        let options = Options {
            layout: self.layout.clone(),
            units: self.base.join("units"),
            system: self.system(),
            runs: self.ground.clone(),
            // No registry is asked in these tests: nobody is behind this door.
            registry: Arc::new(Door {
                path: self.layout.run_dir.join("lookup.sock"),
                log: quiet,
            }),
            version: (0, 2, 0),
            log: quiet,
            timing: server::Timing::default(),
        };
        let (agent, root) = (self.listen(AGENT_SOCKET), self.listen(ROOT_SOCKET));
        self.helper = Some(server::serve(options, agent, root).unwrap());
    }

    /// Puts a stand-in in the place of the server program, which answers as it is told to.
    pub fn stand_in(&mut self, answers: Answers) {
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

    pub fn agent(&self) -> Agent {
        Agent {
            paths: self.paths.clone(),
            timing: self.timing,
            version: (0, 2, 0),
            log: quiet,
        }
    }

    pub fn start_agent(&mut self) {
        let agent = self.agent();
        let stop = self.stop.clone();
        self.agent = Some(std::thread::spawn(move || agent.run(&stop)));
    }

    pub fn stop_agent(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.agent.take().unwrap().join().unwrap();
        self.stop.store(false, Ordering::SeqCst);
    }

    pub fn identity(&self) -> Vec<u8> {
        std::fs::read(self.paths.agent_dir.join("identity.pem")).unwrap()
    }

    /// The number of the newest receipt.
    pub fn newest(&self) -> u32 {
        let journal = std::fs::File::open(self.layout.state_dir.join("journal")).unwrap();
        let scanned = sw_journal::journal::scan(journal).unwrap();
        scanned.entries.last().unwrap().rseq
    }

    /// How many receipts wait for Horizon to store them.
    pub fn queued(&self) -> usize {
        std::fs::read_dir(self.paths.agent_dir.join("queue")).map_or(0, |d| d.count())
    }

    pub fn session(&self) -> (Session, Hello) {
        let mut session = self.horizon.accept(SOON).unwrap();
        let frame = session.expect(Kind::Hello, SOON).unwrap();
        (session, Hello::parse(&frame.parts[0]).unwrap())
    }

    /// The next session, welcomed.
    pub fn welcomed(&self) -> (Session, Hello) {
        let (mut session, hello) = self.session();
        welcome(&mut session, 2);
        (session, hello)
    }

    /// The first session of an agent that starts now, after Horizon has stored everything from before.
    pub fn connected(&mut self) -> Session {
        self.start_agent();
        let (mut session, hello) = self.welcomed();
        for _ in 0..hello.rseq {
            session.expect(Kind::Receipt, SOON).unwrap();
        }
        stored(&mut session, hello.epoch, hello.rseq);
        session
    }
}

pub fn welcome(session: &mut Session, protocol: u32) {
    welcome_with(session, protocol, 30, 90);
}

pub fn welcome_with(session: &mut Session, protocol: u32, ping: u32, idle: u32) {
    let welcome = Welcome {
        protocol,
        time: now(),
        ping,
        idle,
    };
    send(session, Kind::Welcome, welcome.to_bytes().unwrap());
}

pub fn send(session: &mut Session, kind: Kind, part: Vec<u8>) {
    session.send(kind, vec![part]).unwrap();
}

pub fn stored(session: &mut Session, epoch: u32, rseq: u32) {
    let stored = Stored { epoch, rseq };
    send(session, Kind::Stored, stored.to_bytes().unwrap());
}

pub fn receipt(session: &mut Session) -> Receipt {
    let frame = session.expect(Kind::Receipt, SOON).unwrap();
    Receipt::parse(&frame.parts[0]).unwrap()
}

/// The answer to work or to a click: the status and the code.
pub fn ack(session: &mut Session) -> (WorkStatus, Option<String>) {
    let frame = session.expect(Kind::WorkAck, SOON).unwrap();
    let ack = WorkAck::parse(&frame.parts[0]).unwrap();
    (ack.status, ack.code)
}

pub fn refused(code: &str) -> (WorkStatus, Option<String>) {
    (WorkStatus::Refused, Some(code.to_owned()))
}

pub const RECEIVED: (WorkStatus, Option<String>) = (WorkStatus::Received, None);

pub fn press(session: &mut Session, click: &Click) -> (WorkStatus, Option<String>) {
    send(session, Kind::Click, click.to_bytes().unwrap());
    let frame = session.expect(Kind::WorkAck, SOON).unwrap();
    let ack = WorkAck::parse(&frame.parts[0]).unwrap();
    assert_eq!(ack.id, click.id, "the answer names the click");
    (ack.status, ack.code)
}

pub fn bye(session: &mut Session) -> String {
    let seen = session.closed(SOON).unwrap();
    let last = seen.last().expect("a frame before closing");
    assert_eq!(last.ftype, Kind::Bye.byte(), "{seen:?}");
    Bye::parse(&last.parts[0]).unwrap().code
}

pub fn wait_for(what: &str, holds: impl Fn() -> bool) {
    let until = Instant::now() + SOON;
    while !holds() {
        assert!(Instant::now() < until, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}
