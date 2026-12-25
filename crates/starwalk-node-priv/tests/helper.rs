#![cfg(test)]
//! The helper on real sockets and real files, in a temporary folder, with the clock, the system
//! and the actions under the test's control (contract C10 12, and the system parts of
//! `policy_file`, `bundle_install` and `replay` that step 1.1 left to 1.2).
//!
//! What needs root and Linux, such as peer credentials, file owners and systemd, runs on the
//! virtual machines of the lab, and not here.

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use starwalk_node_priv::actions::{Actions, Job, Outcome, Running};
use starwalk_node_priv::client::{self, AGENT_SOCKET, ROOT_SOCKET};
use starwalk_node_priv::layout::{Layout, Owner};
use starwalk_node_priv::server::{self, Handle, Options, Timing};
use starwalk_node_priv::store::{self, Old};
use starwalk_node_priv::system::{NodeFacts, System};
use starwalk_node_priv::writer::{Parts, Table as Watched, Writer};
use sw_docs::hcall::{Hcall, Verb};
use sw_docs::policy::{Environment, Policy, Signer, Star};
use sw_docs::{Action, Deploy, Intent, NodeState, OwnerFile, Receipt, Report};
use sw_frame::Frame;
use sw_journal::position;
use sw_sig::{Namespace, Require, sha256, verify};
use sw_testkit::TestKey;
use sw_text::{Health, Image, PublicKey};

const NODE: &str = "app-1";
const START: u64 = 1_800_000_000;

/// A clock and a system the test sets.
#[derive(Debug)]
struct TestSystem {
    now: AtomicU64,
    synced: AtomicBool,
    /// The uid that every caller has.
    peer: AtomicU32,
    agent_starts: AtomicUsize,
}

impl System for TestSystem {
    fn now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn clock_synced(&self) -> bool {
        self.synced.load(Ordering::SeqCst)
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
            docker: false,
        }
    }

    fn start_agent(&self) -> std::io::Result<()> {
        self.agent_starts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Actions that end at once, or wait while the gate is shut.
#[derive(Debug, Default)]
struct Gate {
    shut: Mutex<bool>,
    opened: Condvar,
    runs: AtomicUsize,
    /// The apps whose bound was set back after a restart.
    settled: Mutex<Vec<String>>,
    /// The app port and the check port of each action.
    ports: Mutex<Vec<(Option<u16>, Option<u16>)>>,
}

impl Gate {
    fn shut(&self) {
        *self.shut.lock().unwrap() = true;
    }

    fn open(&self) {
        *self.shut.lock().unwrap() = false;
        self.opened.notify_all();
    }
}

impl Actions for Gate {
    fn run(&self, job: &Job) -> Outcome {
        self.runs.fetch_add(1, Ordering::SeqCst);
        self.ports.lock().unwrap().push((job.port, job.check_port));
        let mut shut = self.shut.lock().unwrap();
        while *shut {
            shut = self.opened.wait(shut).unwrap();
        }
        match job.action {
            Action::Deploy(_) => Outcome::NOT_STARTED,
            Action::Remove => Outcome::APPLIED,
        }
    }

    fn settle(&self, app: &str, _user: &str) {
        self.settled.lock().unwrap().push(app.to_owned());
    }

    fn observe(&self, _app: &str, _user: &str) -> Option<Running> {
        None
    }

    fn logs(&self, _app: &str, _user: &str, _lines: u32, _since: u64) -> Vec<u8> {
        b"started\n\x1b[31mred\x1b[0m\n".to_vec()
    }
}

fn quiet_log(_: &str) {}

/// A node of its own in a temporary folder.
struct Node {
    base: PathBuf,
    layout: Layout,
    system: Arc<TestSystem>,
    gate: Arc<Gate>,
    handle: Option<Handle>,
    timing: Timing,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.gate.open();
        if let Some(handle) = self.handle.take() {
            handle.stop();
        }
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// The owner keys and the signers that the tests use.
fn owner_key() -> TestKey {
    TestKey::new(10).unwrap()
}

fn lead() -> TestKey {
    TestKey::new(1).unwrap()
}

fn dev() -> TestKey {
    TestKey::new(2).unwrap()
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

impl Node {
    fn new() -> Node {
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        // Short, as a socket's path is.
        let base = std::env::temp_dir().join(format!("swh{}-{number}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("run")).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let meta = std::fs::metadata(&base).unwrap();
        let me = Owner {
            uid: meta.uid(),
            gid: meta.gid(),
        };
        let layout = Layout::under(&base, me);
        // The modes of C9 9: the helper's own folder is its owner's alone.
        for (folder, mode) in [
            (&layout.etc_dir, 0o755),
            (&layout.state_dir, 0o700),
            (&layout.agent_dir, 0o700),
        ] {
            std::fs::create_dir_all(folder).unwrap();
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        Node {
            base,
            layout,
            system: Arc::new(TestSystem {
                now: AtomicU64::new(START),
                synced: AtomicBool::new(true),
                peer: AtomicU32::new(me.uid),
                agent_starts: AtomicUsize::new(0),
            }),
            gate: Arc::new(Gate::default()),
            handle: None,
            timing: Timing::default(),
        }
    }

    fn start(&mut self) {
        let listen = |name: &str| {
            let path = self.layout.run_dir.join(name);
            let _ = std::fs::remove_file(&path);
            UnixListener::bind(path).unwrap()
        };
        let options = Options {
            layout: self.layout.clone(),
            system: self.system.clone(),
            actions: self.gate.clone(),
            version: (0, 1, 0),
            log: quiet_log,
            timing: self.timing,
        };
        let agent = listen(AGENT_SOCKET);
        let root = listen(ROOT_SOCKET);
        self.handle = Some(server::serve(options, agent, root).unwrap());
    }

    /// Stops as a SIGTERM would: open records stay open.
    fn stop(&mut self) {
        self.handle.take().unwrap().stop();
    }

    fn restart(&mut self) {
        self.stop();
        self.start();
    }

    fn started() -> Node {
        let mut node = Node::new();
        node.start();
        node
    }

    fn enrolled() -> Node {
        let mut node = Node::started();
        node.enrol(false).unwrap();
        node
    }

    fn agent_socket(&self) -> PathBuf {
        self.layout.run_dir.join(AGENT_SOCKET)
    }

    fn root_socket(&self) -> PathBuf {
        self.layout.run_dir.join(ROOT_SOCKET)
    }

    fn agent(&self, verb: Verb, call: &Hcall, parts: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, String> {
        client::call(&self.agent_socket(), verb, call, parts)
    }

    fn root(&self, verb: Verb, call: &Hcall, parts: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, String> {
        client::call(&self.root_socket(), verb, call, parts)
    }

    fn enrol_begin(&self, replace: bool) -> Result<Vec<Vec<u8>>, String> {
        let call = Hcall {
            node: Some(NODE.to_owned()),
            replace: replace.then_some(true),
            ..Hcall::default()
        };
        self.root(Verb::EnrolBegin, &call, Vec::new())
    }

    fn enrol_parts(&self, policy: &Policy) -> Vec<Vec<u8>> {
        let conf = format!(
            "format = starwalk-nodeconf\nversion = 1\nnode = {NODE}\nhorizon = 10.0.0.5\n\
             agent_port = 9443\n"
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
            policy.to_bytes().unwrap(),
        ]
    }

    fn enrol_finish(&self, parts: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, String> {
        let call = Hcall {
            owner: Some(true),
            ..Hcall::default()
        };
        self.root(Verb::EnrolFinish, &call, parts)
    }

    fn enrol(&mut self, replace: bool) -> Result<(), String> {
        self.enrol_begin(replace)?;
        self.enrol_finish(self.enrol_parts(&policy(1)))?;
        Ok(())
    }

    /// The node's report key, read from its file so that no call counts against a rate.
    fn report_key(&self) -> PublicKey {
        let bytes = std::fs::read(self.layout.state_dir.join("report-key")).unwrap();
        sw_docs::NodeKey::parse(&bytes).unwrap().public
    }

    /// Checks that a receipt is signed by the node, and reads it.
    fn receipt(&self, parts: &[Vec<u8>]) -> Receipt {
        let (bytes, signature) = (&parts[1], &parts[2]);
        let keys = [self.report_key().blob().to_vec()];
        verify(signature, bytes, Namespace::Report, &keys, Require::Any)
            .expect("signed by the node");
        Receipt::parse(bytes).expect("a receipt")
    }

    fn report(&self) -> Report {
        let call = Hcall {
            cert_expires: Some(START + 90 * 86_400),
            ..Hcall::default()
        };
        let parts = self.agent(Verb::Report, &call, Vec::new()).unwrap();
        let keys = [self.report_key().blob().to_vec()];
        verify(&parts[2], &parts[1], Namespace::Report, &keys, Require::Any)
            .expect("signed by the node");
        Report::parse(&parts[1]).expect("a report")
    }

    fn state(&self) -> NodeState {
        NodeState::parse(&std::fs::read(self.layout.state_dir.join("state")).unwrap()).unwrap()
    }

    fn decide(&self, item: &[u8], keys: &[TestKey], kind: &str) -> Result<Vec<Vec<u8>>, String> {
        let namespace = if kind == "intent" {
            Namespace::Intent
        } else {
            Namespace::Policy
        };
        let mut parts = vec![item.to_vec()];
        for key in keys {
            parts.push(key.sign_hardware(namespace, item, 0x01, 1).unwrap());
        }
        let call = Hcall {
            kind: Some(kind.to_owned()),
            ..Hcall::default()
        };
        self.agent(Verb::Decide, &call, parts)
    }

    fn find(&self, item: &[u8]) -> Result<Receipt, String> {
        let call = Hcall {
            digest: Some(sha256(item).unwrap()),
            ..Hcall::default()
        };
        let parts = self.agent(Verb::Find, &call, Vec::new())?;
        Ok(self.receipt(&parts))
    }

    /// Waits until the action of an accepted item has ended, which clears its open record, and
    /// gives its receipt. The state file is watched, so that waiting is no call to the helper.
    fn await_receipt(&self, item: &[u8]) -> Receipt {
        let digest = sha256(item).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while self
            .state()
            .apps
            .iter()
            .any(|a| a.open.as_ref().is_some_and(|o| o.digest == digest))
        {
            assert!(Instant::now() < until, "the action did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
        self.find(item).expect("a receipt")
    }
}

fn policy(version: u32) -> Policy {
    let signer = |person: &str, key: TestKey| Signer {
        person: person.to_owned(),
        keys: vec![key.hardware().unwrap()],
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
        signers: vec![signer("admin-dev", dev()), signer("admin-lead", lead())],
    }
}

fn intent(number: u32, app: &str, generation: u32, action: Action) -> Vec<u8> {
    let id = format!("7k2f9qxm4a8b6c3d5e1g0h2{number:03}");
    Intent {
        id,
        node: NODE.to_owned(),
        app: app.to_owned(),
        environment: "production".to_owned(),
        generation,
        created: START - 10,
        expires: START + 3590,
        proposer: "admin-dev".to_owned(),
        action,
        reason: "A test".to_owned(),
    }
    .to_bytes()
    .unwrap()
}

fn deploy() -> Action {
    Action::Deploy(Deploy {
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
    })
}

fn both() -> [TestKey; 2] {
    [lead(), dev()]
}

/// The mode bits of a file.
fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().mode() & 0o7777
}

#[test]
fn enrol_files() {
    let mut node = Node::started();
    // Nothing is there before enrolment.
    assert_eq!(
        node.root(Verb::Key, &Hcall::default(), Vec::new()),
        Err("not_enrolled".to_owned())
    );
    let begun = node.enrol_begin(false).unwrap();
    let enrol = sw_docs::Enrol::parse(&begun[1]).unwrap();
    let tls = [enrol.public_key.blob().to_vec()];
    verify(&begun[2], &begun[1], Namespace::Csr, &tls, Require::Any).expect("proof");
    assert_eq!(enrol.node, NODE);
    assert!(node.layout.agent_dir.join("pending.pem").exists());
    assert!(!node.layout.state_dir.join("report-key").exists());

    // A file that fails writes nothing.
    let mut parts = node.enrol_parts(&policy(1));
    parts[4] = b"format = starwalk-policy\nversion = 2\n".to_vec();
    assert_eq!(node.enrol_finish(parts), Err("bad_version".to_owned()));
    for file in ["policy", "owner", "node.conf"] {
        assert!(!node.layout.etc_dir.join(file).exists(), "{file}");
    }
    let mut parts = node.enrol_parts(&policy(1));
    parts[1] = b"not a certificate".to_vec();
    assert_eq!(node.enrol_finish(parts), Err("bad_format".to_owned()));

    node.enrol_finish(node.enrol_parts(&policy(1))).unwrap();
    assert_eq!(node.system.agent_starts.load(Ordering::SeqCst), 1);
    assert_eq!(node.report_key(), enrol.report_key);
    for (file, want) in [
        (node.layout.etc_dir.join("policy"), 0o644),
        (node.layout.etc_dir.join("owner"), 0o644),
        (node.layout.etc_dir.join("node.conf"), 0o644),
        (node.layout.state_dir.join("report-key"), 0o600),
        (node.layout.state_dir.join("journal"), 0o600),
        (node.layout.state_dir.join("state"), 0o600),
        (node.layout.agent_dir.join("pending.pem"), 0o600),
        (node.layout.agent_dir.join("root.pem"), 0o600),
    ] {
        assert_eq!(mode(&file), want, "{}", file.display());
    }
    assert!(!node.layout.state_dir.join("report-key.new").exists());
    let identity = std::fs::read_to_string(node.layout.agent_dir.join("pending.pem")).unwrap();
    assert!(identity.contains("PRIVATE KEY") && identity.contains("CERTIFICATE"));
    // The report key never leaves the helper's folder.
    let report_key = std::fs::read_to_string(node.layout.state_dir.join("report-key")).unwrap();
    let seed = report_key
        .lines()
        .find_map(|l| l.strip_prefix("seed = "))
        .unwrap();
    assert!(!identity.contains(seed));

    let report = node.report();
    assert_eq!((report.rseq, report.state.as_str()), (1, "ok"));
    let first_epoch = report.epoch;

    // A second enrolment is refused without `replace`, and with it a new epoch begins.
    assert_eq!(node.enrol_begin(false), Err("already_enrolled".to_owned()));
    node.enrol(true).unwrap();
    let report = node.report();
    assert!(report.epoch > first_epoch);
    assert_eq!(report.rseq, 1);
}

/// C8 `enrol_verbs`: `enrol-begin` and `enrol-finish` refuse a caller that is not root, and files that break C3
/// or C4, and then write nothing.
#[test]
fn enrol_verbs() {
    let node = Node::started();
    let begin = Hcall {
        node: Some(NODE.to_owned()),
        ..Hcall::default()
    };
    // Another user on the root door is closed with no answer, and the agent's door does not take the verbs.
    node.system.peer.fetch_add(1, Ordering::SeqCst);
    assert!(node.root(Verb::EnrolBegin, &begin, Vec::new()).is_err());
    let finish = node.enrol_parts(&policy(1));
    assert!(node.enrol_finish(finish).is_err());
    node.system.peer.fetch_sub(1, Ordering::SeqCst);
    for verb in [Verb::EnrolBegin, Verb::EnrolFinish] {
        let call = Hcall {
            node: (verb == Verb::EnrolBegin).then(|| NODE.to_owned()),
            owner: (verb == Verb::EnrolFinish).then_some(false),
            ..Hcall::default()
        };
        let parts = (verb == Verb::EnrolFinish).then(|| node.enrol_parts(&policy(1)));
        assert_eq!(
            node.agent(verb, &call, parts.unwrap_or_default()),
            Err("wrong_door".to_owned())
        );
    }
    assert!(!node.layout.state_dir.join("report-key.new").exists());

    node.enrol_begin(false).unwrap();
    let good = node.enrol_parts(&policy(1));
    let owner = String::from_utf8(good[3].clone()).unwrap();
    let rules = String::from_utf8(good[4].clone()).unwrap();
    let software = dev().software().unwrap().to_string();
    let hardware = owner_key().hardware().unwrap().to_string();
    let broken: [(usize, String, &str); 5] = [
        // C4 3: an owner key is a hardware key, and no more keys are asked for than there are.
        (3, owner.replace(&hardware, &software), "bad_format"),
        (
            3,
            owner.replace("required = 1", "required = 2"),
            "bad_format",
        ),
        // C3: a policy for another node, a key it does not know, and a validity out of range.
        (
            4,
            rules.replace(&format!("applies_to = {NODE}"), "applies_to = web-9"),
            "wrong_node",
        ),
        (
            4,
            rules.replace("apps_max = 20", "apps_max = 20\nshell = yes"),
            "bad_format",
        ),
        (
            4,
            rules.replace("max_validity = 3600", "max_validity = 30"),
            "bad_format",
        ),
    ];
    for (part, text, code) in broken {
        assert_ne!(
            text.as_bytes(),
            good[part],
            "{code}: the change did not apply"
        );
        let mut parts = good.clone();
        parts[part] = text.into_bytes();
        assert_eq!(
            node.enrol_finish(parts),
            Err(code.to_owned()),
            "{part} {code}"
        );
        for file in ["policy", "owner", "node.conf"] {
            assert!(!node.layout.etc_dir.join(file).exists(), "{file}");
        }
        assert!(!node.layout.state_dir.join("report-key").exists());
    }
    node.enrol_finish(good).unwrap();
    assert!(node.layout.state_dir.join("report-key").exists());
}

/// Every receipt the helper writes has `epoch` and `rseq` at lines 4 and 5.
#[test]
fn receipt_lines() {
    let node = Node::enrolled();
    let item = intent(1, "shop", 1, deploy());
    node.decide(&item, &both(), "intent").unwrap();
    node.await_receipt(&item);
    let refused = intent(2, "shop", 1, deploy());
    node.decide(&refused, &[lead()], "intent").unwrap();
    let call = Hcall {
        epoch: Some(0),
        rseq: Some(0),
        ..Hcall::default()
    };
    let parts = node.agent(Verb::Receipts, &call, Vec::new()).unwrap();
    assert_eq!(parts.len(), 1 + 2 * 3);
    for (number, pair) in parts[1..].chunks(2).enumerate() {
        let at = position::read(&pair[0]).unwrap();
        assert_eq!(at.rseq as usize, number + 1);
        let lines: Vec<&str> = std::str::from_utf8(&pair[0]).unwrap().lines().collect();
        assert!(lines[3].starts_with("epoch = ") && lines[4].starts_with("rseq = "));
    }
}

#[test]
fn replay() {
    let mut node = Node::enrolled();
    let item = intent(1, "shop", 1, deploy());
    // Accepted: the call alone, and the receipt comes when the action ends.
    let parts = node.decide(&item, &both(), "intent").unwrap();
    assert_eq!(parts.len(), 1);
    let receipt = node.await_receipt(&item);
    assert_eq!(
        (receipt.result.as_str(), receipt.code.as_str()),
        ("failed", "start_failed")
    );
    assert_eq!(receipt.signatures.len(), 2);
    assert!(receipt.signatures.iter().all(|s| s.result == "counted"));
    // The same again is `replayed`, across a restart too.
    let again = node.decide(&item, &both(), "intent").unwrap();
    assert_eq!(node.receipt(&again).code, "replayed");
    node.restart();
    let again = node.decide(&item, &both(), "intent").unwrap();
    assert_eq!(node.receipt(&again).code, "replayed");
    let older = intent(3, "shop", 1, deploy());
    let parts = node.decide(&older, &both(), "intent").unwrap();
    assert_eq!(node.receipt(&parts).code, "old_generation");
}

/// Refusals are receipts, and the signer that did not count is named with its reason.
#[test]
fn refusals_are_receipts() {
    let node = Node::enrolled();
    let item = intent(1, "shop", 1, deploy());
    let parts = node.decide(&item, &[lead()], "intent").unwrap();
    let receipt = node.receipt(&parts);
    assert_eq!(receipt.code, "not_enough_signers");
    assert_eq!(receipt.app.as_deref(), Some("shop"));
    assert_eq!(receipt.signatures[0].person.as_deref(), Some("admin-lead"));
    // A signature by a stranger: nothing of the intent is read.
    let stranger = [TestKey::new(99).unwrap()];
    let parts = node.decide(&item, &stranger, "intent").unwrap();
    let receipt = node.receipt(&parts);
    assert_eq!(receipt.code, "unknown_signer");
    assert_eq!((receipt.app, receipt.reference), (None, None));
}

/// A node whose clock is not synchronised refuses every intent.
#[test]
fn clock_not_synchronised() {
    let mut node = Node::enrolled();
    node.system.synced.store(false, Ordering::SeqCst);
    node.restart();
    let item = intent(1, "shop", 1, deploy());
    let parts = node.decide(&item, &both(), "intent").unwrap();
    assert_eq!(node.receipt(&parts).code, "clock");
    assert!(!node.report().clock_synced);
}

#[test]
fn policy_file() {
    let mut node = Node::enrolled();
    let path = node.layout.etc_dir.join("policy");
    let good = std::fs::read(&path).unwrap();
    // A hand edit: a receipt of kind `local`, and the report says so.
    std::fs::write(&path, policy(2).to_bytes().unwrap()).unwrap();
    let report = node.report();
    assert_eq!(
        (report.policy_version, report.policy_source.as_str()),
        (2, "local")
    );
    assert_eq!(report.rseq, 2);
    // Writable by others: the last good copy stays in force.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    std::fs::write(&path, &good).unwrap();
    let report = node.report();
    assert_eq!(
        (report.state.as_str(), report.policy_version),
        ("policy_invalid", 2)
    );
    // A link in place of the file is not followed.
    std::fs::remove_file(&path).unwrap();
    let elsewhere = node.base.join("elsewhere");
    std::fs::write(&elsewhere, &good).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    node.restart();
    let report = node.report();
    assert_eq!(
        (report.state.as_str(), report.policy_version),
        ("policy_invalid", 2)
    );
}

#[test]
fn bundle_install() {
    let mut node = Node::enrolled();
    let owner = [owner_key()];
    let bundle = policy(5).to_bytes().unwrap();
    let parts = node.decide(&bundle, &owner, "bundle").unwrap();
    let receipt = node.receipt(&parts);
    assert_eq!(
        (receipt.result.as_str(), receipt.code.as_str()),
        ("installed", "ok")
    );
    assert_eq!(receipt.policy_version, 5);
    let etc = node.layout.etc_dir.clone();
    assert_eq!(std::fs::read(etc.join("policy")).unwrap(), bundle);
    assert_eq!(
        std::fs::read(node.layout.state_dir.join("policy.last-good")).unwrap(),
        bundle
    );
    assert!(node.layout.state_dir.join("policy.prev").exists());
    assert_eq!(node.state().bundle.map(|b| b.0), Some(5));
    assert_eq!(node.report().policy_source, "bundle");
    // Older, and not signed by an owner.
    let older = policy(4).to_bytes().unwrap();
    let parts = node.decide(&older, &owner, "bundle").unwrap();
    assert_eq!(node.receipt(&parts).code, "old_version");
    let newer = policy(6).to_bytes().unwrap();
    let parts = node.decide(&newer, &[lead()], "bundle").unwrap();
    assert_eq!(node.receipt(&parts).code, "unknown_signer");
    node.restart();
    assert_eq!(node.report().policy_version, 5);
}

/// The same bundle twice is answered with the receipt written the first time.
#[test]
fn bundle_duplicate() {
    let node = Node::enrolled();
    let owner = [owner_key()];
    let bundle = policy(5).to_bytes().unwrap();
    let first = node.decide(&bundle, &owner, "bundle").unwrap();
    let second = node.decide(&bundle, &owner, "bundle").unwrap();
    assert_eq!(first, second);
    assert_eq!(node.report().rseq, 2);
}

/// C10 4.2: what was refused for its signatures, or by the clock, is decided again when it comes
/// again. What was refused for what it says is answered with the receipt already written.
#[test]
fn refusals_that_may_pass_are_decided_again() {
    let mut node = Node::enrolled();
    let item = intent(1, "shop", 1, deploy());
    node.system.synced.store(false, Ordering::SeqCst);
    node.restart();
    let unsynced = node.decide(&item, &both(), "intent").unwrap();
    assert_eq!(node.receipt(&unsynced).code, "clock");
    assert_eq!(node.find(&item), Err("not_found".to_owned()));
    node.system.synced.store(true, Ordering::SeqCst);
    node.restart();
    let short = node.decide(&item, &[lead()], "intent").unwrap();
    assert_eq!(node.receipt(&short).code, "not_enough_signers");
    assert_eq!(node.find(&item), Err("not_found".to_owned()));
    // With the signature that was missing: accepted, and found from then on.
    assert_eq!(node.decide(&item, &both(), "intent").unwrap().len(), 1);
    assert_eq!(node.await_receipt(&item).result, "failed");
    // A generation that is not higher is refused, and that refusal stays.
    let stale = intent(2, "shop", 1, deploy());
    node.decide(&stale, &both(), "intent").unwrap();
    assert_eq!(node.find(&stale).unwrap().code, "old_generation");
    // A bundle too: signed by one who is no owner, and then by the owner.
    let bundle = policy(5).to_bytes().unwrap();
    let not_owner = node.decide(&bundle, &[lead()], "bundle").unwrap();
    assert_eq!(node.receipt(&not_owner).code, "unknown_signer");
    assert_eq!(node.find(&bundle), Err("not_found".to_owned()));
    let by_owner = node.decide(&bundle, &[owner_key()], "bundle").unwrap();
    assert_eq!(node.receipt(&by_owner).result, "installed");
    // The same index after a restart, which reads it from the journal.
    node.restart();
    assert_eq!(node.find(&item).unwrap().result, "failed");
    assert_eq!(node.find(&stale).unwrap().code, "old_generation");
    assert_eq!(node.find(&bundle).unwrap().result, "installed");
}

#[test]
fn helper_reader_path() {
    let node = Node::enrolled();
    node.gate.shut();
    let item = intent(1, "shop", 1, deploy());
    node.decide(&item, &both(), "intent").unwrap();
    // While the action runs, the reads answer and so do other decisions.
    let started = Instant::now();
    assert_eq!(node.report().rseq, 1);
    let call = Hcall {
        id: Some("3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned()),
        app: Some("shop".to_owned()),
        ..Hcall::default()
    };
    let parts = node.agent(Verb::Logs, &call, Vec::new()).unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    let header = sw_docs::Logs::parse(&parts[1]).unwrap();
    sw_journal::logs::check(&header, &parts[3]).unwrap();
    assert_eq!(parts[3], b"started\n?[31mred?[0m\n");
    // The same app is busy while its action runs.
    let next = intent(2, "shop", 2, Action::Remove);
    assert_eq!(
        node.decide(&next, &both(), "intent"),
        Err("busy".to_owned())
    );
    node.gate.open();
    node.await_receipt(&item);
    let parts = node.decide(&next, &both(), "intent").unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(node.await_receipt(&next).result, "applied");
    let unknown = Hcall {
        app: Some("web".to_owned()),
        ..call
    };
    std::thread::sleep(Duration::from_millis(2100));
    assert_eq!(
        node.agent(Verb::Logs, &unknown, Vec::new()),
        Err("not_found".to_owned())
    );
}

/// Killed after each step of C10 5 rule 4: no intent runs twice, and each interrupted one gets
/// its receipt.
#[test]
fn helper_crash() {
    let mut node = Node::enrolled();
    node.gate.shut();
    let item = intent(1, "shop", 1, deploy());
    node.decide(&item, &both(), "intent").unwrap();
    // Recorded, the action running, and then the helper stops.
    node.stop();
    node.gate.open();
    node.start();
    let receipt = node.await_receipt(&item);
    assert_eq!(
        (receipt.result.as_str(), receipt.code.as_str()),
        ("failed", "interrupted")
    );
    assert!(receipt.signatures.is_empty());
    assert_eq!(receipt.generation, Some(1));
    let again = node.decide(&item, &both(), "intent").unwrap();
    assert_eq!(node.receipt(&again).code, "replayed");
    assert_eq!(node.gate.runs.load(Ordering::SeqCst), 1);
    // The receipt is written and the open record is not yet cleared: only the record is cleared.
    let second = intent(2, "shop", 2, deploy());
    node.decide(&second, &both(), "intent").unwrap();
    let receipt = node.await_receipt(&second);
    node.stop();
    let mut state = node.state();
    let app = state.apps.iter_mut().find(|a| a.name == "shop").unwrap();
    app.open = Some(sw_docs::Open {
        id: receipt.reference.clone().unwrap(),
        digest: receipt.digest,
        action: "deploy".to_owned(),
    });
    std::fs::write(
        node.layout.state_dir.join("state"),
        state.to_bytes().unwrap(),
    )
    .unwrap();
    let journal = std::fs::read(node.layout.state_dir.join("journal")).unwrap();
    node.start();
    assert_eq!(
        std::fs::read(node.layout.state_dir.join("journal")).unwrap(),
        journal
    );
    assert!(node.state().apps.iter().all(|a| a.open.is_none()));
}

/// A first check has a port of its own: not an app's, not another running check's, and in the
/// upper half of the range.
#[test]
fn check_ports() {
    let node = Node::enrolled();
    node.gate.shut();
    node.decide(&intent(1, "shop", 1, deploy()), &both(), "intent")
        .unwrap();
    node.decide(&intent(2, "blog", 1, deploy()), &both(), "intent")
        .unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while node.gate.ports.lock().unwrap().len() < 2 {
        assert!(Instant::now() < until, "the actions did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    let ports = node.gate.ports.lock().unwrap().clone();
    let apps: Vec<u16> = ports.iter().filter_map(|p| p.0).collect();
    let checks: Vec<u16> = ports.iter().filter_map(|p| p.1).collect();
    assert_eq!((apps.len(), checks.len()), (2, 2));
    assert_ne!(checks[0], checks[1]);
    for check in checks {
        assert!((20_499..=20_999).contains(&check), "{check}");
        assert!(!apps.contains(&check));
    }
}

/// C10 6.4: a refusal is not what an action ended with. A second delivery while the action runs
/// is refused with the same `ref`, and after a restart the `interrupted` receipt is still owed.
/// The same for a bundle whose only receipt is a refusal. The bound of the app is set back.
#[test]
fn recovery_counts_no_refusal() {
    let mut node = Node::enrolled();
    node.gate.shut();
    let item = intent(1, "shop", 1, deploy());
    node.decide(&item, &both(), "intent").unwrap();
    let again = node.decide(&item, &both(), "intent").unwrap();
    assert_eq!(node.receipt(&again).code, "replayed");
    node.stop();
    node.gate.open();
    node.start();
    let receipt = node.await_receipt(&item);
    assert_eq!(
        (receipt.result.as_str(), receipt.code.as_str()),
        ("failed", "interrupted")
    );
    let until = Instant::now() + Duration::from_secs(5);
    while node.gate.settled.lock().unwrap().is_empty() {
        assert!(Instant::now() < until, "the bound was not set back");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(*node.gate.settled.lock().unwrap(), ["shop"]);

    // A bundle refused as older, and recorded as the bundle last accepted, as if the helper had
    // stopped between saving the state and its receipt.
    let newer = policy(5).to_bytes().unwrap();
    node.decide(&newer, &[owner_key()], "bundle").unwrap();
    let older = policy(4).to_bytes().unwrap();
    let refused = node.decide(&older, &[owner_key()], "bundle").unwrap();
    assert_eq!(node.receipt(&refused).code, "old_version");
    let before = node.report().rseq;
    node.stop();
    let mut state = node.state();
    state.bundle = Some((5, sha256(&older).unwrap()));
    std::fs::write(
        node.layout.state_dir.join("state"),
        state.to_bytes().unwrap(),
    )
    .unwrap();
    node.start();
    // Its receipt was owed: the policy in place is another, so it says `interrupted`.
    assert_eq!(node.report().rseq, before + 1);
    assert_eq!(node.find(&older).unwrap().code, "interrupted");
}

/// The four loss rows of C10 6.4 with real files, a torn journal, and ports and users that stay
/// the same across a restart and a removal.
#[test]
fn helper_files() {
    let mut node = Node::enrolled();
    let item = intent(1, "shop", 1, deploy());
    node.decide(&item, &both(), "intent").unwrap();
    node.await_receipt(&item);
    let before = node.state();
    let app = before
        .apps
        .iter()
        .find(|a| a.name == "shop")
        .unwrap()
        .clone();
    assert_eq!(app.port, Some(20_000));
    let first = node.report();

    // A torn end of the journal is cut off.
    node.stop();
    let journal = node.layout.state_dir.join("journal");
    let whole = std::fs::read(&journal).unwrap();
    std::fs::write(&journal, [whole.clone(), vec![0x21, 0x02, 0, 0]].concat()).unwrap();
    node.start();
    assert_eq!(std::fs::read(&journal).unwrap(), whole);
    assert_eq!(node.report().epoch, first.epoch);
    assert_eq!(
        node.state().apps.iter().find(|a| a.name == "shop"),
        Some(&app)
    );

    // A damaged journal: a new epoch that says so, the damaged file put aside.
    node.stop();
    std::fs::write(&journal, b"not a journal at all").unwrap();
    node.system.now.store(START + 100, Ordering::SeqCst);
    node.start();
    let report = node.report();
    assert!(report.epoch > first.epoch);
    assert_eq!(report.rseq, 1);
    assert!(node.layout.state_dir.join("journal.damaged").exists());
    let call = Hcall {
        epoch: Some(0),
        rseq: Some(0),
        ..Hcall::default()
    };
    let parts = node.agent(Verb::Receipts, &call, Vec::new()).unwrap();
    assert_eq!(node.receipt(&parts).code, "journal_reset");

    // A damaged state: quarantine until every intent signed before has expired.
    node.stop();
    std::fs::write(node.layout.state_dir.join("state"), b"format = x\n").unwrap();
    node.start();
    assert_eq!(node.report().state, "quarantine");
    let late = intent(5, "shop", 9, deploy());
    let parts = node.decide(&late, &both(), "intent").unwrap();
    assert_eq!(node.receipt(&parts).code, "state_lost");

    // Both lost.
    node.stop();
    std::fs::remove_file(node.layout.state_dir.join("state")).unwrap();
    std::fs::remove_file(&journal).unwrap();
    node.system.now.store(START + 200, Ordering::SeqCst);
    node.start();
    let report = node.report();
    assert_eq!((report.state.as_str(), report.rseq), ("quarantine", 1));

    // A second helper cannot take the lock.
    let base = node.base.clone();
    let listen = |name: &str| UnixListener::bind(base.join(name)).unwrap();
    let options = Options {
        layout: node.layout.clone(),
        system: node.system.clone(),
        actions: node.gate.clone(),
        version: (0, 1, 0),
        log: quiet_log,
        timing: Timing::default(),
    };
    assert!(server::serve(options, listen("a"), listen("b")).is_err());

    // Nor does a helper start on a folder that anyone but its owner can read or write.
    node.stop();
    let state = &node.layout.state_dir;
    for mode in [0o755, 0o750, 0o701, 0o777] {
        std::fs::set_permissions(state, std::fs::Permissions::from_mode(mode)).unwrap();
        let options = Options {
            layout: node.layout.clone(),
            system: node.system.clone(),
            actions: node.gate.clone(),
            version: (0, 1, 0),
            log: quiet_log,
            timing: Timing::default(),
        };
        let agent = listen(&format!("c{mode:o}"));
        let root = listen(&format!("d{mode:o}"));
        assert!(server::serve(options, agent, root).is_err(), "{mode:o}");
    }
}

#[test]
fn helper_doors() {
    let node = Node::enrolled();
    // Every verb of one door is `wrong_door` on the other.
    let empty = Hcall::default();
    for verb in [Verb::EnrolBegin, Verb::Key, Verb::Reload] {
        let call = Hcall {
            node: (verb == Verb::EnrolBegin).then(|| NODE.to_owned()),
            ..Hcall::default()
        };
        assert_eq!(
            node.agent(verb, &call, Vec::new()),
            Err("wrong_door".to_owned())
        );
    }
    let report = Hcall {
        cert_expires: Some(START),
        ..Hcall::default()
    };
    assert_eq!(
        node.root(Verb::Report, &report, Vec::new()),
        Err("wrong_door".to_owned())
    );
    // A call with a key the verb does not take.
    let extra = Hcall {
        owner: Some(true),
        ..Hcall::default()
    };
    assert_eq!(
        node.root(Verb::Key, &extra, Vec::new()),
        Err("bad_format".to_owned())
    );
    // An unknown version.
    let mut stream = UnixStream::connect(node.root_socket()).unwrap();
    let call = b"format = starwalk-hcall\nversion = 2\n".to_vec();
    stream
        .write_all(&Frame::new(0x15, vec![call]).to_bytes().unwrap())
        .unwrap();
    let answer = sw_frame::read_frame(&mut stream, &sw_frame::answers(0x15).unwrap()).unwrap();
    assert!(String::from_utf8_lossy(&answer.parts[0]).contains("bad_version"));
    // A second request before the answer closes the connection.
    let mut stream = UnixStream::connect(node.root_socket()).unwrap();
    let request = Frame::new(0x15, vec![empty.to_bytes().unwrap()])
        .to_bytes()
        .unwrap();
    stream
        .write_all(&[request.clone(), request].concat())
        .unwrap();
    let mut got = Vec::new();
    // Linux resets a connection that is closed with bytes still unread. Both are closed.
    let _ = stream.read_to_end(&mut got);
    assert!(got.is_empty());
    // A caller of the wrong user is closed with no answer.
    node.system.peer.fetch_add(1, Ordering::SeqCst);
    let mut stream = UnixStream::connect(node.agent_socket()).unwrap();
    let mut got = Vec::new();
    let _ = stream.read_to_end(&mut got);
    assert!(got.is_empty());
}

#[test]
fn helper_limits() {
    let mut node = Node::new();
    node.timing = Timing {
        quiet: Duration::from_millis(2000),
        body: Duration::from_millis(500),
    };
    node.start();
    node.enrol(false).unwrap();
    // The ninth connection on the agent door, the third on the root door.
    for (socket, most) in [(node.agent_socket(), 8), (node.root_socket(), 2)] {
        let held: Vec<UnixStream> = (0..most)
            .map(|_| UnixStream::connect(&socket).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(100));
        let mut extra = UnixStream::connect(&socket).unwrap();
        // macOS refuses to set a timeout once the other end has closed, which it may have.
        if let Err(error) = extra.set_read_timeout(Some(Duration::from_millis(300))) {
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }
        let mut got = Vec::new();
        assert!(extra.read_to_end(&mut got).is_ok(), "another is closed");
        assert!(got.is_empty());
        drop(held);
        std::thread::sleep(Duration::from_millis(2200));
    }
    // A quiet connection is closed, and so is one whose body stalls.
    for header in [&[][..], &[0x04, 1, 0, 0, 0, 40]] {
        let mut stream = UnixStream::connect(node.agent_socket()).unwrap();
        stream.write_all(header).unwrap();
        let started = Instant::now();
        let mut got = Vec::new();
        let _ = stream.read_to_end(&mut got);
        assert!(got.is_empty());
        assert!(started.elapsed() < Duration::from_secs(5));
    }
    // A body that trickles in is cut off at its deadline, not only when it stops.
    let mut stream = UnixStream::connect(node.agent_socket()).unwrap();
    stream.write_all(&[0x04, 1, 0, 0, 0, 200]).unwrap();
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) && stream.write_all(b"f").is_ok() {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(started.elapsed() < Duration::from_secs(3), "still open");
    // Over the size of a verb.
    let mut stream = UnixStream::connect(node.agent_socket()).unwrap();
    stream.write_all(&[0x04, 1, 0, 0, 0x08, 0x01]).unwrap();
    let answer = sw_frame::read_frame(&mut stream, &sw_frame::answers(0x04).unwrap()).unwrap();
    assert!(String::from_utf8_lossy(&answer.parts[0]).contains("too_large"));
    // The rates: 12 reports and 60 looks a minute, 30 calls on the root door.
    for _ in 0..12 {
        node.report();
    }
    let report = Hcall {
        cert_expires: Some(START),
        ..Hcall::default()
    };
    assert_eq!(
        node.agent(Verb::Report, &report, Vec::new()),
        Err("busy".to_owned())
    );
    let find = Hcall {
        digest: Some([0; 32]),
        ..Hcall::default()
    };
    for _ in 0..60 {
        assert_eq!(
            node.agent(Verb::Find, &find, Vec::new()),
            Err("not_found".to_owned())
        );
    }
    assert_eq!(
        node.agent(Verb::Find, &find, Vec::new()),
        Err("busy".to_owned())
    );
    // The enrolment used 2 calls of the 30 on the root door.
    for _ in 0..28 {
        node.root(Verb::Key, &Hcall::default(), Vec::new()).unwrap();
    }
    assert_eq!(
        node.root(Verb::Key, &Hcall::default(), Vec::new()),
        Err("busy".to_owned())
    );
}

/// Only the helper signs: the report key is in a folder and file that only root reads, and the
/// agent's folder never holds it.
#[test]
fn signing() {
    let node = Node::enrolled();
    assert_eq!(mode(&node.layout.state_dir.join("report-key")), 0o600);
    let key = std::fs::read_to_string(node.layout.state_dir.join("report-key")).unwrap();
    let seed = key.lines().find_map(|l| l.strip_prefix("seed = ")).unwrap();
    for entry in std::fs::read_dir(&node.layout.agent_dir).unwrap() {
        let text = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(!String::from_utf8_lossy(&text).contains(seed));
    }
    let report = node.report();
    assert_eq!(report.node, NODE);
}

/// A policy that can give every refusal: three environments, a pinned app and a signer who may
/// act on one app only.
fn wide_policy(version: u32) -> Policy {
    let mut wide = policy(version);
    let environment = |name: &str, signers: u32, verify_required: Option<bool>| Environment {
        name: name.to_owned(),
        signers,
        verify_required,
    };
    wide.environments = vec![
        environment("production", 2, None),
        environment("secure", 1, Some(true)),
        environment("staging", 1, None),
    ];
    wide.apps = vec![sw_docs::AppPin {
        app: "web".to_owned(),
        environment: "staging".to_owned(),
    }];
    wide.signers.push(Signer {
        person: "admin-ops".to_owned(),
        keys: vec![TestKey::new(3).unwrap().hardware().unwrap()],
        apps: Star::Only(vec!["blog".to_owned()]),
        actions: Star::Only(vec!["deploy".to_owned()]),
    });
    wide
}

/// An intent as `intent` makes it, then changed.
fn changed(number: u32, change: impl FnOnce(&mut Intent)) -> Vec<u8> {
    let mut intent = Intent::parse(&intent(number, "shop", 1, deploy())).unwrap();
    change(&mut intent);
    intent.to_bytes().unwrap()
}

/// A signature file by the key of a seed, as a security key makes it, with these flags.
fn by(seed: u8, namespace: Namespace, item: &[u8], flags: u8) -> Vec<u8> {
    TestKey::new(seed)
        .unwrap()
        .sign_hardware(namespace, item, flags, 1)
        .unwrap()
}

/// Signs `item` with both admins, as an intent for production needs.
fn admins(item: &[u8]) -> Vec<Vec<u8>> {
    [1, 2]
        .map(|seed| by(seed, Namespace::Intent, item, 0x01))
        .to_vec()
}

fn one_byte_changed(mut signature: Vec<u8>) -> Vec<u8> {
    signature[150] = if signature[150] == b'A' { b'B' } else { b'A' };
    signature
}

/// The helper's decision on an item with these signature files, as the refusal it gave, or
/// `accepted`.
struct Table<'a> {
    node: &'a mut Node,
    decisions: u32,
    codes: Vec<String>,
}

impl Table<'_> {
    fn ask(&mut self, kind: &str, item: &[u8], signatures: Vec<Vec<u8>>, what: &str) -> String {
        // The rate is 10 decisions a minute, so the helper starts again before it is reached.
        if self.decisions == 8 {
            self.node.restart();
            self.decisions = 0;
        }
        self.decisions += 1;
        let mut parts = vec![item.to_vec()];
        parts.extend(signatures);
        let call = Hcall {
            kind: Some(kind.to_owned()),
            ..Hcall::default()
        };
        let answer = self.node.agent(Verb::Decide, &call, parts).unwrap();
        let got = if answer.len() == 1 {
            "accepted".to_owned()
        } else {
            self.node.receipt(&answer).code
        };
        println!("{kind:7} {got:20} {what}");
        got
    }

    fn refuse(&mut self, kind: &str, item: &[u8], signatures: Vec<Vec<u8>>, what: &str) {
        let got = self.ask(kind, item, signatures, what);
        self.codes.push(format!("{kind} {got}"));
    }
}

/// Every refusal of an intent (C2 5) and of a bundle (C4 5), made through the real helper.
#[test]
fn every_refusal_through_the_helper() {
    let mut node = Node::enrolled();
    std::fs::write(
        node.layout.etc_dir.join("policy"),
        wide_policy(2).to_bytes().unwrap(),
    )
    .unwrap();
    let mut table = Table {
        node: &mut node,
        decisions: 0,
        codes: Vec::new(),
    };
    let good = intent(1, "shop", 1, deploy());

    let oversize = vec![b'x'; 4097];
    table.refuse("intent", &oversize, admins(&oversize), "4097 bytes");
    let broken = one_byte_changed(by(1, Namespace::Intent, &good, 0x01));
    table.refuse(
        "intent",
        &good,
        vec![broken],
        "one character of the signature changed",
    );
    let stranger = by(99, Namespace::Intent, &good, 0x01);
    table.refuse(
        "intent",
        &good,
        vec![stranger],
        "a key the policy does not list",
    );
    let spaced = String::from_utf8(good.clone())
        .unwrap()
        .replace("node = app-1", "node =  app-1")
        .into_bytes();
    table.refuse(
        "intent",
        &spaced,
        admins(&spaced),
        "a second space in a line",
    );
    let next = String::from_utf8(good.clone())
        .unwrap()
        .replace("version = 1", "version = 2")
        .into_bytes();
    table.refuse("intent", &next, admins(&next), "version 2");
    let early = changed(2, |i| {
        i.created = START + 120;
        i.expires = START + 600;
    });
    table.refuse("intent", &early, admins(&early), "made 120 seconds ahead");
    let late = changed(3, |i| {
        i.created = START - 700;
        i.expires = START - 10;
    });
    table.refuse("intent", &late, admins(&late), "expired");
    let elsewhere = changed(4, |i| i.node = "app-2".to_owned());
    table.refuse("intent", &elsewhere, admins(&elsewhere), "for another node");
    let nowhere = changed(5, |i| i.environment = "qa".to_owned());
    table.refuse(
        "intent",
        &nowhere,
        admins(&nowhere),
        "an environment the policy lacks",
    );
    let pinned = changed(6, |i| i.app = "web".to_owned());
    table.refuse(
        "intent",
        &pinned,
        admins(&pinned),
        "web is pinned to staging",
    );
    let software = TestKey::new(98)
        .unwrap()
        .sign_software(Namespace::Intent, &good)
        .unwrap();
    table.refuse("intent", &good, vec![software], "a software key");
    let untouched = vec![
        by(1, Namespace::Intent, &good, 0),
        by(2, Namespace::Intent, &good, 0),
    ];
    table.refuse("intent", &good, untouched, "no touch");
    let secret = changed(7, |i| {
        i.app = "vault".to_owned();
        i.environment = "secure".to_owned();
    });
    let touched = vec![by(1, Namespace::Intent, &secret, 0x01)];
    table.refuse("intent", &secret, touched, "secure wants a PIN too");
    let out = vec![by(3, Namespace::Intent, &good, 0x01)];
    table.refuse("intent", &good, out, "admin-ops may act on blog only");
    let alone = vec![by(1, Namespace::Intent, &good, 0x01)];
    table.refuse("intent", &good, alone, "one signer where two are needed");
    let first = intent(8, "shop", 5, deploy());
    assert_eq!(
        table.ask("intent", &first, admins(&first), "shop, generation 5"),
        "accepted"
    );
    table.node.await_receipt(&first);
    table.refuse("intent", &first, admins(&first), "the same again");
    let older = intent(9, "shop", 4, deploy());
    table.refuse("intent", &older, admins(&older), "generation 4 after 5");
    let far = intent(10, "shop", 1006, deploy());
    table.refuse("intent", &far, admins(&far), "generation 1006 after 5");
    let foreign = changed(11, |i| {
        i.generation = 6;
        if let Action::Deploy(d) = &mut i.action {
            d.image.registry = "other.example.com".to_owned();
        }
    });
    table.refuse(
        "intent",
        &foreign,
        admins(&foreign),
        "a registry the policy lacks",
    );

    // A node that lost its state waits, and one without a synchronised clock refuses.
    table.node.system.synced.store(false, Ordering::SeqCst);
    table.node.restart();
    table.decisions = 0;
    let unsynced = intent(12, "shop", 6, deploy());
    table.refuse(
        "intent",
        &unsynced,
        admins(&unsynced),
        "clock not synchronised",
    );
    table.node.system.synced.store(true, Ordering::SeqCst);
    table.node.stop();
    std::fs::remove_file(table.node.layout.state_dir.join("state")).unwrap();
    table.node.start();
    table.decisions = 0;
    let after = intent(13, "shop", 6, deploy());
    table.refuse("intent", &after, admins(&after), "the state was lost");

    let owner = |item: &[u8], flags: u8| vec![by(10, Namespace::Policy, item, flags)];
    let bundle = wide_policy(3).to_bytes().unwrap();
    let big = vec![b'x'; 65_537];
    table.refuse("bundle", &big, owner(&big, 0x01), "65537 bytes");
    let broken = one_byte_changed(by(10, Namespace::Policy, &bundle, 0x01));
    table.refuse(
        "bundle",
        &bundle,
        vec![broken],
        "one character of the signature changed",
    );
    let admin = vec![by(1, Namespace::Policy, &bundle, 0x01)];
    table.refuse("bundle", &bundle, admin, "signed by an admin, not an owner");
    table.refuse(
        "bundle",
        &bundle,
        owner(&bundle, 0),
        "the owner key was not touched",
    );
    let spaced = String::from_utf8(bundle.clone())
        .unwrap()
        .replace("policy_version = 3", "policy_version =  3")
        .into_bytes();
    table.refuse(
        "bundle",
        &spaced,
        owner(&spaced, 0x01),
        "a second space in a line",
    );
    let next = String::from_utf8(bundle.clone())
        .unwrap()
        .replace("\nversion = 1", "\nversion = 2")
        .into_bytes();
    table.refuse("bundle", &next, owner(&next, 0x01), "version 2");
    let mut other = wide_policy(3);
    other.applies_to = Star::Only(vec!["app-2".to_owned()]);
    let other = other.to_bytes().unwrap();
    table.refuse("bundle", &other, owner(&other, 0x01), "for another node");
    let old = wide_policy(1).to_bytes().unwrap();
    table.refuse("bundle", &old, owner(&old, 0x01), "version 1 after 2");
    let mut wider = wide_policy(4);
    wider.power_software_keys = true;
    let wider = wider.to_bytes().unwrap();
    table.refuse(
        "bundle",
        &wider,
        owner(&wider, 0x01),
        "turns software keys on",
    );

    let mut want: Vec<String> = sw_policy::Code::INTENT
        .iter()
        .map(|c| format!("intent {c}"))
        .collect();
    for code in [
        "too_large",
        "bad_signature",
        "unknown_signer",
        "not_enough_signers",
        "bad_format",
        "bad_version",
        "wrong_node",
        "old_version",
        "power_widened",
    ] {
        want.push(format!("bundle {code}"));
    }
    let mut got = table.codes.clone();
    got.sort();
    want.sort();
    assert_eq!(got, want);
}

/// An open intent whose receipt is in an earlier epoch is not taken for interrupted.
#[test]
fn recovery_reads_every_epoch() {
    let mut node = Node::enrolled();
    let item = intent(1, "shop", 1, deploy());
    node.decide(&item, &both(), "intent").unwrap();
    let receipt = node.await_receipt(&item);
    // Enrolled again: a new epoch, and the app records stay.
    node.enrol(true).unwrap();
    node.stop();
    let mut state = node.state();
    let app = state.apps.iter_mut().find(|a| a.name == "shop").unwrap();
    app.open = Some(sw_docs::Open {
        id: receipt.reference.clone().unwrap(),
        digest: receipt.digest,
        action: "deploy".to_owned(),
    });
    std::fs::write(
        node.layout.state_dir.join("state"),
        state.to_bytes().unwrap(),
    )
    .unwrap();
    let journal = node.layout.state_dir.join("journal");
    let before = std::fs::read(&journal).unwrap();
    node.start();
    assert_eq!(
        std::fs::read(&journal).unwrap(),
        before,
        "no second receipt"
    );
    assert!(node.state().apps.iter().all(|a| a.open.is_none()));
}

/// Run again after a crash once the new key was in place, enrolment finishes, and the identity
/// holds one certificate.
#[test]
fn enrol_finish_again_after_a_crash() {
    let mut node = Node::enrolled();
    // As a crash just before the last step leaves it: the new key still waiting beside the old.
    let key = std::fs::read(node.layout.state_dir.join("report-key")).unwrap();
    let new = node.layout.state_dir.join("report-key.new");
    std::fs::write(&new, &key).unwrap();
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o600)).unwrap();
    node.restart();
    node.enrol_finish(node.enrol_parts(&policy(1))).unwrap();
    let identity = std::fs::read_to_string(node.layout.agent_dir.join("pending.pem")).unwrap();
    assert_eq!(identity.matches("BEGIN CERTIFICATE").count(), 1);
    assert!(!new.exists());
    assert_eq!(node.report().state, "ok");
}

/// `reload` says what happened (C10 4.2 and 5 rule 5): a changed file gives a receipt, the same file nothing, and a
/// file that cannot be used the reason and no receipt, also when a report has seen it first.
#[test]
fn reload_invalid() {
    let node = Node::enrolled();
    let path = node.layout.etc_dir.join("policy");
    let reload = || {
        let parts = node
            .root(Verb::Reload, &Hcall::default(), Vec::new())
            .unwrap();
        let call = Hcall::parse(&parts[0]).unwrap();
        call.check(Verb::Reload, sw_docs::hcall::Direction::Answer)
            .unwrap();
        (call.invalid, parts.len())
    };
    assert_eq!(reload(), (None, 1));
    let second = String::from_utf8(policy(2).to_bytes().unwrap()).unwrap();
    std::fs::write(&path, &second).unwrap();
    assert_eq!(reload(), (None, 3));
    assert_eq!(reload(), (None, 1));
    let before = node.report();

    let comment = second.replacen("max_validity", "# a note\nmax_validity", 1);
    std::fs::write(&path, &comment).unwrap();
    let report = node.report();
    assert_eq!(
        (report.state.as_str(), report.policy_version),
        ("policy_invalid", 2)
    );
    assert_eq!(
        report.rseq, before.rseq,
        "a file that changes nothing gives no receipt"
    );
    let (why, parts) = reload();
    assert_eq!(parts, 1);
    assert!(
        why.as_deref()
            .is_some_and(|w| w.starts_with("line 5: a comment")),
        "{why:?}"
    );
    // Asked again, it says so again.
    assert!(reload().0.is_some());

    // The file from before: the rules in force never changed, so there is nothing to record.
    std::fs::write(&path, &second).unwrap();
    assert_eq!(reload(), (None, 1));
    let after = node.report();
    assert_eq!((after.state.as_str(), after.rseq), ("ok", before.rseq));
    assert_eq!(after.max_validity, Some(3600));
}

/// What a helper of 0.1.0 wrote itself is moved with its journal: an action whose receipt is there is closed, and one
/// that was running stays open for its receipt (C9 10.5, C10 6.4).
#[test]
fn a_real_state_is_moved_with_its_journal() {
    let mut node = Node::enrolled();
    let shop = intent(1, "shop", 1, deploy());
    let blog = intent(2, "blog", 1, deploy());
    let gone = intent(3, "blog", 2, Action::Remove);
    for item in [&shop, &blog, &gone] {
        node.decide(item, &both(), "intent").unwrap();
        node.await_receipt(item);
    }
    let removed = node.find(&gone).unwrap();
    assert_eq!(removed.result, "applied");
    // Killed in the middle of a third app's first deploy.
    node.gate.shut();
    let wiki = intent(4, "wiki", 1, deploy());
    node.decide(&wiki, &both(), "intent").unwrap();
    node.stop();
    // And as if the removal's receipt was written, and the state not yet.
    let path = node.layout.state_dir.join("state");
    let mut state = node.state();
    let app = state.apps.iter_mut().find(|a| a.name == "blog").unwrap();
    app.removed = None;
    app.open = Some(sw_docs::Open {
        id: removed.reference.clone().unwrap(),
        digest: removed.digest,
        action: "remove".to_owned(),
    });
    let written = state.to_bytes().unwrap();

    // The journal as the helper opens it.
    let (commands, _held) = std::sync::mpsc::sync_channel(1);
    let parts = Parts {
        layout: node.layout.clone(),
        system: node.system.clone(),
        actions: node.gate.clone(),
        table: Arc::new(Mutex::new(Watched::default())),
        version: (0, 1, 0),
        commands,
        log: quiet_log,
    };
    let held = Writer::start(parts);
    let (writer, journal) = held.unwrap();
    drop(writer);
    let newest = journal.last().unwrap().rseq;
    std::fs::write(&path, &written).unwrap();

    let old = Old::of(node.base.join("units"), &journal, quiet_log).unwrap();
    let loaded = store::load(&node.layout, &old, START + 5, quiet_log).unwrap();
    assert!(loaded.moved && loaded.damaged.is_empty());
    assert_eq!(loaded.apps["blog"].removed, Some(removed.time));
    assert_eq!(loaded.apps["blog"].open, None);
    assert_eq!(
        (loaded.apps["shop"].generation, &loaded.apps["shop"].open),
        (1, &None)
    );
    // The start above gave the third app its receipt, so nothing is owed for it any more.
    assert_eq!(node_open(&loaded, "wiki"), None);

    // Without that receipt it is still owed, after the newest one.
    std::fs::write(&path, &written).unwrap();
    let mut before = Old::of(node.base.join("units"), &journal, quiet_log).unwrap();
    before
        .endings
        .remove(&Intent::parse(&wiki).unwrap().id)
        .unwrap();
    let loaded = store::load(&node.layout, &before, START + 5, quiet_log).unwrap();
    assert_eq!(
        node_open(&loaded, "wiki"),
        Some((sha256(&wiki).unwrap(), newest))
    );
}

fn node_open(loaded: &store::Loaded, app: &str) -> Option<([u8; 32], u32)> {
    loaded.apps[app]
        .open
        .as_ref()
        .map(|open| (open.digest, open.rseq))
}
