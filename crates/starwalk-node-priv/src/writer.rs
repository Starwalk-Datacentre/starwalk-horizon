//! The writer (contract C10 5): the one thread that changes the state, the journal, the policy
//! files and the keys, and the only one that holds the report key. It takes one command at a time
//! and never waits for a container, a network or a person.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sw_docs::wire::WorkKind;
use sw_docs::{
    Action, Hcall, Intent, Logs, NodeState, Policy, Receipt, ReceiptKind, ReceiptSignature, Report,
    ReportApp,
};
use sw_journal::logs::Cleaned;
use sw_policy::files::{self, InForce, PolicyFiles};
use sw_policy::state::{self as rules, Journal, Owed, Start};
use sw_policy::v2::state::Ended;
use sw_policy::{Code, Reading, Signature, Weight, bundle, intent};
use sw_sig::{Namespace, sha256};

use crate::actions::{Actions, Job, Outcome, Running};
use crate::chain::{Chain, JournalView, Pair};
use crate::disk;
use crate::enrol::{self, Key, read_key, read_node};
use crate::layout::Layout;
use crate::rules::{Files, Installing, read_owner};
use crate::system::{NodeFacts, System};

/// The longest an action runs before it is stopped (C10 5 rule 4).
pub const ACTION_LIMIT: Duration = Duration::from_secs(1800);

/// The commands that may wait for the writer (C10 5).
pub const QUEUE: usize = 16;

/// What the writer answers: the parts of an `OK`, or the code of an `ERROR`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The parts, the call document first.
    Ok(Vec<Vec<u8>>),
    /// The code.
    Error(&'static str),
}

/// Where the writer sends an answer.
pub type Reply = Sender<Answer>;

/// One thing for the writer to do.
#[derive(Debug)]
pub enum Command {
    /// The agent's `decide`.
    Decide {
        /// Intent or bundle.
        kind: WorkKind,
        /// The item, as it arrived.
        item: Vec<u8>,
        /// Its signature files.
        signatures: Vec<Vec<u8>>,
        /// The answer.
        reply: Reply,
    },
    /// Root's `install-bundle` (C4 7).
    InstallBundle {
        /// The policy.
        policy: Vec<u8>,
        /// Its signature files.
        signatures: Vec<Vec<u8>>,
        /// The answer.
        reply: Reply,
    },
    /// A worker ended.
    Done {
        /// The intent's id.
        id: String,
        /// How it ended.
        outcome: Outcome,
    },
    /// The signed report.
    Report {
        /// When the agent's certificate ends.
        cert_expires: u64,
        /// The answer.
        reply: Reply,
    },
    /// The user of an app, for the reader that fetches its logs.
    LogsTarget {
        /// The app.
        app: String,
        /// The user, or `None` for an app the node does not have.
        reply: Sender<Option<String>>,
    },
    /// Sign the header of a cleaned logs body.
    SignLogs {
        /// The id of the `READ`.
        id: String,
        /// The app.
        app: String,
        /// The body.
        body: Cleaned,
        /// The answer.
        reply: Reply,
    },
    /// Look at the policy file again (C3 7).
    Reload {
        /// The answer.
        reply: Reply,
    },
    /// Begin an enrolment (C10 4.2).
    EnrolBegin {
        /// The node's name.
        node: String,
        /// Enrol an enrolled node again.
        replace: bool,
        /// The answer.
        reply: Reply,
    },
    /// Finish an enrolment.
    EnrolFinish {
        /// An owner file is among the parts.
        owner: bool,
        /// The parts after the call document.
        parts: Vec<Vec<u8>>,
        /// The answer.
        reply: Reply,
    },
    /// The report public key.
    Key {
        /// The answer.
        reply: Reply,
    },
    /// Leave open records open and stop (C10 5 rule 7).
    Stop,
}

/// What the monitor keeps for reports (C10 5).
#[derive(Debug, Default)]
pub struct Table {
    /// systemd says the clock is synchronised.
    pub clock_synced: bool,
    /// The node's numbers.
    pub facts: Option<NodeFacts>,
    /// The apps that run, by name.
    pub apps: BTreeMap<String, Running>,
    /// The apps the node has, with their users, for the monitor.
    pub known: Vec<(String, String)>,
}

/// An accepted intent whose action is running.
struct Pending {
    /// The port its first check uses, while it runs.
    check_port: Option<u16>,
    app: String,
    generation: u32,
    digest: [u8; 32],
    signatures: Vec<ReceiptSignature>,
    started: Instant,
}

/// What a receipt says, but for its place in the chain.
struct Draft {
    kind: ReceiptKind,
    digest: [u8; 32],
    reference: Option<String>,
    result: &'static str,
    code: &'static str,
    app: Option<String>,
    generation: Option<u32>,
    signatures: Vec<ReceiptSignature>,
}

impl Draft {
    fn new(kind: ReceiptKind, digest: [u8; 32], result: &'static str, code: &'static str) -> Draft {
        Draft {
            kind,
            digest,
            reference: None,
            result,
            code,
            app: None,
            generation: None,
            signatures: Vec::new(),
        }
    }
}

/// What the writer is started with.
pub struct Parts {
    /// Where the files are.
    pub layout: Layout,
    /// The system.
    pub system: Arc<dyn System>,
    /// What runs.
    pub actions: Arc<dyn Actions>,
    /// The monitor's table.
    pub table: Arc<Mutex<Table>>,
    /// The version of this build.
    pub version: (u16, u16, u16),
    /// Where workers send their `done`.
    pub commands: SyncSender<Command>,
    /// Where the writer's log lines go.
    pub log: fn(&str),
}

impl std::fmt::Debug for Parts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Parts")
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}

/// The writer and everything only it may change.
pub struct Writer {
    parts: Parts,
    chain: Chain,
    node: Option<String>,
    key: Key,
    state: Option<NodeState>,
    next_seq: u32,
    policy: Option<InForce>,
    invalid: bool,
    seen_file: Option<Option<[u8; 32]>>,
    open: HashMap<String, Pending>,
    pending_node: Option<String>,
    _lock: File,
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

fn internal<E: std::fmt::Display>(log: fn(&str), what: &str) -> impl Fn(E) -> &'static str {
    move |error| {
        log(&format!("{what}: {error}"));
        "internal"
    }
}

fn zero_if_none(digest: Option<[u8; 32]>) -> [u8; 32] {
    digest.unwrap_or([0; 32])
}

/// The empty call document that opens most answers.
fn call() -> Vec<u8> {
    Hcall::default().to_bytes().unwrap_or_default()
}

fn recorded(signatures: &[Signature]) -> Vec<ReceiptSignature> {
    signatures
        .iter()
        .take(8)
        .map(|s| ReceiptSignature {
            key: s.fingerprint,
            person: s.person.clone(),
            flags: s.flags.map(u32::from),
            counter: s.counter,
            result: match s.weight {
                Weight::Counted => "counted",
                Weight::NotCounted(code) => code.as_str(),
                Weight::NotWeighed => "verified",
            }
            .to_owned(),
        })
        .collect()
}

fn read_state(layout: &Layout) -> Option<NodeState> {
    let bytes = disk::read(&layout.state_file(), 65_536).ok()??;
    let state = NodeState::parse(&bytes).ok()?;
    state
        .check_users(|name| sha256(name).unwrap_or_default())
        .ok()?;
    Some(state)
}

fn write_state(layout: &Layout, state: &NodeState) -> io::Result<()> {
    let bytes = state.to_bytes().map_err(io::Error::other)?;
    let tmp = layout.tmp();
    disk::replace(&layout.state_file(), Some(&tmp), &bytes, 0o600, layout.root)
}

/// The journal that a start looks at (C10 6.4).
struct Held {
    epoch: u32,
    refs: HashMap<String, Ended>,
    view: Arc<JournalView>,
}

impl Journal for Held {
    fn epoch(&self) -> u32 {
        self.epoch
    }

    fn has_intent(&self, id: &str) -> bool {
        self.refs.contains_key(id)
    }

    fn has_digest(&self, digest: &[u8; 32]) -> bool {
        // A refusal is not the receipt of an installed bundle (C10 6.4).
        self.view.find(digest).is_ok_and(|found| {
            found.is_some_and(|(receipt, _)| {
                Receipt::parse(&receipt).is_ok_and(|r| r.result != "refused")
            })
        })
    }
}

impl Writer {
    /// Takes the lock, loads the policy, reads the state and the journal and reconciles them
    /// (C10 5 rule 6). The sockets are served only after this.
    ///
    /// # Errors
    /// Another helper holds the lock, or the file system failed.
    pub fn start(parts: Parts) -> io::Result<(Writer, Arc<JournalView>)> {
        let layout = parts.layout.clone();
        let log = parts.log;
        let lock = disk::claim(&layout)?;
        let key = read_key(&layout);
        let (chain, lost) = Chain::open(&layout, log)?;
        let view = chain.view.clone();
        let mut writer = Writer {
            chain,
            node: read_node(&layout),
            state: read_state(&layout),
            key,
            next_seq: 1,
            policy: None,
            invalid: false,
            seen_file: None,
            open: HashMap::new(),
            pending_node: None,
            _lock: lock,
            parts,
        };
        let edited = writer.load_policy_at_start();
        if matches!(writer.key, Key::Ready(_)) && writer.node.is_some() {
            writer.recover(lost);
            if edited {
                writer.policy_changed();
            }
        }
        Ok((writer, view))
    }

    fn log(&self, line: &str) {
        (self.parts.log)(line);
    }

    fn now(&self) -> u64 {
        self.parts.system.now()
    }

    fn clock(&self) -> Reading {
        Reading {
            now: self.now(),
            synchronised: self.parts.table.lock().is_ok_and(|t| t.clock_synced),
        }
    }

    fn policy_version(&self) -> u32 {
        self.policy.as_ref().map_or(0, |p| p.policy.policy_version)
    }

    fn policy_digest(&self) -> Option<[u8; 32]> {
        self.policy.as_ref().and_then(|p| sha256(&p.bytes).ok())
    }

    fn files(&self) -> Files<'_> {
        Files {
            layout: &self.parts.layout,
            max: files::MAX_POLICY_BYTES,
        }
    }

    fn keep_last_good(&self, bytes: &[u8]) {
        self.files().keep_last_good(bytes, self.parts.log);
    }

    /// Loads the policy and says whether the file was edited by hand while the helper was down.
    fn load_policy_at_start(&mut self) -> bool {
        let Some(node) = self.node.clone() else {
            return false;
        };
        let before = self.files().last_good();
        let loaded = files::load(&node, &self.files());
        self.invalid = loaded.invalid;
        self.policy = loaded.in_force;
        self.seen_file = Some(self.files().digest());
        let mut edited = false;
        if loaded.keep_as_last_good
            && let Some(in_force) = &self.policy
            && before.as_deref() != Some(in_force.bytes.as_slice())
        {
            let bundle = self.state.as_ref().and_then(|s| s.bundle).map(|b| b.1);
            edited = before.is_some() && bundle != self.policy_digest();
            self.keep_last_good(&in_force.bytes);
        }
        edited
    }

    /// Looks at the policy file again and takes a change by hand (C10 5 rule 5). Gives the
    /// receipt of the change, if one was written.
    fn check_policy(&mut self) -> Option<Pair> {
        let node = self.node.clone()?;
        let digest = self.files().digest();
        if self.seen_file == Some(digest) {
            return None;
        }
        self.seen_file = Some(digest);
        let loaded = files::load(&node, &self.files());
        self.invalid = loaded.invalid;
        if loaded.keep_as_last_good
            && let Some(in_force) = &loaded.in_force
        {
            self.keep_last_good(&in_force.bytes);
        }
        let before = self.policy_digest();
        self.policy = loaded.in_force;
        // A file that cannot be used leaves the rules as they were, and that is no change (C10 5 rule 5).
        (self.policy_digest() != before)
            .then(|| self.policy_changed())
            .flatten()
    }

    /// `reload` (C10 4.2): takes a change of the file, and says why a file cannot be used, also when a report has
    /// looked at it before.
    fn reload(&mut self) -> Answer {
        let changed = self.check_policy();
        let mut first = call();
        if self.invalid
            && let Some(node) = &self.node
        {
            let file = self.files().policy();
            // The reason is ASCII and short. If it did not fit, the answer still has to say that there is one.
            let why = files::explain::<Policy>(node, file.as_ref())
                .unwrap_or_else(|| "it cannot be read".to_owned());
            let answer = Hcall {
                invalid: Some(why.chars().take(200).collect()),
                ..Hcall::default()
            };
            first = match answer.to_bytes() {
                Ok(bytes) => bytes,
                Err(_) => return Answer::Error("internal"),
            };
        }
        let mut parts = vec![first];
        if let Some((receipt, signature)) = changed {
            parts.extend([receipt, signature]);
        }
        Answer::Ok(parts)
    }

    fn policy_changed(&mut self) -> Option<Pair> {
        self.state.as_ref()?;
        let digest = zero_if_none(self.policy_digest());
        let draft = Draft::new(ReceiptKind::Local, digest, "changed", "policy_changed");
        self.write_receipt(draft).ok()
    }

    /// The loss table and reconcile of C10 6.4. It starts and stops no app.
    fn recover(&mut self, journal_lost: bool) {
        let Some(node) = self.node.clone() else {
            return;
        };
        let held = (!journal_lost).then(|| {
            let open = self
                .state
                .as_ref()
                .is_some_and(|s| s.apps.iter().any(|a| a.open.is_some()));
            // Only then are the receipts read whole, for their `ref`.
            let refs = if open {
                self.chain.view.endings().unwrap_or_default()
            } else {
                HashMap::new()
            };
            Held {
                epoch: self.chain.view.last().map_or(0, |e| e.epoch),
                refs,
                view: self.chain.view.clone(),
            }
        });
        let start = Start {
            node: &node,
            journal: held.as_ref(),
            state: self.state.take(),
            policy: self.policy.as_ref().map(|p| &p.policy),
            policy_digest: self.files().digest(),
        };
        let recovered = rules::recover(start, &self.clock());
        self.next_seq = recovered.state.seq.max(1);
        self.state = Some(recovered.state);
        if self.save_state().is_err() {
            return;
        }
        if recovered.journal_reset {
            let digest = zero_if_none(self.policy_digest());
            let draft = Draft::new(ReceiptKind::Local, digest, "changed", "journal_reset");
            let _ = self.write_receipt(draft);
        }
        for owed in recovered.owed {
            if let Owed::Interrupted { app, .. } = &owed {
                self.settle(app);
            }
            let draft = match owed {
                Owed::Interrupted {
                    app,
                    id,
                    digest,
                    generation,
                } => Draft {
                    reference: Some(id),
                    app: Some(app),
                    generation: Some(generation),
                    ..Draft::new(ReceiptKind::Intent, digest, "failed", "interrupted")
                },
                Owed::Installed { digest } => {
                    Draft::new(ReceiptKind::Bundle, digest, "installed", "ok")
                }
                Owed::BundleInterrupted { digest } => {
                    Draft::new(ReceiptKind::Bundle, digest, "failed", "interrupted")
                }
            };
            let _ = self.write_receipt(draft);
        }
    }

    /// An app whose action was interrupted may have the bound of a first check still: it is set
    /// back to what its unit runs, on a thread of its own so that the start waits for nothing.
    fn settle(&self, app: &str) {
        let user = self
            .state
            .as_ref()
            .and_then(|s| s.apps.iter().find(|a| a.name == app))
            .map(|a| a.user.clone());
        let Some(user) = user else {
            return;
        };
        let (actions, app) = (self.parts.actions.clone(), app.to_owned());
        let started = std::thread::Builder::new()
            .name("starwalk-settle".to_owned())
            .spawn(move || actions.settle(&app, &user));
        if let Err(error) = started {
            self.log(&format!("cannot set a bound back: {error}"));
        }
    }

    fn save_state(&self) -> Result<(), &'static str> {
        let state = self.state.as_ref().ok_or("internal")?;
        if let Ok(mut table) = self.parts.table.lock() {
            table.known = state
                .apps
                .iter()
                .filter(|a| a.removed.is_none())
                .map(|a| (a.name.clone(), a.user.clone()))
                .collect();
        }
        write_state(&self.parts.layout, state)
            .map_err(internal(self.parts.log, "cannot save the state"))
    }

    /// Makes a receipt, signs it, appends it to the journal and flushes it.
    fn write_receipt(&mut self, draft: Draft) -> Result<Pair, &'static str> {
        let log = self.parts.log;
        let Key::Ready(signer) = &self.key else {
            return Err("internal");
        };
        let state = self.state.as_ref().ok_or("internal")?;
        let next = self.chain.next(state.epoch)?;
        let receipt = Receipt {
            node: state.node.clone(),
            epoch: next.epoch,
            rseq: next.rseq,
            prev: next.prev,
            time: self.parts.system.now(),
            kind: draft.kind,
            digest: draft.digest,
            reference: draft.reference,
            result: draft.result.to_owned(),
            code: draft.code.to_owned(),
            policy_version: self.policy_version(),
            app: draft.app,
            generation: draft.generation,
            signatures: draft.signatures,
        };
        let bytes = receipt
            .to_bytes()
            .map_err(internal(log, "a receipt cannot be written"))?;
        let signature = signer
            .sign(Namespace::Report, &bytes)
            .map_err(internal(log, "cannot sign"))?;
        self.chain.append(&next, &bytes, &signature, log)?;
        Ok((bytes, signature))
    }

    fn answer_receipt(&mut self, draft: Draft) -> Answer {
        match self.write_receipt(draft) {
            Ok((receipt, signature)) => Answer::Ok(vec![call(), receipt, signature]),
            Err(code) => Answer::Error(code),
        }
    }

    /// The node's name when it is enrolled and can sign.
    fn enrolled(&self) -> Result<String, &'static str> {
        match (&self.key, &self.node, &self.state) {
            (Key::Ready(_), Some(node), Some(_)) => Ok(node.clone()),
            (Key::Damaged, _, _) => Err("internal"),
            _ => Err("not_enrolled"),
        }
    }

    /// Runs until it is told to stop.
    pub fn run(mut self, commands: &Receiver<Command>) {
        loop {
            match commands.recv_timeout(Duration::from_secs(1)) {
                Ok(Command::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                Ok(command) => self.handle(command),
                Err(RecvTimeoutError::Timeout) => {}
            }
            self.stop_overdue(Instant::now());
        }
    }

    /// Carries out one command.
    pub fn handle(&mut self, command: Command) {
        match command {
            Command::Decide {
                kind,
                item,
                signatures,
                reply,
            } => {
                let answer = match kind {
                    WorkKind::Intent => self.intent(&item, &signatures),
                    WorkKind::Bundle => self.bundle(&item, &signatures),
                };
                let _ = reply.send(answer);
            }
            Command::InstallBundle {
                policy,
                signatures,
                reply,
            } => {
                let _ = reply.send(self.bundle(&policy, &signatures));
            }
            Command::Done { id, outcome } => self.done(&id, outcome),
            Command::Report {
                cert_expires,
                reply,
            } => {
                let _ = reply.send(self.report(cert_expires));
            }
            Command::LogsTarget { app, reply } => {
                let user = self.state.as_ref().and_then(|s| {
                    s.apps
                        .iter()
                        .find(|a| a.name == app && a.removed.is_none())
                        .map(|a| a.user.clone())
                });
                let _ = reply.send(user);
            }
            Command::SignLogs {
                id,
                app,
                body,
                reply,
            } => {
                let _ = reply.send(self.logs(id, app, body));
            }
            Command::Reload { reply } => {
                let answer = match self.enrolled() {
                    Err(code) => Answer::Error(code),
                    Ok(_) => self.reload(),
                };
                let _ = reply.send(answer);
            }
            Command::EnrolBegin {
                node,
                replace,
                reply,
            } => {
                let answer = self
                    .enrol_begin(&node, replace)
                    .unwrap_or_else(Answer::Error);
                let _ = reply.send(answer);
            }
            Command::EnrolFinish {
                owner,
                parts,
                reply,
            } => {
                let answer = self
                    .enrol_finish(owner, parts)
                    .unwrap_or_else(Answer::Error);
                let _ = reply.send(answer);
            }
            Command::Key { reply } => {
                let answer = match &self.key {
                    Key::Ready(signer) => {
                        Answer::Ok(vec![call(), format!("{}\n", signer.public()).into_bytes()])
                    }
                    Key::Damaged => Answer::Error("internal"),
                    Key::Missing => Answer::Error("not_enrolled"),
                };
                let _ = reply.send(answer);
            }
            Command::Stop => {}
        }
    }

    /// C2 5: the decision on an intent, and the start of its action.
    fn intent(&mut self, item: &[u8], signatures: &[Vec<u8>]) -> Answer {
        self.check_policy();
        let node = match self.enrolled() {
            Ok(node) => node,
            Err(code) => return Answer::Error(code),
        };
        let Some(state) = &self.state else {
            return Answer::Error("not_enrolled");
        };
        let files: Vec<&[u8]> = signatures.iter().map(Vec::as_slice).collect();
        let decision = intent::decide(
            &intent::Node {
                name: &node,
                policy: self.policy.as_ref().map(|p| &p.policy),
                state,
            },
            item,
            &files,
            &self.clock(),
        );
        match decision {
            intent::Decision::Busy => Answer::Error("busy"),
            intent::Decision::Refused { code, signatures } => {
                // The intent is read only when a signature of it verified (C2 5 step 3).
                let parsed = signatures
                    .iter()
                    .any(|s| s.person.is_some())
                    .then(|| Intent::parse(item).ok())
                    .flatten();
                let read = item
                    .get(..sw_docs::intent::SCHEMA.max_bytes)
                    .unwrap_or(item);
                let Ok(digest) = sha256(read) else {
                    return Answer::Error("internal");
                };
                let mut draft = Draft::new(ReceiptKind::Intent, digest, "refused", code.as_str());
                draft.signatures = recorded(&signatures);
                if let Some(parsed) = parsed {
                    draft.reference = Some(parsed.id);
                    draft.app = Some(parsed.app);
                    draft.generation = Some(parsed.generation);
                }
                self.answer_receipt(draft)
            }
            intent::Decision::Accepted(accepted) => {
                // Step 10: the intent is recorded before anything is done.
                let previous = self.state.replace(accepted.state);
                if let Err(code) = self.save_state() {
                    self.state = previous;
                    return Answer::Error(code);
                }
                let intent = accepted.intent;
                let record = self
                    .state
                    .as_ref()
                    .and_then(|s| s.apps.iter().find(|a| a.name == intent.app));
                let Some(record) = record else {
                    return Answer::Error("internal");
                };
                let policy = self.policy.as_ref().map(|p| &p.policy);
                let (memory_mb, cpu_millis) = match (&intent.action, policy) {
                    (Action::Deploy(deploy), Some(policy)) => (
                        deploy.memory_mb.unwrap_or(policy.memory_mb_per_app),
                        deploy.cpu_millis.or(policy.cpu_millis_per_app),
                    ),
                    _ => (0, None),
                };
                let job = Job {
                    id: intent.id.clone(),
                    app: intent.app.clone(),
                    user: record.user.clone(),
                    port: record.port,
                    check_port: matches!(intent.action, Action::Deploy(_))
                        .then(|| self.check_port(&accepted.digest))
                        .flatten(),
                    memory_mb,
                    cpu_millis,
                    registries: policy.map(|p| p.registries.clone()).unwrap_or_default(),
                    action: intent.action.clone(),
                };
                self.open.insert(
                    intent.id.clone(),
                    Pending {
                        check_port: job.check_port,
                        app: intent.app,
                        generation: intent.generation,
                        digest: accepted.digest,
                        signatures: recorded(&accepted.signatures),
                        started: Instant::now(),
                    },
                );
                self.spawn(job);
                Answer::Ok(vec![call()])
            }
        }
    }

    fn spawn(&mut self, job: Job) {
        let actions = self.parts.actions.clone();
        let commands = self.parts.commands.clone();
        let id = job.id.clone();
        let started = std::thread::Builder::new()
            .name("starwalk-worker".to_owned())
            .spawn(move || {
                let outcome = actions.run(&job);
                let _ = commands.send(Command::Done {
                    id: job.id,
                    outcome,
                });
            });
        if let Err(error) = started {
            self.log(&format!("cannot start a worker: {error}"));
            self.done(&id, Outcome::NOT_STARTED);
        }
    }

    /// A port of the policy's range for a deploy's first check (C2 3.1 step 2), that no app holds
    /// and no running action checks on. It is taken from the upper half, away from the ports of
    /// apps, at a place that the intent gives: a port that something else holds, or that a
    /// stopped helper left a check on, then does not stop every deploy.
    fn check_port(&self, digest: &[u8; 32]) -> Option<u16> {
        let (first, last) = self.policy.as_ref()?.policy.ports();
        let apps = self.state.as_ref()?.apps.as_slice();
        let free = |port: u16| {
            !apps.iter().any(|a| a.port == Some(port))
                && !self.open.values().any(|p| p.check_port == Some(port))
        };
        let seed = u16::from_be_bytes([digest[0], digest[1]]);
        spread_port(first, last, seed, free)
    }

    /// C10 5 rule 4: the receipt first, then the open record is cleared.
    fn done(&mut self, id: &str, outcome: Outcome) {
        let Some(pending) = self.open.remove(id) else {
            return;
        };
        let open = self.state.as_ref().is_some_and(|s| {
            s.apps
                .iter()
                .any(|a| a.name == pending.app && a.open.as_ref().is_some_and(|o| o.id == id))
        });
        if !open {
            return;
        }
        let draft = Draft {
            reference: Some(id.to_owned()),
            app: Some(pending.app.clone()),
            generation: Some(pending.generation),
            signatures: pending.signatures,
            ..Draft::new(
                ReceiptKind::Intent,
                pending.digest,
                outcome.result,
                outcome.code,
            )
        };
        if self.write_receipt(draft).is_err() {
            return;
        }
        let now = self.now();
        if let Some(state) = self.state.as_mut() {
            rules::action_ended(state, &pending.app, outcome.result == "applied", now);
        }
        let _ = self.save_state();
    }

    /// Stops the actions that have run past [`ACTION_LIMIT`].
    pub fn stop_overdue(&mut self, now: Instant) {
        let overdue: Vec<String> = self
            .open
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.started) > ACTION_LIMIT)
            .map(|(id, _)| id.clone())
            .collect();
        for id in overdue {
            self.done(&id, Outcome::STOPPED);
        }
    }

    /// C4 5: a policy bundle, decided and installed in one command.
    fn bundle(&mut self, policy: &[u8], signatures: &[Vec<u8>]) -> Answer {
        self.check_policy();
        let node = match self.enrolled() {
            Ok(node) => node,
            Err(code) => return Answer::Error(code),
        };
        let Some(state) = &self.state else {
            return Answer::Error("not_enrolled");
        };
        let owner = read_owner(&self.parts.layout);
        let files: Vec<&[u8]> = signatures.iter().map(Vec::as_slice).collect();
        let decision = bundle::decide(
            &bundle::Node {
                name: &node,
                owner: &owner,
                in_force: self.policy.as_ref().map(|p| &p.policy),
                state,
            },
            policy,
            &files,
        );
        let read = policy
            .get(..sw_docs::policy::SCHEMA.max_bytes)
            .unwrap_or(policy);
        let Ok(digest) = sha256(read) else {
            return Answer::Error("internal");
        };
        match decision {
            bundle::Decision::Duplicate { digest } => match self.chain.view.find(&digest) {
                Ok(Some((receipt, signature))) => Answer::Ok(vec![call(), receipt, signature]),
                Ok(None) => {
                    let draft = Draft::new(ReceiptKind::Bundle, digest, "installed", "ok");
                    self.answer_receipt(draft)
                }
                Err(error) => {
                    self.log(&format!("cannot read the journal: {error}"));
                    Answer::Error("internal")
                }
            },
            bundle::Decision::Refused { code, signatures } => {
                let mut draft = Draft::new(ReceiptKind::Bundle, digest, "refused", code.as_str());
                draft.signatures = recorded(&signatures);
                self.answer_receipt(draft)
            }
            bundle::Decision::Install(install) => {
                let layout = self.parts.layout.clone();
                let mut installer = Installing::new(
                    Files {
                        layout: &layout,
                        max: files::MAX_POLICY_BYTES,
                    },
                    |state: &NodeState| write_state(&layout, state),
                );
                let done = bundle::install(&mut installer, &install.state, policy);
                // The state was saved first, whatever happened after it.
                if let Some(saved) = read_state(&self.parts.layout) {
                    self.state = Some(saved);
                }
                let signatures = recorded(&install.signatures);
                let draft = match done {
                    Ok(()) => {
                        self.policy = Some(InForce {
                            policy: install.policy.clone(),
                            bytes: policy.to_vec(),
                        });
                        self.invalid = false;
                        self.seen_file = Some(Some(digest));
                        Draft::new(ReceiptKind::Bundle, digest, "installed", "ok")
                    }
                    Err(error) => {
                        self.log(&format!("cannot install the bundle: {error}"));
                        Draft::new(ReceiptKind::Bundle, digest, "failed", "internal")
                    }
                };
                self.answer_receipt(Draft {
                    signatures,
                    ..draft
                })
            }
        }
    }

    /// C6 6: the report, with the next number.
    fn report(&mut self, cert_expires: u64) -> Answer {
        self.check_policy();
        if let Err(code) = self.enrolled() {
            return Answer::Error(code);
        }
        // The saved number is a ceiling: it is raised before it is reached (C10 6.1).
        let next = self.next_seq;
        let raise = self.state.as_ref().is_some_and(|s| next >= s.seq);
        if raise {
            if let Some(state) = self.state.as_mut() {
                state.seq = next.saturating_add(100);
            }
            if let Err(code) = self.save_state() {
                return Answer::Error(code);
            }
        }
        self.next_seq = next.saturating_add(1);
        match self.build_report(next, cert_expires) {
            Ok(answer) => answer,
            Err(code) => Answer::Error(code),
        }
    }

    fn build_report(&mut self, seq: u32, cert_expires: u64) -> Result<Answer, &'static str> {
        let log = self.parts.log;
        let now = self.now();
        let state = self.state.as_ref().ok_or("not_enrolled")?;
        let last = self.chain.view.last().filter(|e| e.epoch == state.epoch);
        let digest = self.policy_digest();
        let source = match digest {
            None => "none",
            Some(digest) if state.bundle.is_some_and(|b| b.1 == digest) => "bundle",
            Some(_) => "local",
        };
        let word = if self.policy.is_none() {
            "no_policy"
        } else if self.invalid {
            "policy_invalid"
        } else if state.quarantine_until.is_some_and(|until| now < until) {
            "quarantine"
        } else {
            "ok"
        };
        let table = self.parts.table.lock().map_err(|_| "internal")?;
        let facts = match &table.facts {
            Some(facts) => facts.clone(),
            None => self.parts.system.facts(),
        };
        let apps = state
            .apps
            .iter()
            .filter(|a| a.removed.is_none())
            .filter_map(|a| {
                let running = table.apps.get(&a.name)?;
                Some(ReportApp {
                    name: a.name.clone(),
                    environment: a.environment.clone(),
                    generation: a.generation,
                    image: running.image.clone(),
                    state: running.state.to_owned(),
                    since: running.since,
                    restarts: running.restarts,
                    port: a.port,
                })
            })
            .collect();
        let report = Report {
            node: state.node.clone(),
            epoch: state.epoch,
            seq,
            time: now,
            rseq: last.map_or(0, |e| e.rseq),
            rdigest: last.map_or([0; 32], |e| e.digest),
            agent_version: self.parts.version,
            policy_version: self.policy_version(),
            policy_digest: zero_if_none(digest),
            policy_source: source.to_owned(),
            max_validity: self.policy.as_ref().map(|p| p.policy.max_validity),
            state: word.to_owned(),
            clock_synced: table.clock_synced,
            cert_expires,
            uptime: facts.uptime,
            os: facts.os,
            kernel: facts.kernel,
            arch: facts.arch,
            runtime: facts.runtime,
            cpu_percent: facts.cpu_percent,
            memory_percent: facts.memory_percent,
            disk_percent: facts.disk_percent,
            apps,
        };
        drop(table);
        let bytes = report
            .to_bytes()
            .map_err(internal(log, "a report cannot be written"))?;
        let signature = self.sign(Namespace::Report, &bytes)?;
        Ok(Answer::Ok(vec![call(), bytes, signature]))
    }

    fn sign(&self, namespace: Namespace, bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
        let Key::Ready(signer) = &self.key else {
            return Err("internal");
        };
        signer
            .sign(namespace, bytes)
            .map_err(internal(self.parts.log, "cannot sign"))
    }

    /// C6 7: the header of a logs body, signed.
    fn logs(&mut self, id: String, app: String, body: Cleaned) -> Answer {
        let node = match self.enrolled() {
            Ok(node) => node,
            Err(code) => return Answer::Error(code),
        };
        let (Ok(bytes), Ok(digest)) = (u32::try_from(body.body.len()), sha256(&body.body)) else {
            return Answer::Error("internal");
        };
        let header = Logs {
            node,
            id,
            app,
            time: self.now(),
            lines: body.lines,
            bytes,
            truncated: body.truncated,
            body: digest,
        };
        let header = match header.to_bytes() {
            Ok(header) => header,
            Err(_) => return Answer::Error("internal"),
        };
        match self.sign(Namespace::Report, &header) {
            Ok(signature) => Answer::Ok(vec![call(), header, signature, body.body]),
            Err(code) => Answer::Error(code),
        }
    }

    /// C10 4.2 `enrol-begin`: the report key and the TLS key are made here, and the proof is
    /// signed with the TLS key.
    fn enrol_begin(&mut self, node: &str, replace: bool) -> Result<Answer, &'static str> {
        let log = self.parts.log;
        if !matches!(self.key, Key::Missing) && !replace {
            return Err("already_enrolled");
        }
        let (bytes, signature) = enrol::begin(&self.parts.layout, node, self.now(), log)?;
        self.pending_node = Some(node.to_owned());
        Ok(Answer::Ok(vec![call(), bytes, signature]))
    }

    /// C10 4.2 `enrol-finish`: every file is checked first, and nothing is written if one fails.
    fn enrol_finish(&mut self, owner: bool, parts: Vec<Vec<u8>>) -> Result<Answer, &'static str> {
        let log = self.parts.log;
        let layout = self.parts.layout.clone();
        let read = enrol::read(&layout, self.pending_node.as_deref(), owner, parts, log)?;
        let policy = Policy::parse(&read.policy).map_err(|r| Code::from(r).as_str())?;
        if !policy.applies_to.contains(&read.node) {
            return Err("wrong_node");
        }
        // Checked. Now the files.
        read.write_files(&layout, log)?;

        // A new report key starts a new epoch (C10 6.3). App records stay.
        let now = self.now();
        let epoch = self
            .chain
            .new_epoch(now, self.state.as_ref().map(|s| s.epoch));
        let state = match self.state.take() {
            Some(state) => NodeState {
                node: read.node.clone(),
                epoch,
                ..state
            },
            // A new epoch, so its reports are numbered from 1 (C6 6).
            None => NodeState {
                node: read.node.clone(),
                epoch,
                seq: 1,
                bundle: None,
                quarantine_until: None,
                created: now,
                apps: Vec::new(),
                seen: Vec::new(),
            },
        };
        self.next_seq = state.seq.max(1);
        self.state = Some(state);
        self.save_state()?;
        // The new key is kept, and `report-key.new` is removed only when everything else is
        // done, so that `enrol-finish` can be run again after a crash (C10 4.2).
        read.write_key(&layout, log)?;
        self.key = Key::Ready(read.signer);
        self.node = Some(read.node);
        self.pending_node = None;
        self.keep_last_good(&read.policy);
        self.policy = Some(InForce {
            policy,
            bytes: read.policy,
        });
        self.invalid = false;
        self.seen_file = Some(self.files().digest());
        let digest = zero_if_none(self.policy_digest());
        let draft = Draft::new(ReceiptKind::Local, digest, "changed", "policy_changed");
        self.write_receipt(draft)?;
        std::fs::remove_file(layout.report_key_new())
            .map_err(internal(log, "cannot remove the new report key"))?;
        self.parts
            .system
            .start_agent()
            .map_err(internal(log, "cannot start the agent"))?;
        Ok(Answer::Ok(vec![call()]))
    }
}

/// A free port from `first` to `last`, looked for in the upper half before the whole range, from
/// a place that `seed` gives.
fn spread_port(first: u16, last: u16, seed: u16, free: impl Fn(u16) -> bool) -> Option<u16> {
    let pick = |from: u16| {
        // In 32 bits, so that no range of ports can overflow.
        let count = u32::from(last.checked_sub(from)?) + 1;
        let start = u32::from(seed) % count;
        (0..count)
            .filter_map(|i| u16::try_from(u32::from(from) + (start + i) % count).ok())
            .find(|&port| free(port))
    };
    pick(first + last.saturating_sub(first) / 2).or_else(|| pick(first))
}

#[cfg(test)]
mod tests {
    use super::spread_port;

    #[test]
    fn a_check_port_of_any_range() {
        for seed in [0, 1, 499, 500, 32_767, u16::MAX] {
            let port = spread_port(20_000, 20_999, seed, |_| true).unwrap();
            assert!((20_499..=20_999).contains(&port), "{seed}: {port}");
            // The widest range a policy can give.
            let wide = spread_port(1_024, u16::MAX, seed, |_| true).unwrap();
            assert!(wide >= 33_279, "{seed}: {wide}");
            // Only one port free, in the lower half: it is found.
            assert_eq!(
                spread_port(1_024, u16::MAX, seed, |p| p == 1_024),
                Some(1_024)
            );
            assert_eq!(spread_port(20_000, 20_999, seed, |_| false), None);
        }
        assert_eq!(spread_port(7_000, 7_000, 3, |_| true), Some(7_000));
        assert_eq!(spread_port(2, 1, 3, |_| true), None);
    }
}
