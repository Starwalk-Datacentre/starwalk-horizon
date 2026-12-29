//! The writer (contract C10 5): the one thread that changes the state, the journal, the policy files and the keys,
//! and the only one that holds the report key. It takes one command at a time and never waits for a container, a
//! network or a person.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sw_docs::hcall::Direction;
use sw_docs::nodestate::REMOVED_KEPT_SECONDS;
use sw_docs::nodestate::app_user;
use sw_docs::v2::approval::{Approval, Ask, Change as Asked, Deploy};
use sw_docs::v2::appstate::{AppState, Open};
use sw_docs::v2::click::{Target, VERBS};
use sw_docs::v2::facts::Facts;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::logs::Logs;
use sw_docs::v2::nodestate::NodeState;
use sw_docs::v2::policy::Policy;
use sw_docs::v2::receipt::{self, Kind, Receipt};
use sw_docs::v2::report::{Ability, App, Container, Docker, Doing, MAX_APPS, RemovedApp, Report};
use sw_docs::v2::wire::Parts as WorkParts;
use sw_docs::v2::{Action, Published, Running, State, Step, Version};
use sw_docs::wire::WorkKind;
use sw_policy::files::{self, Form, InForce, PolicyFiles};
use sw_policy::v2::approval::{Item, Signed};
use sw_policy::v2::click::{self, Decision, Look, Minute, Server};
use sw_policy::v2::rules::Change;
use sw_policy::v2::versions::Offer;
use sw_policy::v2::{approval, bundle, state as rules};
use sw_policy::{Code, Signature, Weight, bundle as install};
use sw_sig::{Namespace, sha256};
use sw_text::Source;

use crate::actions::Outcome;
use crate::chain::{Chain, JournalView, Pair};
use crate::deploy::{Around, Before, Ended};
use crate::disk;
use crate::enrol::{self, Key, read_key, read_node};
use crate::filter::{self, Order};
use crate::layout::Layout;
use crate::load::{self, Reading};
use crate::night::Night;
use crate::plan::{self, Approved, No, Plan};
use crate::remove::REMOVE;
use crate::rules::{Files, Installing, read_owner};
use crate::runs::{Job, Runs};
use crate::seen::{self, Seen, Spot};
use crate::store::{self, Old};
use crate::system::{NodeFacts, System};
use crate::versions::{self, Here, Known};
use crate::walls::Walls;

/// The longest an action runs before the writer gives up on it (C10 5 rule 4). An app of today says its own time.
pub const ACTION_LIMIT: Duration = Duration::from_secs(1800);

/// How much longer the writer waits for a worker that gives up by itself.
const MORE: Duration = Duration::from_secs(60);

/// The commands that may wait for the writer (C10 5).
pub const QUEUE: usize = 16;

/// What the writer answers: the parts of an `OK`, or the code of an `ERROR`.
pub type Answer = Result<Vec<Vec<u8>>, &'static str>;

/// Where the writer sends an answer.
pub type Reply = Sender<Answer>;

/// An approval or a bundle as it arrived, with what came beside it (C5 5).
#[derive(Debug)]
pub struct Sent {
    /// The item.
    item: Vec<u8>,
    /// The contents of its files, one after the other.
    files: Vec<u8>,
    /// The list that it was signed with, and the signatures over that.
    list: Option<(Vec<u8>, Vec<Vec<u8>>)>,
    /// The signatures over the item.
    signatures: Vec<Vec<u8>>,
}

impl Sent {
    /// The item, its files, the list, the signatures over the item, and those over the list. `None` when the parts are
    /// not exactly the ones that the call says.
    #[must_use]
    pub fn of(with: &WorkParts, mut parts: Vec<Vec<u8>>) -> Option<Sent> {
        let own = usize::try_from(with.signatures).ok()?;
        let more = usize::try_from(with.list.map_or(0, |(_, signatures)| signatures)).ok()?;
        let before = 1 + usize::from(with.files.is_some()) + usize::from(with.list.is_some());
        if parts.len() != before + own + more {
            return None;
        }
        let mut signatures = parts.split_off(before);
        let over_list = signatures.split_off(own);
        let list = match with.list {
            Some((digest, _)) => {
                let list = parts.pop()?;
                if sha256(&list).ok()? != digest {
                    return None;
                }
                Some((list, over_list))
            }
            None => None,
        };
        let files = match with.files {
            Some(bytes) => parts
                .pop()
                .filter(|files| u32::try_from(files.len()) == Ok(bytes))?,
            None => Vec::new(),
        };
        Some(Sent {
            item: parts.pop()?,
            files,
            list,
            signatures,
        })
    }
}

/// One thing for the writer to do.
#[derive(Debug)]
pub enum Command {
    /// The agent's `decide`.
    Decide {
        /// Approval or bundle.
        kind: WorkKind,
        /// The item and what came with it.
        sent: Sent,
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
    /// A click that Horizon sent (C2 9).
    Click {
        /// Its bytes.
        click: Vec<u8>,
        /// The answer.
        reply: Reply,
    },
    /// Root starts, stops, restarts, locks or unlocks (C10 4.6).
    Act {
        /// What.
        verb: Action,
        /// The app, or the server.
        target: Target,
        /// The answer. For an app it comes when the action has ended.
        reply: Reply,
    },
    /// The header of a logs answer, checked, to be given the server's name and signed.
    Logs {
        /// The header.
        header: Box<Logs>,
        /// The answer: the header as it is signed, and its signature.
        reply: Reply,
    },
    /// Where an image is asked for, for facts: at the mirror when the rules name one, and nowhere when the rules do not
    /// allow its registry.
    Where {
        /// The image.
        source: Source,
        /// The answer.
        reply: Sender<Result<Option<Source>, &'static str>>,
    },
    /// What a reader found out, to be given the server's name and signed.
    Facts {
        /// The facts.
        facts: Box<Facts>,
        /// The answer: the facts as they are signed, and their signature.
        reply: Reply,
    },
    /// A worker is about to begin a step.
    Step {
        /// The app.
        app: String,
        /// Which of the writer's actions.
        number: u64,
        /// The step.
        step: Step,
        /// Dropped when the step is written down.
        saved: Sender<()>,
    },
    /// A worker ended.
    Done {
        /// The app.
        app: String,
        /// Which of the writer's actions.
        number: u64,
        /// How it ended.
        ended: Ended,
        /// How the app is now.
        now: Seen,
    },
    /// The looker wants something, or found something.
    Look(versions::Step),
    /// It is night, and an app may take its next version by itself (C2 9.5).
    Night,
    /// The signed report.
    Report {
        /// When the agent's certificate ends.
        cert_expires: u64,
        /// The answer.
        reply: Reply,
    },
    /// Look at the policy file again (C3 7).
    Reload {
        /// The answer.
        reply: Reply,
    },
    /// Root changes the rules (C10 4.6).
    Rules {
        /// The words after `swn rules`.
        rule: String,
        /// The answer.
        reply: Reply,
    },
    /// Begin an enrolment (C10 4.2).
    EnrolBegin {
        /// The server's name.
        node: String,
        /// Enrol an enrolled server again.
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
    /// The server's numbers.
    pub facts: Option<NodeFacts>,
    /// How the containers of each app are, by its name. Empty for one that has no unit.
    pub apps: BTreeMap<String, Seen>,
    /// The apps that the server has, for the monitor.
    pub known: Vec<Spot>,
    /// What the filter has to hold (C9 9.4).
    pub order: Order,
    /// How the filter and the pages at home are.
    pub walls: Walls,
    /// One more for each action that ended. A look that began before one says nothing about the apps after it.
    pub ended: u64,
}

/// A worker that runs for an app.
struct Worker {
    number: u64,
    started: Instant,
    /// When the writer gives up on it.
    limit: Duration,
    /// The action that it carries out. `None` when the receipt is written, and it only takes away what the version
    /// before needed.
    does: Option<Pending>,
}

/// An action that runs.
struct Pending {
    kind: Kind,
    digest: [u8; 32],
    reference: Option<String>,
    by: Option<String>,
    generation: Option<u32>,
    action: Action,
    /// What the signatures of an approval counted for.
    signatures: Vec<receipt::Signature>,
    /// Root waits for the end.
    reply: Option<Reply>,
    /// What a `deploy`, an `update` or an `undo` makes of the app.
    change: Option<Box<Changing>>,
    /// When the app had been removed, and whether its data stayed. An app with an open record cannot be a removed one,
    /// so the state does not say it while this runs.
    removed: Option<(u64, bool)>,
}

/// A change that runs.
struct Changing {
    /// What people approved. For an `update` and an `undo` it is what is in force.
    new: Approved,
    /// What runs when it ends well.
    runs: Vec<Running>,
    /// The ports of its first check.
    check_ports: Vec<Published>,
}

/// What a receipt says, but for its place in the chain.
struct Draft {
    kind: Kind,
    digest: [u8; 32],
    reference: Option<String>,
    action: Option<Action>,
    by: Option<String>,
    result: &'static str,
    code: &'static str,
    container: Option<String>,
    target: Target,
    generation: Option<u32>,
    signatures: Vec<receipt::Signature>,
}

impl Draft {
    fn new(kind: Kind, digest: [u8; 32], result: &'static str, code: &'static str) -> Draft {
        Draft {
            kind,
            digest,
            reference: None,
            action: None,
            by: None,
            result,
            code,
            container: None,
            target: Target::Server,
            generation: None,
            signatures: Vec::new(),
        }
    }
}

/// The actions of an approval that this build carries out. The others come with the adding of apps. Until then they are
/// refused as `bad_version` after every check, because this version cannot do them.
const CARRIED_OUT: [Action; 8] = [
    Action::Deploy,
    Action::Remove,
    Action::Restart,
    Action::Start,
    Action::Stop,
    Action::Undo,
    Action::Unlock,
    Action::Update,
];

/// What the receipt says of an approval that was read.
fn about(draft: Draft, approval: &Approval) -> Draft {
    Draft {
        reference: Some(approval.id.clone()),
        action: Some(approval.action()),
        target: match &approval.ask {
            Ask::App(of, _) => Target::App(of.name.clone()),
            Ask::Docker { container, .. } => Target::Docker(*container),
            Ask::Unlock(_) => Target::Server,
        },
        generation: approval.app().map(|of| of.generation),
        ..draft
    }
}

/// What the writer is started with.
pub struct Parts {
    /// Where the files are.
    pub layout: Layout,
    /// Where the units of 0.1.0 are: `/etc/systemd/user`.
    pub units: PathBuf,
    /// The system.
    pub system: Arc<dyn System>,
    /// What runs.
    pub runs: Arc<dyn Runs>,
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
    apps: BTreeMap<String, AppState>,
    /// The apps whose file cannot be used. Nothing writes to it.
    damaged: BTreeSet<String>,
    /// What people approved for each app of today.
    approved: BTreeMap<String, Approved>,
    /// What is known about versions.
    known: Known,
    next_seq: u32,
    /// The counters of each container at the last report, by the app and the container.
    readings: BTreeMap<(String, String), Reading>,
    policy: Option<InForce<Policy>>,
    invalid: bool,
    seen_file: Option<Option<[u8; 32]>>,
    /// The workers that run, by their app.
    workers: BTreeMap<String, Worker>,
    actions: u64,
    minute: Minute,
    /// `None` until it was read from the journal, in the first night.
    night: Option<Night>,
    clicks_refused: u32,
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

/// The empty call document that opens most answers.
pub(crate) fn empty_call() -> Vec<u8> {
    // The answers without a key all have this one form.
    Hcall::default()
        .to_bytes(Verb::Key, Direction::Answer)
        .unwrap_or_default()
}

fn recorded(signatures: &[Signature]) -> Vec<receipt::Signature> {
    signatures
        .iter()
        .take(approval::MAX_SIGNATURES)
        .map(|s| receipt::Signature {
            key: s.fingerprint,
            person: s.person.clone(),
            flags: s.flags.map(u32::from),
            counter: s.counter,
            list: s.list,
            result: match s.weight {
                Weight::Counted => "counted",
                Weight::NotCounted(code) => code.as_str(),
                Weight::NotWeighed => "verified",
            }
            .to_owned(),
        })
        .collect()
}

/// The end of an action that a stop of the helper cut off, and whether the app is back as it was (C10 6.4).
fn interrupted(back: bool) -> Outcome {
    Outcome {
        result: if back { "rolled_back" } else { "failed" },
        code: "interrupted",
    }
}

/// The user of an app, from its name alone (C10 6.1): for an app whose file is damaged.
fn user_of(app: &str) -> String {
    app_user(&sha256(app.as_bytes()).unwrap_or_default())
}

/// The digest of what was sent, or of its first bytes when it was longer than such an item may be (C6 5).
fn digest_of(item: &[u8], most: usize) -> Result<[u8; 32], &'static str> {
    sha256(item.get(..most).unwrap_or(item)).map_err(|_| "internal")
}

/// Whether a receipt of either version is about something that was done, and not a refusal.
fn is_done(receipt: &[u8]) -> bool {
    match Receipt::parse(receipt) {
        Ok(receipt) => receipt.result != "refused",
        Err(_) => sw_docs::Receipt::parse(receipt).is_ok_and(|old| old.result != "refused"),
    }
}

impl Writer {
    /// Takes the lock, loads the policy, reads the state and the journal and reconciles them (C10 5 rule 6). A state
    /// of 0.1.0 is written anew on the way. The sockets are served only after this.
    ///
    /// An app that was in the middle of an action is brought back by a worker, while the sockets are served already:
    /// until that has ended its record stays open, and the app is `busy`.
    ///
    /// # Errors
    /// Another helper holds the lock, or the file system failed.
    pub fn start(parts: Parts) -> io::Result<(Writer, Arc<JournalView>)> {
        let layout = parts.layout.clone();
        let log = parts.log;
        let lock = disk::claim(&layout)?;
        let (chain, lost) = Chain::open(&layout, log)?;
        let view = chain.view.clone();
        let before = if Old::is_there(&layout) {
            Old::of(parts.units.clone(), &view, log)?
        } else {
            Old::nothing(log)
        };
        let loaded = store::load(&layout, &before, parts.system.now(), log)?;
        let mut writer = Writer {
            chain,
            node: read_node(&layout),
            key: read_key(&layout),
            state: loaded.node,
            apps: loaded.apps,
            damaged: loaded.damaged,
            approved: loaded.approved,
            known: Known::default(),
            next_seq: 1,
            readings: BTreeMap::new(),
            policy: None,
            invalid: false,
            seen_file: None,
            workers: BTreeMap::new(),
            actions: 0,
            minute: Minute::default(),
            night: None,
            clicks_refused: 0,
            pending_node: None,
            _lock: lock,
            parts,
        };
        let edited = writer.load_policy_at_start();
        if matches!(writer.key, Key::Ready(_)) && writer.node.is_some() {
            writer.recover(lost)?;
            if edited {
                writer.policy_changed();
            }
        }
        writer.tell_monitor();
        Ok((writer, view))
    }

    fn log(&self, line: &str) {
        (self.parts.log)(line);
    }

    fn now(&self) -> u64 {
        self.parts.system.now()
    }

    fn policy_digest(&self) -> Option<[u8; 32]> {
        self.policy.as_ref().and_then(|p| sha256(&p.bytes).ok())
    }

    fn files(&self) -> Files<'_> {
        files_of(&self.parts.layout)
    }

    /// Loads the policy and says whether the file was edited by hand while the helper was down.
    fn load_policy_at_start(&mut self) -> bool {
        let Some(node) = self.node.clone() else {
            return false;
        };
        let before = self.files().last_good();
        // Before it is read: a change that comes in between is then seen at the next look, and not taken for this one.
        self.seen_file = Some(self.files().digest());
        let loaded = files::load(&node, &self.files());
        self.invalid = loaded.invalid;
        self.policy = loaded.in_force;
        let mut edited = false;
        if loaded.keep_as_last_good
            && let Some(in_force) = &self.policy
            && before.as_deref() != Some(in_force.bytes.as_slice())
        {
            let bundle = self.state.as_ref().and_then(|s| s.bundle).map(|b| b.1);
            edited = before.is_some() && bundle != self.policy_digest();
            self.files().keep_last_good(&in_force.bytes, self.parts.log);
        }
        edited
    }

    /// Looks at the policy file again and takes a change by hand (C10 5 rule 5). Gives the receipt of the change, if
    /// one was written.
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
            self.files().keep_last_good(&in_force.bytes, self.parts.log);
        }
        let before = self.policy_digest();
        self.policy = loaded.in_force;
        self.tell_monitor();
        // A file that cannot be used leaves the rules as they were, and that is no change (C10 5 rule 5).
        (self.policy_digest() != before)
            .then(|| self.policy_changed())
            .flatten()
    }

    fn policy_changed(&mut self) -> Option<Pair> {
        self.state.as_ref()?;
        let digest = self.policy_digest().unwrap_or_default();
        let draft = Draft::new(Kind::Local, digest, "changed", "policy_changed");
        self.write_receipt(draft).ok()
    }

    /// `reload` (C10 4.2): takes a change of the file, and says why a file cannot be used, also when a report has
    /// looked at it before.
    fn reload(&mut self) -> Answer {
        let node = self.enrolled()?;
        let changed = self.check_policy();
        let mut first = empty_call();
        if self.invalid {
            let file = self.files().policy();
            // The reason is ASCII and short. If it did not fit, the answer still has to say that there is one.
            let why = files::explain::<Policy>(&node, file.as_ref())
                .unwrap_or_else(|| "it cannot be read".to_owned());
            let answer = Hcall {
                invalid: Some(why.chars().take(200).collect()),
                ..Hcall::default()
            };
            first = answer
                .to_bytes(Verb::Reload, Direction::Answer)
                .map_err(|_| "internal")?;
        }
        let mut parts = vec![first];
        if let Some((receipt, signature)) = changed {
            parts.extend([receipt, signature]);
        }
        Ok(parts)
    }

    /// `rules` (C10 4.6): makes one change and writes the policy file anew. The file is then taken as one that was
    /// edited by hand is, so there is one way in and one kind of receipt. A file that cannot be used is never written
    /// over: whoever broke it by hand still has the rest of their work in it.
    fn rules(&mut self, rule: &str) -> Answer {
        self.enrolled()?;
        self.check_policy();
        let change = Change::parse(rule).ok_or("bad_format")?;
        let in_force = self.policy.as_ref().filter(|_| !self.invalid);
        let policy = &in_force.ok_or("bad_format")?.policy;
        let new = change.apply(policy).map_err(|no| no.code().as_str())?;
        let log = self.parts.log;
        let bytes = new
            .to_bytes()
            .map_err(internal(log, "the new rules cannot be written"))?;
        let layout = &self.parts.layout;
        disk::replace(&layout.policy(), None, &bytes, 0o644, layout.root)
            .map_err(internal(log, "cannot write the policy"))?;
        let (receipt, signature) = self.check_policy().ok_or("internal")?;
        Ok(vec![empty_call(), receipt, signature])
    }

    /// The loss table and reconcile of C10 6.4.
    fn recover(&mut self, journal_lost: bool) -> io::Result<()> {
        let Some(node) = self.node.clone() else {
            return Ok(());
        };
        let now = self.now();
        if self.state.is_none() {
            self.log("the state is lost: approvals wait, and the server is locked");
        }
        let epoch = (!journal_lost).then(|| self.chain.view.last().map_or(0, |e| e.epoch));
        let max_validity = self.policy.as_ref().map(|p| p.policy.max_validity);
        let (state, reset) = rules::after_loss(&node, self.state.take(), epoch, max_validity, now);
        self.next_seq = state.seq.max(1);
        self.state = Some(state);
        self.save_node().map_err(io::Error::other)?;
        if reset {
            let digest = self.policy_digest().unwrap_or_default();
            let draft = Draft::new(Kind::Local, digest, "changed", "journal_reset");
            let _ = self.write_receipt(draft);
        }
        self.reconcile_apps(reset);
        self.reconcile_bundle(reset);
        self.forget(now)
    }

    /// Rule 5 of reconcile: drops what has expired.
    fn forget(&mut self, now: u64) -> io::Result<()> {
        let Some(state) = self.state.as_mut() else {
            return Ok(());
        };
        for name in rules::prune(state, &mut self.apps, now) {
            match store::forget_app(&self.parts.layout, &name) {
                Ok(()) => {
                    self.apps.remove(&name);
                }
                Err(error) => self.log(&format!("cannot forget the app {name}: {error}")),
            }
        }
        self.save_node().map_err(io::Error::other)
    }

    /// Rules 1 to 3 of reconcile, for each app with an open record.
    fn reconcile_apps(&mut self, reset: bool) {
        let open: Vec<(String, Open)> = self
            .apps
            .iter()
            .filter_map(|(name, app)| Some((name.clone(), app.open.clone()?)))
            .collect();
        // Every worker below asks at once whom the filter lets through, so all of them stand in it first.
        for (name, open) in &open {
            if self.is_change(name, open)
                && let Some(open) = self.apps.get_mut(name).and_then(|app| app.open.as_mut())
            {
                open.step = Step::Back;
            }
        }
        self.tell_monitor();
        for (name, mut open) in open {
            if reset {
                // The numbers of the new journal have nothing to do with those of the old one.
                open.rseq = 0;
            }
            let is_change = self.is_change(&name, &open);
            let in_force = self.apps.get(&name).and_then(|app| app.approval);
            if is_change && open.action == Action::Deploy && in_force == Some(open.digest) {
                // The receipt was written, and the state after it. Only the old things may be there still.
                self.tidy(&name);
                continue;
            }
            if let Some(receipt) = self.receipt_of(&name, &open) {
                let applied = receipt.result == "applied";
                match open.action {
                    Action::Deploy if applied && is_change => {
                        self.take_from(&name, &open, receipt);
                    }
                    Action::Update | Action::Undo if applied && is_change => {
                        self.take_versions(&name, open.action, receipt);
                    }
                    _ => self.close(&name, applied, receipt.time),
                }
                continue;
            }
            let Some(app) = self.apps.get(&name).cloned() else {
                continue;
            };
            let kind = match &open.id {
                None if open.action == Action::Update => Kind::SelfDone,
                None => Kind::Local,
                // An accepted approval is in the app's own list. One of 0.1.0 was a deploy or a removal.
                Some(id)
                    if VERBS.contains(&open.action)
                        && !app.used.iter().any(|used| &used.id == id) =>
                {
                    Kind::Click
                }
                Some(_) => Kind::Intent,
            };
            let pending = Pending {
                kind,
                digest: open.digest,
                reference: open.id.clone(),
                by: None,
                generation: (kind == Kind::Intent).then_some(app.generation),
                action: open.action,
                signatures: Vec::new(),
                reply: None,
                change: None,
                removed: None,
            };
            if is_change {
                self.bring_back(&name, &app, &open, pending);
                continue;
            }
            if app.form == 1
                && matches!(open.action, Action::Start | Action::Stop | Action::Restart)
            {
                let (user, stopped) = (app.user.clone(), app.stopped);
                open.step = Step::Back;
                if let Some(app) = self.apps.get_mut(&name) {
                    app.open = Some(open);
                }
                let _ = self.save_app(&name);
                self.spawn(&name, Some(pending), ACTION_LIMIT, move |runs, app, _| {
                    interrupted(runs.back(app, &user, stopped)).into()
                });
                continue;
            }
            // 0.1.0 did not write down how far it was, so nobody can say that the old version came back. What runs
            // stands in the receipt.
            if app.form == 1 {
                self.settle(&name, &app.user);
            }
            let _ = self.end(&name, pending, interrupted(false).into());
        }
        self.forget_approvals();
    }

    /// Whether an open record is one that [`Writer::bring_back`] can bring back: any action for an app of today, or its
    /// first `deploy` of today. What 0.1.0 left open has no approval here.
    fn is_change(&self, name: &str, open: &Open) -> bool {
        let readable = || store::read_approved(&self.parts.layout, name, &open.digest).is_ok();
        let form = self.apps.get(name).map(|app| app.form);
        match open.action {
            Action::Deploy => form == Some(2) || (form.is_some() && readable()),
            Action::Update | Action::Undo | Action::Start | Action::Stop | Action::Restart => {
                form == Some(2)
            }
            _ => false,
        }
    }

    /// Rule 1 of reconcile for an `update` or an `undo` that ended well. The state may have it already, and then only the
    /// old things may be there still.
    fn take_versions(&mut self, name: &str, action: Action, receipt: Receipt) {
        if let (Some(approved), Some(app)) = (self.approved.get(name), self.apps.get_mut(name))
            && app.runs != receipt.images
        {
            let deploy = &approved.deploy;
            if action == Action::Undo {
                plan::undone(app, deploy, receipt.images);
            } else {
                plan::updated(app, deploy, receipt.images, receipt.undo_until);
            }
            let _ = self.save_app(name);
        }
        self.tidy(name);
    }

    /// Rule 1 of reconcile for a `deploy` that ended well: the receipt says what the state does not have yet.
    fn take_from(&mut self, name: &str, open: &Open, receipt: Receipt) {
        let approved = store::read_approved(&self.parts.layout, name, &open.digest);
        match (approved, self.apps.get_mut(name)) {
            (Ok(approved), Some(app)) => {
                plan::take_over(app, open.digest, &approved.deploy, receipt.images);
                self.approved.insert(name.to_owned(), approved);
                let _ = self.save_app(name);
                self.tell_monitor();
                self.tidy(name);
            }
            (Err(why), Some(_)) => {
                // It runs, and nobody can say any more what it may be: as an app whose file is damaged (C10 6).
                self.log(&format!("the approval of the app {name} is lost: {why}"));
                self.apps.remove(name);
                self.approved.remove(name);
                self.damaged.insert(name.to_owned());
            }
            (_, None) => {}
        }
    }

    /// Rules 2 and 3 of reconcile: the app is again as it was, with the old version, and where there was none, what the new
    /// one had made is deleted.
    fn bring_back(&mut self, name: &str, app: &AppState, open: &Open, pending: Pending) {
        let _ = self.save_app(name);
        let policy = self.policy.as_ref().map(|p| &p.policy);
        let held = policy.and_then(|policy| plan::held(app, self.approved.get(name), policy));
        let Some(held) = held else {
            self.log(&format!(
                "{name}: without rules nothing can be brought back"
            ));
            let _ = self.end(name, pending, interrupted(false).into());
            return;
        };
        // Before the app was stopped there is only something to clean up. An `undo` begins with a copy of the data, and
        // there is none yet.
        let switched = !matches!(open.step, Step::Fetch | Step::Copy);
        let there = !matches!(held.before, Before::Nothing);
        let table = self.parts.table.clone();
        let limit = held.limit() + MORE;
        self.spawn(name, Some(pending), limit, move |runs, _, step| {
            let order = || order_of(&table);
            let around = Around {
                step,
                order: &order,
            };
            let back = runs.way_back(&held, switched, &around);
            interrupted(back && there).into()
        });
    }

    /// The receipt that was written for an open record, when the crash came after it.
    fn receipt_of(&self, app: &str, open: &Open) -> Option<Receipt> {
        let epoch = self.state.as_ref()?.epoch;
        let mut from = open.rseq;
        loop {
            let (newest, _, pairs) = self.chain.view.after(epoch, from).ok()?;
            if newest != epoch {
                return None;
            }
            let last = pairs.len();
            for (bytes, _) in pairs {
                let Ok(receipt) = Receipt::parse(&bytes) else {
                    continue;
                };
                if receipt.target == Target::App(app.to_owned())
                    && receipt.action == Some(open.action)
                    && receipt.result != "refused"
                {
                    return Some(receipt);
                }
            }
            if last == 0 {
                return None;
            }
            from = from.saturating_add(u32::try_from(last).ok()?);
        }
    }

    /// Rule 4 of reconcile: the bundle that was accepted last and has no receipt.
    fn reconcile_bundle(&mut self, reset: bool) {
        let Some((_, digest)) = self.state.as_ref().and_then(|s| s.bundle) else {
            return;
        };
        let found = self.chain.view.find(&digest);
        if !reset && matches!(&found, Ok(Some((receipt, _))) if is_done(receipt)) {
            return;
        }
        let draft = if self.files().digest() == Some(digest) {
            Draft::new(Kind::Bundle, digest, "installed", "ok")
        } else {
            Draft::new(Kind::Bundle, digest, "failed", "interrupted")
        };
        let _ = self.write_receipt(draft);
    }

    /// An app whose deploy 0.1.0 did not finish may have the bound of a first check still. It is set back on a thread
    /// of its own, so that the start waits for nothing.
    fn settle(&self, app: &str, user: &str) {
        let (runs, app, user) = (self.parts.runs.clone(), app.to_owned(), user.to_owned());
        let started = std::thread::Builder::new()
            .name("starwalk-settle".to_owned())
            .spawn(move || runs.settle(&app, &user));
        if let Err(error) = started {
            self.log(&format!("cannot set a bound back: {error}"));
        }
    }

    fn save_node(&self) -> Result<(), &'static str> {
        let state = self.state.as_ref().ok_or("internal")?;
        store::save_node(&self.parts.layout, state)
            .map_err(internal(self.parts.log, "cannot save the state"))
    }

    fn save_app(&self, name: &str) -> Result<(), &'static str> {
        let app = self.apps.get(name).ok_or("internal")?;
        store::save_app(&self.parts.layout, app)
            .map_err(internal(self.parts.log, "cannot save the state of an app"))
    }

    /// The apps that the monitor looks at.
    fn tell_monitor(&self) {
        if let Ok(mut table) = self.parts.table.lock() {
            let there = self.apps.values().filter(|app| app.removed.is_none());
            let damaged = self.damaged.iter();
            table.order = Order {
                let_through: filter::let_through(self.apps.values(), &self.approved),
                home_card: self
                    .policy
                    .as_ref()
                    .and_then(|p| p.policy.home_card.clone()),
            };
            table.known = there
                .map(Spot::of)
                .chain(damaged.map(|name| Spot::of_010(name, &user_of(name))))
                .collect();
        }
    }

    /// Makes a receipt, signs it, appends it to the journal and flushes it.
    fn write_receipt(&mut self, draft: Draft) -> Result<Pair, &'static str> {
        let log = self.parts.log;
        let state = self.state.as_ref().ok_or("internal")?;
        let next = self.chain.next(state.epoch)?;
        let app = match &draft.target {
            Target::App(name) => self.apps.get(name),
            _ => None,
        };
        let receipt = Receipt {
            node: state.node.clone(),
            epoch: next.epoch,
            rseq: next.rseq,
            prev: next.prev,
            time: self.now(),
            kind: draft.kind,
            digest: draft.digest,
            reference: draft.reference,
            action: draft.action,
            by: draft.by,
            result: draft.result.to_owned(),
            code: draft.code.to_owned(),
            policy_version: self.policy.as_ref().map_or(0, |p| p.policy.policy_version),
            target: draft.target,
            generation: draft.generation,
            approval: app.and_then(|app| app.approval),
            container: draft.container,
            missing_mb: None,
            images: app.map(|app| app.runs.clone()).unwrap_or_default(),
            copy: None,
            undo_until: app.and_then(|app| app.undo_until),
            signatures: draft.signatures,
        };
        let bytes = receipt
            .to_bytes()
            .map_err(internal(log, "a receipt cannot be written"))?;
        let signature = self.sign(&bytes)?;
        self.chain.append(&next, &bytes, &signature, log)?;
        Ok((bytes, signature))
    }

    fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
        let Key::Ready(signer) = &self.key else {
            return Err("internal");
        };
        signer
            .sign(Namespace::Report, bytes)
            .map_err(internal(self.parts.log, "cannot sign"))
    }

    fn answer_receipt(&mut self, draft: Draft) -> Answer {
        let (receipt, signature) = self.write_receipt(draft)?;
        Ok(vec![empty_call(), receipt, signature])
    }

    /// The server's name when it is enrolled and can sign.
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
            self.forget_undo();
        }
    }

    /// Carries out one command.
    pub fn handle(&mut self, command: Command) {
        let (reply, answer) = match command {
            Command::Decide { kind, sent, reply } => {
                let answer = match kind {
                    WorkKind::Intent => self.approval(&sent),
                    WorkKind::Bundle => self.bundle(&sent.item, &sent.signatures),
                };
                (reply, answer)
            }
            Command::InstallBundle {
                policy,
                signatures,
                reply,
            } => (reply, self.bundle(&policy, &signatures)),
            Command::Click { click, reply } => (reply, self.click(&click)),
            Command::Act {
                verb,
                target,
                reply,
            } => match self.act(verb, target, &reply) {
                Some(answer) => (reply, answer),
                // The end of the action answers.
                None => return,
            },
            Command::Step {
                app,
                number,
                step,
                saved,
            } => {
                self.step(&app, number, step);
                drop(saved);
                return;
            }
            Command::Done {
                app,
                number,
                ended,
                now,
            } => {
                self.done(&app, number, ended, now);
                return;
            }
            Command::Look(step) => {
                self.versions(step);
                return;
            }
            Command::Night => {
                self.at_night();
                return;
            }
            Command::Report {
                cert_expires,
                reply,
            } => (reply, self.report(cert_expires)),
            Command::Logs { header, reply } => (reply, self.logs(*header)),
            Command::Facts { facts, reply } => (reply, self.facts(*facts)),
            Command::Where { source, reply } => {
                let _ = reply.send(self.place(&source));
                return;
            }
            Command::Reload { reply } => (reply, self.reload()),
            Command::Rules { rule, reply } => (reply, self.rules(&rule)),
            Command::EnrolBegin {
                node,
                replace,
                reply,
            } => (reply, self.enrol_begin(&node, replace)),
            Command::EnrolFinish {
                owner,
                parts,
                reply,
            } => (reply, self.enrol_finish(owner, parts)),
            Command::Key { reply } => (reply, self.key()),
            Command::Stop => return,
        };
        let _ = reply.send(answer);
    }

    fn key(&self) -> Answer {
        match &self.key {
            Key::Ready(signer) => {
                let line = format!("{}\n", signer.public());
                Ok(vec![empty_call(), line.into_bytes()])
            }
            Key::Damaged => Err("internal"),
            Key::Missing => Err("not_enrolled"),
        }
    }

    /// C2 5: an approval.
    fn approval(&mut self, sent: &Sent) -> Answer {
        self.check_policy();
        let name = self.enrolled()?;
        let clock = self.clock();
        let own: Vec<&[u8]> = sent.signatures.iter().map(Vec::as_slice).collect();
        let over_list: Vec<&[u8]> = match &sent.list {
            Some((_, signatures)) => signatures.iter().map(Vec::as_slice).collect(),
            None => Vec::new(),
        };
        let item = Item {
            text: Signed {
                bytes: &sent.item,
                signatures: &own,
            },
            files: &sent.files,
            list: sent.list.as_ref().map(|(list, _)| Signed {
                bytes: list,
                signatures: &over_list,
            }),
        };
        let decision = self.with_server(&name, |server| approval::decide(server, &item, &clock))?;
        let digest = digest_of(&sent.item, approval::MAX_BYTES)?;
        let (code, signatures, read) = match decision {
            approval::Decision::Busy => return Err("busy"),
            approval::Decision::Refused(refused) => {
                let refused = *refused;
                (refused.code, refused.signatures, refused.approval)
            }
            approval::Decision::Accepted(accepted) => match self.plan(&accepted) {
                Ok(plan) => return self.carry_out(*accepted, plan, &sent.item),
                // Nothing was written down, so its id is not used.
                Err(code) => (code, accepted.signatures, Some(accepted.approval)),
            },
        };
        let draft = Draft {
            signatures: recorded(&signatures),
            ..Draft::new(Kind::Intent, digest, "refused", code.as_str())
        };
        self.answer_receipt(match read {
            Some(approval) => about(draft, &approval),
            None => draft,
        })
    }

    /// C2 5 step 10, as far as the state does not say it: whether this server can do it now. For a change of what runs it
    /// gives what has to be done.
    fn plan(&self, accepted: &approval::Accepted) -> Result<Option<Box<Plan>>, Code> {
        let approval = &accepted.approval;
        if !CARRIED_OUT.contains(&approval.action()) {
            return Err(Code::BadVersion);
        }
        let Ask::App(of, asked) = &approval.ask else {
            return Ok(None);
        };
        let deploy = match asked {
            Asked::Deploy(deploy) => deploy,
            Asked::Update(take) => {
                let step = Within::Update(take);
                return self.plan_within(&of.name, step, &accepted.digest).map(Some);
            }
            Asked::Undo => {
                let plan = self.plan_within(&of.name, Within::Undo, &accepted.digest);
                return plan.map(Some);
            }
            _ => return Ok(None),
        };
        let new = Approved {
            generation: of.generation,
            deploy: (**deploy).clone(),
        };
        let user = accepted.app.as_ref().map(|app| app.user.as_str());
        let user = user.ok_or(Code::Internal)?;
        self.with_around(&of.name, &accepted.digest, |around| {
            plan::plan(
                (&of.name, user),
                self.apps.get(&of.name),
                self.approved.get(&of.name),
                &new,
                around,
            )
        })
        .map(Some)
    }

    /// What an `update` or an `undo` does: the same approval, with other contents.
    fn plan_within(
        &self,
        name: &str,
        step: Within<'_>,
        digest: &[u8; 32],
    ) -> Result<Box<Plan>, Code> {
        let app = self.apps.get(name).ok_or(Code::UnknownApp)?;
        let approved = self.approved.get(name).ok_or(Code::PolicyDenied)?;
        let (layout, log) = (&self.parts.layout, self.parts.log);
        let first_seen = |source: &Source, version: &Version| {
            let first = self.known.first_seen(layout, source, &version.digest, log);
            first.unwrap_or_else(|| self.now())
        };
        let (runs, by_name) = match step {
            Within::Undo if app.before.is_empty() => return Err(Code::NothingToUndo),
            Within::Undo => (app.before.clone(), false),
            // People named it, by its content.
            Within::Update(take) if !take.is_empty() => (plan::with(app, take, first_seen), false),
            Within::Update(_) => {
                let today = self.today(app, self.clock());
                let ready = today.map(|today| today.offer.ready).unwrap_or_default();
                if ready.is_empty() {
                    return Err(Code::NothingReady);
                }
                let take: Vec<Version> = ready.iter().map(|one| one.version.clone()).collect();
                let seen = |_: &Source, version: &Version| {
                    let mut ready = ready.iter();
                    let found = ready.find(|one| one.version == *version);
                    found.map_or_else(|| self.now(), |one| one.seen)
                };
                (plan::with(app, &take, seen), true)
            }
        };
        self.with_around(name, digest, |around| {
            plan::within(app, approved, runs, by_name, around)
        })
    }

    /// Plans with the server as it is now. `digest` says where to look for the ports of the first check.
    fn with_around(
        &self,
        name: &str,
        digest: &[u8; 32],
        plan: impl FnOnce(&plan::Around<'_>) -> Result<Plan, No>,
    ) -> Result<Box<Plan>, Code> {
        let policy = self.policy.as_ref().ok_or(Code::PolicyDenied)?;
        let [high, low, ..] = *digest;
        let (layout, log) = (&self.parts.layout, self.parts.log);
        let plan = plan(&plan::Around {
            policy: &policy.policy,
            taken: self.taken(name),
            seed: u16::from_be_bytes([high, low]),
            now: self.now(),
            first_seen: &|source, digest| self.known.first_seen(layout, source, digest, log),
        });
        match plan {
            Ok(plan) => Ok(Box::new(plan)),
            Err(No::Refused(code)) => Err(code),
            Err(No::NotBuilt(what)) => {
                self.log(&format!("{name}: this version cannot do it yet: {what}"));
                Err(Code::BadVersion)
            }
        }
    }

    /// The ports that an app cannot have: those of the others, and those of every first check that runs. An app whose
    /// file is damaged still has the ports in its units (C10 6.4).
    fn taken(&self, name: &str) -> BTreeSet<u16> {
        let others = self.apps.values().filter(|app| app.app != name);
        let checks = self.workers.values().filter_map(|worker| {
            let pending = worker.does.as_ref()?;
            Some(&pending.change.as_ref()?.check_ports)
        });
        let ports = others.map(|app| &app.ports).chain(checks).flatten();
        let mut taken: BTreeSet<u16> = ports.map(|port| port.host).collect();
        for damaged in self.damaged.iter().filter(|damaged| *damaged != name) {
            taken.extend(store::ports_of_units(&self.parts.units, damaged));
        }
        taken
    }

    /// C2 5 step 11: written down, then done.
    fn carry_out(
        &mut self,
        accepted: approval::Accepted,
        plan: Option<Box<Plan>>,
        text: &[u8],
    ) -> Answer {
        let approval = accepted.approval;
        if let Some(state) = accepted.state {
            let before = self.state.replace(state);
            self.save_node().inspect_err(|_| self.state = before)?;
        }
        if accepted.done {
            let draft = Draft {
                signatures: recorded(&accepted.signatures),
                ..Draft::new(Kind::Intent, accepted.digest, "applied", "ok")
            };
            return self.answer_receipt(about(draft, &approval));
        }
        let mut app = accepted.app.ok_or("internal")?;
        let name = app.app.clone();
        let was = self.apps.get(&name);
        let removed = was.and_then(|app| Some((app.removed?, app.data_kept)));
        let pending = Pending {
            kind: Kind::Intent,
            digest: accepted.digest,
            reference: Some(approval.id.clone()),
            by: None,
            generation: approval.app().map(|of| of.generation),
            action: approval.action(),
            signatures: recorded(&accepted.signatures),
            reply: None,
            change: None,
            removed,
        };
        let Some(plan) = plan else {
            self.keep(app)?;
            match approval.ask {
                Ask::App(_, Asked::Remove { delete }) => self.begin_remove(&name, pending, delete),
                _ => self.begin(&name, pending),
            }
            return Ok(vec![empty_call()]);
        };
        if pending.action != Action::Deploy {
            self.keep(app)?;
            self.begin_change(&name, pending, *plan);
            return Ok(vec![empty_call()]);
        }
        if removed.is_some() {
            // A removed app has no approval in force (C2 5 step 8).
            app.approval = None;
        }
        app.ports.clone_from(&plan.ports);
        // The text first, and then the state that needs it.
        store::save_approval(&self.parts.layout, &accepted.digest, text)
            .map_err(internal(self.parts.log, "cannot keep an approval"))?;
        self.keep(app)?;
        self.begin_change(&name, pending, *plan);
        Ok(vec![empty_call()])
    }

    /// Starts the worker of a change that is written down.
    fn begin_change(&mut self, name: &str, mut pending: Pending, plan: Plan) {
        let Plan { change, runs, .. } = plan;
        pending.change = Some(Box::new(Changing {
            new: Approved {
                generation: change.new.generation,
                deploy: change.new.deploy.clone(),
            },
            runs,
            check_ports: change.check_ports.clone(),
        }));
        // An app of 0.1.0 is kept from the server from here on (C9 9.4).
        self.tell_monitor();
        let table = self.parts.table.clone();
        let limit = change.limit() + MORE;
        self.spawn(name, Some(pending), limit, move |runs, _, step| {
            let order = || order_of(&table);
            let around = Around {
                step,
                order: &order,
            };
            runs.deploy(&change, &around)
        });
    }

    /// The server's clock, and whether systemd says that it is synchronised (C2 5).
    fn clock(&self) -> sw_policy::Reading {
        let table = self.parts.table.lock();
        sw_policy::Reading {
            now: self.now(),
            synchronised: table.is_ok_and(|table| table.clock_synced),
        }
    }

    /// C2 9: a click. A refused one gets its code and no receipt.
    fn click(&mut self, bytes: &[u8]) -> Answer {
        self.check_policy();
        let name = self.enrolled()?;
        let now = self.now();
        let mut minute = std::mem::take(&mut self.minute);
        let decision = self.with_server(&name, |server| {
            click::decide(server, bytes, &mut minute, now)
        });
        self.minute = minute;
        let accepted = match decision? {
            Decision::Accepted(accepted) => *accepted,
            Decision::Refused(code) => {
                self.clicks_refused = self.clicks_refused.saturating_add(1);
                return Err(code.as_str());
            }
        };
        let step = match accepted.click.verb {
            Action::Update => Some(Within::Update(&[])),
            Action::Undo => Some(Within::Undo),
            _ => None,
        };
        let plan = match (step, &accepted.click.target) {
            (Some(step), Target::App(app)) => {
                let plan = self.plan_within(app, step, &accepted.digest);
                Some(plan.map_err(|code| {
                    self.clicks_refused = self.clicks_refused.saturating_add(1);
                    // Every port of the range is in use for the moment. A click has no word of its own for that.
                    let code = if code == Code::NoPort {
                        Code::Busy
                    } else {
                        code
                    };
                    code.as_str()
                })?)
            }
            _ => None,
        };
        // Written down before anything is done, the server's part first: an id that was used up for nothing does no
        // harm, and one that is used twice might.
        let before = self.state.replace(accepted.state);
        if let Err(code) = self.save_node() {
            self.state = before;
            return Err(code);
        }
        if let Some(app) = accepted.app {
            self.keep(app)?;
        }
        let click = accepted.click;
        if accepted.done {
            return self.answer_receipt(Draft {
                reference: Some(click.id),
                action: Some(click.verb),
                by: Some(click.by),
                target: click.target,
                ..Draft::new(Kind::Click, accepted.digest, "applied", "ok")
            });
        }
        let Target::App(app) = click.target else {
            return Err("internal");
        };
        let pending = Pending {
            kind: Kind::Click,
            digest: accepted.digest,
            reference: Some(click.id),
            by: Some(click.by),
            generation: None,
            action: click.verb,
            signatures: Vec::new(),
            reply: None,
            change: None,
            removed: None,
        };
        match plan {
            Some(plan) => self.begin_change(&app, pending, *plan),
            None => self.begin(&app, pending),
        }
        Ok(vec![empty_call()])
    }

    /// C2 9.5: the next app that takes a version by itself. One after the other, and none after one that failed.
    fn at_night(&mut self) {
        self.check_policy();
        let Ok(node) = self.enrolled() else {
            return;
        };
        let clock = self.clock();
        // What only the version before needed is taken away before the next one begins.
        let mut workers = self.workers.values().map(|worker| &worker.does);
        let busy = |does: &Option<Pending>| does.as_ref().is_none_or(|p| p.kind == Kind::SelfDone);
        if !clock.synchronised || workers.any(busy) {
            return;
        }
        let night = self.night.take().unwrap_or_else(|| {
            Night::read(&self.chain.view, clock.now).unwrap_or_else(|error| {
                self.log(&format!("cannot read how the last night was: {error}"));
                let mut night = Night::default();
                night.ends("", clock.now);
                night
            })
        });
        let (over, turns) = (
            night.is_over(clock.now),
            night.turns(self.apps.keys().cloned().collect()),
        );
        self.night = Some(night);
        if over {
            return;
        }
        for name in turns {
            let may = self.with_server(&node, |server| click::by_itself(server, &name));
            if may == Ok(Ok(())) && self.update_by_itself(&name) {
                return;
            }
        }
    }

    /// Whether the update began. One that has no free port has its turn again a moment later.
    fn update_by_itself(&mut self, name: &str) -> bool {
        let Some(mut app) = self.apps.get(name).cloned() else {
            return false;
        };
        let Some(digest) = app.approval else {
            return false;
        };
        let Ok(plan) = self.plan_within(name, Within::Update(&[]), &digest) else {
            return false;
        };
        app.open = Some(Open {
            id: None,
            digest,
            action: Action::Update,
            step: Step::Fetch,
            rseq: self.newest(),
            copy: None,
        });
        if self.keep(app).is_err() {
            return false;
        }
        let pending = Pending {
            kind: Kind::SelfDone,
            digest,
            reference: None,
            by: None,
            generation: None,
            action: Action::Update,
            signatures: Vec::new(),
            reply: None,
            change: None,
            removed: None,
        };
        self.begin_change(name, pending, *plan);
        true
    }

    /// Takes the new state of one app, and gives the old one back when it cannot be saved.
    fn keep(&mut self, app: AppState) -> Result<(), &'static str> {
        let name = app.app.clone();
        let before = self.apps.insert(name.clone(), app);
        self.save_app(&name).inspect_err(|_| {
            if let Some(before) = before {
                self.apps.insert(name.clone(), before);
            }
        })
    }

    /// Lets a decision look at the server as it is now.
    fn with_server<T>(
        &self,
        name: &str,
        decide: impl FnOnce(&Server<'_>) -> T,
    ) -> Result<T, &'static str> {
        let state = self.state.as_ref().ok_or("internal")?;
        let running = self.workers.keys().cloned().collect();
        let look = |app: &str| self.look(app);
        Ok(decide(&Server {
            name,
            policy: self.policy.as_ref().map(|p| &p.policy),
            state,
            apps: &self.apps,
            damaged: &self.damaged,
            running: &running,
            newest: self.newest(),
            look: &look,
        }))
    }

    /// The number of the newest receipt of this epoch.
    fn newest(&self) -> u32 {
        let epoch = self.state.as_ref().map(|s| s.epoch);
        let last = self.chain.view.last().filter(|e| Some(e.epoch) == epoch);
        last.map_or(0, |e| e.rseq)
    }

    /// C10 5.1: what the looker wants. Nobody looks without rules or with a clock that is not right: the first time
    /// that something was seen would be wrong.
    fn versions(&mut self, step: versions::Step) {
        self.check_policy();
        let clock = self.clock();
        let ready = self.enrolled().is_ok() && clock.synchronised;
        let policy = self.policy.as_ref().filter(|_| ready);
        let here = policy.map(|policy| Here {
            layout: &self.parts.layout,
            apps: &self.apps,
            approved: &self.approved,
            policy: &policy.policy,
            clock,
            log: self.parts.log,
        });
        match step {
            versions::Step::Begin(reply) => {
                let _ = reply.send(here.map(|here| self.known.wishes(&here)));
            }
            versions::Step::Source(finding) => {
                if let Some(here) = here {
                    self.known.take(*finding, &here);
                }
            }
            versions::Step::Images(said, reply) => {
                let ask = here.map(|here| self.known.images(said, &here));
                let _ = reply.send(ask.unwrap_or_default());
            }
            versions::Step::End(trouble) => {
                if let Some(here) = here {
                    self.known.end(trouble, &here);
                }
            }
        }
    }

    /// What people approved for an app, what the rules of today say about it, and what there is for it.
    fn today(&self, app: &AppState, clock: sw_policy::Reading) -> Option<Today<'_>> {
        let deploy = &self.approved.get(&app.app)?.deploy;
        let policy = &self.policy.as_ref()?.policy;
        Some(Today {
            deploy,
            in_force: click::InForce::of(policy, &app.environment, deploy),
            offer: self.known.offer(app, deploy, policy, clock),
        })
    }

    fn look(&self, app: &str) -> Look {
        let clock = self.clock();
        let today = self.apps.get(app).and_then(|app| self.today(app, clock));
        let table = self.parts.table.lock().ok();
        // Nobody can say how the server is: then nothing of the new form starts.
        let (seen, filter) = table.map_or((None, false), |table| {
            (table.apps.get(app).cloned(), table.walls.filter)
        });
        let up = seen.map(|seen| {
            let mut all = seen.values();
            all.any(|now| matches!(now.state, "running" | "starting"))
        });
        Look {
            up,
            ready: today.as_ref().is_some_and(|t| !t.offer.ready.is_empty()),
            no_filter: !filter,
            in_force: today.map(|today| today.in_force),
        }
    }

    /// C10 4.6: root's own command. `None` when the answer comes with the end of the action.
    fn act(&mut self, verb: Action, target: Target, reply: &Reply) -> Option<Answer> {
        self.check_policy();
        match self.act_now(verb, target, reply) {
            Ok(true) => None,
            Ok(false) => {
                let digest = self.policy_digest().unwrap_or_default();
                Some(self.answer_receipt(Draft {
                    action: Some(verb),
                    ..Draft::new(Kind::Local, digest, "applied", "ok")
                }))
            }
            Err(code) => Some(Err(code)),
        }
    }

    /// Whether an action began. If not, it is done.
    fn act_now(
        &mut self,
        verb: Action,
        target: Target,
        reply: &Reply,
    ) -> Result<bool, &'static str> {
        let node = self.enrolled()?;
        let now = self.now();
        let name = match target {
            Target::Server => {
                let mut state = self.state.clone().ok_or("internal")?;
                let changed = match verb {
                    Action::Lock => click::lock(&mut state, now),
                    _ => click::unlock(&mut state, None),
                };
                changed.map_err(Code::as_str)?;
                let before = self.state.replace(state);
                self.save_node().inspect_err(|_| self.state = before)?;
                return Ok(false);
            }
            Target::App(name) => name,
            // The part that talks to Docker comes later. Until then no container of it is known here.
            Target::Docker(_) => return Err("unknown_app"),
        };
        self.with_server(&node, |server| click::by_root(server, &name, verb))?
            .map_err(Code::as_str)?;
        let approval = self.apps.get(&name).and_then(|app| app.approval);
        let digest = approval.or(self.policy_digest()).unwrap_or_default();
        if let Some(app) = self.apps.get(&name) {
            let mut app = app.clone();
            app.open = Some(Open {
                id: None,
                digest,
                action: verb,
                step: Step::Start,
                rseq: self.newest(),
                copy: None,
            });
            self.keep(app)?;
        }
        let pending = Pending {
            kind: Kind::Local,
            digest,
            reference: None,
            by: None,
            generation: None,
            action: verb,
            signatures: Vec::new(),
            reply: Some(reply.clone()),
            change: None,
            removed: None,
        };
        self.begin(&name, pending);
        Ok(true)
    }

    /// Starts the worker of an action that is written down.
    fn begin(&mut self, name: &str, pending: Pending) {
        let app = self.apps.get(name);
        let policy = self.policy.as_ref().map(|p| &p.policy);
        let held = app
            .filter(|app| app.form == 2)
            .zip(policy)
            .and_then(|(app, policy)| plan::held(app, self.approved.get(name), policy));
        if let Some(held) = held {
            let verb = pending.action;
            let table = self.parts.table.clone();
            let limit = held.daily_limit() + MORE;
            self.spawn(name, Some(pending), limit, move |runs, _, step| {
                let order = || order_of(&table);
                let around = Around {
                    step,
                    order: &order,
                };
                runs.daily(&held, verb, &around)
            });
            return;
        }
        let job = Job {
            app: name.to_owned(),
            user: app.map_or_else(|| user_of(name), |app| app.user.clone()),
            verb: pending.action,
            stopped: app.is_some_and(|app| app.stopped),
        };
        self.spawn(name, Some(pending), ACTION_LIMIT, move |runs, _, step| {
            runs.act(&job, step).into()
        });
    }

    /// Starts the worker that ends an app. What it was does not matter: one that nobody can start is removed too.
    fn begin_remove(&mut self, name: &str, pending: Pending, delete: bool) {
        let app = self.apps.get(name);
        let user = app.map_or_else(|| user_of(name), |app| app.user.clone());
        self.spawn(name, Some(pending), REMOVE + MORE, move |runs, app, _| {
            runs.remove(app, &user, delete).into()
        });
    }

    fn spawn(
        &mut self,
        name: &str,
        does: Option<Pending>,
        limit: Duration,
        work: impl FnOnce(&dyn Runs, &str, &dyn Fn(Step)) -> Ended + Send + 'static,
    ) {
        self.actions += 1;
        let number = self.actions;
        let known = self.apps.get(name);
        let mut spots = vec![known.map_or_else(|| Spot::of_010(name, &user_of(name)), Spot::of)];
        if let Some(new) = does.as_ref().and_then(|does| does.change.as_ref()) {
            // What it was and what it becomes: only one of them runs in the end.
            let containers = new.runs.iter().map(|runs| runs.container.clone());
            spots.push(Spot {
                app: name.to_owned(),
                user: known.map_or_else(|| user_of(name), |app| app.user.clone()),
                form: 2,
                containers: containers.collect(),
            });
        }
        let worker = Worker {
            number,
            started: Instant::now(),
            limit,
            does,
        };
        self.workers.insert(name.to_owned(), worker);
        let (runs, commands) = (self.parts.runs.clone(), self.parts.commands.clone());
        let app = name.to_owned();
        let worker = move || {
            // The step is on disk before it begins. If it cannot be written, the record names the step before, and
            // the way back from there is the same.
            let step = |step: Step| {
                let (saved, wait) = mpsc::channel();
                let command = Command::Step {
                    app: app.clone(),
                    number,
                    step,
                    saved,
                };
                if commands.send(command).is_ok() {
                    let _ = wait.recv();
                }
            };
            let ended = work(runs.as_ref(), &app, &step);
            let now = spots.iter().flat_map(|spot| runs.look(spot)).collect();
            let _ = commands.send(Command::Done {
                app,
                number,
                ended,
                now,
            });
        };
        let started = std::thread::Builder::new()
            .name("starwalk-worker".to_owned())
            .spawn(worker);
        if let Err(error) = started {
            self.log(&format!("cannot start a worker: {error}"));
            if let Some(worker) = self.workers.remove(name) {
                self.over(name, worker, Outcome::STOPPED.into());
            }
        }
    }

    /// C10 5 rule 4: the step's name is saved before the step.
    fn step(&mut self, name: &str, number: u64, step: Step) {
        if self.workers.get(name).is_none_or(|w| w.number != number) {
            return;
        }
        let open = self.apps.get_mut(name).and_then(|app| app.open.as_mut());
        if let Some(open) = open {
            open.step = step;
            let _ = self.save_app(name);
        }
        if step == Step::Back {
            // An app of 0.1.0 reaches the server again.
            self.tell_monitor();
        }
    }

    fn done(&mut self, name: &str, number: u64, ended: Ended, now: Seen) {
        if let Ok(mut table) = self.parts.table.lock() {
            table.apps.insert(name.to_owned(), now);
            table.ended += 1;
        }
        if self.workers.get(name).is_none_or(|w| w.number != number) {
            return;
        }
        if let Some(worker) = self.workers.remove(name) {
            self.over(name, worker, ended);
        }
    }

    /// A worker is done, or the writer gave up on it.
    fn over(&mut self, name: &str, worker: Worker, ended: Ended) {
        let Some(mut pending) = worker.does else {
            self.close(name, true, self.now());
            return;
        };
        // Root waits for the end of what it asked for.
        let reply = pending.reply.take();
        let receipt = self.end(name, pending, ended);
        if let Some(reply) = reply {
            let _ = reply
                .send(receipt.map(|(receipt, signature)| vec![empty_call(), receipt, signature]));
        }
    }

    /// The receipt first, then the open record is cleared (C10 5 rule 4). After a change that ended well it stays until
    /// what the old version needed is gone: a crash before that has to find it.
    fn end(&mut self, name: &str, pending: Pending, ended: Ended) -> Result<Pair, &'static str> {
        let Ended { outcome, container } = ended;
        let applied = outcome.result == "applied";
        let now = self.now();
        // While nobody has read the journal for it, the receipt will say it.
        if pending.kind == Kind::SelfDone
            && !applied
            && let Some(night) = &mut self.night
        {
            night.ends(name, now);
        }
        let before = self.apps.get(name).cloned();
        let mut new = None;
        let removed = pending.removed.filter(|_| !applied);
        if applied
            && pending.action == Action::Remove
            && let Some(app) = self.apps.get_mut(name)
        {
            plan::removed(app);
        }
        let until = self.now().saturating_add(plan::UNDO);
        if let (Some(change), Some(app)) = (pending.change, self.apps.get_mut(name)) {
            let deploy = &change.new.deploy;
            match pending.action {
                Action::Undo if applied => plan::undone(app, deploy, change.runs),
                Action::Update if applied => plan::updated(app, deploy, change.runs, Some(until)),
                _ if applied => plan::take_over(app, pending.digest, deploy, change.runs),
                action => {
                    if let Some(container) = &container
                        && action != Action::Undo
                    {
                        plan::failed_here(app, container, &change.runs);
                    }
                    if outcome.code == "digest_mismatch" {
                        let new = change.runs.iter().filter(|runs| !app.runs.contains(runs));
                        let tags = new.filter_map(|new| Some((&new.source, new.tag.as_deref()?)));
                        self.known.doubt(tags);
                    }
                }
            }
            new = applied.then_some(change.new);
        }
        // It says what is so after it, and nothing of that is on the disk yet.
        let receipt = self.write_receipt(Draft {
            reference: pending.reference,
            action: Some(pending.action),
            by: pending.by,
            container,
            target: Target::App(name.to_owned()),
            generation: pending.generation,
            signatures: pending.signatures,
            ..Draft::new(pending.kind, pending.digest, outcome.result, outcome.code)
        });
        if receipt.is_err()
            && let Some(before) = before
        {
            // Without a receipt nothing has happened. The next start brings the old version back.
            self.apps.insert(name.to_owned(), before);
        }
        let receipt = receipt?;
        if let Some(new) = new {
            let _ = self.save_app(name);
            self.approved.insert(name.to_owned(), new);
            self.tell_monitor();
            self.tidy(name);
            return Ok(receipt);
        }
        // After a crash nobody knows any more that it had been removed. Its data says it: an app that never ran has none.
        let only_data = |app: &&AppState| {
            app.approval.is_none() && app.runs.is_empty() && self.parts.runs.has_data(&app.user)
        };
        let app = self.apps.get(name).filter(|_| !applied);
        let kept = app.filter(only_data).map(|_| (self.now(), true));
        self.close_as(name, applied, self.now(), removed.or(kept));
        Ok(receipt)
    }

    /// Takes away what only the version before needed. Until that is done the app is busy.
    fn tidy(&mut self, name: &str) {
        let policy = self.policy.as_ref().map(|p| p.policy.clone());
        let version = self.apps.get(name).and_then(|app| {
            let approved = self.approved.get(name)?;
            let version = plan::version(app, approved);
            Some((app.user.clone(), version, plan::undo(app)))
        });
        let (Some(policy), Some((user, version, undo))) = (policy, version) else {
            // The old images stay until the next `deploy`, which takes them away.
            self.close(name, true, self.now());
            return;
        };
        self.spawn(name, None, ACTION_LIMIT, move |runs, app, _| {
            runs.tidy(app, &user, &policy, &version, &undo);
            Outcome::APPLIED.into()
        });
    }

    /// Clears an open record and takes over what its receipt said.
    fn close(&mut self, name: &str, applied: bool, time: u64) {
        self.close_as(name, applied, time, None);
    }

    /// The same for an app that is as gone again as it was before the try: when it had been removed, and whether its
    /// data stayed. It is one write, so no crash comes between.
    fn close_as(&mut self, name: &str, applied: bool, time: u64, gone: Option<(u64, bool)>) {
        let Some(app) = self.apps.get_mut(name) else {
            return;
        };
        let action = app.open.as_ref().map(|open| open.action);
        click::ended(app, applied);
        if action == Some(Action::Remove) && applied {
            plan::removed(app);
            app.removed = Some(time);
            app.data_kept = self.parts.runs.has_data(&app.user);
            if !app.data_kept {
                app.copies = Vec::new();
            }
            self.approved.remove(name);
        }
        if let Some((removed, data_kept)) = gone {
            app.removed = Some(removed);
            app.data_kept = data_kept;
            app.ports = Vec::new();
        }
        let _ = self.save_app(name);
        self.tell_monitor();
        if matches!(action, Some(Action::Deploy | Action::Remove)) {
            self.forget_approvals();
        }
    }

    /// Removes the approvals that no app and no copy needs. While an app's file is damaged nobody knows which one it
    /// needs, so they all stay.
    fn forget_approvals(&self) {
        if !self.damaged.is_empty() {
            return;
        }
        let mut needed = BTreeSet::new();
        for app in self.apps.values() {
            needed.extend(app.approval.filter(|_| app.removed.is_none()));
            needed.extend(app.open.as_ref().map(|open| open.digest));
            needed.extend(app.copies.iter().map(|copy| copy.approval));
        }
        if let Err(error) = store::keep_approvals(&self.parts.layout, &needed) {
            self.log(&format!("cannot remove an old approval: {error}"));
        }
    }

    /// Takes away what only an `undo` needed when its time is over (C2 3.11). One app at a time, and only while nothing
    /// else runs, so that nobody has to wait for it.
    pub fn forget_undo(&mut self) {
        let clock = self.clock();
        if !clock.synchronised || !self.workers.is_empty() {
            return;
        }
        let is_over = |app: &AppState| {
            app.open.is_none() && app.undo_until.is_some_and(|until| clock.now > until)
        };
        let over = self.apps.values().find(|app| is_over(app));
        let Some(name) = over.map(|app| app.app.clone()) else {
            return;
        };
        if let Some(app) = self.apps.get_mut(&name) {
            app.undo_until = None;
            app.before = Vec::new();
            // If it cannot be written, the next start does this again.
            let _ = self.save_app(&name);
            self.tidy(&name);
        }
    }

    /// Gives up on the workers that have run past their time.
    pub fn stop_overdue(&mut self, now: Instant) {
        let late = |w: &Worker| now.saturating_duration_since(w.started) > w.limit;
        let overdue: Vec<String> = self
            .workers
            .iter()
            .filter(|(_, worker)| late(worker))
            .map(|(name, _)| name.clone())
            .collect();
        for name in overdue {
            if let Some(worker) = self.workers.remove(&name) {
                self.over(&name, worker, Outcome::STOPPED.into());
            }
        }
    }

    /// C4 5: a policy bundle, decided and installed in one command.
    fn bundle(&mut self, policy: &[u8], signatures: &[Vec<u8>]) -> Answer {
        self.check_policy();
        let node = self.enrolled()?;
        let layout = self.parts.layout.clone();
        let state = self.state.as_ref().ok_or("internal")?;
        let owner = read_owner(&layout);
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
        let most = usize::try_from(Policy::MAX_BYTES).map_err(|_| "internal")?;
        let digest = digest_of(policy, most)?;
        match decision {
            bundle::Decision::Duplicate { digest } => {
                let found = self.chain.view.find(&digest);
                match found.map_err(internal(self.parts.log, "cannot read the journal"))? {
                    Some((receipt, signature)) => Ok(vec![empty_call(), receipt, signature]),
                    None => {
                        self.answer_receipt(Draft::new(Kind::Bundle, digest, "installed", "ok"))
                    }
                }
            }
            bundle::Decision::Refused { code, signatures } => self.answer_receipt(Draft {
                signatures: recorded(&signatures),
                ..Draft::new(Kind::Bundle, digest, "refused", code.as_str())
            }),
            bundle::Decision::Install(accepted) => {
                let mut saved = false;
                let done = {
                    let save = |state: &NodeState| store::save_node(&layout, state);
                    let mut installer = Installing::new(files_of(&layout), save);
                    install::install(&mut installer, &accepted.state, policy)
                };
                // The state was saved first, whatever happened after it. What is on disk counts.
                if let Ok(Some(state)) = store::read_node(&layout) {
                    saved = state.bundle == accepted.state.bundle;
                    self.state = Some(state);
                }
                let draft = match done {
                    Ok(()) if saved => {
                        self.policy = Some(InForce {
                            policy: accepted.policy,
                            bytes: policy.to_vec(),
                        });
                        self.invalid = false;
                        self.seen_file = Some(Some(digest));
                        Draft::new(Kind::Bundle, digest, "installed", "ok")
                    }
                    Ok(()) => return Err("internal"),
                    Err(error) => {
                        self.log(&format!("cannot install the bundle: {error}"));
                        Draft::new(Kind::Bundle, digest, "failed", "internal")
                    }
                };
                self.answer_receipt(Draft {
                    signatures: recorded(&accepted.signatures),
                    ..draft
                })
            }
        }
    }

    /// C6 6: the report, with the next number.
    fn report(&mut self, cert_expires: u64) -> Answer {
        self.check_policy();
        self.enrolled()?;
        // The saved number is a ceiling: it is raised before it is reached (C10 6.1).
        let next = self.next_seq;
        if let Some(state) = self.state.as_mut()
            && next >= state.seq
        {
            state.seq = next.saturating_add(100);
            self.save_node()?;
        }
        self.next_seq = next.saturating_add(1);
        let loads = self.loads();
        let bytes = self
            .build_report(next, cert_expires, &loads)?
            .to_bytes_that_fit()
            .map_err(internal(self.parts.log, "a report cannot be written"))?;
        let signature = self.sign(&bytes)?;
        Ok(vec![empty_call(), bytes, signature])
    }

    /// C6 7.1: the header of a logs answer gets the name of the server and the time, and is signed.
    fn logs(&self, header: Logs) -> Answer {
        let header = Logs {
            node: self.enrolled()?,
            time: self.now(),
            ..header
        };
        let bytes = header
            .to_bytes()
            .map_err(internal(self.parts.log, "a logs answer cannot be written"))?;
        let signature = self.sign(&bytes)?;
        Ok(vec![empty_call(), bytes, signature])
    }

    /// Where an image comes from by the rules of today.
    fn place(&mut self, source: &Source) -> Result<Option<Source>, &'static str> {
        self.check_policy();
        self.enrolled()?;
        let policy = self.policy.as_ref().map(|policy| &policy.policy);
        let policy = policy.filter(|policy| policy.registries.contains(&source.registry));
        Ok(policy.map(|policy| versions::at_the_mirror(source, policy)))
    }

    fn facts(&self, facts: Facts) -> Answer {
        let facts = Facts {
            node: self.enrolled()?,
            time: self.now(),
            ..facts
        };
        let bytes = facts
            .to_bytes()
            .map_err(internal(self.parts.log, "facts cannot be written"))?;
        let signature = self.sign(&bytes)?;
        Ok(vec![empty_call(), bytes, signature])
    }

    /// The load and the memory of each container since the report before (C6 6).
    fn loads(&mut self) -> Loads {
        let here = self.apps.values().filter(|app| app.removed.is_none());
        let now: BTreeMap<(String, String), Reading> = here
            .flat_map(|app| {
                let readings = self.parts.runs.load(&Spot::of(app));
                let of_app = |(container, reading)| ((app.app.clone(), container), reading);
                readings.into_iter().map(of_app)
            })
            .collect();
        let before = std::mem::replace(&mut self.readings, now);
        self.readings
            .iter()
            .map(|(name, reading)| (name.clone(), reading.since(before.get(name))))
            .collect()
    }

    fn build_report(
        &self,
        seq: u32,
        cert_expires: u64,
        loads: &Loads,
    ) -> Result<Report, &'static str> {
        let now = self.now();
        let clock = self.clock();
        let state = self.state.as_ref().ok_or("internal")?;
        let policy = self.policy.as_ref().map(|p| &p.policy);
        let last = self.chain.view.last().filter(|e| e.epoch == state.epoch);
        let digest = self.policy_digest();
        let source = match digest {
            None => "none",
            Some(digest) if state.bundle.is_some_and(|b| b.1 == digest) => "bundle",
            Some(_) => "local",
        };
        let word = if policy.is_none() {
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
        let mut apps: Vec<App> = self
            .apps
            .values()
            .filter(|app| app.removed.is_none())
            .filter_map(|app| {
                if app.runs.is_empty() {
                    return never_ran(app, now);
                }
                let seen = table.apps.get(&app.app)?;
                report_app(app, seen, loads, now, self.today(app, clock), &table.walls)
            })
            .collect();
        let cut = apps.len() > MAX_APPS;
        apps.truncate(MAX_APPS);
        Ok(Report {
            node: state.node.clone(),
            epoch: state.epoch,
            seq,
            time: now,
            rseq: last.map_or(0, |e| e.rseq),
            rdigest: last.map_or([0; 32], |e| e.digest),
            agent_version: self.parts.version,
            policy_version: policy.map_or(0, |p| p.policy_version),
            policy_digest: digest.unwrap_or_default(),
            policy_source: source.to_owned(),
            max_validity: policy.map(|p| p.max_validity),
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
            cores: facts.cores.max(1),
            memory_mb: facts.memory_mb,
            disk_free_mb: facts.disk_free_mb,
            // An address of an app's own at home, and lending, are not built yet.
            can: if table.walls.filter {
                vec![Ability::Lock]
            } else {
                Vec::new()
            },
            locked: state.locked,
            home_address: table.walls.home,
            clicks_refused: self.clicks_refused,
            looked: self.known.looked,
            trouble: self.known.trouble.clone(),
            registries: policy.map(|p| p.registries.clone()).unwrap_or_default(),
            devices: policy.map(|p| p.devices.clone()),
            more_devices: policy.map(|p| p.more_devices.clone()).unwrap_or_default(),
            removed: self.apps.values().filter_map(|a| gone(a, now)).collect(),
            // Nothing reads Docker's list yet, so it is not `shown`, whatever the policy says.
            docker: if facts.docker {
                Docker::Found
            } else {
                Docker::None
            },
            docker_environment: policy.and_then(|p| p.docker.clone()),
            docker_left_out: None,
            cut,
            environments: policy.map(|p| p.environments.clone()).unwrap_or_default(),
            apps,
            docker_containers: Vec::new(),
        })
    }

    /// C10 4.2 `enrol-begin`: the report key and the TLS key are made here, and the proof is signed with the TLS key.
    fn enrol_begin(&mut self, node: &str, replace: bool) -> Answer {
        if !matches!(self.key, Key::Missing) && !replace {
            return Err("already_enrolled");
        }
        let (bytes, signature) =
            enrol::begin(&self.parts.layout, node, self.now(), self.parts.log)?;
        self.pending_node = Some(node.to_owned());
        Ok(vec![empty_call(), bytes, signature])
    }

    /// C10 4.2 `enrol-finish`: every file is checked first, and nothing is written if one fails.
    fn enrol_finish(&mut self, owner: bool, parts: Vec<Vec<u8>>) -> Answer {
        let log = self.parts.log;
        let layout = self.parts.layout.clone();
        let read = enrol::read(&layout, self.pending_node.as_deref(), owner, parts, log)?;
        let policy = Policy::read(&read.policy).map_err(|r| Code::from(r).as_str())?;
        if !policy.applies_to.contains(&read.node) {
            return Err("wrong_node");
        }
        // Checked. Now the files.
        read.write_files(&layout, log)?;

        // A new report key starts a new epoch (C10 6.3). The apps stay.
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
                locked: None,
                clicks: None,
                used: Vec::new(),
            },
        };
        self.next_seq = state.seq.max(1);
        self.state = Some(state);
        self.save_node()?;
        // An action that still runs gets its receipt in the new epoch, which begins with number 1.
        let open: Vec<String> = self
            .apps
            .iter_mut()
            .filter_map(|(name, app)| {
                app.open.as_mut()?.rseq = 0;
                Some(name.clone())
            })
            .collect();
        for name in open {
            self.save_app(&name)?;
        }
        // The new key is kept, and `report-key.new` is removed only when everything else is done, so that
        // `enrol-finish` can be run again after a crash (C10 4.2).
        read.write_key(&layout, log)?;
        self.key = Key::Ready(read.signer);
        self.node = Some(read.node);
        self.pending_node = None;
        self.files().keep_last_good(&read.policy, log);
        self.policy = Some(InForce {
            policy,
            bytes: read.policy,
        });
        self.invalid = false;
        // Not looked at since it was written. Root may have changed it already, and the next look finds that out.
        self.seen_file = None;
        let digest = self.policy_digest().unwrap_or_default();
        self.write_receipt(Draft::new(Kind::Local, digest, "changed", "policy_changed"))?;
        std::fs::remove_file(layout.report_key_new())
            .map_err(internal(log, "cannot remove the new report key"))?;
        self.parts
            .system
            .start_agent()
            .map_err(internal(log, "cannot start the agent"))?;
        self.tell_monitor();
        Ok(vec![empty_call()])
    }
}

fn files_of(layout: &Layout) -> Files<'_> {
    Files {
        layout,
        max: Policy::MAX_BYTES,
    }
}

/// An app of today: what people approved, what the rules say about it, and what there is for it.
struct Today<'a> {
    deploy: &'a Deploy,
    in_force: click::InForce,
    offer: Offer,
}

/// A step within the approval that is in force.
#[derive(Clone, Copy)]
enum Within<'a> {
    /// To these versions, or to the ready ones when there is none here.
    Update(&'a [Version]),
    /// Back to what ran before the last update.
    Undo,
}

/// The load in thousandths of one core and the memory in MB, by the app and the container.
type Loads = BTreeMap<(String, String), (u32, u32)>;

/// What the filter has to hold at this moment.
fn order_of(table: &Mutex<Table>) -> Order {
    table
        .lock()
        .map(|table| table.order.clone())
        .unwrap_or_default()
}

/// An app whose first deploy failed, for the report (C6 6). It has no containers and no approval in force, and whoever
/// adds it again has to go on from its generation (C2 6). While something is being done with it, it is not there yet.
fn never_ran(app: &AppState, now: u64) -> Option<App> {
    app.open.is_none().then(|| App {
        name: app.app.clone(),
        environment: app.environment.clone(),
        generation: app.generation,
        // Whatever tried it, nothing of 0.1.0 runs here.
        form: 2,
        approval: None,
        // There is nothing that the rules could be against.
        fits: true,
        state: State::Failed,
        since: now,
        doing: None,
        updates: None,
        wait_days: None,
        undo_until: None,
        docker_until: None,
        containers: Vec::new(),
        ports: Vec::new(),
        open: None,
        ready: Vec::new(),
        waiting: Vec::new(),
        wants_more: Vec::new(),
        next: Vec::new(),
        not_again: app.not_again.clone(),
        gone: Vec::new(),
        data: Vec::new(),
        copies: Vec::new(),
    })
}

/// An app that was removed and that this server still knows, for the report (C6 6): for a day, and for as long as its
/// data is kept (C10 6.1). Whoever adds one of that name has to go on from its generation (C2 6).
fn gone(app: &AppState, now: u64) -> Option<RemovedApp> {
    let time = app.removed?;
    (app.data_kept || now.saturating_sub(time) < REMOVED_KEPT_SECONDS).then(|| RemovedApp {
        app: app.app.clone(),
        environment: app.environment.clone(),
        generation: app.generation,
        time,
    })
}

/// One app as the report says it (C6 6). One that has never run has no container, and is left out, as 0.1.0 did.
fn report_app(
    app: &AppState,
    seen: &Seen,
    loads: &Loads,
    at: u64,
    today: Option<Today<'_>>,
    walls: &Walls,
) -> Option<App> {
    let deploy = today.as_ref().map(|today| today.deploy);
    let (state, since) = seen::app_of(app, deploy, seen, at)?;
    let containers = app.runs.iter().map(|runs| {
        let now = seen.get(&runs.container);
        let load = loads.get(&(app.app.clone(), runs.container.clone()));
        let (cpu_millis, memory_mb) = load.copied().unwrap_or(load::NOTHING);
        Container {
            name: runs.container.clone(),
            state: seen::state_of(now, seen::is_once(deploy, &runs.container), app.stopped),
            since: now.map_or(at, |now| now.since),
            restarts: now.map_or(0, |now| now.restarts),
            cpu_millis,
            memory_mb,
            source: runs.source.clone(),
            tag: runs.tag.clone(),
            digest: runs.digest,
        }
    });
    let containers = containers.collect();
    // A port that this version does not name is still the app's own, but it leads nowhere.
    let ports = deploy.map_or_else(
        || app.ports.clone(),
        |deploy| plan::named(deploy, &app.ports),
    );
    let of_today = today.as_ref();
    let page = deploy.and_then(|deploy| plan::page_at_home(deploy, &app.ports));
    let open = walls.open.get(&app.user).copied();
    let fits = app.form == 1 || of_today.is_some_and(|today| today.in_force.fits);
    let updates = of_today.map(|today| today.deploy.updates);
    let wait_days = of_today.map(|today| today.deploy.wait_days);
    let offer = today.map(|today| today.offer).unwrap_or_default();
    Some(App {
        name: app.app.clone(),
        environment: app.environment.clone(),
        generation: app.generation,
        form: app.form,
        approval: app.approval,
        fits,
        state,
        since,
        doing: app.open.as_ref().map(|open| Doing {
            action: open.action,
            step: Some(open.step),
            step_mb: None,
        }),
        updates,
        wait_days,
        undo_until: app.undo_until,
        docker_until: app.docker_until,
        containers,
        ports,
        open: open.filter(|at| page == Some(at.port())),
        ready: offer.ready,
        waiting: offer.waiting,
        wants_more: offer.wants_more,
        next: offer.next,
        not_again: app.not_again.clone(),
        gone: offer.gone,
        data: Vec::new(),
        copies: app.copies.clone(),
    })
}
