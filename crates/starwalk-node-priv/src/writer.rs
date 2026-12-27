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
use sw_docs::nodestate::app_user;
use sw_docs::v2::approval::{Approval, Ask, Deploy};
use sw_docs::v2::appstate::{AppState, Open};
use sw_docs::v2::click::{Target, VERBS};
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::logs::Logs;
use sw_docs::v2::nodestate::NodeState;
use sw_docs::v2::policy::Policy;
use sw_docs::v2::receipt::{self, Kind, Receipt};
use sw_docs::v2::report::{Ability, App, Container, Docker, Doing, MAX_APPS, Report};
use sw_docs::v2::wire::Parts as WorkParts;
use sw_docs::v2::{Action, State, Step};
use sw_docs::wire::WorkKind;
use sw_policy::files::{self, Form, InForce, PolicyFiles};
use sw_policy::v2::approval::{Item, Signed};
use sw_policy::v2::click::{self, Decision, Look, Minute, Server};
use sw_policy::v2::rules::Change;
use sw_policy::v2::versions::Offer;
use sw_policy::v2::{approval, bundle, state as rules};
use sw_policy::{Code, Signature, Weight, bundle as install};
use sw_sig::{Namespace, sha256};

use crate::actions::{Outcome, Running};
use crate::chain::{Chain, JournalView, Pair};
use crate::disk;
use crate::enrol::{self, Key, read_key, read_node};
use crate::filter;
use crate::layout::Layout;
use crate::load::{self, Reading};
use crate::rules::{Files, Installing, read_owner};
use crate::runs::{Job, Runs};
use crate::store::{self, Old};
use crate::system::{NodeFacts, System};
use crate::versions::{self, Here, Known};

/// The longest an action runs before the writer gives up on it (C10 5 rule 4).
pub const ACTION_LIMIT: Duration = Duration::from_secs(1800);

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
        outcome: Outcome,
        /// How the app is now.
        now: Option<Running>,
    },
    /// The looker wants something, or found something.
    Look(versions::Step),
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
    /// How each app is, by its name. `None` for one that has no unit.
    pub apps: BTreeMap<String, Option<Running>>,
    /// The apps that the server has, with their users, for the monitor.
    pub known: Vec<(String, String)>,
    /// The users whom the filter lets through to the server (C9 9.4).
    pub let_through: Vec<String>,
    /// The filter is in place.
    pub filter: bool,
    /// One more for each action that ended. A look that began before one says nothing about the apps after it.
    pub ended: u64,
}

/// An action that runs.
struct Pending {
    number: u64,
    kind: Kind,
    digest: [u8; 32],
    reference: Option<String>,
    by: Option<String>,
    generation: Option<u32>,
    action: Action,
    /// What the signatures of an approval counted for.
    signatures: Vec<receipt::Signature>,
    started: Instant,
    /// Root waits for the end.
    reply: Option<Reply>,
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
            target: Target::Server,
            generation: None,
            signatures: Vec::new(),
        }
    }
}

/// The actions of an approval that this build carries out. The others come with the adding of apps. Until then they are
/// refused as `bad_version` after every check, because this version cannot do them.
const CARRIED_OUT: [Action; 4] = [Action::Restart, Action::Start, Action::Stop, Action::Unlock];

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
    deploys: BTreeMap<String, Deploy>,
    /// What is known about versions.
    known: Known,
    next_seq: u32,
    /// The counters of each app's container at the last report.
    readings: BTreeMap<String, Reading>,
    policy: Option<InForce<Policy>>,
    invalid: bool,
    seen_file: Option<Option<[u8; 32]>>,
    /// The actions that run, by their app.
    pending: BTreeMap<String, Pending>,
    actions: u64,
    minute: Minute,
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
            deploys: loaded.deploys,
            known: Known::default(),
            next_seq: 1,
            readings: BTreeMap::new(),
            policy: None,
            invalid: false,
            seen_file: None,
            pending: BTreeMap::new(),
            actions: 0,
            minute: Minute::default(),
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
        for (name, mut open) in open {
            if reset {
                // The numbers of the new journal have nothing to do with those of the old one.
                open.rseq = 0;
            }
            if let Some(receipt) = self.receipt_of(&name, &open) {
                let applied = receipt.result == "applied";
                self.close(&name, applied, receipt.time);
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
                number: 0,
                kind,
                digest: open.digest,
                reference: open.id.clone(),
                by: None,
                generation: (kind == Kind::Intent).then_some(app.generation),
                action: open.action,
                signatures: Vec::new(),
                started: Instant::now(),
                reply: None,
            };
            if app.form == 1
                && matches!(open.action, Action::Start | Action::Stop | Action::Restart)
            {
                let (user, stopped) = (app.user.clone(), app.stopped);
                open.step = Step::Back;
                if let Some(app) = self.apps.get_mut(&name) {
                    app.open = Some(open);
                }
                let _ = self.save_app(&name);
                self.spawn(&name, pending, move |runs, app, _| {
                    let result = if runs.back(app, &user, stopped) {
                        "rolled_back"
                    } else {
                        "failed"
                    };
                    Outcome {
                        result,
                        code: "interrupted",
                    }
                });
                continue;
            }
            // 0.1.0 did not write down how far it was, so nobody can say that the old version came back. What runs
            // stands in the receipt.
            if app.form == 1 {
                self.settle(&name, &app.user);
            }
            let outcome = Outcome {
                result: "failed",
                code: "interrupted",
            };
            let _ = self.end(&name, pending, outcome);
        }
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
            table.let_through = filter::let_through(self.apps.values(), &self.deploys);
            table.known = there
                .map(|app| (app.app.clone(), app.user.clone()))
                .chain(
                    self.damaged
                        .iter()
                        .map(|name| (name.clone(), user_of(name))),
                )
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
            container: None,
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
                outcome,
                now,
            } => {
                self.done(&app, number, outcome, now);
                return;
            }
            Command::Look(step) => {
                self.versions(step);
                return;
            }
            Command::Report {
                cert_expires,
                reply,
            } => (reply, self.report(cert_expires)),
            Command::Logs { header, reply } => (reply, self.logs(*header)),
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
            approval::Decision::Accepted(accepted)
                if CARRIED_OUT.contains(&accepted.approval.action()) =>
            {
                return self.carry_out(*accepted);
            }
            // Nothing was written down, so its id is not used.
            approval::Decision::Accepted(accepted) => (
                Code::BadVersion,
                accepted.signatures,
                Some(accepted.approval),
            ),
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

    /// C2 5 step 11: written down, then done.
    fn carry_out(&mut self, accepted: approval::Accepted) -> Answer {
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
        let app = accepted.app.ok_or("internal")?;
        let name = app.app.clone();
        self.keep(app)?;
        let pending = Pending {
            number: 0,
            kind: Kind::Intent,
            digest: accepted.digest,
            reference: Some(approval.id.clone()),
            by: None,
            generation: approval.app().map(|of| of.generation),
            action: approval.action(),
            signatures: recorded(&accepted.signatures),
            started: Instant::now(),
            reply: None,
        };
        self.begin(&name, pending);
        Ok(vec![empty_call()])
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
            number: 0,
            kind: Kind::Click,
            digest: accepted.digest,
            reference: Some(click.id),
            by: Some(click.by),
            generation: None,
            action: click.verb,
            signatures: Vec::new(),
            started: Instant::now(),
            reply: None,
        };
        self.begin(&app, pending);
        Ok(vec![empty_call()])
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
        let running = self.pending.keys().cloned().collect();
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
            deploys: &self.deploys,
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
        let deploy = self.deploys.get(&app.app)?;
        let policy = &self.policy.as_ref()?.policy;
        Some(Today {
            deploy,
            in_force: click::InForce::of(policy, &app.environment, deploy),
            offer: self.known.offer(app, deploy, policy, clock),
        })
    }

    fn look(&self, app: &str) -> Look {
        let table = self.parts.table.lock().ok();
        // Nobody can say how the server is: then nothing of the new form starts.
        let (seen, filter) = table.map_or((None, false), |table| {
            (table.apps.get(app).cloned(), table.filter)
        });
        let up = seen.map(|now| now.is_some_and(|now| matches!(now.state, "running" | "starting")));
        Look {
            up,
            // The update itself comes with the apps of today. Until then a click finds nothing to take, whatever the
            // report says.
            ready: false,
            no_filter: !filter,
            in_force: self.apps.get(app).and_then(|app| {
                let deploy = self.deploys.get(&app.app)?;
                let policy = &self.policy.as_ref()?.policy;
                Some(click::InForce::of(policy, &app.environment, deploy))
            }),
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
            number: 0,
            kind: Kind::Local,
            digest,
            reference: None,
            by: None,
            generation: None,
            action: verb,
            signatures: Vec::new(),
            started: Instant::now(),
            reply: Some(reply.clone()),
        };
        self.begin(&name, pending);
        Ok(true)
    }

    /// Starts the worker of an action that is written down.
    fn begin(&mut self, name: &str, pending: Pending) {
        let app = self.apps.get(name);
        let job = Job {
            app: name.to_owned(),
            user: app.map_or_else(|| user_of(name), |app| app.user.clone()),
            verb: pending.action,
            stopped: app.is_some_and(|app| app.stopped),
        };
        self.spawn(name, pending, move |runs, _, step| runs.act(&job, step));
    }

    fn spawn(
        &mut self,
        name: &str,
        mut pending: Pending,
        work: impl FnOnce(&dyn Runs, &str, &dyn Fn(Step)) -> Outcome + Send + 'static,
    ) {
        self.actions += 1;
        let number = self.actions;
        pending.number = number;
        self.pending.insert(name.to_owned(), pending);
        let (runs, commands) = (self.parts.runs.clone(), self.parts.commands.clone());
        let (app, user) = (name.to_owned(), {
            let known = self.apps.get(name);
            known.map_or_else(|| user_of(name), |app| app.user.clone())
        });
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
            let outcome = work(runs.as_ref(), &app, &step);
            let now = runs.look(&app, &user);
            let _ = commands.send(Command::Done {
                app,
                number,
                outcome,
                now,
            });
        };
        let started = std::thread::Builder::new()
            .name("starwalk-worker".to_owned())
            .spawn(worker);
        if let Err(error) = started {
            self.log(&format!("cannot start a worker: {error}"));
            if let Some(pending) = self.pending.remove(name) {
                self.finish(name, pending, Outcome::STOPPED);
            }
        }
    }

    /// C10 5 rule 4: the step's name is saved before the step.
    fn step(&mut self, name: &str, number: u64, step: Step) {
        if self.pending.get(name).is_none_or(|p| p.number != number) {
            return;
        }
        let open = self.apps.get_mut(name).and_then(|app| app.open.as_mut());
        if let Some(open) = open {
            open.step = step;
            let _ = self.save_app(name);
        }
    }

    fn done(&mut self, name: &str, number: u64, outcome: Outcome, now: Option<Running>) {
        if let Ok(mut table) = self.parts.table.lock() {
            table.apps.insert(name.to_owned(), now);
            table.ended += 1;
        }
        if self.pending.get(name).is_none_or(|p| p.number != number) {
            return;
        }
        if let Some(pending) = self.pending.remove(name) {
            self.finish(name, pending, outcome);
        }
    }

    /// Ends an action, and tells root when root waits for it.
    fn finish(&mut self, name: &str, mut pending: Pending, outcome: Outcome) {
        let reply = pending.reply.take();
        let ended = self.end(name, pending, outcome);
        if let Some(reply) = reply {
            let _ = reply
                .send(ended.map(|(receipt, signature)| vec![empty_call(), receipt, signature]));
        }
    }

    /// The receipt first, then the open record is cleared (C10 5 rule 4).
    fn end(
        &mut self,
        name: &str,
        pending: Pending,
        outcome: Outcome,
    ) -> Result<Pair, &'static str> {
        let receipt = self.write_receipt(Draft {
            reference: pending.reference,
            action: Some(pending.action),
            by: pending.by,
            target: Target::App(name.to_owned()),
            generation: pending.generation,
            signatures: pending.signatures,
            ..Draft::new(pending.kind, pending.digest, outcome.result, outcome.code)
        })?;
        self.close(name, outcome.result == "applied", self.now());
        Ok(receipt)
    }

    /// Clears an open record and takes over what its receipt said.
    fn close(&mut self, name: &str, applied: bool, time: u64) {
        let Some(app) = self.apps.get_mut(name) else {
            return;
        };
        let removed = app.open.as_ref().map(|open| open.action) == Some(Action::Remove);
        click::ended(app, applied);
        if removed && applied {
            app.removed = Some(time);
            app.ports = Vec::new();
            app.runs = Vec::new();
        }
        let _ = self.save_app(name);
        self.tell_monitor();
    }

    /// Gives up on the actions that have run past [`ACTION_LIMIT`].
    pub fn stop_overdue(&mut self, now: Instant) {
        let late = |p: &Pending| now.saturating_duration_since(p.started) > ACTION_LIMIT;
        let overdue: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, pending)| late(pending))
            .map(|(name, _)| name.clone())
            .collect();
        for name in overdue {
            if let Some(pending) = self.pending.remove(&name) {
                self.finish(&name, pending, Outcome::STOPPED);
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

    /// The load and the memory of each app's container since the report before (C6 6).
    fn loads(&mut self) -> BTreeMap<String, (u32, u32)> {
        let here = self.apps.values().filter(|app| app.removed.is_none());
        let now: BTreeMap<String, Reading> = here
            .filter_map(|app| {
                let reading = self.parts.runs.load(&app.app, &app.user)?;
                Some((app.app.clone(), reading))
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
        loads: &BTreeMap<String, (u32, u32)>,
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
                let load = loads.get(&app.app).copied().unwrap_or(load::NOTHING);
                let is = table.apps.get(&app.app)?.as_ref();
                report_app(app, is, load, now, self.today(app, clock))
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
            // An address at home and lending come with the apps of today.
            can: if table.filter {
                vec![Ability::Lock]
            } else {
                Vec::new()
            },
            locked: state.locked,
            home_address: None,
            clicks_refused: self.clicks_refused,
            looked: self.known.looked,
            trouble: self.known.trouble.clone(),
            registries: policy.map(|p| p.registries.clone()).unwrap_or_default(),
            devices: policy.map(|p| p.devices.clone()),
            more_devices: policy.map(|p| p.more_devices.clone()).unwrap_or_default(),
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
        self.seen_file = Some(self.files().digest());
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

/// One app as the report says it (C6 6). An app of 0.1.0 has one container with its own name. One that has never run
/// has none, and is left out, as 0.1.0 did.
fn report_app(
    app: &AppState,
    now: Option<&Running>,
    (cpu_millis, memory_mb): (u32, u32),
    at: u64,
    today: Option<Today<'_>>,
) -> Option<App> {
    let runs = app.runs.first()?;
    // systemd calls an app that was told to stop `failed` when its program says so on the way out.
    let state = match now.map(|now| now.state) {
        Some("running") => State::Running,
        Some("starting") => State::Starting,
        _ if app.stopped => State::Stopped,
        _ => State::Failed,
    };
    let since = now.map_or(at, |now| now.since);
    let container = Container {
        name: runs.container.clone(),
        state,
        since,
        restarts: now.map_or(0, |now| now.restarts),
        cpu_millis,
        memory_mb,
        source: runs.source.clone(),
        tag: runs.tag.clone(),
        digest: runs.digest,
    };
    let of_today = today.as_ref();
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
        containers: vec![container],
        ports: app.ports.clone(),
        open: None,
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
