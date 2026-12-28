//! The two sockets (contract C10 3, 4 and 5): the call document, the limits and the rates. The readers
//! answer what only reads, and hand everything else to the writer.

use std::io;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use sw_docs::hcall::Direction;
use sw_docs::v2::click::Target;
use sw_docs::v2::facts::Facts;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::wire::Read;
use sw_docs::wire::WorkKind;
use sw_frame::Frame;
use sw_policy::Code;

use crate::chain::JournalView;
use crate::doors::{self, Rates, Socket};
pub use crate::doors::{Handle, Timing};
use crate::facts::{self, Asker};
use crate::layout::Layout;
use crate::lists;
use crate::night::HOURS;
use crate::plan;
use crate::runs::Runs;
use crate::store::{self, Loaded};
use crate::system::System;
use crate::versions::{Looker, Patient, Registry};
use crate::writer::{
    ACTION_LIMIT, Answer, Command, Parts, QUEUE, Reply, Sent, Table, Writer, empty_call,
};

/// The limits of C10 4.5.
mod limits {
    use std::time::Duration;

    pub(super) const AGENT_CONNECTIONS: usize = 8;
    pub(super) const ROOT_CONNECTIONS: usize = 2;
    pub(super) const REPORT: Duration = Duration::from_secs(3);
    pub(super) const CLICK: Duration = Duration::from_secs(2);
    /// A log is read for at most 5 seconds, and its answer is there within 6 (C10 5).
    pub(super) const SIGN_LOGS: Duration = Duration::from_secs(1);
    /// All that comes after the registry's last answer.
    pub(super) const SIGN_FACTS: Duration = Duration::from_secs(1);
    /// A look that takes longer goes on, and a later report says what it found.
    pub(super) const LOOK: Duration = Duration::from_secs(9);
    pub(super) const OTHER: Duration = Duration::from_secs(10);
    pub(super) const DECIDE_A_MINUTE: usize = 60;
    pub(super) const REPORT_A_MINUTE: usize = 40;
    pub(super) const LOOK_A_MINUTE: usize = 60;
    pub(super) const ROOT_A_MINUTE: usize = 30;
    /// The questions about an image (C5 10).
    pub(super) const IMAGES_A_MINUTE: usize = 30;
}

/// How long between two looks of the monitor (C10 5).
const MONITOR: Duration = Duration::from_secs(10);
/// How long between two looks at the files of the logs (C9 9.2 point 7).
const NAMES: Duration = Duration::from_secs(1);

/// What the helper is served with.
pub struct Options {
    /// Where the files are.
    pub layout: Layout,
    /// Where the units of 0.1.0 are: `/etc/systemd/user`.
    pub units: PathBuf,
    /// The system.
    pub system: Arc<dyn System>,
    /// What runs.
    pub runs: Arc<dyn Runs>,
    /// Who asks the registries.
    pub registry: Arc<dyn Registry>,
    /// The version of this build.
    pub version: (u16, u16, u16),
    /// Where log lines go.
    pub log: fn(&str),
    /// How long a connection may be quiet, and a body may take.
    pub timing: Timing,
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}

/// What every connection shares.
struct Shared {
    journal: Arc<JournalView>,
    commands: SyncSender<Command>,
    rates: Mutex<Rates>,
    table: Arc<Mutex<Table>>,
    layout: Layout,
    units: PathBuf,
    runs: Arc<dyn Runs>,
    registry: Arc<dyn Registry>,
    system: Arc<dyn System>,
    /// The reading of a log that runs now, or when the last one began.
    reading: Mutex<Reading>,
    between_logs: Duration,
    /// The way to the looker, and when somebody last asked for a look.
    looks: SyncSender<Reply>,
    looked: Mutex<Option<Instant>>,
    between_looks: Duration,
    log: fn(&str),
}

/// One log is read at a time (C5 10).
#[derive(Default)]
struct Reading {
    runs: bool,
    began: Option<Instant>,
}

/// The turn to read a log. It ends when this is dropped.
struct Turn<'a>(&'a Shared);

impl Turn<'_> {
    fn take(shared: &Shared) -> Option<Turn<'_>> {
        let mut reading = shared.reading.lock().ok()?;
        let soon = reading
            .began
            .is_some_and(|began| began.elapsed() < shared.between_logs);
        if reading.runs || soon {
            return None;
        }
        *reading = Reading {
            runs: true,
            began: Some(Instant::now()),
        };
        Some(Turn(shared))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Ok(mut reading) = self.0.reading.lock() {
            reading.runs = false;
        }
    }
}

/// Keeps the log before the one in use, of every app.
fn name_logs(runs: &dyn Runs, table: &Mutex<Table>) {
    let known = table.lock().map(|t| t.known.clone()).unwrap_or_default();
    known.iter().for_each(|spot| runs.name_logs(spot));
}

/// One look of the monitor. Says whether it counts for the apps: not when an action ended in the meantime. `between` is
/// called before each app, because a look at many of them takes a while.
fn look(
    system: &dyn System,
    runs: &dyn Runs,
    table: &Mutex<Table>,
    between: &mut dyn FnMut(),
) -> bool {
    let clock = system.clock_synced();
    let facts = system.facts();
    let (known, ended) = table
        .lock()
        .map(|t| (t.known.clone(), t.ended))
        .unwrap_or_default();
    let apps = known
        .into_iter()
        .map(|spot| {
            between();
            let now = runs.look(&spot);
            (spot.app, now)
        })
        .collect();
    let Ok(mut table) = table.lock() else {
        return true;
    };
    table.clock_synced = clock;
    table.facts = Some(facts);
    let counts = table.ended == ended;
    if counts {
        table.apps = apps;
    }
    counts
}

/// Looks after what stands around the apps (C9 9.3 and 9.4).
fn walls(runs: &dyn Runs, table: &Mutex<Table>) {
    let (memory, order) = table
        .lock()
        .map(|t| {
            let memory = t.facts.as_ref().map_or(0, |facts| facts.memory_mb);
            (memory, t.order.clone())
        })
        .unwrap_or_default();
    let walls = runs.walls(memory, &order);
    if let Ok(mut table) = table.lock() {
        table.walls = walls;
    }
}

/// Starts the writer, the monitor and the two sockets. The state is read and reconciled, and every app was looked at
/// once, before either socket is served.
///
/// # Errors
/// The writer could not start, or a thread could not.
pub fn serve(options: Options, agent: UnixListener, root: UnixListener) -> io::Result<Handle> {
    let (commands, receiver) = mpsc::sync_channel(QUEUE);
    let units = options.units.clone();
    let table = Arc::new(Mutex::new(Table::default()));
    let (writer, journal) = Writer::start(Parts {
        layout: options.layout.clone(),
        units: options.units,
        system: options.system.clone(),
        runs: options.runs.clone(),
        table: table.clone(),
        version: options.version,
        commands: commands.clone(),
        log: options.log,
    })?;
    look(
        options.system.as_ref(),
        options.runs.as_ref(),
        &table,
        &mut || {},
    );
    walls(options.runs.as_ref(), &table);
    let stop = Arc::new(AtomicBool::new(false));
    let writer = thread::Builder::new()
        .name("starwalk-writer".to_owned())
        .spawn(move || writer.run(&receiver))?;
    let (looks, asked) = mpsc::sync_channel(limits::AGENT_CONNECTIONS);
    let registry: Arc<dyn Registry> = Arc::new(Patient {
        registry: options.registry,
        system: options.system.clone(),
        limits: Mutex::default(),
    });
    let looker = Looker {
        registry: registry.clone(),
        system: options.system.clone(),
        commands: commands.clone(),
        stop: stop.clone(),
        log: options.log,
    };
    looker.start(asked)?;
    let shared = Arc::new(Shared {
        journal,
        commands: commands.clone(),
        rates: Mutex::new(Rates::default()),
        table: table.clone(),
        layout: options.layout.clone(),
        units,
        runs: options.runs.clone(),
        registry,
        system: options.system.clone(),
        reading: Mutex::default(),
        between_logs: options.timing.logs,
        looks,
        looked: Mutex::default(),
        between_looks: options.timing.looks,
        log: options.log,
    });
    let mut others = Vec::new();
    for (listener, table, allowed, most) in [
        (
            agent,
            sw_frame::v2::AGENT_DOOR,
            options.layout.agent.uid,
            limits::AGENT_CONNECTIONS,
        ),
        (
            root,
            sw_frame::v2::ROOT_DOOR,
            options.layout.root.uid,
            limits::ROOT_CONNECTIONS,
        ),
    ] {
        let shared = shared.clone();
        let socket = Socket {
            allowed,
            most,
            table,
            timing: options.timing,
            system: options.system.clone(),
            log: options.log,
            answer: Box::new(move |frame| request(frame, &shared)),
        };
        others.push(doors::open(listener, socket, stop.clone())?);
    }
    let nights = commands.clone();
    let (system, runs, monitor_stop) = (options.system, options.runs, stop.clone());
    others.push(
        thread::Builder::new()
            .name("starwalk-monitor".to_owned())
            .spawn(move || {
                let mut next = Instant::now() + MONITOR;
                let mut next_walls = Instant::now() + options.timing.walls;
                let mut next_night = Instant::now();
                let mut next_names = Instant::now();
                let mut names = || {
                    if Instant::now() >= next_names {
                        name_logs(runs.as_ref(), &table);
                        next_names = Instant::now() + NAMES;
                    }
                };
                while !monitor_stop.load(Ordering::SeqCst) {
                    names();
                    if Instant::now() >= next_walls {
                        walls(runs.as_ref(), &table);
                        next_walls = Instant::now() + options.timing.walls;
                    }
                    if Instant::now() >= next_night {
                        if system.hour().is_some_and(|hour| HOURS.contains(&hour)) {
                            // When the writer has too much to do, the next one comes soon.
                            let _ = nights.try_send(Command::Night);
                        }
                        next_night = Instant::now() + options.timing.night;
                    }
                    if Instant::now() >= next
                        && look(system.as_ref(), runs.as_ref(), &table, &mut names)
                    {
                        next = Instant::now() + MONITOR;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            })?,
    );
    Ok(Handle {
        stop,
        end: Box::new(move || {
            let _ = commands.send(Command::Stop);
        }),
        writer,
        others,
    })
}

fn counted(shared: &Shared, verb: Verb) -> Result<(), &'static str> {
    let (what, most) = match verb {
        Verb::Decide => ("decide", limits::DECIDE_A_MINUTE),
        Verb::Report => ("report", limits::REPORT_A_MINUTE),
        Verb::Find | Verb::Receipts => ("look", limits::LOOK_A_MINUTE),
        // The limits of clicks are a part of the decision (C2 9.4), so that stopping an app is never held back.
        Verb::Click | Verb::Logs | Verb::Facts | Verb::Look => return Ok(()),
        _ => ("root", limits::ROOT_A_MINUTE),
    };
    let mut rates = shared.rates.lock().map_err(|_| "internal")?;
    rates
        .take(what, most, Instant::now())
        .then_some(())
        .ok_or("busy")
}

/// Hands a command to the writer without waiting for room in its queue, and waits for its answer.
fn ask<T>(
    shared: &Shared,
    within: Duration,
    command: impl FnOnce(mpsc::Sender<Result<T, &'static str>>) -> Command,
) -> Result<T, &'static str> {
    let (reply, answer) = mpsc::channel();
    shared
        .commands
        .try_send(command(reply))
        .map_err(|error| match error {
            TrySendError::Full(_) => "busy",
            TrySendError::Disconnected(_) => "internal",
        })?;
    answer.recv_timeout(within).map_err(|error| match error {
        mpsc::RecvTimeoutError::Timeout => "busy",
        mpsc::RecvTimeoutError::Disconnected => "internal",
    })?
}

/// Reads the call document, checks it against the verb, counts it and answers.
fn request(frame: Frame, shared: &Shared) -> Answer {
    let verb = Verb::from_type(frame.ftype).ok_or("bad_format")?;
    let mut parts = frame.parts.into_iter();
    let first = parts.next().ok_or("bad_format")?;
    let call =
        Hcall::parse(&first, verb, Direction::Request).map_err(|r| Code::from(r).as_str())?;
    counted(shared, verb)?;
    let mut rest: Vec<Vec<u8>> = parts.collect();
    let other = limits::OTHER;
    match verb {
        Verb::Find => {
            let digest = call.digest.ok_or("bad_format")?;
            let found = shared.journal.find(&digest).map_err(|_| "internal")?;
            let (receipt, signature) = found.ok_or("not_found")?;
            Ok(vec![empty_call(), receipt, signature])
        }
        Verb::Receipts => receipts(&call, shared),
        Verb::Decide => {
            let kind = call.kind.as_deref().and_then(WorkKind::from_word);
            let kind = kind.ok_or("bad_format")?;
            let with = call.parts.ok_or("bad_format")?;
            let sent = Sent::of(&with, rest).ok_or("bad_format")?;
            ask(shared, other, |reply| Command::Decide { kind, sent, reply })
        }
        Verb::Click => {
            let click = rest.pop().ok_or("bad_format")?;
            ask(shared, limits::CLICK, |reply| Command::Click {
                click,
                reply,
            })
        }
        Verb::Report => {
            let cert_expires = call.cert_expires.ok_or("bad_format")?;
            ask(shared, limits::REPORT, |reply| Command::Report {
                cert_expires,
                reply,
            })
        }
        Verb::InstallBundle => {
            let signatures = rest.split_off(1);
            let policy = rest.pop().ok_or("bad_format")?;
            ask(shared, other, |reply| Command::InstallBundle {
                policy,
                signatures,
                reply,
            })
        }
        Verb::Act => {
            let verb = call.verb.ok_or("bad_format")?;
            // The writer ends every action in this time, so this waits for the end and not for the clock.
            ask(shared, ACTION_LIMIT + other, |reply| Command::Act {
                verb,
                target: call.target,
                reply,
            })
        }
        Verb::Reload => ask(shared, other, |reply| Command::Reload { reply }),
        Verb::EnrolBegin => {
            let node = call.node.ok_or("bad_format")?;
            let replace = call.replace.unwrap_or(false);
            ask(shared, other, |reply| Command::EnrolBegin {
                node,
                replace,
                reply,
            })
        }
        Verb::EnrolFinish => {
            let owner = call.owner.ok_or("bad_format")?;
            ask(shared, other, |reply| Command::EnrolFinish {
                owner,
                parts: rest,
                reply,
            })
        }
        Verb::Key => ask(shared, other, |reply| Command::Key { reply }),
        Verb::Rules => {
            let rule = call.rule.ok_or("bad_format")?;
            ask(shared, other, |reply| Command::Rules { rule, reply })
        }
        Verb::Apps => {
            let here = here(shared)?;
            let table = shared.table.lock().map_err(|_| "internal")?;
            let docker = table.facts.as_ref().is_some_and(|facts| facts.docker);
            let list = lists::apps(&here, &table.apps, &table.walls, docker);
            Ok(vec![empty_call(), list.into_bytes()])
        }
        Verb::Export => {
            let Target::App(name) = call.target else {
                return Err("bad_format");
            };
            let mut here = here(shared)?;
            let app = here.apps.remove(&name).filter(|app| app.removed.is_none());
            let mut app = app.ok_or("unknown_app")?;
            if let Some(approved) = here.approved.get(&name) {
                app.ports = plan::named(&approved.deploy, &app.ports);
            }
            let limits = store::limits(&shared.units, &app);
            Ok(vec![
                empty_call(),
                lists::compose(&app, limits).into_bytes(),
            ])
        }
        Verb::Logs => logs(&call, &first, shared),
        Verb::Look => look_for_versions(shared),
        Verb::Facts => facts(&rest.pop().ok_or("bad_format")?, shared),
    }
}

/// The apps as the state has them now, and those whose file is damaged.
fn here(shared: &Shared) -> Result<Loaded, &'static str> {
    store::apps(&shared.layout, shared.log).map_err(|error| {
        (shared.log)(&format!("cannot read the apps: {error}"));
        "internal"
    })
}

/// C6 7.1: a part of this program reads the files as the app's user, its answer is checked here, and the writer signs.
fn logs(call: &Hcall, question: &[u8], shared: &Shared) -> Answer {
    // What runs in Docker is not known here yet.
    let Target::App(name) = &call.target else {
        return Err("not_found");
    };
    let here = here(shared)?;
    let app = here.apps.get(name).ok_or("not_found")?;
    // An app of which only the first try is there, and failed, has nothing else. One that was removed has that too.
    let failed = if call.lines.failed {
        shared.runs.failed_ones(&app.user)
    } else {
        Vec::new()
    };
    if app.removed.is_some() && failed.is_empty() {
        return Err("not_found");
    }
    // An app of 0.1.0 has one container with its own name (C6 6).
    let mut containers: Vec<String> = if app.form == 1 {
        vec![app.app.clone()]
    } else {
        app.runs.iter().map(|runs| runs.container.clone()).collect()
    };
    for container in failed {
        if !containers.contains(&container) {
            containers.push(container);
        }
    }
    if let Some(only) = &call.container {
        containers.retain(|container| container == only);
        if containers.is_empty() {
            return Err("not_found");
        }
    }
    let turn = Turn::take(shared).ok_or("busy")?;
    let names: Vec<&str> = containers.iter().map(String::as_str).collect();
    let raw = shared
        .runs
        .read_log(&app.user, app.form, &names, question)
        .ok_or("internal")?;
    drop(turn);
    let (header, body) = crate::logs::checked(&raw, call, &containers).map_err(|code| {
        (shared.log)(&format!("{name}: the reader of its log said {code}"));
        "internal"
    })?;
    let mut answer = ask(shared, limits::SIGN_LOGS, |reply| Command::Logs {
        header: Box::new(header),
        reply,
    })?;
    answer.push(body);
    Ok(answer)
}

/// C6 7.2: what an image is today. Horizon names the image and the tag, and nothing else. Whether its registry is asked,
/// and where, the rules of this server say.
fn facts(question: &[u8], shared: &Shared) -> Answer {
    let began = Instant::now();
    let read = Read::parse(question).map_err(|refusal| Code::from(refusal).as_str())?;
    let Some((source, asked)) = read.image else {
        (shared.log)(&format!("{} is not built yet", read.kind.as_str()));
        return Err("internal");
    };
    let mut rates = shared.rates.lock().map_err(|_| "internal")?;
    let counts = rates.take("image", limits::IMAGES_A_MINUTE, began);
    drop(rates);
    counts.then_some(()).ok_or("busy")?;
    let place = ask(shared, limits::SIGN_FACTS, |reply| Command::Where {
        source: source.clone(),
        reply,
    })?;
    let found = match place {
        None => Err(Code::PolicyDenied.as_str().to_owned()),
        Some(from) => {
            let asker = Asker {
                registry: shared.registry.as_ref(),
                from: &from,
                until: began + facts::WITHIN,
            };
            let now = shared.system.now();
            let found = asker.image(&asked, now).map(|mut image| {
                image.first_seen =
                    facts::first_seen(&shared.layout, &source, &image, now, shared.log);
                Box::new(image)
            });
            found.map_err(|outcome| outcome.as_str().to_owned())
        }
    };
    let facts = Facts {
        // The writer puts the name and the time in.
        node: String::new(),
        id: read.id,
        time: 0,
        source,
        asked,
        found,
    };
    ask(shared, limits::SIGN_FACTS, |reply| Command::Facts {
        facts: Box::new(facts),
        reply,
    })
}

/// C10 5.1: has the looker ask the registries now. The next report says what it found.
fn look_for_versions(shared: &Shared) -> Answer {
    let mut looked = shared.looked.lock().map_err(|_| "internal")?;
    if looked.is_some_and(|at| at.elapsed() < shared.between_looks) {
        return Err("busy");
    }
    let (reply, answer) = mpsc::channel();
    shared.looks.try_send(reply).map_err(|_| "busy")?;
    *looked = Some(Instant::now());
    drop(looked);
    answer.recv_timeout(limits::LOOK).map_err(|_| "busy")?
}

fn receipts(call: &Hcall, shared: &Shared) -> Answer {
    let epoch = call.epoch.ok_or("bad_format")?;
    let rseq = call.rseq.ok_or("bad_format")?;
    let (epoch, rseq, pairs) = shared.journal.after(epoch, rseq).map_err(|_| "internal")?;
    let position = Hcall {
        epoch: Some(epoch),
        rseq: Some(rseq),
        ..Hcall::default()
    };
    let position = position.to_bytes(Verb::Receipts, Direction::Answer);
    let mut answer = vec![position.map_err(|_| "internal")?];
    for (receipt, signature) in pairs {
        answer.extend([receipt, signature]);
    }
    Ok(answer)
}
