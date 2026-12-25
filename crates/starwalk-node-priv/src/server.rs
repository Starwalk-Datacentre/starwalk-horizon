//! The two sockets (contract C10 3, 4 and 5): the peer check, the frame checks, the call document,
//! the limits and the rates. One thread accepts on each socket and one reads each connection. The
//! readers answer what only reads, and hand everything else to the writer.

use std::io;
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use sw_docs::hcall::{Direction, Hcall, Verb};
use sw_docs::wire::WorkKind;
use sw_frame::Frame;
use sw_policy::Code;

use crate::actions::Actions;
use crate::chain::JournalView;
use crate::doors::{self, Rates, Socket};
pub use crate::doors::{Handle, Timing};
use crate::layout::Layout;
use crate::system::System;
use crate::writer::{Answer, Command, Parts, QUEUE, Table, Writer};

/// The limits of C10 4.5.
mod limits {
    use std::time::Duration;

    pub(super) const AGENT_CONNECTIONS: usize = 8;
    pub(super) const ROOT_CONNECTIONS: usize = 2;
    pub(super) const REPORT: Duration = Duration::from_secs(3);
    pub(super) const LOGS: Duration = Duration::from_secs(6);
    pub(super) const OTHER: Duration = Duration::from_secs(10);
    pub(super) const BETWEEN_LOGS: Duration = Duration::from_secs(2);
    pub(super) const DECIDE_A_MINUTE: usize = 10;
    pub(super) const REPORT_A_MINUTE: usize = 12;
    pub(super) const LOOK_A_MINUTE: usize = 60;
    pub(super) const ROOT_A_MINUTE: usize = 30;
}

/// The seconds that a `since` may lie back (C10 4.3).
const SEVEN_DAYS: u64 = 7 * 24 * 60 * 60;

/// How long between two looks of the monitor (C10 5).
const MONITOR: Duration = Duration::from_secs(10);

/// What the helper is served with.
pub struct Options {
    /// Where the files are.
    pub layout: Layout,
    /// The system.
    pub system: Arc<dyn System>,
    /// What runs.
    pub actions: Arc<dyn Actions>,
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
    layout: Layout,
    system: Arc<dyn System>,
    actions: Arc<dyn Actions>,
    journal: Arc<JournalView>,
    commands: SyncSender<Command>,
    rates: Mutex<Rates>,
    logs: Mutex<LastLogs>,
}

/// The one fetch of logs that runs at a time.
#[derive(Debug, Default)]
struct LastLogs {
    running: bool,
    ended: Option<Instant>,
}

fn look(system: &dyn System, actions: &dyn Actions, table: &Mutex<Table>) {
    let clock = system.clock_synced();
    let facts = system.facts();
    let known = table.lock().map(|t| t.known.clone()).unwrap_or_default();
    let apps = known
        .into_iter()
        .filter_map(|(name, user)| actions.observe(&name, &user).map(|r| (name, r)))
        .collect();
    if let Ok(mut table) = table.lock() {
        table.clock_synced = clock;
        table.facts = Some(facts);
        table.apps = apps;
    }
}

/// Starts the writer, the monitor and the two sockets. The state is read and reconciled before
/// either socket is served.
///
/// # Errors
/// The writer could not start, or a thread could not.
pub fn serve(options: Options, agent: UnixListener, root: UnixListener) -> io::Result<Handle> {
    let (commands, receiver) = mpsc::sync_channel(QUEUE);
    let table = Arc::new(Mutex::new(Table::default()));
    look(options.system.as_ref(), options.actions.as_ref(), &table);
    let (writer, journal) = Writer::start(Parts {
        layout: options.layout.clone(),
        system: options.system.clone(),
        actions: options.actions.clone(),
        table: table.clone(),
        version: options.version,
        commands: commands.clone(),
        log: options.log,
    })?;
    let stop = Arc::new(AtomicBool::new(false));
    let writer = thread::Builder::new()
        .name("starwalk-writer".to_owned())
        .spawn(move || writer.run(&receiver))?;
    let shared = Arc::new(Shared {
        layout: options.layout,
        system: options.system.clone(),
        actions: options.actions.clone(),
        journal,
        commands: commands.clone(),
        rates: Mutex::new(Rates::default()),
        logs: Mutex::new(LastLogs::default()),
    });
    let mut others = Vec::new();
    let (agent_uid, root_uid) = (shared.layout.agent.uid, shared.layout.root.uid);
    for (listener, table, allowed, most) in [
        (
            agent,
            sw_frame::AGENT_DOOR,
            agent_uid,
            limits::AGENT_CONNECTIONS,
        ),
        (
            root,
            sw_frame::ROOT_DOOR,
            root_uid,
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
    let (system, actions) = (options.system, options.actions);
    let monitor_stop = stop.clone();
    others.push(
        thread::Builder::new()
            .name("starwalk-monitor".to_owned())
            .spawn(move || {
                let mut last = Instant::now();
                while !monitor_stop.load(Ordering::SeqCst) {
                    if last.elapsed() >= MONITOR {
                        look(system.as_ref(), actions.as_ref(), &table);
                        last = Instant::now();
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

fn wait(receiver: &Receiver<Answer>, within: Duration) -> Result<Vec<Vec<u8>>, &'static str> {
    match receiver.recv_timeout(within) {
        Ok(Answer::Ok(parts)) => Ok(parts),
        Ok(Answer::Error(code)) => Err(code),
        Err(mpsc::RecvTimeoutError::Timeout) => Err("busy"),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err("internal"),
    }
}

/// Hands a command to the writer without waiting for room in its queue.
fn hand(shared: &Shared, command: Command) -> Result<(), &'static str> {
    shared
        .commands
        .try_send(command)
        .map_err(|error| match error {
            TrySendError::Full(_) => "busy",
            TrySendError::Disconnected(_) => "internal",
        })
}

fn counted(shared: &Shared, verb: Verb) -> Result<(), &'static str> {
    let (what, most) = match verb {
        Verb::Decide => ("decide", limits::DECIDE_A_MINUTE),
        Verb::Report => ("report", limits::REPORT_A_MINUTE),
        Verb::Find | Verb::Receipts => ("look", limits::LOOK_A_MINUTE),
        Verb::Logs => return Ok(()),
        Verb::EnrolBegin | Verb::EnrolFinish | Verb::InstallBundle | Verb::Reload | Verb::Key => {
            ("root", limits::ROOT_A_MINUTE)
        }
    };
    let mut rates = shared.rates.lock().map_err(|_| "internal")?;
    rates
        .take(what, most, Instant::now())
        .then_some(())
        .ok_or("busy")
}

/// Reads the call document, checks it against the verb, counts it and answers.
fn request(frame: Frame, shared: &Shared) -> Result<Vec<Vec<u8>>, &'static str> {
    let verb = Verb::from_type(frame.ftype).ok_or("bad_format")?;
    let mut parts = frame.parts.into_iter();
    let first = parts.next().ok_or("bad_format")?;
    let call = Hcall::parse(&first).map_err(|r| Code::from(r).as_str())?;
    call.check(verb, Direction::Request)
        .map_err(|r| Code::from(r).as_str())?;
    counted(shared, verb)?;
    let rest: Vec<Vec<u8>> = parts.collect();
    let (reply, answer) = mpsc::channel();
    match verb {
        Verb::Find => {
            let digest = call.digest.ok_or("bad_format")?;
            let found = shared.journal.find(&digest).map_err(|_| "internal")?;
            let (receipt, signature) = found.ok_or("not_found")?;
            Ok(vec![empty_call(), receipt, signature])
        }
        Verb::Receipts => {
            let (epoch, rseq) = (
                call.epoch.ok_or("bad_format")?,
                call.rseq.ok_or("bad_format")?,
            );
            let (epoch, rseq, pairs) = shared.journal.after(epoch, rseq).map_err(|_| "internal")?;
            let position = Hcall {
                epoch: Some(epoch),
                rseq: Some(rseq),
                ..Hcall::default()
            };
            let mut answer = vec![position.to_bytes().map_err(|_| "internal")?];
            for (receipt, signature) in pairs {
                answer.push(receipt);
                answer.push(signature);
            }
            Ok(answer)
        }
        Verb::Logs => logs(call, shared),
        Verb::Decide => {
            let kind = match call.kind.as_deref() {
                Some("intent") => WorkKind::Intent,
                Some("bundle") => WorkKind::Bundle,
                _ => return Err("bad_format"),
            };
            let mut rest = rest.into_iter();
            let item = rest.next().ok_or("bad_format")?;
            let signatures = rest.collect();
            hand(
                shared,
                Command::Decide {
                    kind,
                    item,
                    signatures,
                    reply,
                },
            )?;
            wait(&answer, limits::OTHER)
        }
        Verb::Report => {
            let cert_expires = call.cert_expires.ok_or("bad_format")?;
            hand(
                shared,
                Command::Report {
                    cert_expires,
                    reply,
                },
            )?;
            wait(&answer, limits::REPORT)
        }
        Verb::InstallBundle => {
            let mut rest = rest.into_iter();
            let policy = rest.next().ok_or("bad_format")?;
            let signatures = rest.collect();
            hand(
                shared,
                Command::InstallBundle {
                    policy,
                    signatures,
                    reply,
                },
            )?;
            wait(&answer, limits::OTHER)
        }
        Verb::Reload => {
            hand(shared, Command::Reload { reply })?;
            wait(&answer, limits::OTHER)
        }
        Verb::EnrolBegin => {
            let node = call.node.ok_or("bad_format")?;
            let replace = call.replace.unwrap_or(false);
            hand(
                shared,
                Command::EnrolBegin {
                    node,
                    replace,
                    reply,
                },
            )?;
            wait(&answer, limits::OTHER)
        }
        Verb::EnrolFinish => {
            let owner = call.owner.ok_or("bad_format")?;
            hand(
                shared,
                Command::EnrolFinish {
                    owner,
                    parts: rest,
                    reply,
                },
            )?;
            wait(&answer, limits::OTHER)
        }
        Verb::Key => {
            hand(shared, Command::Key { reply })?;
            wait(&answer, limits::OTHER)
        }
    }
}

fn empty_call() -> Vec<u8> {
    Hcall::default().to_bytes().unwrap_or_default()
}

/// C10 4.2 `logs`: one at a time, 2 seconds apart. The reader fetches and cleans, the writer
/// signs.
fn logs(call: Hcall, shared: &Shared) -> Result<Vec<Vec<u8>>, &'static str> {
    let id = call.id.ok_or("bad_format")?;
    let app = call.app.ok_or("bad_format")?;
    let lines = call.lines.unwrap_or(1000);
    let now = shared.system.now();
    let since = call.since.unwrap_or(now.saturating_sub(SEVEN_DAYS));
    if since < now.saturating_sub(SEVEN_DAYS) {
        return Err("bad_format");
    }
    {
        let mut logs = shared.logs.lock().map_err(|_| "internal")?;
        let soon = logs
            .ended
            .is_some_and(|t| t.elapsed() < limits::BETWEEN_LOGS);
        if logs.running || soon {
            return Err("busy");
        }
        logs.running = true;
    }
    let result = fetch_logs(id, app, lines, since, shared);
    if let Ok(mut logs) = shared.logs.lock() {
        logs.running = false;
        logs.ended = Some(Instant::now());
    }
    result
}

fn fetch_logs(
    id: String,
    app: String,
    lines: u32,
    since: u64,
    shared: &Shared,
) -> Result<Vec<Vec<u8>>, &'static str> {
    let started = Instant::now();
    let (reply, user) = mpsc::channel();
    hand(
        shared,
        Command::LogsTarget {
            app: app.clone(),
            reply,
        },
    )?;
    let user = user
        .recv_timeout(limits::LOGS)
        .map_err(|_| "busy")?
        .ok_or("not_found")?;
    let raw = shared.actions.logs(&app, &user, lines, since);
    let body = sw_journal::logs::clean(&raw);
    let (reply, answer) = mpsc::channel();
    hand(
        shared,
        Command::SignLogs {
            id,
            app,
            body,
            reply,
        },
    )?;
    wait(&answer, limits::LOGS.saturating_sub(started.elapsed()))
}
