//! The two sockets (contract C10 3, 4 and 5): the peer check, the frame checks, the call document,
//! the limits and the rates. One thread accepts on each socket and one reads each connection. The
//! readers answer what only reads, and hand everything else to the writer.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{RecvFlags, recv};
use sw_docs::hcall::{Direction, Hcall, Verb};
use sw_docs::wire::WorkKind;
use sw_docs::{Door, ErrorDoc};
use sw_frame::{Deadline, ERROR_TYPE, Frame, OK_TYPE, ReadError, Table as Frames};
use sw_policy::Code;

use crate::actions::Actions;
use crate::layout::Layout;
use crate::system::System;
use crate::writer::{Answer, Command, JournalView, Parts, QUEUE, Table, Writer};

/// The limits of C10 4.5.
mod limits {
    use std::time::Duration;

    pub(super) const AGENT_CONNECTIONS: usize = 8;
    pub(super) const ROOT_CONNECTIONS: usize = 2;
    pub(super) const QUIET: Duration = Duration::from_secs(30);
    pub(super) const BODY: Duration = Duration::from_secs(10);
    pub(super) const WRITE: Duration = Duration::from_secs(10);
    pub(super) const REPORT: Duration = Duration::from_secs(3);
    pub(super) const LOGS: Duration = Duration::from_secs(6);
    pub(super) const OTHER: Duration = Duration::from_secs(10);
    pub(super) const BETWEEN_LOGS: Duration = Duration::from_secs(2);
    pub(super) const MINUTE: Duration = Duration::from_secs(60);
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

/// The two waits of a connection that C10 4.5 sets. Tests make them short.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// A connection that says nothing for this long is closed.
    pub quiet: Duration,
    /// A body must arrive within this after its header.
    pub body: Duration,
}

impl Default for Timing {
    fn default() -> Timing {
        Timing {
            quiet: limits::QUIET,
            body: limits::BODY,
        }
    }
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}

/// The calls of the last minute, by what is counted.
#[derive(Debug, Default)]
struct Rates {
    calls: HashMap<&'static str, VecDeque<Instant>>,
    last_logs: Option<Instant>,
    logs_running: bool,
}

impl Rates {
    /// Counts one call of `what` if fewer than `most` were made in the last minute.
    fn take(&mut self, what: &'static str, most: usize, now: Instant) -> bool {
        let times = self.calls.entry(what).or_default();
        while times
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= limits::MINUTE)
        {
            times.pop_front();
        }
        if times.len() >= most {
            return false;
        }
        times.push_back(now);
        true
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
    log: fn(&str),
    timing: Timing,
}

/// A helper that is serving.
#[derive(Debug)]
pub struct Handle {
    stop: Arc<AtomicBool>,
    commands: SyncSender<Command>,
    writer: JoinHandle<()>,
    others: Vec<JoinHandle<()>>,
}

impl Handle {
    /// Stops accepting, lets the writer finish its command and leaves open records open
    /// (C10 5 rule 7).
    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.commands.send(Command::Stop);
        let _ = self.writer.join();
        for thread in self.others {
            let _ = thread.join();
        }
    }

    /// Serves until `asked` is set, as by SIGTERM, and then stops as [`Handle::stop`] does. It
    /// also returns if the writer ends on its own.
    pub fn serve_until(self, asked: &AtomicBool) {
        while !asked.load(Ordering::SeqCst) && !self.writer.is_finished() {
            thread::sleep(Duration::from_millis(100));
        }
        self.stop();
    }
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
        log: options.log,
        timing: options.timing,
    });
    let mut others = Vec::new();
    for (listener, door) in [(agent, Door::Agent), (root, Door::Root)] {
        listener.set_nonblocking(true)?;
        let shared = shared.clone();
        let stop = stop.clone();
        others.push(
            thread::Builder::new()
                .name("starwalk-accept".to_owned())
                .spawn(move || accept(&listener, door, &shared, &stop))?,
        );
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
        commands,
        writer,
        others,
    })
}

fn accept(listener: &UnixListener, door: Door, shared: &Arc<Shared>, stop: &AtomicBool) {
    let open = Arc::new(AtomicUsize::new(0));
    let most = match door {
        Door::Agent => limits::AGENT_CONNECTIONS,
        Door::Root => limits::ROOT_CONNECTIONS,
    };
    while !stop.load(Ordering::SeqCst) {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait_for_a_caller(listener);
                continue;
            }
            Err(error) => {
                (shared.log)(&format!("cannot accept: {error}"));
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        let allowed = match door {
            Door::Agent => shared.layout.agent.uid,
            Door::Root => shared.layout.root.uid,
        };
        // Another user is closed with no answer.
        if shared.system.peer_uid(&stream) != Some(allowed) {
            (shared.log)("denied: a caller of the wrong user");
            continue;
        }
        if open.fetch_add(1, Ordering::SeqCst) >= most {
            open.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let shared = shared.clone();
        let count = open.clone();
        let started = thread::Builder::new()
            .name("starwalk-reader".to_owned())
            .spawn(move || {
                connection(stream, door, &shared);
                count.fetch_sub(1, Ordering::SeqCst);
            });
        if started.is_err() {
            open.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Sleeps until someone connects, or a moment passes and `stop` is looked at again.
fn wait_for_a_caller(listener: &UnixListener) {
    let mut fds = [PollFd::new(listener, PollFlags::IN)];
    let moment = Timespec {
        tv_sec: 0,
        tv_nsec: 200_000_000,
    };
    if poll(&mut fds, Some(&moment)).is_err() {
        thread::sleep(Duration::from_millis(200));
    }
}

fn frames(door: Door) -> Frames {
    match door {
        Door::Agent => sw_frame::AGENT_DOOR,
        Door::Root => sw_frame::ROOT_DOOR,
    }
}

fn error_frame(code: &str) -> Frame {
    let body = ErrorDoc::new(code).to_bytes().unwrap_or_default();
    Frame::new(ERROR_TYPE, vec![body])
}

fn send(stream: &mut UnixStream, frame: &Frame) -> io::Result<()> {
    let bytes = frame
        .to_bytes()
        .map_err(|_| io::Error::other("an answer that does not fit a frame"))?;
    stream.write_all(&bytes)
}

/// True when the caller has sent more before it has its answer (C10 3.1).
fn sent_more(stream: &UnixStream) -> bool {
    let mut one = [0u8; 1];
    recv(stream, &mut one, RecvFlags::PEEK | RecvFlags::DONTWAIT).is_ok_and(|(got, _)| got > 0)
}

/// One request and its answer at a time, until the caller leaves or breaks a rule.
fn connection(mut stream: UnixStream, door: Door, shared: &Shared) {
    if stream.set_nonblocking(false).is_err()
        || stream.set_write_timeout(Some(limits::WRITE)).is_err()
    {
        return;
    }
    let table = frames(door);
    loop {
        if stream.set_read_timeout(Some(shared.timing.quiet)).is_err() {
            return;
        }
        let pending = match sw_frame::read_header(&mut stream, &table) {
            Ok(pending) => pending,
            Err(ReadError::Refused(why)) => {
                let _ = send(&mut stream, &error_frame(why.as_str()));
                return;
            }
            Err(ReadError::Closed | ReadError::Io(_)) => return,
        };
        // The whole body in time, not only each piece of it (C10 4.5).
        let mut limited = Deadline::new(&mut stream, shared.timing.body);
        let Ok(frame) = pending.read_body(&mut limited) else {
            return;
        };
        if stream.set_write_timeout(Some(limits::WRITE)).is_err() {
            return;
        }
        if sent_more(&stream) {
            return;
        }
        let answer = match request(frame, shared) {
            Ok(parts) => Frame::new(OK_TYPE, parts),
            Err(code) => error_frame(code),
        };
        if send(&mut stream, &answer).is_err() {
            return;
        }
    }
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
        let mut rates = shared.rates.lock().map_err(|_| "internal")?;
        let soon = rates
            .last_logs
            .is_some_and(|t| t.elapsed() < limits::BETWEEN_LOGS);
        if rates.logs_running || soon {
            return Err("busy");
        }
        rates.logs_running = true;
    }
    let result = fetch_logs(id, app, lines, since, shared);
    if let Ok(mut rates) = shared.rates.lock() {
        rates.logs_running = false;
        rates.last_logs = Some(Instant::now());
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

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::Rates;

    #[test]
    fn a_minute_is_counted_as_it_slides() {
        let mut rates = Rates::default();
        let start = Instant::now();
        for n in 0..10 {
            assert!(
                rates.take("decide", 10, start + Duration::from_secs(n)),
                "{n}"
            );
        }
        assert!(!rates.take("decide", 10, start + Duration::from_secs(59)));
        assert!(rates.take("decide", 10, start + Duration::from_secs(60)));
        assert!(!rates.take("decide", 10, start + Duration::from_secs(60)));
        assert!(rates.take("report", 10, start));
    }
}
