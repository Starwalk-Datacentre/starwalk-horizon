//! What the sockets of the helper have in common, whatever is asked on them (contract C10 3 and 4.5): who may
//! connect, how many, how long, one request at a time, and how often.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{RecvFlags, recv};
use sw_docs::ErrorDoc;
use sw_frame::{Deadline, ERROR_TYPE, Frame, OK_TYPE, ReadError, Table};

use crate::system::System;

const QUIET: Duration = Duration::from_secs(30);
const BODY: Duration = Duration::from_secs(10);
/// Two seconds (C5 10). The agent holds to them, and what it sends may come a little sooner after the last.
const BETWEEN_LOGS: Duration = Duration::from_millis(1900);
/// Five minutes (C5 10), a little less for the same reason.
const BETWEEN_LOOKS: Duration = Duration::from_secs(290);
/// The filter has to be back within 10 seconds (C9 9.4), and a look at many apps takes a moment too.
const WALLS: Duration = Duration::from_secs(5);
/// As often as the monitor looks at the apps.
const NIGHT: Duration = Duration::from_secs(10);
const WRITE: Duration = Duration::from_secs(10);
const MINUTE: Duration = Duration::from_secs(60);

/// The two waits of a connection that C10 4.5 sets, and those between two logs and two looks for versions. Tests make them short.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// A connection that says nothing for this long is closed.
    pub quiet: Duration,
    /// A body must arrive within this after its header.
    pub body: Duration,
    /// From the beginning of one reading of a log to the next.
    pub logs: Duration,
    /// From one look for versions that somebody asked for to the next.
    pub looks: Duration,
    /// From one look at what stands around the apps to the next (C9 9.4).
    pub walls: Duration,
    /// From one look at the hour to the next, for what apps do by themselves at night (C2 9.5).
    pub night: Duration,
}

impl Default for Timing {
    fn default() -> Timing {
        Timing {
            quiet: QUIET,
            body: BODY,
            logs: BETWEEN_LOGS,
            looks: BETWEEN_LOOKS,
            walls: WALLS,
            night: NIGHT,
        }
    }
}

/// The calls of the last minute, by what is counted.
#[derive(Debug, Default)]
pub(crate) struct Rates {
    calls: HashMap<&'static str, VecDeque<Instant>>,
}

impl Rates {
    /// Counts one call of `what` if fewer than `most` were made in the last minute.
    pub(crate) fn take(&mut self, what: &'static str, most: usize, now: Instant) -> bool {
        let times = self.calls.entry(what).or_default();
        while times
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= MINUTE)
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

/// A helper that is serving.
pub struct Handle {
    /// Set when the doors close.
    pub(crate) stop: Arc<AtomicBool>,
    /// Tells the writer to end after its command.
    pub(crate) end: Box<dyn Fn() + Send>,
    /// The writer.
    pub(crate) writer: JoinHandle<()>,
    /// The doors and the monitor.
    pub(crate) others: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handle").finish_non_exhaustive()
    }
}

impl Handle {
    /// Stops accepting, lets the writer finish its command and leaves open records open
    /// (C10 5 rule 7).
    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        (self.end)();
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

/// One socket: who may call, and what answers.
pub(crate) struct Socket {
    /// The only user who is answered.
    pub(crate) allowed: u32,
    /// The most connections at a time.
    pub(crate) most: usize,
    /// The frames that may come.
    pub(crate) table: Table,
    /// The two waits.
    pub(crate) timing: Timing,
    /// The system, which knows who a caller is.
    pub(crate) system: Arc<dyn System>,
    /// Where log lines go.
    pub(crate) log: fn(&str),
    /// Answers one request.
    pub(crate) answer: Answers,
}

/// What answers a request: the parts of an `OK`, or the code of an `ERROR`.
pub(crate) type Answers = Box<dyn Fn(Frame) -> Result<Vec<Vec<u8>>, &'static str> + Send + Sync>;

/// Serves a socket on a thread of its own until `stop` is set.
pub(crate) fn open(
    listener: UnixListener,
    socket: Socket,
    stop: Arc<AtomicBool>,
) -> io::Result<JoinHandle<()>> {
    listener.set_nonblocking(true)?;
    thread::Builder::new()
        .name("starwalk-accept".to_owned())
        .spawn(move || accept(&listener, &Arc::new(socket), &stop))
}

fn accept(listener: &UnixListener, socket: &Arc<Socket>, stop: &AtomicBool) {
    let open = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::SeqCst) {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait_for_a_caller(listener);
                continue;
            }
            Err(error) => {
                (socket.log)(&format!("cannot accept: {error}"));
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        // Another user is closed with no answer.
        if socket.system.peer_uid(&stream) != Some(socket.allowed) {
            (socket.log)("denied: a caller of the wrong user");
            continue;
        }
        if open.fetch_add(1, Ordering::SeqCst) >= socket.most {
            open.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let socket = socket.clone();
        let count = open.clone();
        let started = thread::Builder::new()
            .name("starwalk-reader".to_owned())
            .spawn(move || {
                connection(stream, &socket);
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
fn connection(mut stream: UnixStream, socket: &Socket) {
    if stream.set_nonblocking(false).is_err() || stream.set_write_timeout(Some(WRITE)).is_err() {
        return;
    }
    loop {
        if stream.set_read_timeout(Some(socket.timing.quiet)).is_err() {
            return;
        }
        let pending = match sw_frame::read_header(&mut stream, &socket.table) {
            Ok(pending) => pending,
            Err(ReadError::Refused(why)) => {
                let _ = send(&mut stream, &error_frame(why.as_str()));
                return;
            }
            Err(ReadError::Closed | ReadError::Io(_)) => return,
        };
        // The whole body in time, not only each piece of it (C10 4.5).
        let mut limited = Deadline::new(&mut stream, socket.timing.body);
        let Ok(frame) = pending.read_body(&mut limited) else {
            return;
        };
        if stream.set_write_timeout(Some(WRITE)).is_err() {
            return;
        }
        if sent_more(&stream) {
            return;
        }
        let answer = match (socket.answer)(frame) {
            Ok(parts) => Frame::new(OK_TYPE, parts),
            Err(code) => error_frame(code),
        };
        if send(&mut stream, &answer).is_err() {
            return;
        }
    }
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
