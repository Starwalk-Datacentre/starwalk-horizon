//! The three sockets (contract C10 3 and 8): the peer check, the frame checks, the call document, and the
//! answers. One thread accepts on each socket and one reads each connection. Every call runs inside
//! [`Issuer::handle`], which is where the rules of an operation are.
//!
//! The order of the checks is C10 3.2: the peer first, and a user that the socket does not list is closed with
//! no answer; then the header, before any body; then the body within 10 seconds; then the call document and the
//! keys that the operation takes; then who may ask, the rate and the work.

use std::io::{self, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{RecvFlags, recv};
use sw_docs::{ErrorDoc, Icall, Op};
use sw_frame::{Deadline, ERROR_TYPE, Frame, ISSUER_DOOR, OK_TYPE, ReadError};
use zeroize::Zeroize;

use crate::doors::{Door, Users, Who};
use crate::issuer::{Fail, Issuer, Reply};

/// The longest an answer is waited for on write.
const WRITE: Duration = Duration::from_secs(10);

/// Who is on the other end of a local socket. The issuer asks the system and never the caller.
pub trait Peers: Send + Sync + std::fmt::Debug {
    /// The user of the other end of a connection, or `None` if it cannot be told.
    fn uid(&self, stream: &UnixStream) -> Option<u32>;
}

/// The user that the system reports for the other end of a socket (`SO_PEERCRED`). Linux only: there the
/// issuer runs, and there the kernel fills it in.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct SocketPeers;

#[cfg(target_os = "linux")]
impl Peers for SocketPeers {
    fn uid(&self, stream: &UnixStream) -> Option<u32> {
        rustix::net::sockopt::socket_peercred(stream)
            .ok()
            .map(|cred| cred.uid.as_raw())
    }
}

/// Every connection is from one user that a test can change. For tests, which cannot be two users.
#[derive(Debug)]
pub struct FixedPeer(AtomicU32);

impl FixedPeer {
    /// Connections come from this user.
    #[must_use]
    pub fn new(uid: u32) -> FixedPeer {
        FixedPeer(AtomicU32::new(uid))
    }

    /// From now on connections come from this user.
    pub fn set(&self, uid: u32) {
        self.0.store(uid, Ordering::SeqCst);
    }
}

impl Peers for FixedPeer {
    fn uid(&self, _stream: &UnixStream) -> Option<u32> {
        Some(self.0.load(Ordering::SeqCst))
    }
}

/// The waits of a connection and of the hourly work. Tests make them short.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// A connection that says nothing for this long is closed.
    pub quiet: Duration,
    /// A body must arrive within this after its header (C10 3.2 step 3).
    pub body: Duration,
    /// How often the issuer looks at the listeners' certificates and the denylist (C7 9: every hour).
    pub maintain: Duration,
}

impl Default for Timing {
    fn default() -> Timing {
        Timing {
            quiet: Duration::from_secs(30),
            body: Duration::from_secs(10),
            maintain: Duration::from_secs(3600),
        }
    }
}

/// How many connections a socket serves at once.
const fn most_connections(door: Door) -> usize {
    match door {
        Door::Clients => 8,
        Door::Setup | Door::Root => 2,
    }
}

/// An issuer that is serving.
#[derive(Debug)]
pub struct Handle {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Handle {
    /// Stops accepting and waits for the threads. A call that is being answered is finished first.
    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        for thread in self.threads {
            let _ = thread.join();
        }
    }

    /// Serves until `asked` is set, as by SIGTERM, and then stops as [`Handle::stop`] does.
    pub fn serve_until(self, asked: &AtomicBool) {
        while !asked.load(Ordering::SeqCst) && self.threads.iter().all(|t| !t.is_finished()) {
            thread::sleep(Duration::from_millis(100));
        }
        self.stop();
    }
}

struct Shared {
    issuer: Arc<Issuer>,
    users: Users,
    peers: Arc<dyn Peers>,
    timing: Timing,
    log: fn(&str),
}

/// Starts a thread for each socket, and one for the hourly work. The hourly work is done once at once, so that
/// a listener certificate that ended while the issuer was down is replaced before anyone asks.
///
/// # Errors
/// A thread could not start.
pub fn serve(
    issuer: Arc<Issuer>,
    users: Users,
    peers: Arc<dyn Peers>,
    sockets: Vec<(Door, UnixListener)>,
    timing: Timing,
    log: fn(&str),
) -> io::Result<Handle> {
    let shared = Arc::new(Shared {
        issuer,
        users,
        peers,
        timing,
        log,
    });
    let stop = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();
    for (door, listener) in sockets {
        listener.set_nonblocking(true)?;
        let shared = shared.clone();
        let stop = stop.clone();
        threads.push(
            thread::Builder::new()
                .name("issuer-accept".to_owned())
                .spawn(move || accept(&listener, door, &shared, &stop))?,
        );
    }
    let maintaining = shared.clone();
    let stopping = stop.clone();
    threads.push(
        thread::Builder::new()
            .name("issuer-maintain".to_owned())
            .spawn(move || {
                let mut last: Option<Instant> = None;
                while !stopping.load(Ordering::SeqCst) {
                    if last.is_none_or(|at| at.elapsed() >= maintaining.timing.maintain) {
                        maintaining.issuer.maintain();
                        last = Some(Instant::now());
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            })?,
    );
    Ok(Handle { stop, threads })
}

fn accept(listener: &UnixListener, door: Door, shared: &Arc<Shared>, stop: &AtomicBool) {
    let open = Arc::new(AtomicUsize::new(0));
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
        // Another user is closed with no answer, and the log says so.
        let who = shared
            .peers
            .uid(&stream)
            .and_then(|uid| shared.users.who(uid))
            .filter(|who| door.serves(*who));
        let Some(who) = who else {
            (shared.log)(&format!(
                "denied: a caller of the wrong user on {}",
                door.socket()
            ));
            continue;
        };
        if open.fetch_add(1, Ordering::SeqCst) >= most_connections(door) {
            open.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let shared = shared.clone();
        let count = open.clone();
        let started = thread::Builder::new()
            .name("issuer-reader".to_owned())
            .spawn(move || {
                connection(stream, door, who, &shared);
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

fn error_frame(fail: Fail) -> Frame {
    let doc = ErrorDoc {
        code: fail.code.to_owned(),
        retry: fail.retry,
    };
    let body = doc.to_bytes().unwrap_or_default();
    Frame::new(ERROR_TYPE, vec![body])
}

/// Writes a frame, and wipes the bytes that held it and the parts it was made of: they may hold a key.
fn send(stream: &mut UnixStream, mut frame: Frame) -> io::Result<()> {
    let result = frame
        .to_bytes()
        .map_err(|_| io::Error::other("an answer that does not fit a frame"))
        .and_then(|mut bytes| {
            let written = stream.write_all(&bytes);
            bytes.zeroize();
            written
        });
    for part in &mut frame.parts {
        part.zeroize();
    }
    result
}

/// True when the caller has sent more before it has its answer (C10 3.1).
fn sent_more(stream: &UnixStream) -> bool {
    let mut one = [0u8; 1];
    recv(stream, &mut one, RecvFlags::PEEK | RecvFlags::DONTWAIT).is_ok_and(|(got, _)| got > 0)
}

/// One request and its answer at a time, until the caller leaves or breaks a rule.
fn connection(mut stream: UnixStream, door: Door, who: Who, shared: &Shared) {
    if stream.set_nonblocking(false).is_err() || stream.set_write_timeout(Some(WRITE)).is_err() {
        return;
    }
    loop {
        if stream.set_read_timeout(Some(shared.timing.quiet)).is_err() {
            return;
        }
        let pending = match sw_frame::read_header(&mut stream, &ISSUER_DOOR) {
            Ok(pending) => pending,
            Err(ReadError::Refused(why)) => {
                let _ = send(
                    &mut stream,
                    error_frame(Fail {
                        code: why.as_str(),
                        retry: None,
                    }),
                );
                return;
            }
            Err(ReadError::Closed | ReadError::Io(_)) => return,
        };
        // The whole body in time, not only each piece of it.
        let mut limited = Deadline::new(&mut stream, shared.timing.body);
        let Ok(frame) = pending.read_body(&mut limited) else {
            return;
        };
        if stream.set_write_timeout(Some(WRITE)).is_err() || sent_more(&stream) {
            return;
        }
        let answer = match request(frame, door, who, shared) {
            Ok(frame) => frame,
            Err(fail) => error_frame(fail),
        };
        if send(&mut stream, answer).is_err() {
            return;
        }
    }
}

/// Reads the call document, and has the issuer answer it.
fn request(frame: Frame, door: Door, who: Who, shared: &Shared) -> Result<Frame, Fail> {
    let op = Op::from_type(frame.ftype).ok_or(Fail::BAD_FORMAT)?;
    let first = frame.parts.first().ok_or(Fail::BAD_FORMAT)?;
    let call = Icall::parse(first).map_err(|refusal| Fail {
        code: refusal.code(),
        retry: None,
    })?;
    let reply = shared.issuer.handle(door, who, op, &call);
    if matches!(&reply, Err(fail) if *fail == Fail::DENIED) {
        (shared.log)(&format!("denied: {} on {}", op.name(), door.socket()));
    }
    answer(reply?)
}

/// The `OK` frame of a reply: its call document, then its parts.
fn answer(mut reply: Reply) -> Result<Frame, Fail> {
    let call = reply.call.to_bytes().map_err(|_| Fail::INTERNAL)?;
    let mut parts = vec![call];
    parts.append(&mut reply.parts);
    Ok(Frame::new(OK_TYPE, parts))
}
