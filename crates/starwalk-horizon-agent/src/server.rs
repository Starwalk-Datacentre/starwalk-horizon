//! The listener's socket, its list of sessions, and its start and stop (contract C5 3 and 10).

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use sw_docs::Bye;
use sw_frame::{Frame, Kind};
use sw_horizon::inbox::{self, Writer};
use sw_horizon::outbox::Name;
use sw_horizon::{Identity, Layout, Watched};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::rates::{Bans, Window};
use crate::session::{self, Control};
use crate::tls;

/// The most handshakes at once. Past it, a new connection is closed.
const MOST_HANDSHAKES: usize = 64;

/// The waits and limits of C5 10. Tests make them short.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// TCP and TLS.
    pub handshake: Duration,
    /// `HELLO` after the handshake.
    pub hello: Duration,
    /// The body of a frame after its header, and the longest a write may take.
    pub body: Duration,
    /// Quiet before a `PING`. `WELCOME` says it in seconds, within 5 to 300.
    pub ping: Duration,
    /// Quiet before the session is closed. `WELCOME` says it in seconds, within 15 to 900.
    pub idle: Duration,
    /// How often the timers of a session are looked at.
    pub tick: Duration,
    /// How often the outbox of a node is looked at (C10 9.2).
    pub outbox: Duration,
    /// How often the registry is read again (C10 9.4).
    pub registry: Duration,
    /// How often an open session is checked against the denylist (C7 10).
    pub denylist: Duration,
    /// How often the denylist file is looked at.
    pub reload: Duration,
    /// How often the certificate file is looked at (C10 8).
    pub identity: Duration,
    /// The window of the frame limit.
    pub minute: Duration,
    /// The most frames from one node in that window.
    pub frames_a_minute: usize,
    /// The most work sent to one node in that window: the node's helper decides 60 a minute, and each
    /// answer is a frame that counts against the node.
    pub work_a_minute: usize,
    /// The window in which three bad frames bar a node.
    pub bad_window: Duration,
    /// How long a node that sent them gets no new session.
    pub ban: Duration,
    /// How long work that a busy node refused waits before it is sent again.
    pub retry: Duration,
    /// After a renewal that was refused: when the session ends, so that the node asks again (C5 9).
    pub renew_again: Duration,
}

impl Default for Timing {
    fn default() -> Timing {
        let seconds = Duration::from_secs;
        Timing {
            handshake: seconds(10),
            hello: seconds(10),
            body: seconds(30),
            ping: seconds(30),
            idle: seconds(90),
            tick: Duration::from_millis(250),
            // Four times a second (C10 9.2). A little less than the tick, so that no tick is missed.
            outbox: Duration::from_millis(200),
            registry: seconds(10),
            denylist: seconds(60),
            reload: seconds(5),
            identity: seconds(60),
            minute: seconds(60),
            frames_a_minute: 400,
            work_a_minute: 60,
            bad_window: seconds(600),
            ban: seconds(900),
            retry: seconds(30),
            // A little more than the day that the issuer wants between two renewals (C10 8).
            renew_again: seconds(86_400 + 600),
        }
    }
}

/// What the listener needs to start.
#[derive(Clone, Debug)]
pub struct Options {
    /// Where Horizon's files are.
    pub layout: Layout,
    /// Where to listen.
    pub address: SocketAddr,
    /// The waits and limits.
    pub timing: Timing,
    /// The most sessions at once.
    pub most_sessions: usize,
    /// The most files and bytes in the inbox (C10 9.1).
    pub inbox_caps: (usize, u64),
    /// Where log lines go.
    pub log: fn(&str),
}

impl Options {
    /// The options of a host, listening on `address`.
    #[must_use]
    pub fn new(layout: Layout, address: SocketAddr, log: fn(&str)) -> Options {
        Options {
            layout,
            address,
            timing: Timing::default(),
            most_sessions: 1000,
            inbox_caps: (inbox::MOST_FILES, inbox::MOST_BYTES),
            log,
        }
    }
}

/// What the listener counts for each node, over all of its sessions.
#[derive(Default)]
struct Counts {
    frames: HashMap<String, Window>,
    work: HashMap<String, Window>,
}

/// The sessions that are open, by node.
type Sessions = HashMap<String, (u64, mpsc::Sender<Control>)>;

/// What every session shares.
pub(crate) struct Shared {
    pub(crate) layout: Layout,
    pub(crate) timing: Timing,
    pub(crate) log: fn(&str),
    pub(crate) denylist: Arc<Watched>,
    pub(crate) inbox: Writer,
    sessions: Mutex<Sessions>,
    bans: Mutex<Bans>,
    counts: Mutex<Counts>,
    /// The clicks that went out, by node and file name, while their files are there. Over all sessions, because a
    /// click is never sent twice (C5 7.1).
    clicks: Mutex<HashMap<String, HashSet<String>>>,
    /// When this process started, in seconds. What went out before then is not known, so no click from before goes.
    pub started: u64,
    numbers: AtomicU64,
    connections: AtomicUsize,
}

impl Shared {
    /// A number for a new session.
    pub(crate) fn next_number(&self) -> u64 {
        self.numbers.fetch_add(1, Ordering::Relaxed)
    }

    /// Takes a session onto the list, and tells the one of the same node that was there (C5 3).
    pub(crate) fn open(&self, node: &str, number: u64, control: mpsc::Sender<Control>) {
        let Ok(mut sessions) = self.sessions.lock() else {
            return;
        };
        if let Some((_, old)) = sessions.insert(node.to_owned(), (number, control)) {
            let _ = old.try_send(Control::Replaced);
        }
    }

    /// Takes a session off the list, unless another took its place.
    pub(crate) fn close(&self, node: &str, number: u64) {
        if let Ok(mut sessions) = self.sessions.lock()
            && sessions.get(node).is_some_and(|(n, _)| *n == number)
        {
            sessions.remove(node);
        }
    }

    /// Counts a frame from a node, and says whether that passes the limit (C5 10).
    pub(crate) fn frame_over(&self, node: &str) -> bool {
        self.counts.lock().is_ok_and(|mut counts| {
            let window = counts.frames.entry(node.to_owned()).or_default();
            window.hit(Instant::now(), self.timing.minute) > self.timing.frames_a_minute
        })
    }

    /// Whether another piece of work may go to a node now, and if so, counts it.
    pub(crate) fn work_allowed(&self, node: &str) -> bool {
        self.counts.lock().is_ok_and(|mut counts| {
            let window = counts.work.entry(node.to_owned()).or_default();
            let now = Instant::now();
            let allowed = window.count(now, self.timing.minute) < self.timing.work_a_minute;
            if allowed {
                window.hit(now, self.timing.minute);
            }
            allowed
        })
    }

    /// Whether this click has not gone out yet. It counts as gone from now on, also when the connection is lost before
    /// it has left.
    pub(crate) fn click_once(&self, node: &str, file: &str) -> bool {
        self.clicks.lock().is_ok_and(|mut clicks| {
            clicks
                .entry(node.to_owned())
                .or_default()
                .insert(file.to_owned())
        })
    }

    /// Forgets the clicks of a node whose files are gone.
    pub(crate) fn clicks_there(&self, node: &str, names: &[Name]) {
        if let Ok(mut clicks) = self.clicks.lock()
            && let Some(gone_out) = clicks.get_mut(node)
        {
            gone_out.retain(|file| names.iter().any(|name| name.file_name() == *file));
            if gone_out.is_empty() {
                clicks.remove(node);
            }
        }
    }

    /// Counts a frame of a node that ended a session.
    pub(crate) fn bad_frame(&self, node: &str) {
        if let Ok(mut bans) = self.bans.lock() {
            bans.bad(
                node,
                Instant::now(),
                self.timing.bad_window,
                self.timing.ban,
            );
        }
    }

    fn banned(&self, node: &str) -> bool {
        self.bans
            .lock()
            .is_ok_and(|mut bans| bans.banned(node, Instant::now()))
    }
}

/// A running listener.
#[derive(Debug)]
pub struct Handle {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    thread: Option<JoinHandle<()>>,
}

impl Handle {
    /// Where it listens.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Stops accepting, says `BYE` with `shutdown` on each session, and waits.
    pub fn stop(mut self) {
        let _ = self.stop.send(true);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    /// Whether the listener's thread has ended on its own, which it does not while all is well.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

/// Loads the certificate, the agent CA and the denylist, binds the address and serves on a thread of its own.
///
/// # Errors
/// A file that must be there is missing or wrong, or the address cannot be bound.
pub fn start(options: Options) -> Result<Handle, String> {
    let Options {
        layout,
        address,
        timing,
        most_sessions,
        inbox_caps,
        log,
    } = options;
    let identity = Arc::new(Identity::load(
        layout.agent_identity(),
        timing.identity,
        log,
    )?);
    let ca =
        std::fs::read_to_string(layout.agent_ca()).map_err(|e| format!("the agent CA: {e}"))?;
    let ca = sw_pki::pem_decode(&ca, "CERTIFICATE").map_err(|e| format!("the agent CA: {e}"))?;
    let denylist = Arc::new(Watched::new(layout.denylist(), timing.reload, log));
    let config = tls::config(identity, ca.into(), denylist.clone())?;
    let listener = std::net::TcpListener::bind(address).map_err(|e| format!("{address}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("{address}: {e}"))?;
    let address = listener
        .local_addr()
        .map_err(|e| format!("{address}: {e}"))?;
    let shared = Arc::new(Shared {
        inbox: Writer::with_caps(layout.inbox(), inbox_caps.0, inbox_caps.1),
        layout,
        timing,
        log,
        denylist,
        sessions: Mutex::new(HashMap::new()),
        bans: Mutex::new(Bans::default()),
        counts: Mutex::new(Counts::default()),
        clicks: Mutex::new(HashMap::new()),
        started: session::unix_now(),
        numbers: AtomicU64::new(1),
        connections: AtomicUsize::new(0),
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| format!("the runtime: {e}"))?;
    let (stop, stopped) = watch::channel(false);
    let thread = thread::Builder::new()
        .name("horizon-agent".to_owned())
        .spawn(move || {
            runtime.block_on(serve(
                listener,
                TlsAcceptor::from(Arc::new(config)),
                shared,
                most_sessions,
                stopped,
            ));
        })
        .map_err(|e| format!("a thread: {e}"))?;
    Ok(Handle {
        address,
        stop,
        thread: Some(thread),
    })
}

async fn serve(
    listener: std::net::TcpListener,
    acceptor: TlsAcceptor,
    shared: Arc<Shared>,
    most_sessions: usize,
    mut stop: watch::Receiver<bool>,
) {
    let listener = match TcpListener::from_std(listener) {
        Ok(listener) => listener,
        Err(why) => {
            (shared.log)(&format!("cannot listen: {why}"));
            return;
        }
    };
    let handshakes = Arc::new(Semaphore::new(MOST_HANDSHAKES));
    let mut tasks = JoinSet::new();
    let mut hourly = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((socket, _)) => {
                    // Past the bound the connection is dropped before anything is read.
                    if let Ok(permit) = handshakes.clone().try_acquire_owned() {
                        let (acceptor, shared, stop) = (acceptor.clone(), shared.clone(), stop.clone());
                        tasks.spawn(async move {
                            let stream = handshake(socket, &acceptor, shared.timing.handshake).await;
                            drop(permit);
                            if let Some(stream) = stream {
                                connection(stream, shared, most_sessions, stop).await;
                            }
                        });
                    }
                }
                Err(why) => {
                    (shared.log)(&format!("cannot accept: {why}"));
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            },
            _ = hourly.tick() => {
                if let Err(why) = inbox::clean_bad(&shared.layout.inbox(), SystemTime::now()) {
                    (shared.log)(&format!("the inbox: {why}"));
                }
            }
            Some(_) = tasks.join_next() => {}
        }
    }
    // Each session sees the stop and says goodbye.
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
}

async fn handshake(
    socket: TcpStream,
    acceptor: &TlsAcceptor,
    within: Duration,
) -> Option<TlsStream<TcpStream>> {
    let _ = socket.set_nodelay(true);
    match tokio::time::timeout(within, acceptor.accept(socket)).await {
        Ok(Ok(stream)) => Some(stream),
        _ => None,
    }
}

/// A connection whose certificate passed: the protocol name, the bar and the capacity, then the session.
async fn connection(
    stream: TlsStream<TcpStream>,
    shared: Arc<Shared>,
    most_sessions: usize,
    stop: watch::Receiver<bool>,
) {
    let (_, tls) = stream.get_ref();
    if tls.alpn_protocol() != Some(tls::ALPN) {
        return;
    }
    let client = tls
        .peer_certificates()
        .and_then(|chain| chain.first())
        .and_then(|certificate| sw_pki::read_client(certificate).ok());
    let Some(client) = client else {
        return;
    };
    let Some(node) = tls::node_of(&client.common_name).map(str::to_owned) else {
        return;
    };
    let count = shared.connections.fetch_add(1, Ordering::SeqCst);
    if shared.banned(&node) {
        refuse(stream, "rate").await;
    } else if count >= most_sessions {
        refuse(stream, "busy").await;
    } else {
        session::run(stream, node, &client, shared.clone(), stop).await;
    }
    shared.connections.fetch_sub(1, Ordering::SeqCst);
}

/// Says `BYE` to a node that gets no session.
async fn refuse(mut stream: TlsStream<TcpStream>, code: &str) {
    let bye = Bye {
        code: code.to_owned(),
    };
    let frame = bye
        .to_bytes()
        .ok()
        .and_then(|bytes| Frame::new(Kind::Bye.byte(), vec![bytes]).to_bytes().ok());
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        if let Some(frame) = frame {
            stream.write_all(&frame).await?;
        }
        stream.shutdown().await?;
        Ok::<(), io::Error>(())
    })
    .await;
}
