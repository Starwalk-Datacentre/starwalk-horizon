//! `starwalk-horizon-setup`, the wizard of a new Horizon (contract C9 8). It listens on `127.0.0.1:7443` in
//! plain HTTP, asks the issuer for the CAs and the first access package, hands Horizon over to root and the web
//! process, and ends. The web process has no setup route.

// A lock of the wizard held by a `match` or an `if let` lasts as long as it, and a second take in there
// deadlocks the server's one thread.
#![deny(clippy::significant_drop_in_scrutinee)]

mod handover;
pub mod host;
mod http;
mod views;
mod wizard;

use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use sw_horizon::Layout;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::host::Probes;
use crate::http::Setup;
use crate::wizard::Wizard;

/// The most connections at once: one browser and its tunnel.
const MOST_CONNECTIONS: usize = 32;
/// A request's head and body each arrive within this.
const WAIT: Duration = Duration::from_secs(10);
/// The last answer gets this long to go out.
const DRAIN: Duration = Duration::from_secs(2);

/// How the program ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The person pressed Finish.
    Finished,
    /// Five wrong codes.
    Refused,
    /// Stopped from outside.
    Stopped,
}

/// What the program needs to start.
pub struct Options {
    pub layout: Layout,
    pub address: SocketAddr,
    pub probes: Arc<dyn Probes>,
    pub log: fn(&str),
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("layout", &self.layout)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

/// A running setup program.
#[derive(Debug)]
pub struct Handle {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    thread: Option<JoinHandle<Outcome>>,
}

impl Handle {
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Whether it has ended on its own: finished, or refused.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Waits for it to end.
    pub fn wait(mut self) -> Outcome {
        self.thread
            .take()
            .and_then(|thread| thread.join().ok())
            .unwrap_or(Outcome::Stopped)
    }

    pub fn stop(self) -> Outcome {
        let _ = self.stop.send(true);
        self.wait()
    }
}

/// Binds the address, writes a new code into the setup folder for root to read, and serves on a thread of its
/// own.
///
/// # Errors
/// The address cannot be bound or the folder cannot be written.
pub fn start(options: Options) -> Result<Handle, String> {
    let Options {
        layout,
        address,
        probes,
        log,
    } = options;
    let folder = layout.setup();
    for name in ["finish", "code"] {
        match std::fs::remove_file(folder.join(name)) {
            Ok(()) => {}
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => {}
            Err(why) => return Err(format!("{}: {why}", folder.join(name).display())),
        }
    }
    let listener = TcpListener::bind(address).map_err(|e| format!("{address}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("{address}: {e}"))?;
    let address = listener
        .local_addr()
        .map_err(|e| format!("{address}: {e}"))?;
    let code = wizard::new_code().ok_or("no random bytes")?;
    let line = zeroize::Zeroizing::new(format!("{}\n", code.as_str()));
    // Written after the port is held, so that a code that is read is a code that works.
    sw_horizon::files::replace(&folder.join("code"), line.as_bytes(), 0o600)
        .map_err(|e| format!("{}: {e}", folder.join("code").display()))?;
    let (over, ended) = watch::channel(None);
    let setup = Arc::new(Setup {
        layout,
        probes,
        wizard: Mutex::new(Wizard::new(code)),
        log,
        port: address.port(),
        making: tokio::sync::Mutex::new(()),
        over,
        body_wait: WAIT,
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| format!("the runtime: {e}"))?;
    let (stop, stopped) = watch::channel(false);
    let thread = thread::Builder::new()
        .name("horizon-setup".to_owned())
        .spawn(move || runtime.block_on(serve(listener, setup, stopped, ended)))
        .map_err(|e| format!("a thread: {e}"))?;
    Ok(Handle {
        address,
        stop,
        thread: Some(thread),
    })
}

async fn serve(
    listener: TcpListener,
    setup: Arc<Setup>,
    mut stop: watch::Receiver<bool>,
    mut ended: watch::Receiver<Option<Outcome>>,
) -> Outcome {
    let log = setup.log;
    let listener = match tokio::net::TcpListener::from_std(listener) {
        Ok(listener) => listener,
        Err(why) => {
            log(&format!("cannot listen: {why}"));
            return Outcome::Stopped;
        }
    };
    let room = Arc::new(Semaphore::new(MOST_CONNECTIONS));
    let mut tasks = JoinSet::new();
    let outcome = loop {
        tokio::select! {
            _ = stop.changed() => break Outcome::Stopped,
            _ = ended.changed() => break (*ended.borrow()).unwrap_or(Outcome::Stopped),
            accepted = listener.accept() => match accepted {
                Ok((socket, _)) => {
                    if let Ok(permit) = room.clone().try_acquire_owned() {
                        let setup = setup.clone();
                        tasks.spawn(async move {
                            let service = service_fn(move |request: hyper::Request<Incoming>| {
                                let setup = setup.clone();
                                async move {
                                    Ok::<_, std::convert::Infallible>(http::handle(setup, request).await)
                                }
                            });
                            let _ = http1::Builder::new()
                                .timer(TokioTimer::new())
                                .header_read_timeout(WAIT)
                                .max_buf_size(16 * 1024)
                                .max_headers(64)
                                .serve_connection(TokioIo::new(socket), service)
                                .await;
                            drop(permit);
                        });
                    }
                }
                Err(why) => {
                    log(&format!("cannot accept: {why}"));
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            },
            Some(_) = tasks.join_next() => {}
        }
    };
    drop(listener);
    let _ = tokio::time::timeout(DRAIN, async { while tasks.join_next().await.is_some() {} }).await;
    tasks.shutdown().await;
    outcome
}
