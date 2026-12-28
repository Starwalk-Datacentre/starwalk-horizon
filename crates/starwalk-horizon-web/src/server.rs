//! The people port: TLS 1.3 with a client certificate from the access CA, the door's checks before any HTTP,
//! then HTTP/1.1 by hyper (contract C7 7.1, plan section 4).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aws_lc_rs::hmac;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{RootCertStore, ServerConfig};
use sw_docs::Config;
use sw_horizon::{Identity, Layout, Watched};
use sw_store::{People, View};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::door::{Client, Door};
use crate::limits::{Downloads, Limits};
use crate::state::{App, lock};
use crate::{Clock, api, handover, http, kept, queue, trouble};

/// The most connections at once.
const MOST_CONNECTIONS: usize = 256;
/// The most one request's head may hold, and its headers.
const MOST_HEAD: usize = 16 * 1024;
const MOST_HEADERS: usize = 64;

/// The waits. Tests make them short.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// TCP and TLS.
    pub handshake: Duration,
    /// A request's head, also on a kept connection.
    pub head: Duration,
    /// The longest a connection lives.
    pub connection: Duration,
    /// How often the denylist file is looked at (C7 10: within 5 seconds).
    pub reload: Duration,
    /// How often the certificate file is looked at (C10 8).
    pub identity: Duration,
    /// How often the outbox is cleaned (C10 9.2).
    pub clean: Duration,
    /// How often Horizon looks which approvals the servers still need, and which changes nobody touches any more (C8 5).
    pub approvals: Duration,
    /// How often setup's hand over is looked for, until setup has finished.
    pub handover: Duration,
    /// How long a node has to answer a read of logs (C8 5).
    pub logs: Duration,
    /// How long a node has to find something out. Its helper has 30 seconds (C10 4.5), and the way takes a few.
    pub facts: Duration,
    /// How long a node has to answer a click (C5 7.1).
    pub click: Duration,
    /// How often Horizon looks for an app that began to fail, to read one line of its log.
    pub trouble: Duration,
    /// How long a page is kept open, before it goes on as a fresh one (docs/ui-plan.md 11.1).
    pub kept_open: Duration,
}

impl Default for Timing {
    fn default() -> Timing {
        let seconds = Duration::from_secs;
        Timing {
            handshake: seconds(10),
            head: seconds(10),
            connection: seconds(3600),
            reload: seconds(4),
            identity: seconds(60),
            clean: seconds(5),
            approvals: seconds(3600),
            handover: seconds(1),
            logs: seconds(15),
            facts: seconds(35),
            click: seconds(2),
            trouble: seconds(10),
            kept_open: seconds(300),
        }
    }
}

/// What the door needs to start.
#[derive(Clone, Debug)]
pub struct Options {
    pub layout: Layout,
    /// Horizon's config, `horizon.conf`.
    pub config: Config,
    pub address: SocketAddr,
    pub timing: Timing,
    pub clock: Clock,
    pub log: fn(&str),
}

/// A running web process.
#[derive(Debug)]
pub struct Handle {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    thread: Option<JoinHandle<()>>,
}

impl Handle {
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn stop(mut self) {
        let _ = self.stop.send(true);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    /// Whether the thread has ended on its own, which it does not while all is well.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

/// The server's TLS: the people listener's certificate, a client certificate from the access CA, TLS 1.3 only
/// and no resumption, so that every handshake checks the certificate again.
fn tls(layout: &Layout, identity: Arc<Identity>) -> Result<ServerConfig, String> {
    let ca =
        std::fs::read_to_string(layout.access_ca()).map_err(|e| format!("the access CA: {e}"))?;
    let ca = sw_pki::pem_decode(&ca, "CERTIFICATE").map_err(|e| format!("the access CA: {e}"))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(ca.into())
        .map_err(|e| format!("the access CA: {e}"))?;
    // The root's name goes to the client, so that a browser offers only certificates of this tree.
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| format!("the access CA: {e}"))?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(identity);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(config)
}

/// Loads the certificate, the access CA, the denylist and the people, binds the address and serves on a thread
/// of its own.
///
/// # Errors
/// A file that must be there is missing or wrong, or the address cannot be bound.
pub fn start(options: Options) -> Result<Handle, String> {
    let Options {
        layout,
        config,
        address,
        timing,
        clock,
        log,
    } = options;
    let identity = Arc::new(Identity::load(layout.web_identity(), timing.identity, log)?);
    let server = tls(&layout, identity)?;
    let people = People::open(&layout.app_db()).map_err(|e| format!("the people: {e}"))?;
    let people = Arc::new(Mutex::new(people));
    let denylist = Arc::new(Watched::new(layout.denylist(), timing.reload, log));
    let mut secret = [0u8; 32];
    aws_lc_rs::rand::fill(&mut secret).map_err(|_| "no random bytes".to_owned())?;
    let app = Arc::new(App {
        layout,
        config,
        door: Door::new(denylist, people.clone(), log),
        people,
        clock,
        log,
        forms: hmac::Key::new(hmac::HMAC_SHA256, &secret),
        limits: Mutex::new(Limits::default()),
        downloads: Mutex::new(Downloads::default()),
        pressed: Mutex::new(crate::pressed::Pressed::default()),
        trouble: Mutex::new(trouble::Trouble::default()),
        challenges: Mutex::new(Vec::new()),
        links: Mutex::new(Vec::new()),
        signing_in: tokio::sync::Mutex::new(()),
        changing: tokio::sync::Mutex::new(()),
        body_wait: timing.head,
        logs_wait: timing.logs,
        facts_wait: timing.facts,
        click_wait: timing.click,
        kept_open: timing.kept_open,
    });
    // What setup left is there before the first connection.
    handover::import(&app);
    let listener = std::net::TcpListener::bind(address).map_err(|e| format!("{address}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("{address}: {e}"))?;
    let address = listener
        .local_addr()
        .map_err(|e| format!("{address}: {e}"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| format!("the runtime: {e}"))?;
    let (stop, stopped) = watch::channel(false);
    let thread = thread::Builder::new()
        .name("horizon-web".to_owned())
        .spawn(move || {
            runtime.block_on(serve(
                listener,
                TlsAcceptor::from(Arc::new(server)),
                app,
                timing,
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
    app: Arc<App>,
    timing: Timing,
    mut stop: watch::Receiver<bool>,
) {
    let log = app.log;
    let listener = match TcpListener::from_std(listener) {
        Ok(listener) => listener,
        Err(why) => {
            log(&format!("cannot listen: {why}"));
            return;
        }
    };
    let room = Arc::new(Semaphore::new(MOST_CONNECTIONS));
    let mut tasks = JoinSet::new();
    tasks.spawn(trouble::watch(app.clone(), timing.trouble));
    let mut tidy = tokio::time::interval(timing.clean);
    let mut setup = tokio::time::interval(timing.handover);
    let mut approvals = tokio::time::interval(timing.approvals);
    let mut sweep = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((socket, _)) => {
                    // Past the bound the connection is dropped before anything is read.
                    if let Ok(permit) = room.clone().try_acquire_owned() {
                        let (acceptor, app) = (acceptor.clone(), app.clone());
                        tasks.spawn(async move {
                            let _ = tokio::time::timeout(
                                timing.connection,
                                connection(socket, acceptor, app, timing),
                            )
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
            _ = tidy.tick() => {
                clean(&app.layout, log);
                api::relay::pass(&app);
            }
            _ = setup.tick() => handover::import(&app),
            _ = sweep.tick() => forget_old(&app),
            _ = approvals.tick() => kept::pass(&app),
            Some(_) = tasks.join_next() => {}
        }
    }
    tasks.shutdown().await;
}

/// Removes sessions that are over, wrong passwords too old to count, packages no longer offered, and codes too old to
/// open a window.
fn forget_old(app: &App) {
    let now = app.now();
    let purged = app.people().purge(now, now.saturating_sub(12 * 60 * 60));
    if let Err(why) = purged {
        (app.log)(&format!("the people: {why}"));
    }
    let purged = app.people().purge_api(now);
    if let Err(why) = purged {
        (app.log)(&format!("the people: {why}"));
    }
    lock(&app.downloads).purge(now);
    api::links::forget_old(app);
}

/// Takes answered and ended files out of the outbox, once `view.db` is there.
fn clean(layout: &Layout, log: fn(&str)) {
    if !layout.view_db().exists() {
        return;
    }
    let now = Clock::default().now();
    let cleaned = View::open_read_only(&layout.view_db())
        .map_err(|e| e.to_string())
        .and_then(|view| queue::clean(layout, &view, now).map_err(|e| e.to_string()));
    if let Err(why) = cleaned {
        log(&format!("the outbox: {why}"));
    }
}

async fn connection(socket: TcpStream, acceptor: TlsAcceptor, app: Arc<App>, timing: Timing) {
    let _ = socket.set_nodelay(true);
    let Ok(Ok(stream)) = tokio::time::timeout(timing.handshake, acceptor.accept(socket)).await
    else {
        return;
    };
    let client = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .and_then(|certificate| app.door.admit(certificate));
    // Not let in: the connection closes, and nothing is sent (C7 7.1).
    let Some(client) = client else {
        return;
    };
    let client: Arc<Client> = Arc::new(client);
    let service = service_fn(move |request: hyper::Request<Incoming>| {
        let allowed = app.door.still(&client);
        let app = app.clone();
        async move {
            match allowed {
                Some(client) => Ok(http::handle(app, client, request).await),
                // Cut off since it came in: the connection closes with no answer.
                None => Err(Closed),
            }
        }
    });
    let _ = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(timing.head)
        .max_buf_size(MOST_HEAD)
        .max_headers(MOST_HEADERS)
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

/// The request of a client that is cut off: hyper closes the connection.
#[derive(Debug)]
struct Closed;

impl std::fmt::Display for Closed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("closed")
    }
}

impl std::error::Error for Closed {}
