//! Connect, keep a session, wait, and connect again (C5 3 and 6). The wait is 1 second, doubled up
//! to 300 seconds, with 25 percent of random change either way, and back to 1 second after a
//! session that lasted 60 seconds.

use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use sw_docs::NodeConf;
use sw_frame::Deadline;
use sw_sig::new_seed;

use crate::config::{Paths, Timing};
use crate::helper::Helper;
use crate::identity::{self, Identity};
use crate::queue::Queue;
use crate::session::{self, Context, End};
use crate::v2;

/// The name of the protocol in the TLS handshake (C5 3).
pub const ALPN: &[u8] = b"starwalk-agent/1";

/// How often a waiting read gives up, so that the timers run.
const TICK: Duration = Duration::from_millis(250);

/// The version of the protocol that an agent speaks. It speaks one, and the helper beside it is of the same release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// That of 0.1.0. It goes when Horizon speaks both.
    One,
    /// That of today (C5 3).
    Two,
}

/// The agent.
#[derive(Clone, Debug)]
pub struct Agent {
    /// What it speaks.
    pub protocol: Protocol,
    /// Its paths.
    pub paths: Paths,
    /// The times.
    pub timing: Timing,
    /// The version of this build.
    pub version: (u16, u16, u16),
    /// Where log lines go.
    pub log: fn(&str),
}

/// TLS 1.3 only, AWS-LC, our own root and our own certificate, and no resumption.
fn tls(identity: &Identity, provider: &Arc<CryptoProvider>) -> Result<ClientConfig, String> {
    let mut roots = RootCertStore::empty();
    for root in &identity.roots {
        roots.add(root.clone()).map_err(|e| e.to_string())?;
    }
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_client_auth_cert(identity.chain.clone(), identity.key.clone_key())
        .map_err(|e| e.to_string())?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.resumption = Resumption::disabled();
    Ok(config)
}

/// Opens the connection and finishes the handshake within the time of C5 6.
fn connect(
    conf: &NodeConf,
    config: ClientConfig,
    within: Duration,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let deadline = Instant::now() + within;
    let addresses = (conf.horizon.as_str(), conf.agent_port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot find {}: {e}", conf.horizon))?;
    let mut failed = format!("{} has no address", conf.horizon);
    let mut socket = None;
    for address in addresses {
        let left = deadline.saturating_duration_since(Instant::now());
        match TcpStream::connect_timeout(&address, left.max(TICK)) {
            Ok(reached) => {
                socket = Some(reached);
                break;
            }
            Err(error) => failed = format!("cannot reach {address}: {error}"),
        }
    }
    let mut socket = socket.ok_or(failed)?;
    // The name or the address that was dialled must be in the certificate (C5 3).
    let name = ServerName::try_from(conf.horizon.clone()).map_err(|e| e.to_string())?;
    let mut connection =
        ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    // One deadline for the whole handshake, however slowly it is answered (C5 6).
    let left = deadline.saturating_duration_since(Instant::now());
    let mut limited = Deadline::new(&mut socket, left);
    while connection.is_handshaking() {
        connection
            .complete_io(&mut limited)
            .map_err(|e| format!("the handshake failed: {e}"))?;
    }
    if connection.alpn_protocol() != Some(ALPN) {
        return Err("Horizon did not agree on starwalk-agent/1".to_owned());
    }
    socket
        .set_read_timeout(Some(TICK))
        .map_err(|e| e.to_string())?;
    Ok(StreamOwned::new(connection, socket))
}

/// A wait with 25 percent of random change either way.
fn jittered(wait: Duration) -> Duration {
    let random = new_seed().map_or(250, |s| u32::from(u16::from_be_bytes([s[0], s[1]])) % 501);
    wait * (750 + random) / 1000
}

fn pause(wait: Duration, stop: &AtomicBool) {
    let until = Instant::now() + wait;
    while Instant::now() < until && !stop.load(Ordering::SeqCst) {
        std::thread::sleep(TICK.min(wait));
    }
}

impl Agent {
    /// One connection: from the files to the end of its session. `starting` is for the first of
    /// the agent's run.
    ///
    /// # Errors
    /// There was no session: the files, the address or the handshake.
    pub fn once(&self, stop: &AtomicBool, starting: bool) -> Result<End, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let conf = sw_files::read(&self.paths.node_conf, 4096)
            .map_err(|e| e.to_string())?
            .ok_or("the node is not enrolled: no node.conf")?;
        let conf = NodeConf::parse(&conf).map_err(|e| format!("node.conf: {e}"))?;
        let identity = identity::load(&self.paths, &provider, starting, self.log)
            .map_err(|e| e.to_string())?;
        let config = tls(&identity, &provider)?;
        let stream = connect(&conf, config, self.timing.connect)?;
        let helper = Helper {
            socket: self.paths.helper.clone(),
            within: Duration::from_secs(20),
        };
        let queue = Queue::open(&self.paths.agent_dir).map_err(|e| e.to_string())?;
        let context = Context {
            node: &conf.node,
            version: self.version,
            paths: &self.paths,
            timing: self.timing,
            helper: &helper,
            queue: &queue,
            identity: &identity,
            provider: &provider,
            log: self.log,
            stop,
        };
        Ok(match self.protocol {
            Protocol::One => session::run(context, stream),
            Protocol::Two => v2::session::run(context, stream),
        })
    }

    /// Runs until told to stop.
    pub fn run(&self, stop: &AtomicBool) {
        let mut wait = self.timing.first_wait;
        let mut starting = true;
        while !stop.load(Ordering::SeqCst) {
            let started = Instant::now();
            let ended = self.once(stop, std::mem::take(&mut starting));
            match ended {
                Ok(End::Stopped) => return,
                Ok(end) => {
                    (self.log)(&format!("the session ended: {end:?}"));
                    if started.elapsed() >= self.timing.settled {
                        wait = self.timing.first_wait;
                    }
                }
                Err(why) => (self.log)(&why),
            }
            pause(jittered(wait), stop);
            wait = (wait * 2).min(self.timing.longest);
        }
    }
}
