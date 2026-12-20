//! A stand-in node for tests of the agent listener: a TLS client with a certificate, and the frames of C5.
//! It sends whatever a test asks, also what is not allowed. It is not the node agent.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, HandshakeKind, RootCertStore, StreamOwned};
use sw_frame::{Decoder, Frame, Kind, from_horizon};

use crate::Fault;
use crate::horizon::{Came, TLS13_ONLY};

fn fault<E>(what: &'static str) -> impl Fn(E) -> Fault {
    move |_| Fault(what)
}

/// How the stand-in connects.
#[derive(Clone, Debug)]
pub struct Connect<'a> {
    /// The agent CA it trusts for the listener, in PEM.
    pub agent_ca: &'a str,
    /// Its certificate and key in PEM, or `None` for no client certificate.
    pub identity: Option<(&'a str, &'a [u8])>,
    /// The protocol name it offers.
    pub alpn: &'a [u8],
    /// The protocol versions it offers.
    pub versions: &'a [&'static rustls::SupportedProtocolVersion],
}

impl<'a> Connect<'a> {
    /// The node's own way: TLS 1.3, `starwalk-agent/1`, and its certificate.
    #[must_use]
    pub fn node(agent_ca: &'a str, certificate: &'a str, key: &'a [u8]) -> Connect<'a> {
        Connect {
            agent_ca,
            identity: Some((certificate, key)),
            alpn: b"starwalk-agent/1",
            versions: TLS13_ONLY,
        }
    }
}

/// The client settings. One of them used twice would resume a session if the server let it.
///
/// # Errors
/// The PEM or the library.
pub fn client_config(connect: &Connect<'_>) -> Result<Arc<ClientConfig>, Fault> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    let ca = CertificateDer::from_pem_slice(connect.agent_ca.as_bytes()).map_err(fault("ca"))?;
    roots.add(ca).map_err(fault("ca"))?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(connect.versions)
        .map_err(fault("versions"))?
        .with_root_certificates(roots);
    let mut config = match connect.identity {
        Some((certificate, key)) => builder
            .with_client_auth_cert(
                vec![
                    CertificateDer::from_pem_slice(certificate.as_bytes())
                        .map_err(fault("certificate"))?,
                ],
                PrivateKeyDer::from_pem_slice(key).map_err(fault("key"))?,
            )
            .map_err(fault("client certificate"))?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![connect.alpn.to_vec()];
    Ok(Arc::new(config))
}

/// One connection of a stand-in node.
pub struct Node {
    stream: StreamOwned<ClientConnection, TcpStream>,
    decoder: Decoder,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node").finish_non_exhaustive()
    }
}

impl Node {
    /// Connects and finishes the handshake. TLS 1.3 tells a client that the server refused its certificate only
    /// after the client is done, so a refused one can connect and then be closed: see [`Node::closed`].
    ///
    /// # Errors
    /// The connection or the handshake failed.
    pub fn connect(address: SocketAddr, config: Arc<ClientConfig>) -> Result<Node, Fault> {
        let mut socket = TcpStream::connect_timeout(&address, Duration::from_secs(5))
            .map_err(fault("connect"))?;
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(fault("socket"))?;
        let name = ServerName::from(address.ip());
        let mut connection = ClientConnection::new(config, name).map_err(fault("connection"))?;
        while connection.is_handshaking() {
            connection
                .complete_io(&mut socket)
                .map_err(fault("handshake"))?;
        }
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .map_err(fault("socket"))?;
        Ok(Node {
            stream: StreamOwned::new(connection, socket),
            decoder: Decoder::new(from_horizon()),
        })
    }

    /// The listener's certificate, DER.
    #[must_use]
    pub fn server_certificate(&self) -> Option<Vec<u8>> {
        self.stream
            .conn
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|c| c.to_vec())
    }

    /// Whether this handshake resumed an earlier session.
    #[must_use]
    pub fn resumed(&self) -> bool {
        self.stream.conn.handshake_kind() == Some(HandshakeKind::Resumed)
    }

    /// Sends a frame.
    ///
    /// # Errors
    /// The connection failed.
    pub fn send(&mut self, kind: Kind, parts: Vec<Vec<u8>>) -> Result<(), Fault> {
        let bytes = Frame::new(kind.byte(), parts)
            .to_bytes()
            .map_err(fault("frame"))?;
        self.send_bytes(&bytes)
    }

    /// Sends bytes as they are.
    ///
    /// # Errors
    /// The connection failed.
    pub fn send_bytes(&mut self, bytes: &[u8]) -> Result<(), Fault> {
        self.stream.write_all(bytes).map_err(fault("write"))?;
        self.stream.flush().map_err(fault("write"))
    }

    /// The next frame.
    ///
    /// # Errors
    /// The listener sent what no frame is.
    pub fn next(&mut self, within: Duration) -> Result<Came, Fault> {
        let until = Instant::now() + within;
        let mut buffer = [0u8; 4096];
        loop {
            if let Some(frame) = self.decoder.next_frame().map_err(fault("bad frame"))? {
                return Ok(Came::Frame(frame));
            }
            match self.stream.read(&mut buffer) {
                Ok(0) => return Ok(Came::Closed),
                Ok(got) => self.decoder.push(buffer.get(..got).unwrap_or_default()),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() > until {
                        return Ok(Came::Nothing);
                    }
                }
                Err(_) => return Ok(Came::Closed),
            }
        }
    }

    /// The next frame of a kind, passing over pings.
    ///
    /// # Errors
    /// Another frame, the end of the connection, or nothing in time.
    pub fn expect(&mut self, kind: Kind, within: Duration) -> Result<Frame, Fault> {
        let until = Instant::now() + within;
        loop {
            match self.next(until.saturating_duration_since(Instant::now()))? {
                Came::Frame(frame) if frame.ftype == kind.byte() => return Ok(frame),
                Came::Frame(frame) if frame.ftype == Kind::Ping.byte() => {}
                Came::Frame(_) => return Err(Fault("another frame")),
                Came::Closed => return Err(Fault("closed")),
                Came::Nothing => return Err(Fault("nothing came")),
            }
        }
    }

    /// Waits until the listener closes, and gives the frames that came first.
    ///
    /// # Errors
    /// It was still open.
    pub fn closed(&mut self, within: Duration) -> Result<Vec<Frame>, Fault> {
        let until = Instant::now() + within;
        let mut seen = Vec::new();
        loop {
            match self.next(until.saturating_duration_since(Instant::now()))? {
                Came::Frame(frame) => seen.push(frame),
                Came::Closed => return Ok(seen),
                Came::Nothing => return Err(Fault("still open")),
            }
        }
    }
}
