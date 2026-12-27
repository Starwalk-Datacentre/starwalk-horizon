//! A stand-in Horizon for tests: an agent CA of its own, a server that speaks TLS 1.3 with client
//! certificates and the protocol name `starwalk-agent/1`, and the frames of C5. It is not the
//! agent listener, which step 1.4 builds. The certificates follow the profile of C7 4.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, PublicKeyData, SanType, SignatureAlgorithm,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    RootCertStore, ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion,
};
use sw_frame::{Decoder, Frame, Kind, Table, from_node};
use sw_text::PublicKey;

use crate::Fault;

pub(crate) fn fault<E>(what: &'static str) -> impl Fn(E) -> Fault {
    move |_| Fault(what)
}

/// The public half of a node's Ed25519 key, as the issuer gets it.
struct NodeKey([u8; 32]);

impl PublicKeyData for NodeKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ED25519
    }
}

fn params(common_name: &str) -> Result<CertificateParams, Fault> {
    let mut params = CertificateParams::new(Vec::new()).map_err(fault("params"))?;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    params.distinguished_name = name;
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    Ok(params)
}

fn leaf(common_name: &str, usage: ExtendedKeyUsagePurpose) -> Result<CertificateParams, Fault> {
    let mut params = params(common_name)?;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![usage];
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

/// An agent CA.
pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    der: CertificateDer<'static>,
    pem: String,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ca").finish_non_exhaustive()
    }
}

impl Ca {
    /// A new CA of its own.
    ///
    /// # Errors
    /// The library refused, which it does not for these fixed values.
    pub fn new() -> Result<Ca, Fault> {
        let mut params = params("example-org agent CA")?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let key = KeyPair::generate_for(&PKCS_ED25519).map_err(fault("key"))?;
        let cert = params.self_signed(&key).map_err(fault("ca"))?;
        Ok(Ca {
            der: cert.der().clone(),
            pem: cert.pem(),
            issuer: Issuer::new(params, key),
        })
    }

    /// The root, in PEM.
    #[must_use]
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// A node certificate for a public key, as the issuer makes it: `CN=node-<name>`.
    ///
    /// # Errors
    /// The library refused.
    pub fn node_certificate(&self, node: &str, key: &PublicKey) -> Result<String, Fault> {
        let params = leaf(&format!("node-{node}"), ExtendedKeyUsagePurpose::ClientAuth)?;
        let key = *key.ed25519().ok_or(Fault("a node key is Ed25519"))?;
        let cert = params
            .signed_by(&NodeKey(key), &self.issuer)
            .map_err(fault("node certificate"))?;
        Ok(cert.pem())
    }

    /// The listener's certificate and key, for an IP address or a name.
    pub(crate) fn server(
        &self,
        address: &str,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), Fault> {
        let mut params = leaf(address, ExtendedKeyUsagePurpose::ServerAuth)?;
        params.subject_alt_names = vec![match address.parse() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(address.try_into().map_err(fault("name"))?),
        }];
        let key = KeyPair::generate_for(&PKCS_ED25519).map_err(fault("key"))?;
        let cert = params
            .signed_by(&key, &self.issuer)
            .map_err(fault("server certificate"))?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        Ok((vec![cert.der().clone()], key))
    }
}

/// TLS 1.3 only, as C5 3 says.
pub const TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// How the stand-in listens.
#[derive(Clone, Debug)]
pub struct Listen<'a> {
    /// The address in its certificate.
    pub certificate_for: &'a str,
    /// The port on the loopback, 0 for any free one.
    pub port: u16,
    /// The protocol versions it offers.
    pub versions: &'a [&'static SupportedProtocolVersion],
    /// The frames it takes from a node: those of one version of the protocol.
    pub frames: Table,
}

impl Default for Listen<'static> {
    fn default() -> Listen<'static> {
        Listen {
            certificate_for: "127.0.0.1",
            port: 0,
            versions: TLS13_ONLY,
            frames: from_node(),
        }
    }
}

/// The stand-in's listener, on the loopback.
pub struct Horizon {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    frames: Table,
}

impl std::fmt::Debug for Horizon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Horizon").finish_non_exhaustive()
    }
}

impl Horizon {
    /// Listens on a free port of 127.0.0.1, trusting clients of `ca` only.
    ///
    /// # Errors
    /// The socket or the certificates.
    pub fn new(ca: &Ca, listen: &Listen<'_>) -> Result<Horizon, Fault> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(ca.der.clone()).map_err(fault("root"))?;
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(fault("verifier"))?;
        let (chain, key) = ca.server(listen.certificate_for)?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(listen.versions)
            .map_err(fault("versions"))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(fault("server config"))?;
        config.alpn_protocols = vec![b"starwalk-agent/1".to_vec()];
        let listener = TcpListener::bind(("127.0.0.1", listen.port)).map_err(fault("bind"))?;
        listener.set_nonblocking(true).map_err(fault("socket"))?;
        Ok(Horizon {
            listener,
            config: Arc::new(config),
            frames: listen.frames,
        })
    }

    /// The port it listens on.
    ///
    /// # Errors
    /// The socket.
    pub fn port(&self) -> Result<u16, Fault> {
        Ok(self.listener.local_addr().map_err(fault("address"))?.port())
    }

    /// Takes the next connection and finishes its handshake, or `Err` when the handshake fails or
    /// none comes in time.
    ///
    /// # Errors
    /// Nothing came, or the handshake failed.
    pub fn accept(&self, within: Duration) -> Result<Session, Fault> {
        let until = Instant::now() + within;
        let mut socket = loop {
            match self.listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() > until {
                        return Err(Fault("no connection"));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return Err(Fault("accept")),
            }
        };
        socket.set_nonblocking(false).map_err(fault("socket"))?;
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(fault("socket"))?;
        let mut connection =
            ServerConnection::new(self.config.clone()).map_err(fault("connection"))?;
        while connection.is_handshaking() {
            connection
                .complete_io(&mut socket)
                .map_err(fault("handshake"))?;
        }
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .map_err(fault("socket"))?;
        let certificate = connection
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.to_vec());
        Ok(Session {
            stream: StreamOwned::new(connection, socket),
            decoder: Decoder::new(self.frames),
            certificate,
        })
    }
}

/// One session of the stand-in.
pub struct Session {
    stream: StreamOwned<ServerConnection, TcpStream>,
    decoder: Decoder,
    /// The client's certificate, in DER.
    pub certificate: Option<Vec<u8>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

/// What came from the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Came {
    /// A frame.
    Frame(Frame),
    /// Nothing in time.
    Nothing,
    /// The connection ended.
    Closed,
}

impl Session {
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

    /// Sends bytes as they are, for frames that are wrong.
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
    /// The agent sent what no frame is.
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

    /// The next frame of a kind. Reports and pings on the way are passed over.
    ///
    /// # Errors
    /// Another frame, the end of the connection, or nothing in time.
    pub fn expect(&mut self, kind: Kind, within: Duration) -> Result<Frame, Fault> {
        let until = Instant::now() + within;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match self.next(left)? {
                Came::Frame(frame) if frame.ftype == kind.byte() => return Ok(frame),
                Came::Frame(frame)
                    if frame.ftype == Kind::Report.byte() || frame.ftype == Kind::Ping.byte() => {}
                Came::Frame(_) => return Err(Fault("another frame")),
                Came::Closed => return Err(Fault("closed")),
                Came::Nothing => return Err(Fault("nothing came")),
            }
        }
    }

    /// Waits until the agent closes, passing over what it sends.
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
