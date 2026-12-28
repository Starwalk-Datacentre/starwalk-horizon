//! One call to Horizon (C8 3): HTTP/1.1 over TLS 1.3, on a connection of its own, with the person's
//! certificate. The access CA's root from the package is the one root that is trusted, and the name
//! constraints it carries (C7 3.1) keep it to Horizon's address.

use std::io::Write as _;
use std::net::{TcpStream, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use sw_api::Fail as Api;
use sw_api::reply::{self, Response};

use crate::Fail;
use crate::identity::Identity;

/// Where Horizon is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// Its address, as the certificate names it.
    pub host: String,
    /// The people port.
    pub port: u16,
}

/// How long a connection waits for Horizon to answer. Horizon itself waits up to 35 seconds for a server that finds
/// something out (C8 5).
const WAIT: Duration = Duration::from_secs(45);
const CONNECT: Duration = Duration::from_secs(10);

/// What a library said, as printable ASCII and not too long: an error of TLS can carry names out of a
/// certificate that a stranger made.
fn clean(why: &dyn std::fmt::Display) -> String {
    why.to_string()
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .take(200)
        .collect()
}

fn tls(identity: &Identity) -> Result<Arc<ClientConfig>, Fail> {
    let bad =
        |what: &str, why: &dyn std::fmt::Display| Fail::Failed(format!("{what}: {}", clean(why)));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(identity.root.clone()))
        .map_err(|why| bad("The access CA root of the package is not usable", &why))?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|why| bad("TLS 1.3 is not available", &why))?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(identity.certificate.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key.to_vec())),
        )
        .map_err(|why| bad("The package's certificate and key do not fit", &why))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn connect(
    target: &Target,
    config: Arc<ClientConfig>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, Fail> {
    let address = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut found| found.next())
        .ok_or_else(|| Fail::Failed(format!("Cannot find {}.", target.host)))?;
    let mut socket = TcpStream::connect_timeout(&address, CONNECT).map_err(|why| {
        Fail::Failed(format!(
            "Cannot reach Horizon at {}:{}: {why}. Is the port open on its firewall?",
            target.host, target.port
        ))
    })?;
    let _ = socket.set_read_timeout(Some(WAIT));
    let _ = socket.set_write_timeout(Some(WAIT));
    let name = ServerName::try_from(target.host.clone())
        .map_err(|_| Fail::Failed(format!("{} is not an address.", target.host)))?;
    let mut connection = ClientConnection::new(config, name)
        .map_err(|why| Fail::Failed(format!("Cannot start TLS: {}", clean(&why))))?;
    while connection.is_handshaking() {
        connection.complete_io(&mut socket).map_err(|why| {
            Fail::Failed(format!(
                "The TLS handshake with {}:{} failed: {}. The certificate of Horizon must be one that the access CA of your package signed for this address.",
                target.host,
                target.port,
                clean(&why)
            ))
        })?;
    }
    Ok(StreamOwned::new(connection, socket))
}

/// One call, and Horizon's answer, whatever its status.
///
/// # Errors
/// [`Fail::Failed`] when Horizon cannot be reached, or answers in a form that the API does not have.
pub fn call(
    identity: &Identity,
    target: &Target,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<(&str, &[u8])>,
) -> Result<Response, Fail> {
    let request = reply::request(method, path, &target.host, token, body)
        .map_err(|why| Fail::Failed(format!("A request that sw cannot write: {why}.")))?;
    let mut stream = connect(target, tls(identity)?)?;
    stream
        .write_all(&request)
        .and_then(|()| stream.flush())
        .map_err(|why| Fail::Failed(format!("Cannot send to Horizon: {}", clean(&why))))?;
    reply::read(&mut stream).map_err(|why| match why {
        // Nothing came back: a certificate that is revoked or has ended is closed on after the handshake.
        Api::Timeout => Fail::Failed(
            "Horizon sent no answer. If your certificate was revoked or has ended, Horizon closes the connection without a word. Ask an admin for a new package."
                .to_owned(),
        ),
        other => Fail::Failed(format!("Horizon's answer is not one that the API has ({other}).")),
    })
}

/// What a refusal of Horizon means, in words for the person.
#[must_use]
pub fn explain(response: &Response) -> String {
    let said = match response.refusal() {
        Api::Unauthorized => {
            "Horizon does not take this sign in. Run the command again to sign in.".to_owned()
        }
        Api::Forbidden => "Your role or your key does not allow that here.".to_owned(),
        Api::NotFound => "Horizon has nothing by that name, or it has ended.".to_owned(),
        Api::Conflict => "That was done already.".to_owned(),
        Api::Rate(seconds) => format!("Too many calls. Wait {seconds} seconds."),
        Api::BadSignature => "Horizon says the signature is not one for this.".to_owned(),
        Api::TooLarge => "That is more than Horizon takes.".to_owned(),
        Api::Busy | Api::NodeOffline => {
            "Horizon or the server is busy or not connected. Try again soon.".to_owned()
        }
        Api::Timeout => "The server did not answer in time.".to_owned(),
        Api::BadFormat | Api::BadVersion => {
            "Horizon could not read what sw sent. Is sw the same version as Horizon?".to_owned()
        }
        Api::Internal => "Horizon had a fault. Its log says more.".to_owned(),
    };
    format!(
        "{said} (Horizon said {}, status {}.)",
        response.refusal().code(),
        response.status
    )
}
