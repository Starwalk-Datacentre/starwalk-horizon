//! The TLS of the agent port (contract C5 3): TLS 1.3 only, a client certificate from the agent CA for a node
//! that is not cut off, and no resumption, so that every handshake checks the certificate again.

use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, RootCertStore, ServerConfig,
    SignatureScheme,
};
use sw_horizon::registry::is_name;
use sw_horizon::{Identity, Watched};

/// The protocol name of C5 3.
pub(crate) const ALPN: &[u8] = b"starwalk-agent/1";

/// The name of the node of a client certificate, from its common name `node-<name>`.
pub(crate) fn node_of(common_name: &str) -> Option<&str> {
    common_name
        .strip_prefix("node-")
        .filter(|name| is_name(name))
}

/// The webpki checks of the chain, the usage and the dates, then the name and the denylist.
#[derive(Debug)]
struct Nodes {
    inner: Arc<dyn ClientCertVerifier>,
    denylist: Arc<Watched>,
}

impl ClientCertVerifier for Nodes {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let client = sw_pki::read_client(end_entity)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if node_of(&client.common_name).is_none() {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        if self.denylist.lists(&client.serial.to_hex()) {
            return Err(Error::InvalidCertificate(CertificateError::Revoked));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The server's settings.
///
/// # Errors
/// The root is not a certificate, or the library refused the settings.
pub(crate) fn config(
    identity: Arc<Identity>,
    agent_ca: CertificateDer<'static>,
    denylist: Arc<Watched>,
) -> Result<ServerConfig, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(agent_ca)
        .map_err(|e| format!("the agent CA: {e}"))?;
    let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| format!("the agent CA: {e}"))?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(Arc::new(Nodes { inner, denylist }))
        .with_cert_resolver(identity);
    config.alpn_protocols = vec![ALPN.to_vec()];
    // A resumed session would skip the certificate checks of a node that has been cut off since.
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(config)
}
