//! The agent's TLS identity (C10 7): `identity.pem` with its key and certificate in one file so
//! that they change together, `pending.pem` for the next one, and `root.pem`, the root of
//! Horizon's agent CA, saved at enrolment.
//!
//! The node programs have no X.509 reader. The end of the certificate is taken as the time
//! `identity.pem` was written plus 90 days, and a renewal is due at half of that.

use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::CertifiedKey;
use sw_files::Owner;
use sw_sig::{Signer, new_seed, private_key_pem};
use zeroize::Zeroizing;

use crate::config::Paths;

/// The life of a node certificate (C7 4).
pub const LIFETIME: Duration = Duration::from_secs(90 * 86_400);

/// The most bytes in an identity file.
const MAX_PEM: u64 = 32 * 1024;

/// Why there is no identity to connect with.
#[derive(Debug)]
pub enum Missing {
    /// The node is not enrolled, or a file is damaged. The reason, for the log.
    Unusable(String),
    /// The file system failed.
    Io(io::Error),
}

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Missing::Unusable(why) => f.write_str(why),
            Missing::Io(error) => write!(f, "{error}"),
        }
    }
}

impl From<io::Error> for Missing {
    fn from(error: io::Error) -> Missing {
        Missing::Io(error)
    }
}

/// The identity to connect with.
#[derive(Debug)]
pub struct Identity {
    /// The certificate chain, the node's own first.
    pub chain: Vec<CertificateDer<'static>>,
    /// The key.
    pub key: PrivateKeyDer<'static>,
    /// The roots that Horizon must chain to.
    pub roots: Vec<CertificateDer<'static>>,
    /// When the pair was installed.
    pub made: SystemTime,
}

impl Identity {
    /// When the certificate ends, in seconds since 1970.
    #[must_use]
    pub fn expires(&self) -> u64 {
        (self.made + LIFETIME)
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    /// Half of the certificate's life has passed.
    #[must_use]
    pub fn renewal_due(&self, now: SystemTime) -> bool {
        now.duration_since(self.made)
            .is_ok_and(|age| age >= LIFETIME / 2)
    }
}

/// The key and the certificates of a PEM file, if it has exactly one key and at least one
/// certificate, and the two make a pair.
fn pair(
    bytes: &[u8],
    provider: &CryptoProvider,
) -> Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(bytes)
        .collect::<Result<_, _>>()
        .ok()?;
    let mut keys = PrivateKeyDer::pem_slice_iter(bytes);
    let key = keys.next()?.ok()?;
    if chain.is_empty() || keys.next().is_some() {
        return None;
    }
    CertifiedKey::from_der(chain.clone(), key.clone_key(), provider).ok()?;
    Some((chain, key))
}

/// Loads the identity, after installing a `pending.pem` that holds a pair. One that does not is
/// deleted when the agent starts, and a renewal starts again (C10 7). At a reconnect it is left
/// alone: a new enrolment may be under way, between its two steps.
///
/// # Errors
/// The node has no usable identity, or the files could not be read.
pub fn load(
    paths: &Paths,
    provider: &Arc<CryptoProvider>,
    starting: bool,
    log: fn(&str),
) -> Result<Identity, Missing> {
    let identity = paths.agent_dir.join("identity.pem");
    let pending = paths.agent_dir.join("pending.pem");
    match sw_files::read(&pending, MAX_PEM) {
        Ok(Some(bytes)) if pair(&bytes, provider).is_some() => {
            sw_files::rename(&pending, &identity)?;
        }
        Ok(None) => {}
        Ok(Some(_)) | Err(_) if starting => {
            log("pending.pem holds no pair of key and certificate, and is deleted");
            std::fs::remove_file(&pending)?;
        }
        Ok(Some(_)) | Err(_) => {}
    }
    let bytes = sw_files::read(&identity, MAX_PEM)?
        .map(Zeroizing::new)
        .ok_or_else(|| Missing::Unusable("the node is not enrolled: no identity".to_owned()))?;
    let (chain, key) = pair(&bytes, provider)
        .ok_or_else(|| Missing::Unusable("identity.pem is damaged".to_owned()))?;
    let roots = sw_files::read(&paths.agent_dir.join("root.pem"), MAX_PEM)?
        .and_then(|bytes| {
            CertificateDer::pem_slice_iter(&bytes)
                .collect::<Result<Vec<_>, _>>()
                .ok()
        })
        .filter(|roots| !roots.is_empty())
        .ok_or_else(|| Missing::Unusable("there is no root.pem of Horizon's CA".to_owned()))?;
    let made = std::fs::metadata(&identity)?.modified()?;
    Ok(Identity {
        chain,
        key,
        roots,
        made,
    })
}

/// Makes the key of the next certificate and keeps it alone in `pending.pem`. The signer signs the
/// request that proves it is held (C5 9).
///
/// # Errors
/// The file could not be written.
pub fn start_renewal(paths: &Paths) -> io::Result<Signer> {
    let seed = Zeroizing::new(new_seed().map_err(io::Error::other)?);
    let signer = Signer::from_seed(&seed).map_err(io::Error::other)?;
    sw_files::replace(
        &paths.agent_dir.join("pending.pem"),
        None,
        &Zeroizing::new(private_key_pem(&seed)),
        0o600,
        Owner::current(),
    )?;
    Ok(signer)
}

/// Whether the first certificate of a PEM chain is one that our agent CA signed, for a client, and
/// in date. A certificate that is not would leave the node unable to connect again.
fn from_our_ca(
    certificate: &[u8],
    roots: &[CertificateDer<'static>],
    provider: &Arc<CryptoProvider>,
) -> bool {
    let Ok(chain) = CertificateDer::pem_slice_iter(certificate).collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    let mut store = RootCertStore::empty();
    if roots.iter().any(|root| store.add(root.clone()).is_err()) {
        return false;
    }
    let Ok(verifier) =
        WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider.clone()).build()
    else {
        return false;
    };
    chain.split_first().is_some_and(|(leaf, rest)| {
        verifier
            .verify_client_cert(leaf, rest, UnixTime::now())
            .is_ok()
    })
}

/// Adds a certificate from Horizon to the pending key and installs the pair. `false` when there is
/// no pending key, or the certificate does not fit it, or our agent CA did not sign it: it is then
/// ignored (C5 9).
///
/// # Errors
/// The files could not be read or written.
pub fn install(
    paths: &Paths,
    certificate: &[u8],
    roots: &[CertificateDer<'static>],
    provider: &Arc<CryptoProvider>,
) -> io::Result<bool> {
    if !from_our_ca(certificate, roots, provider) {
        return Ok(false);
    }
    let pending = paths.agent_dir.join("pending.pem");
    let Some(mut bytes) = sw_files::read(&pending, MAX_PEM)?.map(Zeroizing::new) else {
        return Ok(false);
    };
    bytes.extend_from_slice(certificate);
    if pair(&bytes, provider).is_none() {
        return Ok(false);
    }
    sw_files::replace(&pending, None, &bytes, 0o600, Owner::current())?;
    sw_files::rename(&pending, &paths.agent_dir.join("identity.pem"))?;
    Ok(true)
}
