//! A listener's key and certificate, from the one file that the issuer writes (contract C10 8). The file is
//! looked at again at most once a minute, and a new pair is used for new connections with no restart.

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

/// The longest the file may be.
const MAX: u64 = 16_384;

type Stamp = (i64, i64, u64, u64);

#[derive(Debug)]
struct State {
    looked: Instant,
    stamp: Stamp,
    key: Arc<CertifiedKey>,
}

/// A listener's key and certificate.
#[derive(Debug)]
pub struct Identity {
    path: PathBuf,
    every: Duration,
    log: fn(&str),
    state: Mutex<State>,
}

fn stamp(path: &std::path::Path) -> Option<Stamp> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.mtime(), m.mtime_nsec(), m.len(), m.ino()))
}

/// Reads the pair and checks that the key is the certificate's.
fn read(path: &std::path::Path) -> Result<CertifiedKey, String> {
    let bytes = Zeroizing::new(
        sw_files::read(path, MAX)
            .map_err(|e| e.to_string())?
            .ok_or("it is missing")?,
    );
    let text = std::str::from_utf8(&bytes).map_err(|_| "it is not text")?;
    let at = text
        .find("-----BEGIN CERTIFICATE-----")
        .ok_or("it has no certificate")?;
    let (key_text, certificate_text) = text.split_at(at);
    let key = sw_pki::pem_decode_secret(key_text, "PRIVATE KEY").map_err(|e| e.to_string())?;
    let certificate =
        sw_pki::pem_decode(certificate_text, "CERTIFICATE").map_err(|e| e.to_string())?;
    // The signing key keeps its own copy; ours is wiped when it is dropped.
    let signing = any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        key.as_slice(),
    )))
    .map_err(|e| e.to_string())?;
    let certified = CertifiedKey::new(vec![CertificateDer::from(certificate)], signing);
    certified
        .keys_match()
        .map_err(|_| "the key is not the certificate's")?;
    Ok(certified)
}

impl Identity {
    /// Loads the pair, which must be there.
    ///
    /// # Errors
    /// The file is missing or is not a key and its certificate.
    pub fn load(path: PathBuf, every: Duration, log: fn(&str)) -> Result<Identity, String> {
        let seen = stamp(&path).ok_or_else(|| format!("{} is missing", path.display()))?;
        let key = read(&path).map_err(|why| format!("{}: {why}", path.display()))?;
        Ok(Identity {
            path,
            every,
            log,
            state: Mutex::new(State {
                looked: Instant::now(),
                stamp: seen,
                key: Arc::new(key),
            }),
        })
    }

    /// The pair to use now. A new file is loaded when it is seen; one that does not load is logged, and the
    /// old pair stays in use.
    #[must_use]
    pub fn current(&self) -> Option<Arc<CertifiedKey>> {
        let mut state = self.state.lock().ok()?;
        if state.looked.elapsed() >= self.every {
            state.looked = Instant::now();
            if let Some(seen) = stamp(&self.path)
                && seen != state.stamp
            {
                state.stamp = seen;
                match read(&self.path) {
                    Ok(key) => state.key = Arc::new(key),
                    Err(why) => (self.log)(&format!("{}: {why}", self.path.display())),
                }
            }
        }
        Some(state.key.clone())
    }
}

impl ResolvesServerCert for Identity {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current()
    }
}
