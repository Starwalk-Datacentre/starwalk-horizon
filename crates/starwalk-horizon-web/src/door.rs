//! Who may come in (contract C7 7.1 and 10): a certificate that is not on the denylist, whose serial and whole
//! SHA-256 were recorded for a person, and that person not revoked. A leaked access CA key alone lets nobody
//! in, and a certificate with a copied serial is not the recorded one.

use std::sync::{Arc, Mutex, PoisonError};

use sw_horizon::Watched;
use sw_store::{People, Role, State};

/// The person behind a certificate that was let in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    /// The serial of the certificate, 32 lowercase hex characters.
    pub serial: String,
    /// The SHA-256 of the whole certificate.
    pub digest: [u8; 32],
    /// The person it was recorded for.
    pub person: String,
    /// Their role now.
    pub role: Role,
}

/// The checks, on the denylist and the records.
#[derive(Debug)]
pub struct Door {
    denylist: Arc<Watched>,
    people: Arc<Mutex<People>>,
    log: fn(&str),
}

impl Door {
    #[must_use]
    pub fn new(denylist: Arc<Watched>, people: Arc<Mutex<People>>, log: fn(&str)) -> Door {
        Door {
            denylist,
            people,
            log,
        }
    }

    /// The person of this certificate, or `None`, and then nothing is sent to it.
    #[must_use]
    pub fn admit(&self, certificate: &[u8]) -> Option<Client> {
        let client = sw_pki::read_client(certificate).ok()?;
        self.check(&client.serial.to_hex(), &client.digest)
    }

    /// The same checks again for a client that is in, on every request (C7 10).
    #[must_use]
    pub fn still(&self, client: &Client) -> Option<Client> {
        self.check(&client.serial, &client.digest)
    }

    /// How many certificates are cut off, or `None` while the list cannot be read.
    #[must_use]
    pub fn cut_off(&self) -> Option<usize> {
        self.denylist.count()
    }

    fn check(&self, serial: &str, digest: &[u8; 32]) -> Option<Client> {
        if self.denylist.lists(serial) {
            return None;
        }
        let people = self.people.lock().unwrap_or_else(PoisonError::into_inner);
        let found = match people.certificate(serial) {
            Ok(found) => found?,
            Err(why) => {
                (self.log)(&format!("the people: {why}"));
                return None;
            }
        };
        (found.digest == *digest && found.state != State::Revoked).then(|| Client {
            serial: serial.to_owned(),
            digest: *digest,
            person: found.person,
            role: found.role,
        })
    }
}
