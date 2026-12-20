//! The certificates of contract C7 sections 3 and 4.
//!
//! * [`Authority`] is a certificate authority: the access CA (P-256, name constrained to Horizon's
//!   own address) or the agent CA (Ed25519). It signs the four kinds of certificate of section 4:
//!   a person's, the people listener's, a node's and the agent listener's.
//! * [`read_client`] and [`inspect`] are the strict readers. The web process and the agent
//!   listener read a client certificate with [`read_client`] after the handshake, and the issuer
//!   reads its own files with [`inspect`]. Neither trusts the bytes more than it must: the
//!   verifier library of the handshake already chained the certificate, and these take only the
//!   serial, the name and the digest, in one form.
//! * [`Serial`], [`Address`] and the PEM helpers are the small types around them.
//!
//! The crate holds no key at rest: a key leaves in a `Zeroizing` buffer or not at all. What the
//! issuer does with the keys and the files is in the issuer (contract C10 8).

pub mod fuzz;

mod address;
mod authority;
mod der;
mod pem;
mod read;
mod serial;

pub use address::Address;
#[cfg(feature = "testing")]
pub use authority::TestName;
pub use authority::{Authority, Issued, Kind, access_name_constraints_der, check_key};
pub use pem::{decode as pem_decode, decode_secret as pem_decode_secret, encode as pem_encode};
pub use read::{ClientCert, Extension, Inspected, extensions, inspect, read_client, sha256};
pub use serial::Serial;

/// Why something was refused. Every variant is a value: nothing in this crate panics, and the
/// text is fixed, never taken from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input is longer than the reader takes.
    TooLarge,
    /// The bytes are not DER of the shape this crate reads. The text says which rule.
    Der(&'static str),
    /// A serial that breaks the rules of C7 section 4.
    Serial(&'static str),
    /// A name that is not allowed in a certificate here.
    Name(&'static str),
    /// A PEM block that is not in the one form this crate reads.
    Pem(&'static str),
    /// An address that is not a Horizon address (`host` of C1, no IPv6).
    Address(&'static str),
    /// A key that does not fit the certificate, or that the library refused.
    Key(&'static str),
    /// A certificate that could not be built.
    Build(&'static str),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("input too large"),
            Self::Der(why) => write!(f, "malformed certificate: {why}"),
            Self::Serial(why) => write!(f, "bad serial: {why}"),
            Self::Name(why) => write!(f, "bad name: {why}"),
            Self::Pem(why) => write!(f, "bad PEM: {why}"),
            Self::Address(why) => write!(f, "bad address: {why}"),
            Self::Key(why) => write!(f, "bad key: {why}"),
            Self::Build(why) => write!(f, "cannot build the certificate: {why}"),
        }
    }
}

impl std::error::Error for Error {}
