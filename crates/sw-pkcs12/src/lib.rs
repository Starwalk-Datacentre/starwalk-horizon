//! The access package of contract C7 section 5: a legacy PKCS#12 file, written and read on
//! aws-lc-rs alone. One key bag, two certificate bags, 3-key Triple DES (RFC 7292
//! `pbeWithSHAAnd3-KeyTripleDES-CBC`), a SHA-1 MAC, 100000 iterations. It began as spike S3
//! (`docs/spikes/S3-access-package.md`).
//!
//! The issuer writes a package and `sw` reads one. The file comes from Horizon, so the reader
//! treats it as hostile: see [`read`]. Only this crate turns on Triple DES, so no node program may
//! depend on it.
//!
//! Layout of the crate:
//! * `legacy`: the only file that names a legacy primitive (SHA-1, HMAC-SHA1, Triple DES CBC).
//! * `kdf`: RFC 7292 appendix B, which is plain hashing.
//! * `der`: a small writer and a strict, bounded reader.
//! * `write`, `read`: the two ends.

use zeroize::Zeroizing;

mod der;
pub mod fuzz;
mod kdf;
mod legacy;
mod oid;
mod read;
mod write;

pub use read::{MAX_FILE, MAX_ITERATIONS, Opened, read, read_with};
pub use write::{
    ITERATIONS, Material, Params, assemble, assemble_raw, contents, write, write_with,
};

/// Why a package was refused. Every variant is a value: nothing in this crate panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The file is longer than `MAX_FILE`.
    TooLarge,
    /// The bytes are not DER of the shape this crate reads. The text says which rule.
    Der(&'static str),
    /// Well formed, but an algorithm, version or bag type outside the profile.
    Unsupported(&'static str),
    /// An iteration count of zero or above `MAX_ITERATIONS`.
    Iterations,
    /// The MAC does not match: a wrong passphrase, or a file that was changed.
    Mac,
    /// Well formed and authentic, but not the shape of an access package.
    Layout(&'static str),
    /// The passphrase is empty, not ASCII, or too long.
    Passphrase,
    /// The crypto library refused (a weak Triple DES key, or the random source failed).
    Crypto,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("file too large"),
            Self::Der(why) => write!(f, "malformed: {why}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Iterations => f.write_str("iteration count out of range"),
            Self::Mac => f.write_str("wrong passphrase, or the file was changed"),
            Self::Layout(why) => write!(f, "not an access package: {why}"),
            Self::Passphrase => f.write_str("passphrase must be 1 to 256 ASCII characters"),
            Self::Crypto => f.write_str("crypto library refused"),
        }
    }
}

impl std::error::Error for Error {}

/// RFC 7292 appendix B.1: the passphrase as a BMPString (UTF-16, big endian) with a
/// terminating zero pair. Only ASCII is taken, so every character is one zero byte and one
/// byte of the text, and nothing depends on Unicode normalisation.
pub fn bmp_password(passphrase: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    if passphrase.is_empty() || passphrase.len() > 256 || !passphrase.is_ascii() {
        return Err(Error::Passphrase);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(passphrase.len() * 2 + 2));
    for byte in passphrase.bytes() {
        out.push(0);
        out.push(byte);
    }
    out.extend_from_slice(&[0, 0]);
    Ok(out)
}
