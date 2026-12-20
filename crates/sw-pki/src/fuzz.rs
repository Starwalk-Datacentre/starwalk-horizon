//! The entry point of the fuzz target `cert_read` (contract C7 section 14), and of the tests that share it.
//! Not part of the library.
//!
//! The reader runs in the web process and in the agent listener, on a certificate that the verifier library
//! has already chained. The entry takes arbitrary bytes and holds the reader to what it promises: no panic,
//! a serial of the one canonical form, a printable name, the digest of the input, and the same answer twice.

use crate::{Serial, inspect, read_client, sha256};

/// An invariant that broke. The fuzz target turns it into a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A serial that does not round trip through its hex form.
    Serial,
    /// A common name that is empty, too long or not printable ASCII.
    Name,
    /// A digest that is not the SHA-256 of the input.
    Digest,
    /// `read_client` and `inspect` disagree, or one of them answered differently the second time.
    Disagree,
    /// A validity that ends before it starts.
    Validity,
}

/// The fuzz target `cert_read`: arbitrary bytes as a client certificate.
///
/// # Errors
/// A [`Fault`] if an invariant broke. A panic is a crash of its own.
pub fn cert_read(data: &[u8]) -> Result<(), Fault> {
    let client = read_client(data);
    if client != read_client(data) {
        return Err(Fault::Disagree);
    }
    let Ok(client) = client else {
        // A refusal is fine. The full reader must refuse the same bytes.
        return if inspect(data).is_err() {
            Ok(())
        } else {
            Err(Fault::Disagree)
        };
    };
    if Serial::from_hex(&client.serial.to_hex()) != Ok(client.serial) {
        return Err(Fault::Serial);
    }
    let name = client.common_name.as_bytes();
    if name.is_empty() || name.len() > 253 || !name.iter().all(|b| (0x20..0x7f).contains(b)) {
        return Err(Fault::Name);
    }
    if client.digest != sha256(data) {
        return Err(Fault::Digest);
    }
    let seen = inspect(data).map_err(|_| Fault::Disagree)?;
    if seen.serial != client.serial || seen.subject_cn != client.common_name {
        return Err(Fault::Disagree);
    }
    if seen.not_before >= seen.not_after {
        return Err(Fault::Validity);
    }
    Ok(())
}
