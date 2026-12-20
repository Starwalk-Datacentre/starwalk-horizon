//! The entry point of the fuzz target `package_parse` (contract C7 section 14), and of the tests that
//! share it. Not part of the library.
//!
//! The file that `sw` opens comes from Horizon, so the reader is hostile input's first stop. Random bytes
//! never carry a right MAC, so a target that only fed bytes as a file would test the outer shape and
//! nothing behind the MAC. The second half of the entry therefore wraps the bytes, split in two, as the
//! inside of a package that is authentic: the encryption and the MAC are the real ones, and the readers
//! of the bags and their attributes run on whatever the fuzzer made.

use crate::{Error, Params, assemble, bmp_password, read_with};

const PASSPHRASE: &str = "cobalt-meadow-lantern-orbit-velvet";

/// A few iterations: the fuzz target must run thousands of times a second.
const QUICK: Params = Params {
    iterations: 3,
    salt_len: 8,
};

/// An invariant that broke. The fuzz target turns it into a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The reader accepted bytes that no MAC can have vouched for.
    Accepted,
    /// The reader refused with an error that no input can cause: the passphrase form is fixed here,
    /// and the crypto library does not fail on public data.
    Wrong,
}

/// The fuzz target `package_parse`: arbitrary bytes, once as a file and once as the inside of an
/// authentic package.
///
/// # Errors
/// A [`Fault`] if an invariant broke. A panic is a crash of its own.
pub fn package_parse(data: &[u8]) -> Result<(), Fault> {
    let pw = bmp_password(PASSPHRASE).map_err(|_| Fault::Wrong)?;
    // As a file. A MAC that matches by chance is one in 2^160.
    match read_with(data, &pw) {
        Ok(_) => return Err(Fault::Accepted),
        Err(Error::Crypto | Error::Passphrase) => return Err(Fault::Wrong),
        Err(_) => {}
    }
    // As the inside of an authentic package: the first byte says where to cut.
    let (cut, rest) = data.split_first().unwrap_or((&0, &[]));
    let (certs, keys) = rest.split_at(usize::from(*cut).min(rest.len()));
    let file = assemble(&pw, certs, keys, QUICK).map_err(|_| Fault::Wrong)?;
    match read_with(&file, &pw) {
        // A file that we made must never fail the MAC or the crypto, whatever its contents are.
        Err(Error::Mac | Error::Crypto | Error::Passphrase) => Err(Fault::Wrong),
        _ => Ok(()),
    }
}
