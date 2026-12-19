//! The entry points of the `sshsig_armor` and `sshsig_blob` fuzz targets, and of the ordinary
//! tests that share them.
//!
//! Not part of the verifier. Each runs arbitrary bytes through one reader and checks what must
//! always hold. The keys are fixed values that no signature can match: the point is that no
//! input makes the readers fail in any way but a refusal, and that nothing arbitrary is ever
//! accepted as a signature.

use sw_text::Refusal;

use crate::armor;
use crate::blob::Blob;
use crate::verify::{Namespace, Require, verify, verify_blob};

/// An invariant that broke. The fuzz target turns it into a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The armor reader accepted a file that is not the one form of its blob.
    ArmorNotCanonical,
    /// The reader returned a code that it never returns for this input.
    Code,
    /// The blob reader accepted bytes that it does not write back unchanged.
    BlobNotCanonical,
    /// A signature was accepted from a key that no one can sign with.
    Accepted,
}

/// Two keys nobody holds the private half of: a software key and a hardware key. They are not
/// even required to be points on the curve. Only the bytes matter to the readers.
fn trusted() -> [Vec<u8>; 2] {
    let mut software = Vec::new();
    let mut hardware = Vec::new();
    for (blob, kind) in [
        (&mut software, &b"ssh-ed25519"[..]),
        (&mut hardware, &b"sk-ssh-ed25519@openssh.com"[..]),
    ] {
        blob.extend_from_slice(&u32::try_from(kind.len()).unwrap_or(0).to_be_bytes());
        blob.extend_from_slice(kind);
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(&[0x5a; 32]);
    }
    hardware.extend_from_slice(&4u32.to_be_bytes());
    hardware.extend_from_slice(b"ssh:");
    [software, hardware]
}

const MESSAGE: &[u8] = b"a message for the fuzz targets";

/// The codes that a verifier may return for any input.
fn expected(code: Refusal) -> bool {
    matches!(
        code,
        Refusal::TooLarge | Refusal::BadSignature | Refusal::UnknownSigner
    )
}

/// Runs arbitrary bytes as a signature file.
///
/// * The armor reader returns only `too_large` (over 4096 bytes) or `bad_signature`, and what it
///   accepts is the one canonical armor of its blob.
/// * The whole verifier, under every namespace and key requirement, never accepts the bytes, and
///   returns only `too_large`, `bad_signature` or `unknown_signer`.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn sshsig_armor(data: &[u8]) -> Result<(), Fault> {
    match armor::decode(data) {
        Ok(blob) if armor::encode(&blob) != data => return Err(Fault::ArmorNotCanonical),
        Ok(_) => {}
        Err(Refusal::TooLarge) if data.len() > sw_text::MAX_SIGNATURE_FILE_BYTES => {}
        Err(Refusal::BadSignature) if data.len() <= sw_text::MAX_SIGNATURE_FILE_BYTES => {}
        Err(_) => return Err(Fault::Code),
    }
    let keys = trusted();
    for namespace in Namespace::ALL {
        for require in [Require::Any, Require::Hardware, Require::Software] {
            match verify(data, MESSAGE, namespace, &keys, require) {
                Ok(_) => return Err(Fault::Accepted),
                Err(code) if expected(code) => {}
                Err(_) => return Err(Fault::Code),
            }
        }
    }
    Ok(())
}

/// Runs arbitrary bytes as a signature blob, the part inside the armor.
///
/// * The blob reader accepts only bytes that it writes back unchanged.
/// * Verifying the bytes as a blob never accepts them, and returns only `bad_signature` or
///   `unknown_signer`.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn sshsig_blob(data: &[u8]) -> Result<(), Fault> {
    match Blob::parse(data) {
        Ok(blob) => {
            if blob.to_bytes().as_deref() != Ok(data) {
                return Err(Fault::BlobNotCanonical);
            }
        }
        Err(Refusal::BadSignature) => {}
        Err(_) => return Err(Fault::Code),
    }
    let keys = trusted();
    for namespace in Namespace::ALL {
        for require in [Require::Any, Require::Hardware, Require::Software] {
            match verify_blob(data, MESSAGE, namespace, &keys, require) {
                Ok(_) => return Err(Fault::Accepted),
                Err(Refusal::BadSignature | Refusal::UnknownSigner) => {}
                Err(_) => return Err(Fault::Code),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{sshsig_armor, sshsig_blob};
    use crate::armor;

    /// A blob that gets as far as the key lookup, then the math, for each kind of key.
    fn blob_for(key_blob: &[u8], namespace: &[u8], signature: &[u8]) -> Vec<u8> {
        let mut out = b"SSHSIG".to_vec();
        out.extend_from_slice(&1u32.to_be_bytes());
        for part in [key_blob, namespace, b"", b"sha512", signature] {
            out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(0).to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    #[test]
    fn a_few_inputs_hold_the_invariants() {
        let keys = super::trusted();
        let good_shape = blob_for(&keys[0], b"starwalk-intent", &[0; 20]);
        let hardware_shape = blob_for(&keys[1], b"starwalk-policy", &[1; 100]);
        let unknown_key = blob_for(b"other", b"starwalk-intent", b"");
        let inputs: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"SSHSIG".to_vec(),
            b"-----BEGIN SSH SIGNATURE-----\n".to_vec(),
            armor::encode(&good_shape),
            armor::encode(&hardware_shape),
            armor::encode(&unknown_key),
            armor::encode(b"SSHSIG"),
            vec![b'A'; 4096],
            vec![b'A'; 4097],
            good_shape,
            hardware_shape,
            unknown_key,
            vec![0xff; 300],
        ];
        for input in &inputs {
            assert_eq!(sshsig_armor(input), Ok(()), "armor {input:?}");
            assert_eq!(sshsig_blob(input), Ok(()), "blob {input:?}");
        }
    }
}
