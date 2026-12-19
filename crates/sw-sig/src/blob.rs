//! The signature blob of C1 section 6.3.
//!
//! ```text
//! byte[6]  "SSHSIG"
//! uint32   1                      (the version)
//! string   public key blob
//! string   namespace
//! string   reserved               (must be empty)
//! string   hash algorithm         (must be "sha512")
//! string   signature blob
//! ```
//!
//! Nothing may follow the last string. A length that runs past the end, a byte left over, a wrong
//! magic and a wrong version are all `bad_signature`.

use sw_text::Refusal;

use crate::wire::{Wire, put_string};

const MAGIC: &[u8] = b"SSHSIG";
const VERSION: u32 = 1;

/// The parts of a signature blob, as slices of the bytes that were read.
///
/// The public key blob here is what the signature claims. It is never trusted: the verifier finds
/// the key among the keys it already trusts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Blob<'a> {
    pub(crate) public_key: &'a [u8],
    pub(crate) namespace: &'a [u8],
    pub(crate) reserved: &'a [u8],
    pub(crate) hash_algorithm: &'a [u8],
    pub(crate) signature: &'a [u8],
}

impl<'a> Blob<'a> {
    /// Reads a blob. Only the structure is checked here: the namespace, the reserved string and
    /// the hash algorithm are checked by the verifier, in its own step.
    pub(crate) fn parse(data: &'a [u8]) -> Result<Blob<'a>, Refusal> {
        let rest = data.strip_prefix(MAGIC).ok_or(Refusal::BadSignature)?;
        let mut wire = Wire::new(rest);
        if wire.u32()? != VERSION {
            return Err(Refusal::BadSignature);
        }
        let blob = Blob {
            public_key: wire.string()?,
            namespace: wire.string()?,
            reserved: wire.string()?,
            hash_algorithm: wire.string()?,
            signature: wire.string()?,
        };
        if !wire.is_empty() {
            return Err(Refusal::BadSignature);
        }
        Ok(blob)
    }

    /// The bytes that [`Blob::parse`] reads this blob from.
    pub(crate) fn to_bytes(self) -> Result<Vec<u8>, Refusal> {
        let mut out = Vec::from(MAGIC);
        out.extend_from_slice(&VERSION.to_be_bytes());
        for part in [
            self.public_key,
            self.namespace,
            self.reserved,
            self.hash_algorithm,
            self.signature,
        ] {
            put_string(&mut out, part)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::Blob;
    use sw_text::Refusal;

    fn sample() -> Vec<u8> {
        Blob {
            public_key: b"key",
            namespace: b"starwalk-intent",
            reserved: b"",
            hash_algorithm: b"sha512",
            signature: b"signature",
        }
        .to_bytes()
        .unwrap()
    }

    #[test]
    fn a_blob_reads_back_as_written() {
        let bytes = sample();
        let blob = Blob::parse(&bytes).unwrap();
        assert_eq!(blob.public_key, b"key");
        assert_eq!(blob.namespace, b"starwalk-intent");
        assert_eq!(blob.reserved, b"");
        assert_eq!(blob.hash_algorithm, b"sha512");
        assert_eq!(blob.signature, b"signature");
        assert_eq!(blob.to_bytes().unwrap(), bytes);
    }

    #[test]
    fn every_prefix_and_every_extension_is_refused() {
        let bytes = sample();
        for len in 0..bytes.len() {
            assert_eq!(
                Blob::parse(&bytes[..len]),
                Err(Refusal::BadSignature),
                "prefix {len}"
            );
        }
        for extra in [&[0u8][..], &[0, 0][..], b"SSHSIG"] {
            let mut longer = bytes.clone();
            longer.extend_from_slice(extra);
            assert_eq!(
                Blob::parse(&longer),
                Err(Refusal::BadSignature),
                "extra {extra:?}"
            );
        }
    }

    #[test]
    fn magic_and_version_are_exact() {
        let bytes = sample();
        let mut magic = bytes.clone();
        magic[0] = b's';
        assert_eq!(Blob::parse(&magic), Err(Refusal::BadSignature));
        for version in [0u32, 2, 0x0100_0000, u32::MAX] {
            let mut other = bytes.clone();
            other[6..10].copy_from_slice(&version.to_be_bytes());
            assert_eq!(
                Blob::parse(&other),
                Err(Refusal::BadSignature),
                "version {version}"
            );
        }
    }
}
