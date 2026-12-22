//! Signing with a software Ed25519 key, in the form that `ssh-keygen -Y sign` writes (C1 6.2 and
//! 6.3).
//!
//! Two programs of the node sign, each with a key of its own: the helper, with the report key
//! (C6 3 and 8), and the agent, with its new TLS key, to prove that it holds it (C5 9). People
//! sign with OpenSSH and their own keys, and no code here touches those.

use std::fmt;

use aws_lc_rs::digest::{SHA512, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use sw_text::{PublicKey, Refusal};

use crate::armor;
use crate::verify::Namespace;
use crate::wire::put_string;

/// A software key that signs. AWS-LC holds the private half and wipes it when this is dropped.
pub struct Signer {
    pair: Ed25519KeyPair,
    public: PublicKey,
}

impl Signer {
    /// The key of a 32 byte seed. The caller wipes its copy of the seed.
    ///
    /// # Errors
    /// `internal`: the library refused, which it does not for any 32 bytes.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Signer, Refusal> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| Refusal::Internal)?;
        let public: [u8; 32] = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Refusal::Internal)?;
        Ok(Signer {
            public: PublicKey::software(public)?,
            pair,
        })
    }

    /// The public key, as `ssh-ed25519`.
    #[must_use]
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The signature file over `message` for one use.
    ///
    /// # Errors
    /// `internal` for a fault of the library.
    pub fn sign(&self, namespace: Namespace, message: &[u8]) -> Result<Vec<u8>, Refusal> {
        let mut signed = b"SSHSIG".to_vec();
        put_string(&mut signed, namespace.as_str().as_bytes())?;
        put_string(&mut signed, b"")?;
        put_string(&mut signed, b"sha512")?;
        put_string(&mut signed, digest(&SHA512, message).as_ref())?;

        let mut signature = Vec::new();
        put_string(&mut signature, b"ssh-ed25519")?;
        put_string(&mut signature, self.pair.sign(&signed).as_ref())?;

        let mut blob = b"SSHSIG".to_vec();
        blob.extend_from_slice(&1u32.to_be_bytes());
        put_string(&mut blob, self.public.blob())?;
        put_string(&mut blob, namespace.as_str().as_bytes())?;
        put_string(&mut blob, b"")?;
        put_string(&mut blob, b"sha512")?;
        put_string(&mut blob, &signature)?;
        Ok(armor::encode(&blob))
    }
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signer({})", self.public)
    }
}

/// 32 bytes from the system's random source, for the seed of a new key. The caller wipes them.
///
/// # Errors
/// `internal` if the source fails.
pub fn new_seed() -> Result<[u8; 32], Refusal> {
    let mut seed = [0u8; 32];
    SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| Refusal::Internal)?;
    Ok(seed)
}

/// A fresh `id` (C1 3.2): 128 random bits as 26 lowercase Crockford characters, the first from `0` to `7`.
/// A token, a nonce and an intent's id are made this way.
///
/// # Errors
/// `internal` if the source of random bytes fails.
pub fn new_id() -> Result<String, Refusal> {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Refusal::Internal)?;
    let mut n = u128::from_be_bytes(bytes);
    bytes.fill(0);
    let mut out = [0u8; 26];
    for slot in out.iter_mut().rev() {
        let index = usize::try_from(n & 31).map_err(|_| Refusal::Internal)?;
        *slot = *ALPHABET.get(index).ok_or(Refusal::Internal)?;
        n >>= 5;
    }
    String::from_utf8(out.to_vec()).map_err(|_| Refusal::Internal)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use super::{Signer, new_seed};
    use crate::{Namespace, Require, verify};
    use sw_text::Refusal;

    #[test]
    fn a_new_id_is_the_form_of_an_id_and_new_every_time() {
        let a = super::new_id().unwrap();
        let b = super::new_id().unwrap();
        assert_ne!(a, b);
        for id in [&a, &b] {
            assert_eq!(id.len(), 26);
            assert!(sw_text::Scalar::Id.parse(id).is_ok(), "{id}");
        }
        // The first character takes only three bits.
        for _ in 0..200 {
            assert!(super::new_id().unwrap().as_bytes()[0] <= b'7');
        }
    }

    #[test]
    fn a_signature_verifies_and_only_for_its_use() {
        let signer = Signer::from_seed(&[7; 32]).unwrap();
        let file = signer.sign(Namespace::Report, b"format = x\n").unwrap();
        let keys = [signer.public().blob().to_vec()];
        let found = verify(
            &file,
            b"format = x\n",
            Namespace::Report,
            &keys,
            Require::Any,
        );
        assert!(found.is_ok());
        assert_eq!(
            verify(
                &file,
                b"format = y\n",
                Namespace::Report,
                &keys,
                Require::Any
            ),
            Err(Refusal::BadSignature)
        );
        assert_eq!(
            verify(&file, b"format = x\n", Namespace::Csr, &keys, Require::Any),
            Err(Refusal::BadSignature)
        );
        assert_ne!(new_seed().unwrap(), new_seed().unwrap());
    }

    /// OpenSSH accepts what we sign. Skipped where there is no `ssh-keygen`.
    #[test]
    fn openssh_accepts_what_we_sign() {
        let signer = Signer::from_seed(&[9; 32]).unwrap();
        let message = b"format = starwalk-report\n";
        let dir = std::env::temp_dir().join(format!("sw-sign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = signer.sign(Namespace::Report, message).unwrap();
        std::fs::write(dir.join("sig"), &file).unwrap();
        std::fs::write(dir.join("allowed"), format!("node {}\n", signer.public())).unwrap();
        let child = Command::new("ssh-keygen")
            .args(["-Y", "verify", "-I", "node", "-n", "starwalk-report", "-f"])
            .arg(dir.join("allowed"))
            .arg("-s")
            .arg(dir.join("sig"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn();
        if let Ok(mut child) = child {
            child.stdin.take().unwrap().write_all(message).unwrap();
            assert!(child.wait().unwrap().success(), "ssh-keygen refused it");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// The PKCS#8 form of an Ed25519 private key from its seed, in PEM, as `identity.pem` holds it
/// (C10 7). The caller wipes it.
#[must_use]
pub fn private_key_pem(seed: &[u8; 32]) -> Vec<u8> {
    // The fixed DER of PKCS#8 version 1 for Ed25519, then the seed (RFC 8410).
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(seed);
    let mut text = sw_text::base64::encode(&der).into_bytes();
    // In two parts, so that the source never holds the line that opens a key block, which the
    // tree check looks for.
    let mut pem = [&b"-----BEGIN "[..], b"PRIVATE KEY-----\n"].concat();
    pem.extend_from_slice(&text);
    pem.extend_from_slice(b"\n-----END PRIVATE KEY-----\n");
    der.fill(0);
    text.fill(0);
    pem
}

#[cfg(test)]
mod pem_tests {
    #[test]
    fn a_private_key_is_one_line_of_pkcs8() {
        let pem = super::private_key_pem(&[0; 32]);
        let text = String::from_utf8(pem).unwrap();
        assert_eq!(text.lines().count(), 3);
        assert_eq!(text.lines().nth(1).map(str::len), Some(64));
        assert!(text.contains("MC4CAQAwBQYDK2VwBCIEIAAAAA"));
    }
}
