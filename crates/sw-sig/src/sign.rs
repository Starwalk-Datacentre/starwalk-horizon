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

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use super::{Signer, new_seed};
    use crate::{Namespace, Require, verify};
    use sw_text::Refusal;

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
