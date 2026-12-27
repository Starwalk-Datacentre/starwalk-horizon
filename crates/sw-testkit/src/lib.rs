//! Test support for the product crates. **Never in a release.**
//!
//! A [`TestKey`] stands in for a security key: a key from a fixed seed that signs as C1 6.4 says a
//! hardware key does, on Ed25519 or on P-256, with the flags and the counter that the test
//! chooses, or as a software key does. The keys are test values. Nothing trusts them.

#[cfg(feature = "before")]
pub mod before;
#[cfg(feature = "horizon")]
pub mod horizon;
#[cfg(feature = "horizon")]
pub mod node;
#[cfg(feature = "horizon")]
pub mod site;

use aws_lc_rs::agreement::{ECDH_P256, PrivateKey};
use aws_lc_rs::digest::{SHA256, SHA512, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair,
};
use sw_sig::{Namespace, armor};
use sw_text::PublicKey;

/// The application string of the stand-in's hardware keys: what OpenSSH uses by default.
const APPLICATION: &str = "ssh:";

/// A failure of the stand-in. It is a fault of the test, never of the code under test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault(pub &'static str);

/// A test key, the same for the same seed every time.
pub struct TestKey {
    pair: Ed25519KeyPair,
    public: [u8; 32],
    chip: EcdsaKeyPair,
    point: [u8; 65],
}

impl std::fmt::Debug for TestKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestKey")
    }
}

impl TestKey {
    /// The key of the seed that is 32 bytes of `seed`.
    ///
    /// # Errors
    /// A seed of 0 or 255, which is no key on P-256.
    pub fn new(seed: u8) -> Result<TestKey, Fault> {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).map_err(|_| Fault("seed"))?;
        let public = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Fault("public key"))?;
        let point = PrivateKey::from_private_key(&ECDH_P256, &[seed; 32])
            .map_err(|_| Fault("the private key on P-256"))?
            .compute_public_key()
            .map_err(|_| Fault("the point of the seed"))?;
        let chip = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &[seed; 32],
            point.as_ref(),
        )
        .map_err(|_| Fault("the key on P-256"))?;
        Ok(TestKey {
            pair,
            public,
            chip,
            point: point.as_ref().try_into().map_err(|_| Fault("point"))?,
        })
    }

    /// This key as a software key (`ssh-ed25519`).
    ///
    /// # Errors
    /// Never in practice.
    pub fn software(&self) -> Result<PublicKey, Fault> {
        PublicKey::software(self.public).map_err(|_| Fault("software key"))
    }

    /// This key as a hardware key (`sk-ssh-ed25519@openssh.com`).
    ///
    /// # Errors
    /// Never in practice.
    pub fn hardware(&self) -> Result<PublicKey, Fault> {
        PublicKey::hardware(self.public, APPLICATION).map_err(|_| Fault("hardware key"))
    }

    /// The key on P-256 of the same seed as a hardware key
    /// (`sk-ecdsa-sha2-nistp256@openssh.com`), as a computer's own chip makes them.
    ///
    /// # Errors
    /// Never in practice.
    pub fn chip(&self) -> Result<PublicKey, Fault> {
        PublicKey::hardware_p256(self.point, APPLICATION).map_err(|_| Fault("chip key"))
    }

    /// The signature file that `ssh-keygen -Y sign` writes for this key as a software key.
    ///
    /// # Errors
    /// Never in practice.
    pub fn sign_software(&self, namespace: Namespace, message: &[u8]) -> Result<Vec<u8>, Fault> {
        let signed = self.pair.sign(&signed_data(namespace, message));
        let mut signature = Vec::new();
        put(&mut signature, b"ssh-ed25519")?;
        put(&mut signature, signed.as_ref())?;
        file(self.software()?.blob(), namespace, &signature)
    }

    /// The signature file for this key as a hardware key, with the given flags (bit 0x01 a touch,
    /// bit 0x04 a PIN or a biometric) and counter.
    ///
    /// # Errors
    /// Never in practice.
    pub fn sign_hardware(
        &self,
        namespace: Namespace,
        message: &[u8],
        flags: u8,
        counter: u32,
    ) -> Result<Vec<u8>, Fault> {
        let signed = self
            .pair
            .sign(&hardware_data(namespace, message, flags, counter));
        let mut signature = Vec::new();
        put(&mut signature, b"sk-ssh-ed25519@openssh.com")?;
        put(&mut signature, signed.as_ref())?;
        signature.push(flags);
        signature.extend_from_slice(&counter.to_be_bytes());
        file(self.hardware()?.blob(), namespace, &signature)
    }

    /// The signature file for [`TestKey::chip`]. ECDSA signs with a random number, so it is another
    /// one each time.
    ///
    /// # Errors
    /// The system gives no random bytes.
    pub fn sign_chip(
        &self,
        namespace: Namespace,
        message: &[u8],
        flags: u8,
        counter: u32,
    ) -> Result<Vec<u8>, Fault> {
        let signed = self
            .chip
            .sign(
                &SystemRandom::new(),
                &hardware_data(namespace, message, flags, counter),
            )
            .map_err(|_| Fault("a signature on P-256"))?;
        let mut numbers = Vec::new();
        for half in signed.as_ref().chunks(32) {
            put(&mut numbers, &mpint(half))?;
        }
        let mut signature = Vec::new();
        put(&mut signature, b"sk-ecdsa-sha2-nistp256@openssh.com")?;
        put(&mut signature, &numbers)?;
        signature.push(flags);
        signature.extend_from_slice(&counter.to_be_bytes());
        file(self.chip()?.blob(), namespace, &signature)
    }
}

/// A positive number in its shortest form, with a zero in front where its first bit is set.
fn mpint(number: &[u8]) -> Vec<u8> {
    let mut digits: Vec<u8> = number.iter().copied().skip_while(|b| *b == 0).collect();
    if digits.first().is_some_and(|b| *b >= 0x80) {
        digits.insert(0, 0);
    }
    digits
}

/// The data `X` that a hardware key signs (C1 6.4 step 6).
fn hardware_data(namespace: Namespace, message: &[u8], flags: u8, counter: u32) -> Vec<u8> {
    let mut data = digest(&SHA256, APPLICATION.as_bytes()).as_ref().to_vec();
    data.push(flags);
    data.extend_from_slice(&counter.to_be_bytes());
    data.extend_from_slice(digest(&SHA256, &signed_data(namespace, message)).as_ref());
    data
}

/// A string as SSH writes it: a big endian length, then the bytes.
fn put(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Fault> {
    let length = u32::try_from(bytes.len()).map_err(|_| Fault("length"))?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// The signed data `D` of C1 6.4 step 5.
fn signed_data(namespace: Namespace, message: &[u8]) -> Vec<u8> {
    let mut data = b"SSHSIG".to_vec();
    for part in [
        namespace.as_str().as_bytes(),
        b"",
        b"sha512",
        digest(&SHA512, message).as_ref(),
    ] {
        // Every part here is short, so the length always fits.
        let _ = put(&mut data, part);
    }
    data
}

/// The armored signature file of C1 6.2 around the blob of 6.3.
fn file(key: &[u8], namespace: Namespace, signature: &[u8]) -> Result<Vec<u8>, Fault> {
    let mut blob = b"SSHSIG".to_vec();
    blob.extend_from_slice(&1u32.to_be_bytes());
    for part in [
        key,
        namespace.as_str().as_bytes(),
        b"",
        b"sha512",
        signature,
    ] {
        put(&mut blob, part)?;
    }
    Ok(armor::encode(&blob))
}

#[cfg(test)]
mod tests {
    use super::TestKey;
    use sw_sig::{Namespace, Require, verify};

    #[test]
    fn the_verifier_accepts_what_the_stand_in_signs() {
        let key = TestKey::new(7).unwrap();
        let message = b"a message";
        let trusted = [key.hardware().unwrap().blob().to_vec()];
        let file = key
            .sign_hardware(Namespace::Intent, message, 0x05, 9)
            .unwrap();
        let verified = verify(&file, message, Namespace::Intent, &trusted, Require::Any).unwrap();
        assert_eq!((verified.flags, verified.counter), (Some(5), Some(9)));
        let trusted = [key.chip().unwrap().blob().to_vec()];
        let file = key.sign_chip(Namespace::Intent, message, 0x01, 3).unwrap();
        let verified = verify(
            &file,
            message,
            Namespace::Intent,
            &trusted,
            Require::Hardware,
        )
        .unwrap();
        assert_eq!((verified.flags, verified.counter), (Some(1), Some(3)));
        let trusted = [key.software().unwrap().blob().to_vec()];
        let file = key.sign_software(Namespace::Policy, message).unwrap();
        assert!(verify(&file, message, Namespace::Policy, &trusted, Require::Any).is_ok());
        assert!(verify(&file, message, Namespace::Intent, &trusted, Require::Any).is_err());
    }
}
