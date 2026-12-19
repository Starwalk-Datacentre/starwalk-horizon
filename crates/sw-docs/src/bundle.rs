//! The policy bundle of contract C4: a policy file (C3) and one to three signature files.
//!
//! There is no wrapper document. What is signed is the policy file itself, so a bundle is the
//! bytes of the policy and the bytes of the signature files. Signature files are raw bytes here:
//! this crate does not read them, and `sw-policy` checks them with `sw-sig`.
//!
//! The order of C4 5 is kept by keeping the steps apart. [`Bundle::new`] is step 1, the sizes.
//! The signatures are step 2, in `sw-policy`. [`Bundle::policy`] is step 3, and must be called
//! only after step 2 has passed, as C1 5 says: nothing in the document is read before its
//! signature has been checked.

use sw_text::{MAX_SIGNATURE_FILE_BYTES, Refusal};

use crate::policy::{self, Policy};

/// The most bytes in the policy of a bundle (C4 5 step 1).
pub const MAX_POLICY_BYTES: usize = policy::SCHEMA.max_bytes;

/// The most signature files in a bundle (C4 5 step 1).
pub const MAX_SIGNATURE_FILES: usize = 3;

/// A policy and its signature files, with the sizes checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    policy: Vec<u8>,
    signatures: Vec<Vec<u8>>,
}

impl Bundle {
    /// Step 1 of C4 5 on the pieces, with no copy: the policy is at most 65536 bytes, there are at
    /// most 3 signature files, and each is at most 4096 bytes.
    ///
    /// A bundle with no signature file passes here. It has no owner key that passed, which is
    /// `not_enough_signers` at step 2.
    ///
    /// # Errors
    /// `too_large` for any of the three limits.
    pub fn check_sizes<S: AsRef<[u8]>>(policy: &[u8], signatures: &[S]) -> Result<(), Refusal> {
        if policy.len() > MAX_POLICY_BYTES
            || signatures.len() > MAX_SIGNATURE_FILES
            || signatures
                .iter()
                .any(|s| s.as_ref().len() > MAX_SIGNATURE_FILE_BYTES)
        {
            return Err(Refusal::TooLarge);
        }
        Ok(())
    }

    /// A bundle whose sizes are within the limits of step 1.
    ///
    /// # Errors
    /// `too_large`, as [`Bundle::check_sizes`].
    pub fn new(policy: Vec<u8>, signatures: Vec<Vec<u8>>) -> Result<Bundle, Refusal> {
        Bundle::check_sizes(&policy, &signatures)?;
        Ok(Bundle { policy, signatures })
    }

    /// The bytes of the policy: what the owner signed.
    #[must_use]
    pub fn policy_bytes(&self) -> &[u8] {
        &self.policy
    }

    /// The signature files, as they came.
    #[must_use]
    pub fn signature_files(&self) -> &[Vec<u8>] {
        &self.signatures
    }

    /// Step 3 of C4 5: reads the policy under C1 3 and checks the rules of C3 3.3.
    ///
    /// Call it only after the signatures have been checked.
    ///
    /// # Errors
    /// `bad_format` and `bad_version`, as [`Policy::parse`].
    pub fn policy(&self) -> Result<Policy, Refusal> {
        Policy::parse(&self.policy)
    }
}
