//! SSHSIG reading and verification, as contract C1 section 6 (docs/contracts/conventions.md)
//! describes, and signing with a node's own software keys ([`Signer`]).
//!
//! All signatures in the platform are SSH signatures. People make theirs with `ssh-keygen -Y
//! sign`, and a node signs with its own keys in the same form. This crate is the one verifier. It
//! checks the signature file strictly (section 6.2), reads the blob
//! (6.3) and runs the steps of 6.4 in their order, for the three key types: `ssh-ed25519` (a
//! software key), and `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`
//! (hardware keys). It uses aws-lc-rs for Ed25519, ECDSA and SHA-2, and nothing else.
//!
//! The caller passes the namespace it expects and the keys it trusts, as key blobs from its own
//! state. A key is never taken from the signature. On success the caller gets the place of the
//! key in its list, the flags and the counter, and decides what they mean (C2 for intents).
//! On failure it gets a refusal code of C1 section 7, which never holds text from the sender.
//!
//! # Example
//!
//! ```
//! use sw_sig::{verify, Namespace, Require};
//! use sw_text::Refusal;
//!
//! // No key is trusted here, so a signature file that is not even a signature is refused as
//! // such, and a well formed one would be `unknown_signer`.
//! let trusted: [Vec<u8>; 0] = [];
//! let result = verify(b"not a signature", b"message", Namespace::Intent, &trusted, Require::Any);
//! assert_eq!(result, Err(Refusal::BadSignature));
//! ```

pub mod armor;
mod blob;
mod ecdsa;
mod ed25519;
pub mod fuzz;
mod sign;
mod verify;
mod wire;

pub use ecdsa::check_ecdsa;
pub use sign::{Signer, new_id, new_seed, private_key_pem};
pub use verify::{
    FLAG_USER_PRESENT, FLAG_USER_VERIFIED, Namespace, Require, Verified, check_blob, claimed_key,
    fingerprint, sha256, verify, verify_all,
};
