//! The second reader of the contracts. Tests only, never part of a release.
//!
//! It is written from the contract text and from the phase 0 Python tools, and it shares no code
//! with the product crates. It reads StarWalk text, SSH signatures and the frames of C5 and C10
//! the slow and plain way, makes the worked examples of `docs/contracts/examples/`, and writes
//! the test vectors in `tests/vectors/`.
//!
//! Only aws-lc-rs is used, for SHA-256, SHA-512 and Ed25519. Nothing in this crate prints: the
//! `sw-ref` program in `main.rs` does that.

pub mod approval;
pub mod b64;
pub mod caps;
pub mod changes;
pub mod checks;
pub mod examples;
pub mod facts;
pub mod frames;
pub mod internal;
pub mod lookup;
pub mod policy;
pub mod prim;
pub mod rng;
pub mod rules;
pub mod schemas;
pub mod sshsig;
pub mod text;
pub mod types;
pub mod v2;
pub mod vectors;
pub mod wire;
