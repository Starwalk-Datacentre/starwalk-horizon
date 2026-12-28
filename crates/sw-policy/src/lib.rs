//! The node's decisions, as pure functions (docs/phase1-plan.md section 3): the order of the
//! checks, the refusal codes, quorum, replay, and the rules of policies and bundles (contracts C2,
//! C3 and C4), with the state rules of C10.
//!
//! Nothing here touches a file, a clock or a network on its own. The caller gives the bytes, the
//! policy in force, the node's state and a clock, and gets a decision back, with the new state
//! when something is accepted. The node's helper (step 1.2) is the caller that makes it real.

pub mod bundle;
mod code;
pub mod files;
pub mod intent;
pub mod says;
pub mod secret;
mod signatures;
pub mod state;
pub mod stored;
pub mod v2;
pub mod view;

pub use code::Code;
pub use signatures::{Signature, Weight};

/// The node's clock, as C2 5 asks for it.
pub trait Clock {
    /// Seconds since 1970, UTC.
    fn now(&self) -> u64;
    /// Whether the node's clock is synchronised. A node whose clock is not synchronised refuses
    /// every intent.
    fn synchronised(&self) -> bool;
}

/// A clock that reads what it was given: for tests and the development tool.
#[derive(Clone, Copy, Debug)]
pub struct Reading {
    /// Seconds since 1970, UTC.
    pub now: u64,
    /// Whether it is synchronised.
    pub synchronised: bool,
}

impl Clock for Reading {
    fn now(&self) -> u64 {
        self.now
    }

    fn synchronised(&self) -> bool {
        self.synchronised
    }
}
