//! The web process: `starwalk-horizon-web`.
//!
//! People reach it over TLS 1.3 with a certificate from the access CA. Before any HTTP it checks that the
//! certificate is not cut off, is one that was recorded for a person, and that the person is not revoked
//! (contract C7 7.1). Then they sign in with their password, and see their pages. It also keeps what Horizon
//! tells nodes: the registry and the outbox (C10 9).

// A lock of the database held by a `match` or an `if let` lasts as long as it, and a second take in there
// deadlocks the server's one thread.
#![deny(clippy::significant_drop_in_scrutinee)]

mod activity;
mod adding;
mod api;
mod apps;
pub mod door;
mod handover;
mod history;
mod http;
mod icons;
mod kept;
mod limits;
mod login;
mod logs;
mod members;
pub mod nodes;
mod overview;
mod policy;
mod pressed;
pub mod queue;
mod requests;
mod search;
mod seen;
mod server;
mod servers;
mod session;
mod settings;
mod signing;
mod state;
mod time;
mod trouble;
mod tuning;
mod views;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub use server::{Handle, Options, Timing, start};

/// Where the time comes from: the system's clock, or in a test one that the test moves.
#[derive(Clone)]
pub struct Clock(Arc<dyn Fn() -> u64 + Send + Sync>);

impl Clock {
    pub fn new(now: impl Fn() -> u64 + Send + Sync + 'static) -> Clock {
        Clock(Arc::new(now))
    }

    /// Seconds since 1970.
    #[must_use]
    pub fn now(&self) -> u64 {
        (self.0)()
    }
}

impl Default for Clock {
    fn default() -> Clock {
        Clock::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        })
    }
}

impl std::fmt::Debug for Clock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Clock({})", self.now())
    }
}
