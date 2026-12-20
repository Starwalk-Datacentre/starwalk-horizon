//! The web process: `starwalk-horizon-web`.
//!
//! People reach it over TLS 1.3 with a certificate from the access CA. Before any HTTP it checks that the
//! certificate is not cut off, is one that was recorded for a person, and that the person is not revoked
//! (contract C7 7.1). It also keeps what Horizon tells nodes: the registry and the outbox (C10 9). Sign in and
//! the pages come in step 1.4c.

pub mod door;
mod http;
pub mod nodes;
pub mod queue;
mod server;

pub use server::{Handle, Options, Timing, start};
