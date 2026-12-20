//! The agent listener: `starwalk-horizon-agent` (contracts C5 and C10 9).
//!
//! Nodes connect out to it over TLS 1.3 with their certificate. It reads frames, checks each signature against
//! the key pinned for the node, stores what verified for the parse process, answers `STORED` from two numbers
//! of a receipt, and sends the work that the web process queued. It parses the small header documents of C5
//! and nothing else of what a node sends.

mod positions;
mod rates;
mod server;
mod session;
mod tls;

pub use server::{Handle, Options, Timing, start};
