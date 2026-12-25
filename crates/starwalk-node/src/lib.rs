//! The node agent, `starwalk-node` (contracts C5 and C10 7).
//!
//! It runs as `swn-agent`, unprivileged, and decides nothing. It connects out to Horizon over
//! mutual TLS, carries work and clicks to the helper and signed items back, keeps each receipt until Horizon
//! has stored it, and renews its own certificate. The helper decides and signs.
//!
//! * [`config`]: where its files are, and the times of C5.
//! * [`identity`]: its key, certificate and the root of Horizon's agent CA, and renewal.
//! * [`queue`]: the receipts that no `STORED` covers yet.
//! * [`helper`]: the calls to the helper on its socket.
//! * [`reads`]: what Horizon asks for and takes longer, each in a thread of its own.
//! * [`session`]: one connection, frame by frame.
//! * [`run`]: connect, keep a session, wait, and connect again.

pub mod config;
pub mod helper;
pub mod identity;
pub mod queue;
pub mod reads;
pub mod run;
pub mod session;
