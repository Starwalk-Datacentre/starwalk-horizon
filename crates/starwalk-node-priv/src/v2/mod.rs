//! The helper of version 2 (contracts revisions 23 to 26): it keeps one file for each app, takes clicks and root's own
//! commands, and writes receipts and reports of version 2.
//!
//! It stands beside the helper of version 1, which `main` still starts, until the agent and Horizon speak version 2
//! too. Then the modules of version 1 go.
//!
//! * [`runs`]: what starts, stops and restarts an app.
//! * [`writer`]: the one thread that decides, signs and writes (C10 5).
//! * [`server`]: the two sockets, their limits and rates (C10 4).
//! * [`client`]: the command line, a client of the root socket.
//!
//! Not here yet: approvals, which are refused with `bad_version`, the update of an app, the logs, and the verbs
//! `facts`, `look`, `apps`, `export` and `rules`.

pub mod client;
pub mod runs;
pub mod server;
pub mod writer;
