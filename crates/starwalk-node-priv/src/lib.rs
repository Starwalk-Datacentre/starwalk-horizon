//! The node helper, `starwalk-node-priv` (contracts C2 to C6, C9 9 and C10).
//!
//! It runs as root and is the only writer of the node's state and journal. The agent reaches it
//! through one socket with five verbs, and root through another (C10 4). It verifies every intent
//! and bundle itself, decides on the node's own policy, and signs every report and receipt with
//! the node's report key.
//!
//! * [`layout`]: where the files are, and who owns them.
//! * [`disk`]: opening files without following links, and replacing them in one step.
//! * [`system`]: what is asked of Linux, behind one trait, so the rest is tested anywhere.
//! * [`actions`]: what runs when an intent is accepted. In step 1.2 a stub.
//! * [`store`]: the state with one file for each app, and the move from the state of 0.1.0. Not used yet.
//! * [`writer`]: the one thread that decides, signs and writes (C10 5).
//! * [`server`]: the two sockets, their checks, limits and rates (C10 3 and 4).
//! * [`client`]: the command line, a client of the root socket.
//! * [`v2`]: the helper of version 2, beside this one until the agent and Horizon speak it too.
//! * [`install`]: the checks of a host and the installation of a node (C9 9).

pub mod actions;
pub mod apps;
pub mod chain;
pub mod client;
pub mod commands;
pub mod disk;
mod doors;
mod enrol;
pub mod health;
pub mod install;
pub mod layout;
mod rules;
pub mod server;
pub mod store;
pub mod system;
pub mod unit;
pub mod v2;
pub mod writer;
