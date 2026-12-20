//! The certificate issuer of Horizon: `starwalk-horizon-issuer` (contracts C7 and C10 8).
//!
//! It is the only program that opens a CA key. It makes the access CA and the agent CA, the certificates they
//! sign, the access package of a person, and the denylist. It answers on three local sockets, each for its own
//! users, and reads who is asking from the socket and never from the call.
//!
//! * [`Issuer`] holds the keys and the files and does the six operations.
//! * [`serve`] puts the issuer on its sockets: the peer check, the frames, the limits.
//! * [`client`] asks it, for the programs that are its clients and for the tests.
//!
//! Where the keys come from is C7 3.2: with none, the issuer waits for `init`, and its keys live in memory
//! until root seals them (`export-keys`, then `swh golive`). After that systemd gives them to it in
//! `$CREDENTIALS_DIRECTORY` at every start.

/// The client of the issuer's sockets, which the programs that ask it share.
pub use sw_horizon::issuer as client;
mod clock;
mod doors;
mod issuer;
mod layout;
mod rates;
mod server;
mod store;
pub mod words;

pub use clock::{Clock, ManualClock, SystemClock};
pub use doors::{Door, Users, Who};
pub use issuer::{Fail, Issuer, Reply, StartOptions};
pub use layout::{Layout, Listener};
#[cfg(target_os = "linux")]
pub use server::SocketPeers;
pub use server::{FixedPeer, Handle, Peers, Timing, serve};
pub use words::Words;
