//! What Horizon's programs share (contracts C9 6 and C10 9): where the files are, how they are named, and how
//! each is read and written. The agent listener, the parse process, the web process and `swh` use one copy of
//! these rules, so that no two of them read a file in two ways.
//!
//! Nothing here holds a key or makes a decision about a node.

pub mod denylist;
pub mod files;
pub mod form;
pub mod fuzz;
pub mod identity;
pub mod inbox;
pub mod issuer;
mod layout;
pub mod notify;
pub mod outbox;
pub mod registry;

pub use denylist::Watched;
pub use identity::Identity;
pub use layout::Layout;
