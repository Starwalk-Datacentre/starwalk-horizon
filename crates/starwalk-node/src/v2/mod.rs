//! The agent in version 2 of the protocol (contracts C5 and C10 4), beside the one of 0.1.0 until Horizon speaks
//! both versions. The queue, the identity and the connection are the same.
//!
//! * [`helper`]: the calls to the helper in version 2.
//! * [`reads`]: what Horizon asks for and takes longer, each in a thread of its own.
//! * [`session`]: one connection, frame by frame.

pub mod helper;
pub mod reads;
pub mod session;
