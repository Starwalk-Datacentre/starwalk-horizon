//! The API of contract C8, as bytes.
//!
//! The web process serves it and `sw` calls it, and both take the same rules from here:
//!
//! * [`parts`]: the list of parts that a body can be (C8 3).
//! * [`Call`] and [`check`]: the routes, and what a request must carry before anything looks at who sent it.
//! * [`Fail`]: the refusals of C8 7, with their statuses.
//! * [`reply`]: a strict reader of a response, and the writer of a request, for `sw`.
//!
//! Everything here reads bytes that a stranger sent, so it checks every length before it allocates and
//! gives a fixed refusal that never holds text of the sender. [`fuzz`] has the two fuzz targets of C8.

mod call;
mod error;
pub mod fuzz;
mod head;
pub mod parts;
pub mod reply;

pub use call::{Body, Call, DEFAULT_LINES, MOST_LINES, route};
pub use error::Fail;
pub use head::{Head, check};

/// `Content-Type` of a body that is one StarWalk document (C8 3).
pub const TEXT: &str = "application/vnd.starwalk.text";
/// `Content-Type` of a body that is a list of parts (C8 3).
pub const PARTS: &str = "application/vnd.starwalk.parts";
/// The most a request may hold (C8 3).
pub const MOST_REQUEST: usize = 1024 * 1024;
/// The longest body of the one call that sends approvals with their files.
pub const MOST_SENDING: usize = 4 * 1024 * 1024;
/// The most a response may hold (C8 3).
pub const MOST_RESPONSE: usize = 4 * 1024 * 1024;
/// The longest header line, and the longest request target (C8 3).
pub const MOST_LINE: usize = 8 * 1024;
