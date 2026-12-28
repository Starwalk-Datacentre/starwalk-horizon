//! What StarWalk's window does without a screen (contracts C9 4.1 and C10 3.4).
//!
//! The window is the frame around a web view of the system. It draws the pages that `sw` makes and sends back what the
//! person typed. It reads no key, knows no Horizon and decides nothing. This crate holds everything of it that can be
//! tested without a screen, and the program in `window/` holds the rest.
//!
//! * [`trusted`]: which `sw` it starts.
//! * [`Sw`]: `sw` as it runs, and what it says.
//! * [`Desk`]: which page answers which request of the web view.

#![forbid(unsafe_code)]

mod desk;
mod process;

pub use desk::{Act, Desk, Reply};
pub use process::{RELEASE, Said, Sw, Untrusted, trusted};

/// The `sw` that the window starts, and no other (C9 4.1).
pub const SW: &str = "/usr/local/bin/sw";
