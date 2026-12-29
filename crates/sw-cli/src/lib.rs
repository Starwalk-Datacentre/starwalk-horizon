//! `sw`, the admin's tool (contract C8). It is a client of Horizon's API and holds no signing key: the key
//! is on a security key, which OpenSSH's `ssh-keygen` talks to.
//!
//! * [`folder`]: the private folder where `sw` keeps what it needs between two commands (C8 3.1).
//! * [`conf`]: `sw.conf`, where Horizon is and who you are.
//! * [`identity`]: the certificate, root and key out of the access package, unlocked.
//! * [`net`]: one call to Horizon over TLS 1.3 with the identity.
//! * [`keygen`]: finding `ssh-keygen` and having it sign.
//! * [`commands`]: `login`, `logout`, `proposals` and `approve`.
//! * [`node`]: `node add`, `node pin` and `node revoke`.
//! * [`journal`]: `receipts` and `logs`, checked against the pinned report key.
//! * [`click`]: `start`, `stop`, `restart`, `lock` and `unlock`.
//! * [`bundle`]: `bundle submit`.
//! * [`release`]: the release files that `node add` and `node update` send, checked.
//! * [`ssh`]: the person's own `ssh`, which `node add` and `node update` work through.
//! * [`window`]: `sw` behind StarWalk's window, and [`ask`]: how `ssh-keygen` asks there for a PIN.
//! * [`tty`]: what a person types and reads.
//! * [`update`]: `node update`.
//! * [`write`]: an approval, made from what a person chose and what the server says of itself.

pub mod app;
pub mod ask;
pub mod bundle;
pub mod click;
pub mod commands;
pub mod conf;
mod facts;
pub mod folder;
pub mod identity;
pub mod journal;
pub mod keygen;
pub mod net;
pub mod node;
pub mod release;
mod request;
pub mod ssh;
pub mod tty;
pub mod update;
pub mod window;
pub mod write;

use std::fmt;

/// Why a command stopped. Each has the exit status of C8 5.3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fail {
    /// `sw` stopped before it asked for anything: something is missing or wrong on this machine (2).
    Refused(String),
    /// Horizon, the network or the tool refused or failed (1).
    Failed(String),
    /// The person ended it: Ctrl-C, or no touch (3).
    Ended(String),
    /// A command that `sw` does not have, or arguments that it does not take (64).
    Usage(String),
}

impl Fail {
    /// The exit status.
    #[must_use]
    pub const fn code(&self) -> u8 {
        match self {
            Fail::Failed(_) => 1,
            Fail::Refused(_) => 2,
            Fail::Ended(_) => 3,
            Fail::Usage(_) => 64,
        }
    }
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Fail::Refused(text) | Fail::Failed(text) | Fail::Ended(text) | Fail::Usage(text)) =
            self;
        f.write_str(text)
    }
}

impl std::error::Error for Fail {}
