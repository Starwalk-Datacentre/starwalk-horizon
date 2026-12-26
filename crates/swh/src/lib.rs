//! `swh`, the tool of a Horizon host, run as root (contract C9): the installer's work, going live, finishing
//! setup, enrolling this machine, backup and restore, upgrades, recovery and the doctor.

pub mod backup;
pub mod data;
pub mod doctor;
pub mod enrol;
pub mod files;
pub mod finish;
pub mod golive;
pub mod host;
pub mod install;
pub mod paths;
pub mod recover;
pub mod report;
pub mod restore;
pub mod trial;
pub mod uninstall;
pub mod upgrade;

/// The version of this `swh`.
pub(crate) const HERE: &str = env!("CARGO_PKG_VERSION");

/// Why a command did not do its work, and its exit code (C9 5.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fail {
    /// A step did not work.
    Failed(String),
    /// This machine, or this user, cannot do it.
    Unusable(String),
    /// Horizon is set up already.
    SetUp,
}

impl Fail {
    #[must_use]
    pub fn code(&self) -> u8 {
        match self {
            Fail::Failed(_) => 1,
            Fail::Unusable(_) => 2,
            Fail::SetUp => 3,
        }
    }
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fail::Failed(why) | Fail::Unusable(why) => f.write_str(why),
            Fail::SetUp => f.write_str("Horizon is set up already. For a new package for a person: sudo swh recover <person>"),
        }
    }
}

impl std::error::Error for Fail {}

/// Asks before something that changes the host: only `yes`, typed at the terminal, goes on.
pub(crate) fn confirm(host: &dyn host::Host, question: &str) -> Result<(), Fail> {
    let answer = host
        .answer(question)
        .map_err(|why| Fail::Failed(why.to_string()))?;
    if answer == "yes" {
        Ok(())
    } else {
        Err(Fail::Failed("nothing was changed".to_owned()))
    }
}
