//! The denylist as a listener keeps it (contract C7 10): read again when the file changes, and fail closed.
//!
//! A list that is missing or damaged says nothing about who is cut off, so while it is, every serial counts as
//! listed. The issuer writes the file by rename, so a reader sees the old list or the new one.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sw_docs::Denylist;

/// What tells one version of the file from another.
type Stamp = (i64, i64, u64, u64);

#[derive(Debug, Default)]
struct State {
    looked: Option<Instant>,
    stamp: Option<Stamp>,
    serials: Option<Arc<HashSet<String>>>,
}

/// A denylist file that is read again when it changes.
#[derive(Debug)]
pub struct Watched {
    path: PathBuf,
    every: Duration,
    log: fn(&str),
    state: Mutex<State>,
}

impl Watched {
    /// Watches this file. It is looked at again at most once in `every` (C7 10: within 5 seconds).
    #[must_use]
    pub fn new(path: PathBuf, every: Duration, log: fn(&str)) -> Watched {
        Watched {
            path,
            every,
            log,
            state: Mutex::new(State::default()),
        }
    }

    /// Whether this serial, 32 lowercase hex characters, is cut off.
    #[must_use]
    pub fn lists(&self, serial: &str) -> bool {
        self.serials().is_none_or(|list| list.contains(serial))
    }

    /// How many are cut off, or `None` while the list cannot be read.
    #[must_use]
    pub fn count(&self) -> Option<usize> {
        self.serials().map(|list| list.len())
    }

    /// The serials of the list, or `None` while the list cannot be read.
    fn serials(&self) -> Option<Arc<HashSet<String>>> {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        if state.looked.is_some_and(|at| at.elapsed() < self.every) {
            return state.serials.clone();
        }
        state.looked = Some(Instant::now());
        let stamp = std::fs::symlink_metadata(&self.path)
            .ok()
            .map(|m| (m.mtime(), m.mtime_nsec(), m.len(), m.ino()));
        if stamp.is_some() && stamp == state.stamp && state.serials.is_some() {
            return state.serials.clone();
        }
        state.stamp = stamp;
        state.serials = match self.load() {
            Ok(serials) => Some(Arc::new(serials)),
            Err(why) => {
                (self.log)(&format!(
                    "the denylist: {why}; everyone is refused until it is read"
                ));
                None
            }
        };
        state.serials.clone()
    }

    fn load(&self) -> Result<HashSet<String>, String> {
        let max = u64::try_from(sw_docs::denylist::SCHEMA.max_bytes).unwrap_or(u64::MAX);
        let bytes = sw_files::read(&self.path, max)
            .map_err(|e| e.to_string())?
            .ok_or("it is missing")?;
        let list = Denylist::parse(&bytes).map_err(|r| format!("it is damaged: {}", r.code()))?;
        Ok(list.entries.into_iter().map(|e| e.serial).collect())
    }
}
