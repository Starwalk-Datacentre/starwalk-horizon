//! What every request works with.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aws_lc_rs::hmac;
use sw_docs::Config;
use sw_horizon::Layout;
use sw_store::People;

use crate::Clock;
use crate::api::{Issued, Link};
use crate::door::Door;
use crate::limits::{Downloads, Limits};
use crate::pressed::Pressed;
use crate::trouble::Trouble;

pub(crate) struct App {
    pub layout: Layout,
    pub config: Config,
    pub people: Arc<Mutex<People>>,
    pub door: Door,
    pub clock: Clock,
    pub log: fn(&str),
    /// The key of the tokens of the forms that are shown before there is a session.
    pub forms: hmac::Key,
    pub limits: Mutex<Limits>,
    pub downloads: Mutex<Downloads>,
    /// The daily buttons that were pressed on the pages.
    pub pressed: Mutex<Pressed>,
    /// The line of the log of each app that fails.
    pub trouble: Mutex<Trouble>,
    /// The challenges that `sw` was given and has not answered (C8 4).
    pub challenges: Mutex<Vec<Issued>>,
    /// The codes of the links that open StarWalk's window, not yet used (C8 4.1).
    pub links: Mutex<Vec<Link>>,
    /// One sign in or activation at a time, so that every try is counted before the next is looked at. It also
    /// keeps the password hashing to one at a time (C7 7.2 allows two).
    pub signing_in: tokio::sync::Mutex<()>,
    /// One change to people, keys and nodes at a time.
    pub changing: tokio::sync::Mutex<()>,
    /// The longest a form's body may take to arrive.
    pub body_wait: Duration,
    /// How long a node has to answer a read of logs (C8 5).
    pub logs_wait: Duration,
    /// How long a node has to find something out (C10 4.5).
    pub facts_wait: Duration,
    /// How long a node has to answer a click (C5 7.1).
    pub click_wait: Duration,
    /// How long a page is kept open.
    pub kept_open: Duration,
}

/// A lock that a panic cannot poison: release builds abort on a panic, and a test's panic fails the test.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl App {
    pub(crate) fn people(&self) -> MutexGuard<'_, People> {
        lock(&self.people)
    }

    pub(crate) fn now(&self) -> u64 {
        self.clock.now()
    }

    /// The address a browser uses, without a path.
    pub(crate) fn site(&self) -> String {
        format!("{}:{}", self.config.address, self.config.people_port)
    }
}
