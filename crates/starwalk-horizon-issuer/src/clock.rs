//! Time, so that a test can move it.
//!
//! The issuer needs two kinds. The calendar time goes into certificates and the denylist, and may step back
//! when the host's clock is set (C10 8 says so about the node records). The other only goes forward, and
//! counts the hours of the rates: a clock that stepped back must not lock anyone out for the hours that it
//! lost, or let a flood through.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// A source of time.
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// Seconds since 1970-01-01 UTC.
    fn unix(&self) -> i64;
    /// Seconds from some start, never going back.
    fn mono(&self) -> u64;
}

/// The host's clocks.
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// A clock that counts its seconds from now.
    #[must_use]
    pub fn new() -> SystemClock {
        SystemClock {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> SystemClock {
        SystemClock::new()
    }
}

impl Clock for SystemClock {
    fn unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0)
    }

    fn mono(&self) -> u64 {
        self.start.elapsed().as_secs()
    }
}

/// A clock that moves only when it is told to. For tests.
#[derive(Debug, Default)]
pub struct ManualClock {
    unix: AtomicI64,
    mono: AtomicU64,
}

impl ManualClock {
    /// A clock that shows `unix` and has run for no time.
    #[must_use]
    pub fn new(unix: i64) -> ManualClock {
        ManualClock {
            unix: AtomicI64::new(unix),
            mono: AtomicU64::new(0),
        }
    }

    /// Moves both clocks forward.
    pub fn advance(&self, seconds: u64) {
        self.mono.fetch_add(seconds, Ordering::SeqCst);
        if let Ok(seconds) = i64::try_from(seconds) {
            self.unix.fetch_add(seconds, Ordering::SeqCst);
        }
    }

    /// Sets the calendar time and leaves the other clock alone: the host's clock was set.
    pub fn set_unix(&self, unix: i64) {
        self.unix.store(unix, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn unix(&self) -> i64 {
        self.unix.load(Ordering::SeqCst)
    }

    fn mono(&self) -> u64 {
        self.mono.load(Ordering::SeqCst)
    }
}
