//! The limits of contract C5 10 that the listener counts: the frames of a session in a minute, and the frames
//! of a node that end its sessions.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// A sliding window of the times something happened.
#[derive(Debug, Default)]
pub(crate) struct Window(VecDeque<Instant>);

impl Window {
    /// Counts one at `now`, and gives how many were counted in the `length` before and at `now`.
    pub(crate) fn hit(&mut self, now: Instant, length: Duration) -> usize {
        self.forget(now, length);
        self.0.push_back(now);
        self.0.len()
    }

    /// How many were counted in the `length` before `now`.
    pub(crate) fn count(&mut self, now: Instant, length: Duration) -> usize {
        self.forget(now, length);
        self.0.len()
    }

    fn forget(&mut self, now: Instant, length: Duration) {
        while self
            .0
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= length)
        {
            self.0.pop_front();
        }
    }
}

/// The nodes that sent frames that end a session: three in ten minutes, and no new session for fifteen.
#[derive(Debug, Default)]
pub(crate) struct Bans {
    bad: HashMap<String, Window>,
    until: HashMap<String, Instant>,
}

impl Bans {
    /// Counts a frame of `node` that ended a session.
    pub(crate) fn bad(&mut self, node: &str, now: Instant, window: Duration, ban: Duration) {
        let count = self
            .bad
            .entry(node.to_owned())
            .or_default()
            .hit(now, window);
        if count >= 3 {
            self.bad.remove(node);
            if let Some(until) = now.checked_add(ban) {
                self.until.insert(node.to_owned(), until);
            }
        }
    }

    /// Whether `node` may have no new session now.
    pub(crate) fn banned(&mut self, node: &str, now: Instant) -> bool {
        match self.until.get(node) {
            Some(until) if *until > now => true,
            Some(_) => {
                self.until.remove(node);
                false
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Bans, Window};

    #[test]
    fn a_window_forgets() {
        let (start, minute) = (Instant::now(), Duration::from_secs(60));
        let mut window = Window::default();
        for n in 1..=100 {
            assert_eq!(window.hit(start, minute), n);
        }
        assert_eq!(window.hit(start + minute, minute), 1);
    }

    #[test]
    fn three_bad_frames_in_ten_minutes_bar_a_node_for_fifteen() {
        let start = Instant::now();
        let (window, ban) = (Duration::from_secs(600), Duration::from_secs(900));
        let mut bans = Bans::default();
        bans.bad("web-1", start, window, ban);
        bans.bad("web-1", start + Duration::from_secs(300), window, ban);
        assert!(!bans.banned("web-1", start + Duration::from_secs(300)));
        bans.bad("web-1", start + Duration::from_secs(599), window, ban);
        assert!(bans.banned("web-1", start + Duration::from_secs(600)));
        assert!(!bans.banned("edge-1", start + Duration::from_secs(600)));
        assert!(!bans.banned("web-1", start + Duration::from_secs(599 + 900)));
        // Two, then a third after the window: no ban.
        bans.bad("app-1", start, window, ban);
        bans.bad("app-1", start, window, ban);
        bans.bad("app-1", start + window, window, ban);
        assert!(!bans.banned("app-1", start + window));
    }
}
