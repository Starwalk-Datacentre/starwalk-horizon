//! The limits of the people port: requests from one person (the errors board: 120 a minute), wrong passwords
//! (C7 7.2), and packages waiting to be downloaded once (C7 5). All in memory.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::session::{hex, sha256, unhex32};

/// The most requests one person makes in a minute, the stylesheet and fonts aside.
pub(crate) const PER_MINUTE: usize = 120;
/// The most sign in attempts of `sw` for one certificate in a minute (C8 7).
const LOGINS_PER_MINUTE: usize = 10;
/// A node serves one read of logs at a time, and this long apart (C8 5).
const BETWEEN_LOGS: Duration = Duration::from_secs(2);
/// The most questions about an image that a node takes in a minute (C5 10). It says nothing to one more.
const IMAGES_PER_MINUTE: usize = 30;
/// The most pages of one person that are kept open (docs/ui-plan.md 11.1). A browser has six connections to one
/// address, so two stay free for the next press.
const MOST_OPEN: usize = 4;
/// Past this many wrong passwords in a minute, across the listener, the answer is `rate`.
const WRONG_PER_MINUTE: usize = 20;
/// Five wrong passwords for one person in this long lock their login for as long again.
pub(crate) const LOCK_WINDOW: u64 = 15 * 60;
const LOCK_AFTER: usize = 5;
/// How long a package waits to be downloaded (C7 5).
const OFFERED_FOR: u64 = 15 * 60;
/// The most packages waiting. The issuer makes 10 an hour.
const MOST_OFFERED: usize = 32;

fn forget_old(queue: &mut VecDeque<u64>, now: u64) {
    while queue.front().is_some_and(|t| t.saturating_add(60) <= now) {
        queue.pop_front();
    }
}

/// Counts one more in this minute, or gives the seconds until there is room.
fn count(queue: &mut VecDeque<u64>, most: usize, now: u64) -> Result<(), u64> {
    forget_old(queue, now);
    match queue.front() {
        Some(first) if queue.len() >= most => {
            Err(first.saturating_add(60).saturating_sub(now).max(1))
        }
        _ => {
            queue.push_back(now);
            Ok(())
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Limits {
    requests: HashMap<String, VecDeque<u64>>,
    logins: HashMap<[u8; 32], VecDeque<u64>>,
    wrong: VecDeque<u64>,
    /// The reads of logs of each node: nothing while one waits, else when the last one ended.
    logs: HashMap<String, Option<Instant>>,
    /// The questions about images that each node was asked.
    images: HashMap<String, VecDeque<u64>>,
    /// How many pages of each person are kept open.
    open: HashMap<String, usize>,
}

impl Limits {
    /// Counts a request of a person, or gives the seconds to wait when they have made too many.
    pub(crate) fn request(&mut self, person: &str, now: u64) -> Result<(), u64> {
        count(
            self.requests.entry(person.to_owned()).or_default(),
            PER_MINUTE,
            now,
        )
    }

    /// Counts a sign in attempt of `sw` on a certificate, or gives the seconds to wait (C8 7: 10 a minute).
    pub(crate) fn login(&mut self, certificate: &[u8; 32], now: u64) -> Result<(), u64> {
        count(
            self.logins.entry(*certificate).or_default(),
            LOGINS_PER_MINUTE,
            now,
        )
    }

    /// Counts a question about an image to a node, or gives the seconds to wait.
    pub(crate) fn image(&mut self, node: &str, now: u64) -> Result<(), u64> {
        count(
            self.images.entry(node.to_owned()).or_default(),
            IMAGES_PER_MINUTE,
            now,
        )
    }

    /// Takes the one read of logs of a node, or gives the seconds to wait: one is waiting, or the last one
    /// ended less than 2 seconds ago. The node serves none closer than that (C10 4.2).
    pub(crate) fn logs(&mut self, node: &str) -> Result<(), u64> {
        let busy = match self.logs.get(node) {
            Some(None) => true,
            Some(Some(ended)) => ended.elapsed() < BETWEEN_LOGS,
            None => false,
        };
        if busy {
            return Err(BETWEEN_LOGS.as_secs());
        }
        self.logs.insert(node.to_owned(), None);
        Ok(())
    }

    pub(crate) fn logs_ended(&mut self, node: &str) {
        self.logs.insert(node.to_owned(), Some(Instant::now()));
    }

    /// Takes one of the pages that a person can keep open. `false` when they have as many as they can.
    pub(crate) fn page_opened(&mut self, person: &str) -> bool {
        let open = self.open.entry(person.to_owned()).or_default();
        if *open >= MOST_OPEN {
            return false;
        }
        *open += 1;
        true
    }

    pub(crate) fn page_ended(&mut self, person: &str) {
        if let Some(open) = self.open.get_mut(person) {
            *open = open.saturating_sub(1);
            if *open == 0 {
                self.open.remove(person);
            }
        }
    }

    /// The seconds to wait while too many wrong passwords have come in.
    pub(crate) fn rate(&mut self, now: u64) -> Option<u64> {
        forget_old(&mut self.wrong, now);
        match self.wrong.front() {
            Some(first) if self.wrong.len() > WRONG_PER_MINUTE => {
                Some(first.saturating_add(60).saturating_sub(now).max(1))
            }
            _ => None,
        }
    }

    pub(crate) fn wrong(&mut self, now: u64) {
        forget_old(&mut self.wrong, now);
        if self.wrong.len() <= WRONG_PER_MINUTE * 4 {
            self.wrong.push_back(now);
        }
    }
}

/// When a lock opens, from the times of a person's wrong passwords, oldest first: five within 15 minutes
/// lock the login for 15 minutes from the fifth.
pub(crate) fn locked_until(failures: &[u64], now: u64) -> Option<u64> {
    failures
        .windows(LOCK_AFTER)
        .filter_map(|five| {
            let (first, fifth) = (*five.first()?, *five.last()?);
            let until = fifth.saturating_add(LOCK_WINDOW);
            (fifth.saturating_sub(first) < LOCK_WINDOW && now < until).then_some(until)
        })
        .max()
}

struct Offer {
    key: [u8; 32],
    session: [u8; 32],
    name: String,
    bytes: Zeroizing<Vec<u8>>,
    until: u64,
}

/// The packages that wait to be downloaded: once, within 15 minutes, by the session that made them. They are
/// kept in memory only and wiped when they go.
#[derive(Default)]
pub(crate) struct Downloads(Vec<Offer>);

impl Downloads {
    /// Keeps a package and gives the token of its download.
    pub(crate) fn offer(
        &mut self,
        name: &str,
        bytes: Zeroizing<Vec<u8>>,
        session: [u8; 32],
        now: u64,
    ) -> Option<String> {
        self.purge(now);
        if self.0.len() >= MOST_OFFERED {
            self.0.remove(0);
        }
        let mut token = [0u8; 32];
        aws_lc_rs::rand::fill(&mut token).ok()?;
        self.0.push(Offer {
            key: sha256(&token),
            session,
            name: name.to_owned(),
            bytes,
            until: now.saturating_add(OFFERED_FOR),
        });
        Some(hex(&token))
    }

    /// Takes a package out, so that it is offered once.
    pub(crate) fn take(
        &mut self,
        token: &str,
        session: [u8; 32],
        now: u64,
    ) -> Option<(String, Zeroizing<Vec<u8>>)> {
        self.purge(now);
        let key = sha256(&unhex32(token)?);
        let at = self
            .0
            .iter()
            .position(|o| o.key == key && o.session == session)?;
        let offer = self.0.remove(at);
        Some((offer.name, offer.bytes))
    }

    pub(crate) fn purge(&mut self, now: u64) {
        self.0.retain(|o| now < o.until);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use zeroize::Zeroizing;

    use super::{Downloads, Limits, locked_until};

    #[test]
    fn one_person_keeps_four_pages_open() {
        let mut limits = Limits::default();
        for _ in 0..4 {
            assert!(limits.page_opened("admin-ops"));
        }
        assert!(!limits.page_opened("admin-ops"));
        assert!(limits.page_opened("admin-kim"));
        limits.page_ended("admin-ops");
        assert!(limits.page_opened("admin-ops"));
        assert!(!limits.page_opened("admin-ops"));
    }

    #[test]
    fn five_wrong_passwords_in_15_minutes_lock_for_15_minutes() {
        assert_eq!(locked_until(&[1, 2, 3, 4], 5), None);
        assert_eq!(locked_until(&[1, 2, 3, 4, 5], 6), Some(905));
        // The lock runs from the fifth, after the first four have left the window.
        assert_eq!(locked_until(&[1, 2, 3, 4, 800], 901), Some(1700));
        assert_eq!(locked_until(&[1, 2, 3, 4, 800], 1700), None);
        assert_eq!(locked_until(&[1, 2, 3, 4, 901], 902), None);
    }

    #[test]
    fn a_minute_has_its_limits() {
        let mut limits = Limits::default();
        for at in 0..120 {
            assert_eq!(limits.request("admin-ops", 100 + at / 10), Ok(()));
        }
        assert_eq!(limits.request("admin-ops", 112), Err(48));
        assert_eq!(limits.request("admin-dev", 112), Ok(()));
        assert_eq!(limits.request("admin-ops", 160), Ok(()));
        for _ in 0..30 {
            assert_eq!(limits.image("app-1", 100), Ok(()));
        }
        assert_eq!(limits.image("app-1", 130), Err(30));
        assert_eq!(limits.image("web-1", 130), Ok(()));
        assert_eq!(limits.image("app-1", 160), Ok(()));
        for _ in 0..20 {
            limits.wrong(200);
        }
        assert_eq!(limits.rate(201), None);
        limits.wrong(201);
        assert_eq!(limits.rate(202), Some(58));
        assert_eq!(limits.rate(260), None);
    }

    #[test]
    fn a_package_is_downloaded_once_by_its_own_session_within_15_minutes() {
        let mut offered = Downloads::default();
        let token = offered
            .offer("admin-kim", Zeroizing::new(vec![1, 2]), [1; 32], 100)
            .unwrap();
        assert!(offered.take(&token, [2; 32], 101).is_none());
        assert_eq!(
            offered.take(&token, [1; 32], 101).unwrap().1.as_slice(),
            [1, 2]
        );
        assert!(offered.take(&token, [1; 32], 101).is_none());
        let late = offered
            .offer("admin-kim", Zeroizing::new(vec![3]), [1; 32], 100)
            .unwrap();
        assert!(offered.take(&late, [1; 32], 1000).is_none());
    }
}
