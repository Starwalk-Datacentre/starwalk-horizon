//! The hourly limits of contract C7 12 and C10 8: a sliding window of one hour for each kind of call.

use std::collections::{HashMap, VecDeque};

/// The length of the window, in seconds.
const HOUR: u64 = 3600;

/// The calls of the last hour, by what is counted. A call is counted when it is let through.
#[derive(Debug, Default)]
pub(crate) struct Rates {
    calls: HashMap<&'static str, VecDeque<u64>>,
}

impl Rates {
    /// Counts one call of `what` at the time `now` if fewer than `most` were made in the last hour.
    ///
    /// # Errors
    /// The seconds until the oldest counted call leaves the window, at least 1.
    pub(crate) fn take(&mut self, what: &'static str, most: usize, now: u64) -> Result<(), u32> {
        let times = self.calls.entry(what).or_default();
        while times
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= HOUR)
        {
            times.pop_front();
        }
        if times.len() >= most {
            let oldest = times.front().copied().unwrap_or(now);
            let wait = oldest.saturating_add(HOUR).saturating_sub(now).max(1);
            return Err(u32::try_from(wait).unwrap_or(u32::MAX));
        }
        times.push_back(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Rates;

    #[test]
    fn an_hour_is_a_sliding_window() {
        let mut rates = Rates::default();
        for second in 0..10 {
            assert_eq!(rates.take("a", 10, 1000 + second), Ok(()));
        }
        // The eleventh waits until the first leaves, at 1000 + 3600.
        assert_eq!(rates.take("a", 10, 1010), Err(3590));
        assert_eq!(rates.take("a", 10, 4599), Err(1));
        // One call is free at 4600, and then the second one's turn comes a second later.
        assert_eq!(rates.take("a", 10, 4600), Ok(()));
        assert_eq!(rates.take("a", 10, 4600), Err(1));
        assert_eq!(rates.take("a", 10, 4601), Ok(()));
        // Another kind of call has its own count.
        assert_eq!(rates.take("b", 1, 1010), Ok(()));
        assert_eq!(rates.take("b", 1, 1011), Err(3599));
    }
}
