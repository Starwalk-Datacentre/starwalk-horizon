//! What the charts show: the points that `view.db` keeps, brought to the few that a chart has room for.

use sw_store::{Error, Point, Step, Usage, View};
use sw_ui::chart::{Day, Spot};

use crate::time;

const DAY: u64 = 86_400;

/// How far back a chart goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Range {
    Hour,
    #[default]
    Day,
    Week,
    Month,
}

impl Range {
    pub(crate) const ALL: [Range; 4] = [Range::Hour, Range::Day, Range::Week, Range::Month];

    /// The word of the address and of the button.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Range::Hour => "1h",
            Range::Day => "24h",
            Range::Week => "7d",
            Range::Month => "30d",
        }
    }

    pub(crate) const fn said(self) -> &'static str {
        match self {
            Range::Hour => "the last hour",
            Range::Day => "the last 24 hours",
            Range::Week => "the last 7 days",
            Range::Month => "the last 30 days",
        }
    }

    /// The one with this word. Anything else is a day.
    pub(crate) fn of(word: &str) -> Range {
        Range::ALL
            .into_iter()
            .find(|range| range.word() == word)
            .unwrap_or_default()
    }

    /// The stored step, how many of them make one point, and how many points there are.
    const fn shape(self) -> (Step, u64, u64) {
        match self {
            Range::Hour => (Step::Minute, 1, 60),
            Range::Day => (Step::Minute, 20, 72),
            Range::Week => (Step::Quarter, 8, 84),
            Range::Month => (Step::Quarter, 32, 90),
        }
    }

    fn label(self, at: u64, now: u64) -> String {
        match self {
            Range::Hour | Range::Day => time::hm(at),
            Range::Week | Range::Month => format!("{}, {}", time::day(at, now), time::hm(at)),
        }
    }

    /// The words below a chart: four moments, and now.
    pub(crate) fn axis(self, now: u64) -> Vec<String> {
        let (step, each, points) = self.shape();
        let long = step.seconds() * each * points;
        let mut words: Vec<String> = (0..4)
            .map(|quarter| {
                let at = now.saturating_sub(long - long * quarter / 4);
                match self {
                    Range::Hour | Range::Day if quarter == 0 => format!("{} UTC", time::hm(at)),
                    Range::Hour | Range::Day => time::hm(at),
                    Range::Week | Range::Month => time::day(at, now),
                }
            })
            .collect();
        words.push("now".to_owned());
        words
    }
}

/// The moments of a range, oldest first, each with what was measured in it.
pub(crate) type Series = Vec<(u64, Option<Usage>)>;

/// Where the first point of a range begins, how wide each is, and how many there are.
fn grid(range: Range, now: u64) -> (u64, u64, u64) {
    let (step, each, points) = range.shape();
    let wide = step.seconds() * each;
    // The last point holds the present. It begins where a stored step does.
    let last = now - now % step.seconds();
    let first = (last + step.seconds()).saturating_sub(wide * points);
    (first, wide, points)
}

/// A range of which nothing is known.
pub(crate) fn blank(range: Range, now: u64) -> Series {
    let (first, wide, points) = grid(range, now);
    (0..points).map(|at| (first + at * wide, None)).collect()
}

/// The values of a server or of an app over a range, oldest first. A point is the average of what was reported in it.
pub(crate) fn series(
    view: &View,
    node: &str,
    app: Option<&str>,
    range: Range,
    now: u64,
) -> Result<Series, Error> {
    let step = range.shape().0;
    let (first, wide, points) = grid(range, now);
    let mut sums = vec![[0_u64; 4]; usize::try_from(points).unwrap_or(0)];
    for point in view.history(node, app, step, first, now)? {
        let place = usize::try_from(point.at.saturating_sub(first) / wide).unwrap_or(usize::MAX);
        if let (Some(usage), Some(sum)) = (point.usage, sums.get_mut(place)) {
            let weight = u64::from(point.reports.max(1));
            for (cell, value) in sum.iter_mut().zip([1, usage.cpu, usage.memory, usage.disk]) {
                *cell += u64::from(value) * weight;
            }
        }
    }
    let average = |sum: u64, weight: u64| u32::try_from((sum + weight / 2) / weight).unwrap_or(0);
    Ok((0..points)
        .zip(sums)
        .map(|(at, [weight, cpu, memory, disk])| {
            let usage = (weight > 0).then(|| Usage {
                cpu: average(cpu, weight),
                memory: average(memory, weight),
                disk: average(disk, weight),
            });
            (first + at * wide, usage)
        })
        .collect())
}

/// One value of each point, for a chart.
pub(crate) fn spots(
    series: &[(u64, Option<Usage>)],
    range: Range,
    now: u64,
    of: fn(&Usage) -> u32,
) -> Vec<Spot> {
    series
        .iter()
        .map(|(at, usage)| Spot {
            at: range.label(*at, now),
            value: usage.as_ref().map(of),
        })
        .collect()
}

/// In how many days the disk is full, when it goes on as in the last 7. `None` when it does not fill up.
pub(crate) fn full_in(view: &View, node: &str, now: u64) -> Result<Option<u64>, Error> {
    let points = view.history(node, None, Step::Quarter, now.saturating_sub(7 * DAY), now)?;
    let disk = |point: &Point| point.usage.map(|usage| (point.at, u64::from(usage.disk)));
    let first = points.iter().find_map(disk);
    let last = points.iter().rev().find_map(disk);
    Ok(match (first, last) {
        // Less than a day says nothing about the next ones.
        (Some((from, before)), Some((to, after))) if after > before && to >= from + DAY => {
            Some((100_u64.saturating_sub(after)) * (to - from) / ((after - before) * DAY))
        }
        _ => None,
    })
}

/// The last 30 days of an app, and in how many of them it was not well for a time. `None` when no report says how it was.
pub(crate) fn month(
    view: &View,
    node: &str,
    app: &str,
    now: u64,
) -> Result<(Vec<Day>, Option<usize>), Error> {
    let today = now / DAY;
    let first = today.saturating_sub(29);
    let mut days = [[0_u64; 3]; 30];
    for point in view.history(node, Some(app), Step::Quarter, first * DAY, now)? {
        let place = usize::try_from((point.at / DAY).saturating_sub(first)).unwrap_or(usize::MAX);
        if let Some([reports, well, bad]) = days.get_mut(place) {
            *reports += u64::from(point.reports);
            *well += u64::from(point.well);
            *bad += u64::from(point.bad);
        }
    }
    let troubled = days
        .iter()
        .any(|[_, well, bad]| well + bad > 0)
        .then(|| days.iter().filter(|[_, _, bad]| *bad > 0).count());
    let days = (first..)
        .zip(days)
        .map(|(day, [reports, well, bad])| {
            let known = well + bad;
            Day {
                date: time::day(day * DAY, now),
                said: if bad > 0 {
                    // A report comes every 30 seconds (C5 8).
                    format!("Not healthy for about {}", time::span(bad * 30))
                } else if well > 0 {
                    "No downtime".to_owned()
                } else if reports > 0 {
                    "Stopped".to_owned()
                } else {
                    "No data".to_owned()
                },
                // Rounded down, so that a short failure is not lost.
                well: (known > 0).then(|| u32::try_from(well * 100 / known).unwrap_or(0)),
            }
        })
        .collect();
    Ok((days, troubled))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::Range;

    #[test]
    fn a_range_is_what_its_name_says() {
        for (range, seconds) in [
            (Range::Hour, 3600),
            (Range::Day, 86_400),
            (Range::Week, 7 * 86_400),
            (Range::Month, 30 * 86_400),
        ] {
            let (step, each, points) = range.shape();
            assert_eq!(step.seconds() * each * points, seconds);
            assert_eq!(Range::of(range.word()), range);
            assert_eq!(range.axis(1_797_604_680).len(), 5);
        }
        assert_eq!(Range::of("nonsense"), Range::Day);
        // 2026-12-18 14:38 UTC.
        assert_eq!(
            Range::Hour.axis(1_797_604_680).first().unwrap(),
            "13:38 UTC"
        );
    }
}
