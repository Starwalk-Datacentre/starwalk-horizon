//! What is measured, drawn as SVG (docs/ui-plan.md section 6). One sign is in all of it: the tick, a short upright line.
//! The value under the pointer comes from CSS alone.
//!
//! Every number is whole, so nothing is rounded twice and nothing can be `NaN`.

use std::fmt::Write as _;

use maud::{Html, html};

/// From here a share of something that can run full is yellow, and from the second one red.
const HIGH: u32 = 75;
const FULL: u32 = 90;

const fn severity(percent: u32) -> &'static str {
    if percent >= FULL {
        "bad"
    } else if percent >= HIGH {
        "warn"
    } else {
        ""
    }
}

fn percent(value: u32, top: u32) -> u32 {
    let share = u64::from(value) * 100 / u64::from(top.max(1));
    u32::try_from(share.min(100)).unwrap_or(100)
}

/// A bar of ticks, as wide as its place. `measured` colours it when it runs full.
fn bar(share: u32, measured: bool) -> Html {
    let class = format!("tickbar {}", if measured { severity(share) } else { "" });
    html! {
        svg class=(class) width="100%" height="12" aria-hidden="true" {
            rect class="rest" width="100%" height="100%" {}
            rect class="on" width=(format!("{}%", share.min(100))) height="100%" {}
        }
    }
}

/// How much of the largest of a list something is.
#[must_use]
pub fn part(value: u32, largest: u32) -> Html {
    bar(percent(value, largest).max(1), false)
}

/// A line with a name, its bar and its percent. `None` when nobody knows it now.
#[must_use]
pub fn gauge(name: &str, share: Option<u32>) -> Html {
    html! {
        div class="gauge" {
            span { (name) }
            @if let Some(share) = share { (bar(share, true)) b { (share) "%" } } @else { b class="none" { "Unknown" } }
        }
    }
}

/// The same in a cell of a list.
#[must_use]
pub fn meter(share: Option<u32>) -> Html {
    html! { div class="meter" { @if let Some(share) = share { (bar(share, true)) span { (share) "%" } } @else { span class="mut" { "Unknown" } } } }
}

/// The last values as ticks. Where there is none, there is a gap.
#[must_use]
pub fn spark(values: &[Option<u32>], least_top: u32) -> Html {
    let top = values
        .iter()
        .flatten()
        .copied()
        .max()
        .unwrap_or(0)
        .max(least_top)
        .max(1);
    let mut path = String::new();
    for (at, value) in values.iter().enumerate() {
        if let Some(value) = value {
            let height = (u64::from(*value) * 18 / u64::from(top)).max(1);
            // Writing into a text cannot fail.
            let _ = write!(path, "M{} 18v-{height}", at * 3 + 1);
        }
    }
    let width = (values.len() * 3).saturating_sub(1).max(1);
    html! {
        svg class="spark" viewBox=(format!("0 0 {width} 18")) width=(width) height="18" aria-hidden="true" { path d=(path) {} }
    }
}

/// A moment of a chart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spot {
    /// The time, as it is said under the pointer.
    pub at: String,
    /// `None` when nothing was reported.
    pub value: Option<u32>,
}

/// A line over time.
pub struct Chart<'a> {
    pub spots: &'a [Spot],
    /// The value at the upper edge.
    pub top: u32,
    /// A value in words.
    pub show: &'a dyn Fn(u32) -> String,
    /// The words below, from the left to the right.
    pub axis: &'a [String],
    pub tall: bool,
    /// What it is about, for who does not see it.
    pub say: &'a str,
}

/// A height from the upper edge in a drawing of 100, with one decimal place.
fn height(value: u32, top: u32) -> String {
    let down = 1000 - (u64::from(value) * 1000 / u64::from(top.max(1))).min(1000);
    format!("{}.{}", down / 10, down % 10)
}

/// The next larger value that reads well, with some air above the line.
#[must_use]
pub fn upper_edge(largest: u32) -> u32 {
    let wanted = (u64::from(largest) * 109).div_ceil(100);
    let mut ten = 1_u64;
    loop {
        for step in [1, 2, 5] {
            if ten * step >= wanted {
                return u32::try_from(ten * step).unwrap_or(u32::MAX).max(1);
            }
        }
        ten = ten.saturating_mul(10);
    }
}

impl std::fmt::Debug for Chart<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chart")
            .field("say", &self.say)
            .finish_non_exhaustive()
    }
}

impl Chart<'_> {
    /// The line and the surface below it. Both break off where nothing was reported.
    fn paths(&self) -> (String, String) {
        let (mut line, mut area) = (String::new(), String::new());
        let mut from: Option<usize> = None;
        for (at, spot) in self.spots.iter().enumerate() {
            if let Some(value) = spot.value {
                let y = height(value, self.top);
                let begin = from.is_none();
                let _ = write!(line, "{}{at}.5 {y}", if begin { "M" } else { "L" });
                let _ = if begin {
                    write!(area, "M{at}.5 100L{at}.5 {y}")
                } else {
                    write!(area, "L{at}.5 {y}")
                };
                from = from.or(Some(at));
                // One that stands alone is a point.
                if begin
                    && self
                        .spots
                        .get(at + 1)
                        .is_none_or(|next| next.value.is_none())
                {
                    line.push_str("h0");
                }
                if self
                    .spots
                    .get(at + 1)
                    .is_none_or(|next| next.value.is_none())
                {
                    let _ = write!(area, "L{at}.5 100Z");
                    from = None;
                }
            }
        }
        (line, area)
    }

    #[must_use]
    pub fn draw(&self) -> Html {
        let n = self.spots.len();
        let (line, area) = self.paths();
        let lost = self.spots.last().is_none_or(|spot| spot.value.is_none());
        let class = match (self.tall, lost) {
            (true, true) => "chart tall lost",
            (true, false) => "chart tall",
            (false, true) => "chart lost",
            (false, false) => "chart",
        };
        html! {
            div class=(class) role="img" aria-label=(self.say) {
                div class="plot" {
                    svg viewBox=(format!("0 0 {n} 100")) preserveAspectRatio="none" aria-hidden="true" {
                        path class="grid" d=(format!("M0 0H{n}M0 50H{n}")) {}
                        path class="base" d=(format!("M0 100H{n}")) {}
                        path class="area" d=(area) {}
                        path class="line" d=(line) {}
                    }
                    span class="top" { ((self.show)(self.top)) }
                    div class="hits" {
                        @for (at, spot) in self.spots.iter().enumerate() {
                            @let right = at * 100 > n * 60;
                            i class=[right.then_some("r")] {
                                @if let Some(value) = spot.value {
                                    @let y = height(value, self.top);
                                    svg viewBox="0 0 2 100" preserveAspectRatio="none" aria-hidden="true" {
                                        path class="x" d="M1 0V100" {}
                                        path class="ring" d=(format!("M1 {y}h0")) {}
                                        path class="spot" d=(format!("M1 {y}h0")) {}
                                    }
                                    b { ((self.show)(value)) small { (spot.at) } }
                                } @else {
                                    b { "No data" small { (spot.at) } }
                                }
                            }
                        }
                    }
                }
                div class="axis" aria-hidden="true" { @for word in self.axis {
                    @let (word, zone) = word.split_once(' ').filter(|(_, zone)| *zone == "UTC").unwrap_or((word, ""));
                    span { (word) @if !zone.is_empty() { i { (zone) } } }
                } }
            }
        }
    }
}

/// One day of an app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Day {
    pub date: String,
    /// What it was like, in words.
    pub said: String,
    /// How many hundredths of it the app was well, of the time that is known and in which it was to run. `None` when
    /// nothing is known.
    pub well: Option<u32>,
}

/// The last days, one after another: a tick for each, and red from below for the part in which the app was not well.
#[must_use]
pub fn month(days: &[Day], foot: &str) -> Html {
    let n = days.len();
    html! {
        div class="month" {
            div {
                @for (at, day) in days.iter().enumerate() {
                    @let right = at * 100 > n * 60;
                    i class=[right.then_some("r")] {
                        svg viewBox="0 0 2 28" preserveAspectRatio="none" aria-hidden="true" {
                            @match day.well {
                                None => path d="M1 0v28" {},
                                Some(100..) => path class="well" d="M1 0v28" {},
                                Some(well) => {
                                    // However short it was, it is to be seen.
                                    @let bad = ((100 - well) * 28).div_ceil(100).clamp(5, 28);
                                    path class="well" d=(format!("M1 0v{}", 28 - bad)) {}
                                    path class="hit" d=(format!("M1 {}v{bad}", 28 - bad)) {}
                                }
                            }
                        }
                        b { (day.date) small { (day.said) } }
                    }
                }
            }
            p { span { "30 days ago" } span { (foot) } span { "Today" } }
        }
    }
}

/// What a [`flow`] counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counts {
    /// The lines of a log, with its errors and warnings in yellow.
    Lines,
    /// What happened, with what went wrong in red.
    Events,
}

/// How much there was in one part of the time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Amount {
    pub lines: u32,
    /// The bad ones among them.
    pub marked: u32,
    /// When it begins, in words.
    pub clock: String,
}

/// An amount over time: a tick for each part, and color from below for the bad ones.
#[must_use]
pub fn flow(parts: &[Amount], counts: Counts) -> Html {
    // Few do not fill the height: a quiet log looks quiet, and one event is not a peak.
    let (class, full) = match counts {
        Counts::Lines => ("flow", 8),
        Counts::Events => ("flow days", 3),
    };
    let most = parts.iter().map(|part| part.lines).max().unwrap_or(0);
    // In tenths, and never so low that it is not seen.
    let tall = |n: u32, least: u64| {
        let tenths = (u64::from(n) * 380 / u64::from(most.max(full))).max(least);
        format!("M1 40v-{}.{}", tenths / 10, tenths % 10)
    };
    html! {
        div class=(class) {
            @for (at, part) in parts.iter().enumerate() {
                i class=[(at * 2 > parts.len()).then_some("r")] {
                    svg viewBox="0 0 2 40" preserveAspectRatio="none" aria-hidden="true" {
                        path class="floor" d="M1 40v-1" {}
                        @if part.lines > 0 { path class="all" d=(tall(part.lines, 20)) {} }
                        @if part.marked > 0 { path class="hit" d=(tall(part.marked, 30)) {} }
                    }
                    b {
                        @match counts {
                            Counts::Lines => {
                                (many_of(part.lines, "line"))
                                small { @if part.marked > 0 { (part.marked) " marked, " } (part.clock) }
                            }
                            Counts::Events => {
                                (many_of(part.lines, "event"))
                                small { @if part.marked > 0 { (many_of(part.marked, "error")) ", " } (part.clock) }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn many_of(number: u32, word: &str) -> String {
    crate::page::many(usize::try_from(number).unwrap_or(usize::MAX), word)
}

#[cfg(test)]
mod tests {
    use super::{Chart, Day, Spot, gauge, month, percent, spark, upper_edge};

    #[test]
    fn numbers_stay_inside() {
        assert_eq!(percent(1, 0), 100);
        assert_eq!(percent(u32::MAX, 1), 100);
        assert_eq!(percent(0, 0), 0);
        for (largest, top) in [
            (0, 1),
            (3, 5),
            (5, 10),
            (92, 200),
            (460, 1000),
            (u32::MAX, u32::MAX),
        ] {
            assert_eq!(upper_edge(largest), top, "{largest}");
        }
        assert!(
            gauge("Disk", Some(91))
                .into_string()
                .contains("tickbar bad")
        );
        assert!(
            gauge("Disk", Some(75))
                .into_string()
                .contains("tickbar warn")
        );
        assert!(spark(&[], 0).into_string().contains("viewBox=\"0 0 1 18\""));
        assert!(
            spark(&[Some(u32::MAX), None, Some(0)], 1)
                .into_string()
                .contains("M1 18v-18M7 18v-1")
        );
    }

    #[test]
    fn a_line_breaks_off_where_nothing_was_reported() {
        let spots: Vec<Spot> = [Some(50), Some(100), None, Some(0), None]
            .into_iter()
            .map(|value| Spot {
                at: "10:00".to_owned(),
                value,
            })
            .collect();
        let chart = Chart {
            spots: &spots,
            top: 100,
            show: &|v| format!("{v}%"),
            axis: &["now".to_owned()],
            tall: false,
            say: "Load",
        };
        let (line, area) = chart.paths();
        assert_eq!(line, "M0.5 50.0L1.5 0.0M3.5 100.0h0");
        assert_eq!(
            area,
            "M0.5 100L0.5 50.0L1.5 0.0L1.5 100ZM3.5 100L3.5 100.0L3.5 100Z"
        );
        let html = chart.draw().into_string();
        assert!(
            html.contains("chart lost") && html.contains("No data"),
            "{html}"
        );
        assert!(!html.contains("style="), "{html}");
    }

    #[test]
    fn a_short_failure_is_seen() {
        let day = |well| Day {
            date: "1 Dec".to_owned(),
            said: String::new(),
            well,
        };
        let html = month(
            &[day(None), day(Some(100)), day(Some(99)), day(Some(0))],
            "",
        )
        .into_string();
        assert!(html.contains("d=\"M1 23v5\""), "{html}");
        assert!(
            html.contains("d=\"M1 0v28\"") && html.contains("d=\"M1 0v0\""),
            "{html}"
        );
    }
}
