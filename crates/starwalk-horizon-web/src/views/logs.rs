//! The log of an app (docs/ui-plan.md section 8.3). The page is kept open: its first part is there at once, the lines
//! follow when the server has sent them, and with Live more of them come at the end.

use std::fmt::Write as _;

use sw_docs::v2::LogPlace;
use sw_horizon::form::Form;
use sw_text::{Scalar, Value};
use sw_ui::chart::{Amount, flow};
use sw_ui::page::{Weight, choose, empty, many, note};
use sw_ui::press::{Look, go};
use sw_ui::{Html, Icon, html, icon};

use super::app::{top, trouble};
use super::scene::{Placed, Scene};
use crate::http::CUT;
use crate::seen::{Line, Lines};
use crate::time;

/// The words that make a line an error, and the one of a warning, in the order that a `READ` wants (C5 5).
pub(crate) const MARKS: [&str; 7] = [
    "critical",
    "error",
    "exception",
    "fail",
    "fatal",
    "panic",
    "warn",
];
/// How many parts of the time the chart has.
pub(crate) const PARTS: u32 = 72;

/// The ranges, in minutes: how the button and how a sentence says it.
const RANGES: [(u64, &str, &str); 4] = [
    (15, "15 min", "the last 15 minutes"),
    (60, "1 h", "the last hour"),
    (360, "6 h", "the last 6 hours"),
    (1440, "24 h", "the last 24 hours"),
];

/// What the address of the page asks for. A part that does not read asks for nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Asked {
    /// One container, or all.
    pub of: Option<String>,
    pub minutes: u64,
    pub find: String,
    /// Only errors and warnings.
    pub only: bool,
    /// `None`: as it fits the app.
    pub live: Option<bool>,
    pub wrap: bool,
    /// The lines from before this place.
    pub before: Option<LogPlace>,
}

fn cut() -> Html {
    Html::from_already_escaped_const(CUT)
}

fn place(text: &str) -> Option<LogPlace> {
    let (moment, count) = text.split_once('-')?;
    let Ok(Value::Moment(seconds, thousandths)) = Scalar::Moment.parse(moment) else {
        return None;
    };
    Some(LogPlace {
        moment: (seconds, thousandths),
        count: count.parse().ok()?,
    })
}

/// A value for an address.
fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._".contains(&byte) {
            out.push(char::from(byte));
        } else {
            // Writing into a String cannot fail.
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

impl Asked {
    pub(crate) fn read(query: &Form) -> Asked {
        let minutes = query.get("since").parse().unwrap_or(0);
        Asked {
            of: Some(query.get("of"))
                .filter(|name| Scalar::Name.parse(name).is_ok())
                .map(str::to_owned),
            minutes: RANGES
                .iter()
                .find(|(range, _, _)| *range == minutes)
                .map_or(60, |(range, _, _)| *range),
            find: query.get("q").trim().to_owned(),
            only: query.get("only") == "errors",
            live: match query.get("live") {
                "yes" => Some(true),
                "no" => Some(false),
                _ => None,
            },
            wrap: query.get("wrap") == "yes",
            before: place(query.get("before")),
        }
    }

    /// Whether a server can look for these words (`text` of C1).
    pub(crate) fn readable(&self) -> bool {
        self.find.is_empty() || Scalar::Text.parse(&self.find).is_ok()
    }

    fn said(&self) -> &'static str {
        RANGES
            .iter()
            .find(|(range, _, _)| *range == self.minutes)
            .map_or("", |(_, _, said)| said)
    }

    /// The keys and values of the address, without what is so anyway.
    fn values(&self) -> Vec<(&'static str, String)> {
        let mut list = Vec::new();
        let mut put = |key, value: Option<String>| list.extend(value.map(|value| (key, value)));
        put("of", self.of.clone());
        put(
            "since",
            (self.minutes != 60).then(|| self.minutes.to_string()),
        );
        put("q", (!self.find.is_empty()).then(|| self.find.clone()));
        put("only", self.only.then(|| "errors".to_owned()));
        put(
            "live",
            self.live.map(|on| if on { "yes" } else { "no" }.to_owned()),
        );
        put("wrap", self.wrap.then(|| "yes".to_owned()));
        put(
            "before",
            self.before.map(|place| {
                let (seconds, thousandths) = place.moment;
                format!("{seconds}.{thousandths:03}-{}", place.count)
            }),
        );
        list
    }

    pub(crate) fn address(&self, page: &str) -> String {
        let list: Vec<String> = self
            .values()
            .iter()
            .map(|(key, value)| format!("{key}={}", encode(value)))
            .collect();
        if list.is_empty() {
            page.to_owned()
        } else {
            format!("{page}?{}", list.join("&"))
        }
    }
}

/// What the page does after its first part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    /// The server has 0.1.0: lines without times, and no search.
    pub outdated: bool,
    /// The lines name their container.
    pub named: bool,
    pub live: bool,
    /// Live was wanted, and this person has as many pages open as they can.
    pub full: bool,
}

fn switch(on: bool, to: &str, mark: Html, word: &str) -> Html {
    html! {
        a class=(if on { "btn on" } else { "btn" }) href=(to) role="switch" aria-checked=(if on { "true" } else { "false" }) { (mark) (word) }
    }
}

fn tools(at: Placed<'_>, asked: &Asked, plan: Plan) -> Html {
    let page = format!("{}/logs", at.address());
    // Another view begins at its newest lines again.
    let now = Asked {
        before: None,
        ..asked.clone()
    };
    let to = |other: Asked| other.address(&page);
    let ranges: Vec<_> = RANGES
        .iter()
        .map(|(minutes, word, _)| {
            let there = Asked {
                minutes: *minutes,
                ..now.clone()
            };
            (*word, None, to(there), *minutes == asked.minutes)
        })
        .collect();
    let of = |name: Option<&str>| {
        to(Asked {
            of: name.map(str::to_owned),
            ..now.clone()
        })
    };
    let names: Vec<&str> = at.app.containers.iter().map(|c| c.name.as_str()).collect();
    html! {
        div class="tools logs-tools" {
            @if !plan.outdated {
                form class="find" method="get" action=(page) role="search" {
                    (icon(Icon::Search))
                    input type="search" name="q" value=(asked.find) placeholder="Search logs" aria-label="Search logs" maxlength="200" autocomplete="off" autocapitalize="off" spellcheck="false";
                    @for (key, value) in now.values().iter().filter(|(key, _)| *key != "q") {
                        input type="hidden" name=(key) value=(value);
                    }
                }
                @if names.len() > 1 {
                    button type="button" class=(if asked.of.is_some() { "btn drop on" } else { "btn drop" }) popovertarget="p-of" {
                        (asked.of.as_deref().unwrap_or("All containers")) (icon(Icon::Down))
                    }
                    div popover id="p-of" class="pop" {
                        a class="it" href=(of(None)) aria-current=[asked.of.is_none().then_some("true")] { "All containers" }
                        @for name in names {
                            a class="it" href=(of(Some(name))) aria-current=[(asked.of.as_deref() == Some(name)).then_some("true")] { (name) }
                        }
                    }
                }
            }
            (choose("Time range", &ranges))
            @if !plan.outdated {
                (switch(asked.only, &to(Asked { only: !asked.only, ..now.clone() }), icon(Icon::Warn), "Errors and warnings"))
            }
            span class="gap" {}
            @if !plan.outdated {
                (switch(plan.live, &to(Asked { live: Some(!plan.live), ..now.clone() }), html! { i class="lamp" {} }, "Live"))
            }
            label class="ib wraps" data-tip="Wrap lines" { input type="checkbox" checked[asked.wrap] aria-label="Wrap lines"; (icon(Icon::Wrap)) }
            a class="ib" href=(asked.address(&format!("{page}/download"))) aria-label="Download these lines" data-tip="Download" { (icon(Icon::Download)) }
        }
    }
}

/// The page, up to the place where the lines come. Without a [`CUT`] in it nothing more comes. `plan` is `None` when
/// the server cannot be asked now.
pub(crate) fn logs(scene: &Scene<'_>, at: Placed<'_>, asked: &Asked, plan: Option<Plan>) -> Html {
    let node = &at.node.name;
    html! {
        (top(scene, at, "Logs"))
        @match plan {
            None => {
                (trouble(scene, at))
                (empty(&format!("The log is on {node}"), html! { p { "Horizon can read it when " (node) " is connected again." } }))
            }
            Some(plan) => {
                @if plan.outdated {
                    (note(Weight::Warn, &format!("{node} has an outdated agent"), html! { p { "Search, the time of each line and Live need an update of the agent." } }, go("How to update", None, &format!("/servers/{node}"), Look::Outlined)))
                }
                (tools(at, asked, plan))
                @if asked.readable() {
                    div class="reads" {
                        p class="asking" role="status" { "Reading the log of " (at.app.name) " on " (node) }
                        (cut())
                    }
                } @else {
                    (empty("This search does not work", html! { p { "Logs have letters, digits and signs of the English keyboard only. Search for up to 200 of them." } }))
                }
            }
        }
    }
}

/// `1,204`.
fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn lines_of(number: u64) -> String {
    format!(
        "{} line{}",
        grouped(number),
        if number == 1 { "" } else { "s" }
    )
}

fn clock((seconds, _): (u64, u16)) -> String {
    format!("{}:{:02}", time::hm(seconds), seconds % 60)
}

/// What a line is, by its words.
fn kind(text: &str) -> Option<&'static str> {
    let text = text.to_ascii_lowercase();
    let mut found = MARKS.iter().filter(|mark| text.contains(*mark));
    match found.next() {
        None => None,
        Some(&"warn") => Some("w"),
        Some(_) => Some("e"),
    }
}

/// A line's text, with what was looked for marked in it.
fn marked(text: &str, find: &str) -> Html {
    let (small, find) = (text.to_ascii_lowercase(), find.to_ascii_lowercase());
    let mut places = Vec::new();
    if !find.is_empty() {
        let mut from = 0;
        while let Some(at) = small.get(from..).and_then(|rest| rest.find(&find)) {
            places.push((from + at, from + at + find.len()));
            from += at + find.len();
        }
    }
    let part = |from: usize, to: usize| text.get(from..to).unwrap_or("").to_owned();
    let last = places.last().map_or(0, |(_, to)| *to);
    let starts = std::iter::once(0).chain(places.iter().map(|(_, to)| *to));
    html! {
        @for ((from, to), before) in places.iter().zip(starts) { (part(before, *from)) mark { (part(*from, *to)) } }
        (part(last, text.len()))
    }
}

/// The lines, one after another. A new day is said where it begins. `day` is the day of the line before.
pub(crate) fn list(lines: &[Line], find: &str, named: bool, day: &mut u64, now: u64) -> Html {
    html! {
        @for line in lines {
            @if let Some(moment) = line.moment {
                @let its = moment.0 / 86_400;
                @if its != std::mem::replace(day, its) { li class="day" { (time::day(moment.0, now)) } }
            }
            li class=[kind(&line.text)] {
                @if let Some(moment) = line.moment {
                    time title=(format!("{} {}.{:03} UTC", time::day(moment.0, now), clock(moment), moment.1)) { (clock(moment)) }
                }
                @if named { b { (line.container.as_deref().unwrap_or("")) } }
                span { (marked(&line.text, find)) }
            }
        }
    }
}

/// What stands over the lines: how many there are, the chart and the way to older ones.
fn summary(found: &Lines, asked: &Asked, page: &str, now: u64) -> Html {
    let shown = u64::try_from(found.list.len()).unwrap_or(0);
    let all: u64 = found.slots.iter().map(|slot| u64::from(slot.lines)).sum();
    let bad: u64 = found.slots.iter().map(|slot| u64::from(slot.marked)).sum();
    let from = now.saturating_sub(asked.minutes * 60);
    let older = found.next.map(|next| {
        Asked {
            before: Some(next),
            live: None,
            ..asked.clone()
        }
        .address(page)
    });
    let amounts: Vec<Amount> = (0_u64..)
        .zip(&found.slots)
        .map(|(at, slot)| Amount {
            lines: slot.lines,
            marked: slot.marked,
            clock: time::hm(from + at * asked.minutes * 60 / u64::from(PARTS)),
        })
        .collect();
    html! {
        p class="say" {
            @if let Some(before) = asked.before {
                b { (lines_of(shown)) } " before " (time::day(before.moment.0, now)) " " (clock(before.moment)) " UTC"
            } @else if found.slots.is_empty() {
                b { (lines_of(shown)) } " from " (asked.said())
                @if found.more { ". There are older ones" }
            } @else {
                b { (lines_of(all)) } " in " (asked.said()) ", "
                b { (grouped(bad)) } @if bad == 1 { " error or warning" } @else { " errors and warnings" }
                @let wanted = if asked.only { bad } else { all };
                @if wanted > shown { ". The newest " (grouped(shown)) " are shown" }
                @if let Some(counted) = found.counted { ". Counted back to " (time::day(counted.0, now)) " " (clock(counted)) " UTC" }
            }
            @if let Some(older) = older { " " a href=(older) { "Older lines" } }
            @if asked.before.is_some() { " " a href=(Asked { before: None, ..asked.clone() }.address(page)) { "Newest lines" } }
        }
        @if !amounts.is_empty() { (flow(&amounts)) }
    }
}

/// The lines as they came first, and the place where more can follow. It stays open until [`END`].
pub(crate) fn first(
    found: &Lines,
    asked: &Asked,
    plan: Plan,
    page: &str,
    day: &mut u64,
    now: u64,
) -> String {
    let nothing = || {
        let words = if !asked.find.is_empty() {
            format!("No matches for “{}”", asked.find)
        } else if asked.only {
            "No errors or warnings".to_owned()
        } else {
            "No output".to_owned()
        };
        let longer = Asked {
            minutes: 1440,
            before: None,
            ..asked.clone()
        };
        html! {
            li class="nothing" {
                b { (words) } " in " (asked.said()) "."
                @if asked.minutes < 1440 { " " a href=(longer.address(page)) { "Show the last 24 hours" } }
            }
        }
    };
    let class = match (plan.outdated, plan.named) {
        (true, _) => "log bare",
        (false, true) => "log named",
        (false, false) => "log",
    };
    let html = html! {
        div class="read" {
            (summary(found, asked, page, now))
            p class="under" {
                @if plan.full { "Live is on in " (many(4, "page")) " of yours. Close one, then reload this page. " }
                "Horizon deletes these lines an hour after it read them."
            }
            div class="logbox" tabindex="0" role="region" aria-label="Log lines" {
                ol class=(class) {
                    @if found.list.is_empty() { (nothing()) }
                    (list(&found.list, &asked.find, plan.named, day, now))
                    (cut())
                }
            }
        }
    };
    // What follows the cut is END.
    html.into_string()
        .split(CUT)
        .next()
        .unwrap_or("")
        .to_owned()
}

/// Closes what [`first`] left open.
pub(crate) const END: &str = "</ol></div></div>";

/// The word that says that the page still follows. Each lies over the one before it. When none comes any more, the last
/// one says so by itself.
pub(crate) fn word(trouble: Option<&str>, here: &str, now: u64) -> Html {
    html! {
        li class="word" {
            @match trouble {
                None => span { "Checked at " (clock((now, 0))) " UTC" },
                Some(trouble) => span class="late" { (trouble) },
            }
            span class="lost" { "Nothing came for 30 seconds. " a href=(here) { "Reload" } }
        }
    }
}

/// More lines came at once than an answer holds.
pub(crate) fn skipped() -> Html {
    html! { li class="day" { "Some lines are left out here: too many came at once" } }
}

/// The last word of a page whose session has ended.
pub(crate) fn signed_out() -> Html {
    html! { li class="word" { span class="late" { "You were signed out. " a href="/" { "Sign in" } } } }
}

/// The page goes on as a fresh one.
pub(crate) fn again() -> Html {
    html! { meta http-equiv="refresh" content="0"; }
}

/// Why there are no lines.
pub(crate) fn problem(words: &str, here: &str) -> Html {
    html! { div class="read" { (empty(words, html! { (go("Try again", Some(Icon::Restart), here, Look::Outlined)) })) } }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Asked, END, Form, Lines, Plan, first, grouped, kind, marked};

    #[test]
    fn an_address_reads_as_it_was_written() {
        for text in [
            "",
            "of=web&since=15&q=a%20%26%22%3C&only=errors&live=no&wrap=yes&before=1798235102.365-2",
            "live=yes",
        ] {
            let asked = Asked::read(&Form::parse(text.as_bytes()).unwrap());
            let there = asked.address("/logs");
            assert_eq!(there.split_once('?').map_or("", |(_, q)| q), text);
        }
        // What does not read asks for nothing.
        let odd = Form::parse(b"of=..%2F&since=7&only=x&live=x&wrap=1&before=1-1").unwrap();
        assert_eq!(Asked::read(&odd).address("/logs"), "/logs");
        assert!(!Asked::read(&Form::parse("q=ä".as_bytes()).unwrap()).readable());
    }

    #[test]
    fn a_word_is_marked_wherever_it_is() {
        let html = |text, find| marked(text, find).into_string();
        assert_eq!(
            html("GET <b> get", "get"),
            "<mark>GET</mark> &lt;b&gt; <mark>get</mark>"
        );
        assert_eq!(html("a", "aa"), "a");
        assert_eq!(html("ab", ""), "ab");
        assert_eq!(kind("A WARNING"), Some("w"));
        assert_eq!(kind("warn: Error"), Some("e"));
        assert_eq!(kind("GET /"), None);
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!(grouped(999), "999");
    }

    #[test]
    fn the_end_closes_what_the_beginning_left_open() {
        let found = Lines {
            list: Vec::new(),
            more: false,
            next: None,
            counted: None,
            slots: Vec::new(),
            text: String::new(),
        };
        let plan = Plan {
            outdated: false,
            named: true,
            live: true,
            full: false,
        };
        let asked = Asked::read(&Form::default());
        let page = first(&found, &asked, plan, "/logs", &mut 0, 0) + END;
        for tag in ["div", "ol", "li", "p"] {
            let opened = page.matches(&format!("<{tag} ")).count()
                + page.matches(&format!("<{tag}>")).count();
            assert_eq!(opened, page.matches(&format!("</{tag}>")).count(), "{tag}");
        }
    }
}
