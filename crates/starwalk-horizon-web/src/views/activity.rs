//! What happened, day by day (docs/ui-plan.md section 8): the whole of it, and that of one app or one server. A line
//! opens to all that the receipt says. Times are those that the servers signed, and never later than when Horizon had
//! the receipt, so that a server with a wrong clock does not stand on top for ever.

use std::collections::BTreeSet;

use sw_docs::v2::Action;
use sw_horizon::form::Form;
use sw_store::{Change, How, PersonEvent, Role, SignIn};
use sw_ui::chart::{Amount, Counts, flow};
use sw_ui::page::{choose, command, empty, face, face_of, facts, head, many};
use sw_ui::press::{Look, go};
use sw_ui::{Html, Icon, html, icon};

use super::events::{Decided, said, who, why};
use crate::seen::About;
use crate::time;

/// How many lines a page has, and each press on "Show more" adds.
const PART: usize = 40;
/// The hours of the chart.
const HOURS: u32 = 72;

/// One thing that happened.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Event<'a> {
    /// A server did it, and signed that.
    Done(&'a Decided),
    /// Somebody signed in here, or tried.
    SignIn(&'a SignIn),
    /// Somebody's access or keys were changed here.
    User(&'a PersonEvent),
}

/// The groups of the filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    All,
    Updates,
    Running,
    Approvals,
    Users,
    Errors,
}

const KINDS: [(Kind, &str, &str); 6] = [
    (Kind::All, "all", "All"),
    (Kind::Updates, "updates", "Updates"),
    (Kind::Running, "running", "Start and stop"),
    (Kind::Approvals, "approvals", "Approvals"),
    (Kind::Users, "users", "Users"),
    (Kind::Errors, "errors", "Errors"),
];

impl<'a> Event<'a> {
    pub(crate) fn at(self) -> u64 {
        match self {
            Event::Done(done) => done.at(),
            Event::SignIn(sign_in) => sign_in.at,
            Event::User(event) => event.at,
        }
    }

    fn bad(self) -> bool {
        match self {
            Event::Done(done) => !done.done(),
            Event::SignIn(sign_in) => !sign_in.ok,
            Event::User(_) => false,
        }
    }

    /// The people that it names.
    pub(crate) fn people(self) -> Vec<&'a str> {
        match self {
            Event::Done(done) => done.people(),
            Event::SignIn(sign_in) => vec![&sign_in.person],
            Event::User(event) => {
                let by = event.by.as_deref().filter(|by| *by != event.person);
                by.into_iter().chain([event.person.as_str()]).collect()
            }
        }
    }

    fn is(self, kind: Kind) -> bool {
        let action = match self {
            Event::Done(done) => done.action,
            Event::SignIn(_) | Event::User(_) => None,
        };
        match kind {
            Kind::All => true,
            Kind::Updates => matches!(
                action,
                Some(Action::Update | Action::Undo | Action::Backup | Action::Restore)
            ),
            Kind::Running => matches!(action, Some(Action::Start | Action::Stop | Action::Restart)),
            Kind::Approvals => {
                matches!(self, Event::Done(d) if matches!(d.about, About::Approval | About::Bundle))
            }
            Kind::Users => matches!(self, Event::SignIn(_) | Event::User(_)),
            Kind::Errors => self.bad(),
        }
    }
}

/// What the address of the page asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Asked {
    pub kind: Kind,
    pub by: String,
    /// How many parts of [`PART`] lines.
    pub parts: usize,
}

impl Asked {
    pub(crate) fn read(query: &Form) -> Asked {
        let kind = query.get("kind");
        Asked {
            kind: KINDS
                .iter()
                .find(|(_, key, _)| *key == kind)
                .map_or(Kind::All, |(kind, _, _)| *kind),
            by: query.get("by").to_owned(),
            parts: query.get("parts").parse().unwrap_or(1).clamp(1, 1000),
        }
    }

    fn address(&self, page: &str) -> String {
        let key = KINDS
            .iter()
            .find(|(kind, _, _)| *kind == self.kind)
            .map_or("", |(_, key, _)| *key);
        let mut list = Vec::new();
        if self.kind != Kind::All {
            list.push(("kind", key.to_owned()));
        }
        if !self.by.is_empty() {
            list.push(("by", self.by.clone()));
        }
        if self.parts > 1 {
            list.push(("parts", self.parts.to_string()));
        }
        super::address(page, &list)
    }

    /// The events that this shows.
    pub(crate) fn choose<'a>(&self, events: &[Event<'a>]) -> Vec<Event<'a>> {
        events
            .iter()
            .copied()
            .filter(|event| event.is(self.kind) && self.names(*event))
            .collect()
    }

    fn names(&self, event: Event<'_>) -> bool {
        self.by.is_empty() || event.people().contains(&self.by.as_str())
    }
}

fn day(at: u64, now: u64) -> String {
    match (now / 86_400).checked_sub(at / 86_400) {
        Some(0) => "Today".to_owned(),
        Some(1) => "Yesterday".to_owned(),
        _ => time::day(at, now),
    }
}

/// How it came about.
fn how(event: Event<'_>) -> (Option<Icon>, &'static str) {
    match event {
        Event::Done(done) => match done.about {
            About::Click => (None, "Click"),
            About::Approval | About::Bundle => (Some(Icon::Key), "Approval"),
            About::Local => (Some(Icon::Term), "Root"),
            About::Itself => (Some(Icon::Clock), "Automatic"),
        },
        Event::SignIn(sign_in) => match sign_in.how {
            How::Password => (None, "Password"),
            How::Key => (Some(Icon::Key), "Signing key"),
        },
        Event::User(event) if event.by.is_none() => (Some(Icon::Term), "Root"),
        Event::User(_) => (None, "Horizon"),
    }
}

fn exact(at: u64, now: u64) -> String {
    format!("{} {} UTC", day(at, now), time::hms(at))
}

/// All that a receipt says.
fn inside(done: &Decided, sees: Sees, now: u64) -> Html {
    let mut list: Vec<(&str, Html)> = vec![("Time", html! { (exact(done.time, now)) })];
    // It came later when the server was offline. A server whose clock is wrong is seen here too.
    if done.received.abs_diff(done.time) > 120 {
        list.push(("Received", html! { (exact(done.received, now)) }));
    }
    if let Some((_, Some(by))) = &done.clicked {
        list.push(("User", html! { (by) }));
    }
    if !done.signers.is_empty() {
        list.push(("Approved by", html! { (done.signers.join(", ")) }));
    }
    let reason = if done.done() {
        String::new()
    } else {
        why(&done.code)
    };
    let word = match done.result.as_str() {
        "applied" | "installed" | "changed" => "Completed",
        "rolled_back" => "Rolled back",
        "failed" => "Failed",
        _ => "Refused",
    };
    list.push((
        "Result",
        html! {
            (word)
            @if !reason.is_empty() { ": " (reason) }
            @if let Some(container) = &done.container { " (container " (container) ")" }
            @if !done.done() { " " code { (done.code) } }
        },
    ));
    if !done.images.is_empty() {
        list.push((
            if done.done() { "Images" } else { "Still running" },
            html! { @for (image, digest) in &done.images { span class="image" { code { (image) } " " small { (digest) } } } },
        ));
    }
    if let Some(until) = done.undo_until.filter(|until| *until > now) {
        list.push((
            "Roll back",
            html! { "Possible until " (time::day(until, now)) " " (time::hm(until)) " UTC" },
        ));
    }
    if let Some(generation) = done.generation {
        list.push(("Approval", html! { "Number " (generation) " of this app" }));
    }
    if let Some(id) = &done.reference {
        let short: String = id.chars().take(8).collect();
        list.push((
            "ID",
            html! { @if sees.apps && done.about == About::Approval { a href=(format!("/proposals/{short}")) { code { (id) } } } @else { code { (id) } } },
        ));
    }
    list.push((
        "Policy",
        html! { "Version " (done.policy_version) " on " (done.node) },
    ));
    html! {
        (facts(&list))
        div class="proof" {
            p { "Receipt " (done.place.rsplit('.').next().unwrap_or_default()) ", signed by " (done.node) ". Horizon cannot forge it. "
                @if done.about == About::Click { "The name of the user is what Horizon told the server. " }
                "To verify the receipt on your own computer:" }
            (command(&format!("sw receipts {} --all", done.node)))
        }
    }
}

/// What of the things in a sentence the reader may open.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sees {
    /// Apps and servers. An Auditor does not.
    pub apps: bool,
    /// The other users. Only an Admin does.
    pub users: bool,
}

/// What was changed about a user, in a sentence.
fn changed(event: &PersonEvent, sees: Sees) -> Html {
    let person = html! {
        @if sees.users { a href=(format!("/users/{}", event.person)) { (event.person) } }
        @else { b { (event.person) } }
    };
    let own = event.by.as_deref() == Some(&event.person);
    let by = match &event.by {
        Some(by) => html! { b { (by) } },
        None => html! { "Root" },
    };
    let key = html! { "security key" @if !event.detail.is_empty() { " " b { (event.detail) } } };
    html! {
        @match event.what {
            Change::Invited => { (by) " invited " (person) @if let Some(role) = Role::of(&event.detail) { " as " (super::role_word(role)) } }
            Change::Activated => { (by) " set a password" }
            Change::Renewed if own => { (by) " renewed their access" }
            Change::Renewed => { (by) " renewed the access of " (person) }
            Change::Replaced => { (by) " replaced the lost certificate of " (person) }
            Change::Reset => { (by) " reset the password of " (person) }
            Change::Revoked => { (by) " revoked the access of " (person) }
            Change::KeyAdded => { (by) " added the " (key) }
            Change::KeyRemoved => { (by) " removed the " (key) }
            Change::Sessions => { (by) " set the session length to " (event.detail) }
        }
    }
}

/// Whose sign stands before an event, and what happened in a sentence.
fn line(event: Event<'_>, sees: Sees) -> (Html, Html) {
    match event {
        Event::Done(done) => {
            let (sign, by) = who(done);
            (sign, said(done, by, sees.apps))
        }
        Event::SignIn(s) => (
            face(&s.person),
            html! {
                b { (s.person) }
                @match (s.ok, s.how) {
                    (true, How::Password) => " signed in",
                    (true, How::Key) => " signed in with sw",
                    (false, How::Password) => " could not sign in: wrong password",
                    (false, How::Key) => " could not sign in with sw: the signing key was refused",
                }
            },
        ),
        Event::User(event) => (
            event
                .by
                .as_ref()
                .map_or_else(|| face_of(Icon::Term), |by| face(by)),
            changed(event, sees),
        ),
    }
}

/// The newest events in short, for the page of one user.
pub(crate) fn short(events: &[Event<'_>], sees: Sees, now: u64) -> Html {
    html! {
        @if events.is_empty() {
            p class="none" { "No activity yet." }
        } @else {
            ol class="events" {
                @for event in events {
                    @let (sign, line) = line(*event, sees);
                    li class=[event.bad().then_some("bad")] {
                        (sign) p { (line) }
                        time title=(time::when(event.at(), now)) { (time::ago(event.at(), now)) }
                    }
                }
            }
        }
    }
}

fn row(event: Event<'_>, sees: Sees, now: u64) -> Html {
    let (sign, line) = line(event, sees);
    let (mark, word) = how(event);
    html! {
        details class=(if event.bad() { "ev bad" } else { "ev" }) {
            summary {
                time { (time::hm(event.at())) }
                (sign)
                p { (line) }
                span class="how1" { @if let Some(mark) = mark { (icon(mark)) } (word) }
                (icon(Icon::Down))
            }
            div class="inside" {
                @match event {
                    Event::Done(done) => (inside(done, sees, now)),
                    Event::SignIn(s) => {
                        (facts(&[
                            ("Time", html! { (exact(s.at, now)) }),
                            ("User", html! { (s.person) }),
                            ("Certificate", html! { code { (s.serial) } }),
                        ]))
                        div class="proof" { p { "Recorded by Horizon. No server was changed." } }
                    }
                    Event::User(event) => {
                        (facts(&[
                            ("Time", html! { (exact(event.at, now)) }),
                            ("User", html! { (event.person) }),
                            ("Changed by", html! { @match &event.by { Some(by) => (by), None => "Root, on the machine of Horizon" } }),
                        ]))
                        div class="proof" { p { "Recorded by Horizon. No server was changed." } }
                    }
                }
            }
        }
    }
}

/// The filters and the days. `page` is the address without them. Without `users`, there is no group for them.
/// `right` stands at the right end of the filters.
pub(crate) fn list(
    events: &[Event<'_>],
    asked: &Asked,
    page: &str,
    (users, sees): (bool, Sees),
    right: Html,
    now: u64,
) -> Html {
    if events.is_empty() {
        return empty("No activity yet", html! {});
    }
    let to = |other: Asked| other.address(page);
    let of_person: Vec<Event<'_>> = events
        .iter()
        .copied()
        .filter(|event| asked.names(*event))
        .collect();
    let groups: Vec<_> = KINDS
        .iter()
        .filter(|(kind, _, _)| users || *kind != Kind::Users)
        .map(|(kind, _, word)| {
            let there = Asked {
                kind: *kind,
                by: asked.by.clone(),
                parts: 1,
            };
            let number = of_person.iter().filter(|event| event.is(*kind)).count();
            (*word, Some(number), to(there), *kind == asked.kind)
        })
        .collect();
    let names: BTreeSet<&str> = events.iter().flat_map(|event| event.people()).collect();
    let by = |name: &str| {
        to(Asked {
            kind: asked.kind,
            by: name.to_owned(),
            parts: 1,
        })
    };
    let chosen = asked.choose(events);
    let shown = chosen
        .get(..asked.parts.saturating_mul(PART))
        .unwrap_or(&chosen);
    let left = chosen.len() - shown.len();
    let days: Vec<&[Event<'_>]> = shown
        .chunk_by(|a, b| a.at() / 86_400 == b.at() / 86_400)
        .collect();
    html! {
        div class="tools" {
            (choose("Filter", &groups))
            span class="gap" {}
            @if names.len() > 1 || !asked.by.is_empty() {
                button type="button" class=(if asked.by.is_empty() { "btn drop" } else { "btn drop on" }) popovertarget="p-by" {
                    (if asked.by.is_empty() { "All users" } else { asked.by.as_str() }) (icon(Icon::Down))
                }
                div popover id="p-by" class="pop" {
                    a class="it" href=(by("")) aria-current=[asked.by.is_empty().then_some("true")] { "All users" }
                    @for name in &names {
                        a class="it" href=(by(name)) aria-current=[(asked.by == *name).then_some("true")] { (name) }
                    }
                }
            }
            (right)
        }
        @if chosen.is_empty() {
            (empty("No matching events", go("Clear filters", None, page, Look::Outlined)))
        }
        @for one in days {
            @if let Some(first) = one.first() {
                section class="day" {
                    h2 { (day(first.at(), now)) span { (one.len()) } }
                    @for event in one { (row(*event, sees, now)) }
                }
            }
        }
        @if left > 0 {
            div class="center" { (go(&format!("Show {} more", left.min(PART)), None, &to(Asked { parts: asked.parts + 1, ..asked.clone() }), Look::Outlined)) }
        }
    }
}

/// The last three days, hour by hour.
fn hours(events: &[Event<'_>], now: u64) -> Html {
    let hour = now / 3600;
    let mut parts: Vec<Amount> = (0..HOURS)
        .rev()
        .map(|ago| {
            let at = hour.saturating_sub(u64::from(ago)) * 3600;
            Amount {
                lines: 0,
                marked: 0,
                clock: format!("{} {}", day(at, now), time::hm(at)),
            }
        })
        .collect();
    for event in events {
        let ago = hour.checked_sub(event.at() / 3600);
        let place = ago
            .and_then(|ago| usize::try_from(ago).ok())
            .and_then(|ago| parts.len().checked_sub(ago + 1));
        if let Some(part) = place.and_then(|place| parts.get_mut(place)) {
            part.lines += 1;
            part.marked += u32::from(event.bad());
        }
    }
    html! {
        (flow(&parts, Counts::Events))
        p class="axis3" { span { "3 days ago" } span { "2 days ago" } span { "1 day ago" } span { "Now" } }
    }
}

/// The page of everything. `most` is how many changes it reads, when there may be older ones.
pub(crate) fn page(
    events: &[Event<'_>],
    asked: &Asked,
    sees: Sees,
    most: Option<u32>,
    now: u64,
) -> Html {
    let today: Vec<_> = events
        .iter()
        .filter(|event| event.at() / 86_400 == now / 86_400)
        .collect();
    let bad = today.iter().filter(|event| event.bad()).count();
    let export = asked.address("/activity/export");
    html! {
        (head("Activity", html! {
            (many(today.len(), "event")) " today"
            @if bad > 0 { ", " (many(bad, "error")) }
            ". Changes on a server are signed by that server."
        }, html! {}))
        @if events.len() > 3 { (hours(events, now)) }
        (list(events, asked, "/activity", (true, sees), html! {
            a class="ib" href=(export) aria-label="Export as CSV" data-tip="Export as CSV" { (icon(Icon::Download)) }
        }, now))
        @if let Some(most) = most {
            p class="under" { "This page and the export have the newest " (most) " changes. All those of one server: " code { "sw receipts" } " with its name and " code { "--all" } "." }
        }
    }
}

/// A cell of a CSV file. A spreadsheet takes one that begins with these signs for a formula.
fn cell(value: &str) -> String {
    let value = value.replace('"', "\"\"");
    let guard = if value.starts_with(['=', '+', '-', '@']) {
        "'"
    } else {
        ""
    };
    format!("\"{guard}{value}\"")
}

/// The events as a file for a spreadsheet.
pub(crate) fn csv(events: &[Event<'_>]) -> String {
    let mut out = "time_utc,how,user,action,app,server,result,reason,policy_version,receipt,id\r\n"
        .to_owned();
    for event in events {
        let (_, word) = how(*event);
        let row: [String; 11] = match event {
            Event::Done(done) => [
                time::full(done.time),
                word.to_owned(),
                done.people().join(" "),
                done.action.map_or("", Action::as_str).to_owned(),
                done.app.clone().unwrap_or_default(),
                done.node.clone(),
                done.result.clone(),
                done.code.clone(),
                done.policy_version.to_string(),
                done.place.clone(),
                done.reference.clone().unwrap_or_default(),
            ],
            Event::SignIn(s) => [
                time::full(s.at),
                word.to_owned(),
                s.person.clone(),
                "sign-in".to_owned(),
                String::new(),
                String::new(),
                if s.ok { "ok" } else { "refused" }.to_owned(),
                String::new(),
                String::new(),
                String::new(),
                s.serial.clone(),
            ],
            // Whom it is about stands where the others have what they are about.
            Event::User(event) => [
                time::full(event.at),
                word.to_owned(),
                event.by.clone().unwrap_or_default(),
                format!("user-{}", event.what.as_str()),
                String::new(),
                String::new(),
                "ok".to_owned(),
                event.detail.clone(),
                String::new(),
                String::new(),
                event.person.clone(),
            ],
        };
        out.push_str(&row.map(|value| cell(&value)).join(","));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Asked, Form, cell};

    #[test]
    fn an_address_reads_as_it_was_written() {
        for text in ["", "kind=errors&by=admin%26ops&parts=3", "kind=users"] {
            let asked = Asked::read(&Form::parse(text.as_bytes()).unwrap());
            let there = asked.address("/activity");
            assert_eq!(there.split_once('?').map_or("", |(_, q)| q), text);
        }
        let odd = Form::parse(b"kind=x&parts=0").unwrap();
        assert_eq!(Asked::read(&odd).address("/activity"), "/activity");
    }

    #[test]
    fn a_cell_is_never_a_formula() {
        assert_eq!(cell("=1+1"), "\"'=1+1\"");
        assert_eq!(cell("a \"b\", c"), "\"a \"\"b\"\", c\"");
        assert_eq!(cell("-x"), "\"'-x\"");
    }
}
