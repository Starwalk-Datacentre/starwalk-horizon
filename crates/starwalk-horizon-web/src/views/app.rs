//! One app (docs/ui-plan.md section 8.3).

use sw_docs::v2::Action;
use sw_ui::chart::{Chart, month, upper_edge};
use sw_ui::page::{
    Sign, Weight, block, choose, command, empty, facts, many, note, picture, state, tabs, thing,
    view_all,
};
use sw_ui::press::{Act, Look, go};
use sw_ui::{Html, html};

use super::activity::{self, Asked, Event};
use super::events::{self, Decided};
use super::requests::{Request, Standing};
use super::scene::{Placed, Scene, word_of};
use super::{apps, load, size};
use crate::history::{self, Range};
use crate::time::{self, ago, span, when};

/// The next larger size that reads well, in MB, with some air above the line.
fn memory_edge(largest: u32) -> u32 {
    let wanted = u64::from(largest) * 109 / 100;
    let mut edge = 64_u32;
    while u64::from(edge) < wanted {
        let Some(next) = edge.checked_mul(2) else {
            return u32::MAX;
        };
        edge = next;
    }
    edge
}

/// The buttons that choose the range of the charts of a page.
pub(crate) fn ranges(range: Range, page: &str) -> Html {
    let list: Vec<_> = Range::ALL
        .into_iter()
        .map(|r| {
            (
                r.word(),
                None,
                format!("{page}?range={}", r.word()),
                r == range,
            )
        })
        .collect();
    choose("Time range", &list)
}

fn usage(scene: &Scene<'_>, at: Placed<'_>, range: Range) -> Html {
    let (node, app) = (&at.node.name, at.app);
    let live = at.node.reporting(scene.now);
    let series = scene.series(node, Some(&app.name), range);
    let axis = range.axis(scene.now);
    let cpu = history::spots(&series, range, scene.now, |u| u.cpu);
    let memory = history::spots(&series, range, scene.now, |u| u.memory);
    let most =
        |spots: &[sw_ui::chart::Spot]| spots.iter().filter_map(|s| s.value).max().unwrap_or(0);
    let figure = |name: &str, now: String, spots: &[_], top: u32, show: &dyn Fn(u32) -> String| {
        html! {
            figure {
                figcaption { span { (name) } b { @if live { (now) } @else { "Unknown" } } }
                (Chart {
                    spots,
                    top,
                    show,
                    axis: &axis,
                    tall: true,
                    say: &format!("{name} of {} over {}", app.name, range.said()),
                }.draw())
            }
        }
    };
    let inner = html! {
        div class="pair" {
            (figure("CPU", load(app.cpu()), &cpu, upper_edge(most(&cpu).max(app.cpu()).max(50)), &load))
            (figure("Memory", size(app.memory_mb()), &memory, memory_edge(most(&memory).max(app.memory_mb())), &size))
        }
    };
    block("Usage", ranges(range, &at.address()), inner)
}

fn containers(scene: &Scene<'_>, at: Placed<'_>) -> Html {
    let live = at.node.reporting(scene.now);
    let inner = html! {
        table class="tbl plain" {
            thead { tr {
                th { "Name" } th { "Status" } th class="c-wide" { "Image" } th { "Version" }
                th class="c-wide" { "Memory" } th class="c-wide" { "Restarts" }
            } }
            tbody { @for part in &at.app.containers { tr {
                @let (sign, word) = if live { word_of(&part.state) } else { (Sign::Unknown, "Unknown") };
                th scope="row" { (part.name) }
                td { (state(sign, word)) @if live { small { (lasting(&part.state, part.since, scene.now)) } } }
                td class="c-wide c-image" { code class="mut" { (part.image) } }
                td { code { (part.tag.clone().unwrap_or_else(|| at.app.version())) } }
                td class="c-wide" { @if live && part.memory_mb > 0 { (size(part.memory_mb)) } }
                td class="c-wide" { (part.restarts) }
            } } }
        }
    };
    block("Containers", html! {}, inner)
}

/// `for 3 h` for what goes on, and `3 h ago` for what has ended.
fn lasting(state: &str, since: u64, now: u64) -> String {
    match state {
        "stopped" | "done" => ago(since, now),
        _ => format!("for {}", span(now.saturating_sub(since))),
    }
}

fn uptime(scene: &Scene<'_>, at: Placed<'_>) -> Html {
    let found = scene
        .view
        .as_ref()
        .map(|view| history::month(view, &at.node.name, &at.app.name, scene.now));
    match found {
        Some(Ok((days, troubled))) => {
            let foot = match troubled {
                None => "No data yet".to_owned(),
                Some(0) => "No downtime".to_owned(),
                Some(n) => format!("{} with downtime", many(n, "day")),
            };
            block("Uptime, last 30 days", html! {}, month(&days, &foot))
        }
        Some(Err(why)) => {
            scene.log(&format!("the view: {why}"));
            html! {}
        }
        None => html! {},
    }
}

/// What is the case with this app, when something is.
pub(super) fn trouble(scene: &Scene<'_>, at: Placed<'_>) -> Html {
    let (node, app) = (at.node, at.app);
    let server = format!("/servers/{}", node.name);
    let to_server = |word: &str| go(word, None, &server, Look::Outlined);
    let report = node.report.as_ref();
    if node.cut {
        return note(
            Weight::Plain,
            &format!("{} is disconnected", node.name),
            html! { p { "This is what it reported last. The app may still be running on it." } },
            html! {},
        );
    }
    if !node.reporting(scene.now) {
        return note(
            Weight::Plain,
            &format!("{} is offline", node.name),
            html! { p {
                "This is what it reported " @if let Some(last) = node.last { (when(last, scene.now)) } @else { "last" }
                ". The app may still be running."
            } },
            to_server("Troubleshoot"),
        );
    }
    if let Some(since) = report.and_then(|r| r.more.locked) {
        return note(
            Weight::Warn,
            &format!("{} is locked", node.name),
            html! { p { "Actions from Horizon are blocked since " (time::since(since, scene.now)) ". The app keeps running." } },
            to_server("Details"),
        );
    }
    if report.is_some_and(|r| r.outdated) {
        return note(
            Weight::Warn,
            &format!("{} has an outdated agent", node.name),
            html! { p { "The app keeps running, but Horizon cannot start or stop it until the agent is updated." } },
            to_server("How to update"),
        );
    }
    if !app.fits {
        return note(
            Weight::Warn,
            &format!("{} no longer fits the policy of {}", app.name, node.name),
            html! { p { "It keeps running and can be stopped, but not started or restarted." } },
            html! {},
        );
    }
    match scene.app(at).sign {
        Sign::Bad => note(
            Weight::Bad,
            &format!("{} is down", app.name),
            html! { p {
                "It ended or does not start, since " (time::since(app.since, scene.now)) "."
                @if app.restarts > 0 { " The server restarted it " (many(usize::try_from(app.restarts).unwrap_or(0), "time")) "." }
                " The log usually says why."
            } (scene.said(at)) },
            html! { @if let Some(logs) = scene.logs(at, Look::Outlined) { (logs) } },
        ),
        Sign::Ill => note(
            Weight::Warn,
            &format!("{} is unhealthy", app.name),
            html! { p { "It runs, but its health check fails since " (time::since(app.since, scene.now)) "." } (scene.said(at)) },
            html! { @if let Some(logs) = scene.logs(at, Look::Outlined) { (logs) } },
        ),
        _ if scene.writer && !apps::pressable(at) => note(
            Weight::Plain,
            "Actions are turned off",
            html! { p { "The policy of " (node.name) " does not allow Horizon to start, stop or restart apps in " (app.environment) ". Root can change it on the server." } },
            go(
                "View policy",
                None,
                &format!("{server}/policy?environment={}", app.environment),
                Look::Outlined,
            ),
        ),
        _ => html! {},
    }
}

/// The tabs of an app that has a page.
fn sections(scene: &Scene<'_>, address: &str, here: &str) -> Html {
    let to = |tab: &str| {
        if tab.is_empty() {
            address.to_owned()
        } else {
            format!("{address}/{tab}")
        }
    };
    let all = [
        ("Overview", ""),
        ("Logs", "logs"),
        ("Settings", "settings"),
        ("Activity", "activity"),
    ];
    let list: Vec<(&str, String)> = all
        .into_iter()
        // Only an Admin and an Operator read logs and change an app.
        .filter(|(_, tab)| !matches!(*tab, "logs" | "settings") || scene.writer)
        .map(|(word, tab)| (word, to(tab)))
        .collect();
    let list: Vec<(&str, &str, bool)> = list
        .iter()
        .map(|(word, to)| (*word, to.as_str(), *word == here))
        .collect();
    tabs(&list)
}

/// The name, the state and the buttons.
pub(super) fn top(scene: &Scene<'_>, at: Placed<'_>, here: &str) -> Html {
    let app = at.app;
    let is = scene.app(at);
    let off = is.sign == Sign::Off;
    let sick = matches!(is.sign, Sign::Bad | Sign::Ill);
    let back = "app";
    let button = |act, look| scene.button(at, act, look, back).unwrap_or_default();
    let acts = html! {
        @if off || matches!(app.state.as_str(), "stopped" | "done") {
            (button(Act::Start, Look::Main))
        } @else {
            (button(Act::Stop, Look::Outlined))
            (button(Act::Restart, if sick { Look::Main } else { Look::Outlined }))
        }
    };
    let line = html! {
        "Version " code { (app.version()) } " on " a href=(format!("/servers/{}", at.node.name)) { (at.node.name) }
    };
    html! {
        (thing(scene.changeable(scene.app_tile(at, true), at.node, &at.address()), &app.name, is.pill(), line, acts))
        (sections(scene, &at.address(), here))
    }
}

/// The overview of an app. `here` is the address of its server, when it is this machine: Horizon does not know where
/// the others are.
pub(crate) fn one(
    scene: &Scene<'_>,
    at: Placed<'_>,
    decided: &[Decided],
    range: Range,
    here: Option<&str>,
) -> Html {
    let (node, app) = (at.node, at.app);
    let measured = node.report.as_ref().is_some_and(|r| !r.outdated);
    let recent = decided.get(..6).unwrap_or(decided);
    let mut list = vec![("Environment", html! { (app.environment) })];
    if let Some(port) = app.port {
        list.push(("Local address", html! { code { "127.0.0.1:" (port) } }));
    }
    if app.data_mb > 0 {
        list.push(("Data", html! { (size(app.data_mb)) }));
    }
    list.push(("Last change", html! {
        @match decided.first() {
            Some(last) => { @let (words, time) = events::last(last); (words) ", " (ago(time, scene.now)) }
            None => { "None recorded" }
        }
    }));
    if let Some(image) = &app.image {
        list.push((
            "Image digest",
            html! { code { (super::short_digest(&crate::session::hex(&image.digest))) } },
        ));
    }
    html! {
        (top(scene, at, "Overview"))
        (trouble(scene, at))
        (scene.requested(&node.name, Some(&app.name)))
        (super::adding::unfinished(scene, &node.name, &app.name))
        div class="split" {
            div {
                @if measured { (usage(scene, at, range)) }
                (containers(scene, at))
                (uptime(scene, at))
                (block("Recent activity", view_all(&format!("{}/activity", at.address()), "activity"), events::list(recent, scene.now)))
            }
            aside {
                (block("Details", html! {}, facts(&list)))
                @if let Some(port) = app.port {
                    (block("Open from your computer", html! {}, html! {
                        p class="mut" { "The app listens on the server itself, not on the network. This command brings it to " code { "http://localhost:8080" } " while it runs." }
                        (command(&format!("ssh -L 8080:127.0.0.1:{port} you@{}", here.unwrap_or("<address>"))))
                    }))
                }
            }
        }
    }
}

/// Everything that a server did with an app.
pub(crate) fn activity(
    scene: &Scene<'_>,
    at: Placed<'_>,
    decided: &[Decided],
    asked: &Asked,
) -> Html {
    let events: Vec<Event<'_>> = decided.iter().map(Event::Done).collect();
    let page = format!("{}/activity", at.address());
    html! { (top(scene, at, "Activity")) (activity::list(&events, asked, &page, (false, scene.opens()), html! {}, scene.now)) }
}

/// How long after a receipt the report with the app in it may take, in seconds.
const REPORT_WAIT: u64 = 60;

/// An app that its server does not report: it comes, or it is gone. What happened to it is kept.
pub(crate) fn not_there(
    scene: &Scene<'_>,
    node: &str,
    name: &str,
    coming: Option<&Request>,
    decided: &[Decided],
) -> Html {
    // The server has it, and its next report says so.
    let begun = decided.first().is_some_and(|last| {
        last.action == Some(Action::Deploy)
            && last.done()
            && scene.now.saturating_sub(last.received) < REPORT_WAIT
    });
    // It never ran, and the receipt says why.
    let failed = decided
        .first()
        .filter(|last| last.action == Some(Action::Deploy) && !last.done())
        .map(|last| events::why(&last.code));
    let removed = decided
        .iter()
        .find(|one| one.done())
        .is_some_and(|last| last.action == Some(Action::Remove));
    let wait = format!("Waiting for {node}");
    let (on, sign, state) = match coming.map(|request| &request.standing) {
        Some(Standing::Sent) if scene.answers(node) => ("On ", Sign::Busy, "Installing"),
        Some(Standing::Sent) => ("On ", Sign::Unknown, wait.as_str()),
        Some(Standing::Unsigned | Standing::Refused(_)) => ("On ", Sign::Warn, "Not approved yet"),
        None if begun => ("On ", Sign::Busy, "Starting"),
        None if failed.is_some() => ("For ", Sign::Bad, "Did not start"),
        None if removed => ("Was on ", Sign::Off, "Removed"),
        None => ("Was on ", Sign::Unknown, "Not reported"),
    };
    let line = html! { (on) a href=(format!("/servers/{node}")) { (node) } };
    let which = scene
        .chosen(node, name)
        .unwrap_or_else(|| sw_ui::library::of_app(name, None));
    let again = html! {
        @if scene.writer { (go("Add it again", None, &format!("/add-app?server={node}&name={name}"), Look::Outlined)) }
    };
    html! {
        (thing(picture(&which, true, true), name, sw_ui::page::state_pill(sign, state), line, html! {}))
        @if coming.is_some() { (scene.requested(node, Some(name))) }
        @else if begun { (note(Weight::Plain, &format!("{node} has started it"), html! { p { "This page shows it with the next report, in a few seconds." } }, html! {})) }
        @else if let Some(why) = failed {
            (note(Weight::Bad, &format!("{name} is not running"), html! { p { "It is not on " (node) @if !why.is_empty() { ": " (why) } "." } },
                again))
        }
        @else if removed { (note(Weight::Plain, &format!("{name} was removed"), html! { p { "It is no longer on " (node) ". What happened to it stays here." } }, again)) }
        @else { (note(Weight::Plain, "This app is not there now", html! { p { (node) " does not report it. It was removed, or never ran." } }, html! {})) }
        @if decided.is_empty() { (empty("No activity yet", html! {})) }
        @else { (block("Activity", html! {}, events::list(decided, scene.now))) }
    }
}

#[cfg(test)]
mod tests {
    use super::memory_edge;

    #[test]
    fn the_upper_edge_of_memory_reads_well() {
        for (largest, edge) in [
            (0, 64),
            (58, 64),
            (59, 64),
            (60, 128),
            (900, 1024),
            (u32::MAX, u32::MAX),
        ] {
            assert_eq!(memory_edge(largest), edge, "{largest}");
        }
    }
}
