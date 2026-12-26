//! The first page after the sign in (docs/ui-plan.md section 8.1): what needs somebody, the servers, and what happened.

use sw_ui::chart::{Chart, gauge, part};
use sw_ui::page::{
    Need, Sign, Weight, app_tile, block, command, count, head, many, needs, note, tile, view_all,
};
use sw_ui::press::{Look, adds};
use sw_ui::{Html, Icon, html, icon};

use super::app::ranges;
use super::audit::Decided;
use super::scene::{Placed, Scene};
use super::{Node, events, size};
use crate::history::{self, Range};
use crate::time::ago;

/// The most servers that are drawn. Each has a chart, and the rest are one press away.
const MOST_RACKS: usize = 8;
const MOST_EVENTS: usize = 9;
const MOST_MEMORY: usize = 8;

/// How far somebody is on the first day.
#[derive(Clone, Copy, Debug)]
pub(crate) struct First {
    /// Setup has been finished.
    pub finished: bool,
    /// Horizon and its server share a machine.
    pub single: bool,
    /// This person has signed in with `sw`.
    pub signed_with_sw: bool,
    /// This person has a security key registered.
    pub has_key: bool,
}

fn counts(scene: &Scene<'_>, apps: &[(Placed<'_>, Sign)]) -> Html {
    let of = |sign| apps.iter().filter(|(_, is)| *is == sign).count();
    let lost = scene
        .nodes
        .iter()
        .filter(|n| n.last.is_some() && !n.reporting(scene.now))
        .count();
    let line = |sign, one: &str, more: &str, to: &str| {
        let n = of(sign);
        html! { @if n > 0 { (count(Some(sign), n, if n == 1 { one } else { more }, to)) } }
    };
    html! {
        span class="counts" {
            (count(None, apps.len(), if apps.len() == 1 { "app" } else { "apps" }, "/apps"))
            (line(Sign::Good, "running", "running", "/apps?sort=state"))
            (line(Sign::Busy, "in progress", "in progress", "/apps?sort=state"))
            (line(Sign::Bad, "error", "errors", "/apps?show=attention"))
            (line(Sign::Ill, "unhealthy", "unhealthy", "/apps?show=attention"))
            (line(Sign::Unknown, "unknown", "unknown", "/apps?show=attention"))
            (line(Sign::Off, "stopped", "stopped", "/apps?show=stopped"))
            @if lost > 0 { (count(Some(Sign::Bad), lost, if lost == 1 { "server offline" } else { "servers offline" }, "/servers")) }
        }
    }
}

fn rack(scene: &Scene<'_>, node: &Node, range: Range, axis: &[String]) -> Html {
    let is = scene.server(node);
    let live = node.reporting(scene.now);
    let series = scene.series(&node.name, None, range);
    let spots = history::spots(&series, range, scene.now, |u| u.cpu);
    let chart = Chart {
        spots: &spots,
        top: 100,
        show: &|v| format!("{v}%"),
        axis,
        tall: false,
        say: &format!("CPU of {} over {}", node.name, range.said()),
    };
    html! {
        div class=(format!("rack {}", is.sign.class())) {
            header {
                a href=(format!("/servers/{}", node.name)) { (tile(Icon::Server, false)) b { (node.name) } }
                (sw_ui::page::state(is.sign, is.word))
            }
            @if let Some(report) = &node.report {
                div class="now" { span { "CPU" } b { @if live { (report.cpu_percent) "%" } @else { "Unknown" } } }
                (chart.draw())
                (gauge("Memory", live.then_some(report.memory_percent)))
                (gauge("Disk", live.then_some(report.disk_percent)))
                footer {
                    a href=(format!("/apps?server={}", node.name)) { (many(report.apps.len(), "app")) }
                    small { @if let Some(at) = node.last { (ago(at, scene.now)) } }
                }
            } @else {
                p class="mut" { "Waiting for its first report." }
            }
        }
    }
}

fn servers(scene: &Scene<'_>, range: Range) -> Html {
    let mut list: Vec<&Node> = scene.nodes.iter().collect();
    // What is wrong is among those that are drawn.
    list.sort_by_key(|node| scene.server(node).sign == Sign::Good);
    let more = list.len() > MOST_RACKS;
    list.truncate(MOST_RACKS);
    if !more {
        list.sort_by(|a, b| a.name.cmp(&b.name));
    }
    let axis = range.axis(scene.now);
    let right = html! {
        div class="acts" {
            @if more { (view_all("/servers", "servers")) }
            (ranges(range, "/"))
        }
    };
    block(
        "Servers",
        right,
        html! {
            div class=(format!("racks n{}", list.len().min(4))) { @for node in list { (rack(scene, node, range, &axis)) } }
        },
    )
}

fn most_memory(scene: &Scene<'_>, apps: &[(Placed<'_>, Sign)]) -> Html {
    let mut list: Vec<(Placed<'_>, u32)> = apps
        .iter()
        .filter(|(at, sign)| at.node.reporting(scene.now) && *sign != Sign::Off)
        .map(|(at, _)| (*at, at.app.memory_mb()))
        .filter(|(_, memory)| *memory > 0)
        .collect();
    list.sort_by_key(|(_, memory)| std::cmp::Reverse(*memory));
    list.truncate(MOST_MEMORY);
    let largest = list.first().map_or(1, |(_, memory)| *memory);
    block(
        "Top memory usage",
        view_all("/apps?sort=-memory", "apps by memory"),
        html! {
            @if list.is_empty() { p class="none" { "No app reports its memory." } }
            ol class="most" { @for (at, memory) in &list { li {
                a href=(at.address()) { (app_tile(&at.app.name, false)) span { (at.app.name) } }
                (part(*memory, largest))
                b { (size(*memory)) }
            } } }
        },
    )
}

/// The first day: nothing runs yet, so the page says what comes next.
fn first_day(first: First) -> Html {
    let step = |done: bool, title: &str, body: Html| {
        html! { li class=[done.then_some("done")] { b { (title) } div { (body) } } }
    };
    html! {
        (head("Get started", html! { "Three steps to your first server." }, html! {}))
        ol class="how" {
            (step(first.signed_with_sw, "Install sw on your computer and sign in", html! {
                "It adds your servers. " a href="/add-server" { "The page for a new server" } " says where to get it."
                @if !first.signed_with_sw { (command("sw login")) }
            }))
            (step(first.has_key, "Register your security key", html! {
                "Your servers then know who approves new apps and permissions. " a href="/keys" { "Security keys" }
            }))
            (step(false, "Add a server", html! {
                @if first.single && !first.finished { "This machine joins when you finish setup." }
                @else { "Any Linux server with SSH access. Horizon never connects to it, so you add it from your computer." }
            }))
        }
    }
}

pub(crate) fn page(
    scene: &Scene<'_>,
    open: &[Need],
    decided: &[Decided],
    range: Range,
    first: First,
) -> Html {
    let setup = html! {
        @if !first.finished {
            (note(Weight::Plain, "Your first sign in worked", html! { p { "Go back to the setup page and press Finish." } }, html! {}))
        }
    };
    let add = html! { @if scene.admin { (adds("Add server", "/add-server", Look::Main)) } };
    if scene.nodes.is_empty() {
        return html! { (setup) (first_day(first)) @if scene.admin { div class="acts block" { (add) } } };
    }
    let apps: Vec<(Placed<'_>, Sign)> = scene
        .apps()
        .into_iter()
        .map(|at| (at, scene.app(at).sign))
        .collect();
    // An app that is down has the filled button of this page.
    let filled = apps.iter().any(|(_, sign)| *sign == Sign::Bad);
    let add = if filled {
        html! { @if scene.admin { (adds("Add server", "/add-server", Look::Outlined)) } }
    } else {
        add
    };
    html! {
        (setup)
        (head("Overview", counts(scene, &apps), add))
        @if open.is_empty() {
            div class="calm" {
                (icon(Icon::Check))
                p { b { "No open issues." } @if let Some(last) = decided.first() { " Last change: " (events::sentence(last)) ", " (ago(last.time, scene.now)) "." } }
            }
        } @else {
            section class="block first" {
                header { h2 { "Needs attention" span class="num" { (open.len()) } } }
                (needs(open))
            }
        }
        (servers(scene, range))
        div class="two" {
            (block("Recent activity", view_all("/audit", "activity"), events::list(decided.get(..MOST_EVENTS).unwrap_or(decided), scene.now)))
            (most_memory(scene, &apps))
        }
    }
}
