//! The first page after sign in (the first run board): what to do next, and the servers with their last report.

use sw_ui::{
    Button, Html, Icon, Tone, banner, card, cmd, dot_pill, html, icon, link, page_head, pill, rail,
};

use super::Node;
use super::proposals::Row;

/// What the home page shows.
#[derive(Debug)]
pub(crate) struct Home<'a> {
    pub name: &'a str,
    pub now: u64,
    /// Whether setup has been finished.
    pub finished: bool,
    pub single: bool,
    /// Whether this person has a signing key registered.
    pub has_key: bool,
    pub nodes: &'a [Node],
    /// The proposals that wait, the soonest to end first.
    pub waiting: &'a [Row],
    /// An Admin or an Operator, who signs.
    pub writer: bool,
    /// Whether this person has signed in with `sw` lately.
    pub signed_with_sw: bool,
    /// Whether a server has carried out a change.
    pub deployed: bool,
}

/// The places of up to four servers on the star chart, around the platform.
const PLACES: [(u32, u32); 4] = [(262, 54), (98, 54), (262, 150), (98, 150)];

/// The star chart: the platform in the middle and the servers that report to it.
pub(super) fn chart(nodes: &[Node]) -> Html {
    let nodes: Vec<&Node> = nodes.iter().filter(|n| !n.cut).collect();
    html! {
        svg class="chart" viewBox="0 0 360 200" role="img" aria-label="Star chart: the platform and its servers" {
            circle class="ring" cx="180" cy="100" r="52" {}
            circle class="ring" cx="180" cy="100" r="92" {}
            @for (at, (x, y)) in PLACES.iter().enumerate() {
                @if let Some(node) = nodes.get(at) {
                    line class="edge" x1=(x) y1=(y) x2="180" y2="100" {}
                    circle class="node" cx=(x) cy=(y) r="4.2" {}
                    text x=(if *x > 180 { x + 12 } else { x - 12 }) y=(y + 4)
                        text-anchor=(if *x > 180 { "start" } else { "end" }) { (node.name) }
                } @else {
                    circle class="hole" cx=(x) cy=(y) r="5" {}
                }
            }
            path class="hub" d="M180,85 L184,96 L195,100 L184,104 L180,115 L176,104 L165,100 L176,96 Z" {}
            text x="180" y="138" text-anchor="middle" { "Platform" }
        }
    }
}

fn server_rows(nodes: &[Node], now: u64) -> Html {
    html! {
        @for node in nodes {
            div class="check" {
                (icon(Icon::Server))
                div class="grow" {
                    b { (node.name) }
                    div class="small mono" {
                        @if let Some(report) = &node.report { (report.os) " · " (report.runtime) }
                        @else { "no report yet" }
                    }
                }
                @if node.reporting(now) { (dot_pill("Reporting", Tone::Ok)) }
                @else if let Some(at) = node.last { (dot_pill(&format!("Silent since {}", crate::time::when(at, now)), Tone::Bad)) }
                @else { (dot_pill("Waiting for the first report", Tone::Warn)) }
            }
        }
    }
}

/// The most proposals that the home page lists.
const MOST_WAITING: usize = 5;

fn waiting_card(h: &Home<'_>) -> Html {
    let more = h.waiting.len().saturating_sub(MOST_WAITING);
    card(
        "Waiting for approval",
        "Signing happens in your terminal. This page cannot approve anything.",
        Some(Icon::Inbox),
        link("All proposals", "/proposals", Button::Second),
        "",
        html! {
            @if h.waiting.is_empty() {
                p class="mut" { "Nothing is waiting." }
            }
            @for row in h.waiting.iter().take(MOST_WAITING) {
                div class="check" {
                    div class="grow stack-sm" {
                        div class="row" {
                            a class="grow-1" href=(format!("/proposals/{}", row.short)) { b { (if row.action == "remove" { "Remove" } else { "Deploy" }) " " (row.app) } }
                            (row.standing.pill())
                        }
                        div class="small mono" {
                            (row.node) " · " (row.environment) " · by " (row.proposer) " · " (row.signatures) " signed · ends in " ((row.expires.saturating_sub(h.now) / 60).max(1)) " min"
                        }
                        @if h.writer { div { (cmd(&format!("sw approve {}", row.short))) } }
                    }
                }
            }
            @if more > 0 {
                p class="small" { "And " (more) " more, on the Proposals page." }
            }
        },
    )
}

fn first_deploy(h: &Home<'_>) -> Html {
    let installed = if h.finished {
        "You finished setup, so it closed for good."
    } else {
        "Setup closes for good once you finish it."
    };
    let state = |done: bool, next: bool| {
        if done {
            "done"
        } else if next {
            "now"
        } else {
            "todo"
        }
    };
    let steps = [
        ("done", "Horizon installed", installed, ""),
        (
            state(h.signed_with_sw, true),
            "Install sw on your computer",
            "The tool that adds your servers and signs your changes. The Add a server page says how to get it.",
            "",
        ),
        (
            state(h.has_key, h.signed_with_sw),
            "Register your security key",
            "So that servers can know who may approve changes. It is on the Keys page.",
            "",
        ),
        (
            state(false, h.has_key && !h.nodes.is_empty()),
            "Deploy an app",
            "Propose a container by digest under Proposals, then approve it with a touch in your terminal.",
            "",
        ),
    ];
    let done = steps.iter().filter(|step| step.0 == "done").count();
    card(
        "Your first deploy",
        "From here to your first deploy",
        Some(Icon::Play),
        pill(&format!("{done} of 4 done"), Tone::Mute),
        "",
        rail(&steps),
    )
}

pub(crate) fn home(h: &Home<'_>) -> Html {
    let subtitle = match (h.finished, h.waiting.len()) {
        (false, _) => "Finish setup on its page, and this Horizon is ready.".to_owned(),
        (true, 0) if !h.deployed => {
            "Setup finished and closed, and it cannot start again.".to_owned()
        }
        (true, 0) => "Nothing is waiting for a signature.".to_owned(),
        (true, 1) => "One proposal waits for signatures.".to_owned(),
        (true, n) => format!("{n} proposals wait for signatures."),
    };
    html! {
        @if !h.finished {
            (banner(Tone::Ok, "Your first sign in worked", "Go back to the setup page and press Finish."))
        }
        (page_head(&crate::time::long(h.now), &format!("Welcome, {}", h.name), &subtitle, html! {}))
        div class="row row-stretch" {
            div class="grow-3 stack" {
                @if h.deployed || !h.waiting.is_empty() { (waiting_card(h)) }
                @if !h.deployed { (first_deploy(h)) }
            }
            div class="grow-2 stack" {
                (card("Your servers", if h.single { "This machine is the first star" } else { "Each server reports every 30 seconds" }, Some(Icon::Server), html! {}, "", html! {
                    @if h.nodes.is_empty() {
                        div class="empty" {
                            (icon(Icon::Server))
                            p { @if h.single { "This machine joins when you finish setup." } @else { "No server yet. You add one from your own computer with sw node add." } }
                        }
                    } @else {
                        (chart(h.nodes))
                        (server_rows(h.nodes, h.now))
                    }
                }))
            }
        }
        div class="row row-stretch" {
            (card("Approvals happen in your terminal", "", Some(Icon::Term), html! {}, "grow-1", html! { p class="mut" { "Signing needs your key and a touch, in the terminal, not in this page." } }))
            (card("Only your certificate gets in", "", Some(Icon::Lock), html! {}, "grow-1", html! { p class="mut" { "Anyone without it sees nothing. Even with it, they still need a login." } }))
            (card("The CA is a feature, not a requirement", "", Some(Icon::Shield), html! {}, "grow-1", html! { p class="mut" { "Connect StarWalk CA when you want certificates for your apps. Nothing above needs it." } }))
        }
    }
}
