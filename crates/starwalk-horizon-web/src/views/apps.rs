//! The app pages (the App and AppDeployments boards, thinned): every app that a server reports, one app with
//! what was proposed for it and what the server decided, and its newest log lines. What they show of a server is
//! its own signed report, which Horizon checked (C6 9).

use sw_docs::{Logs, ReportApp};
use sw_ui::{
    Button, Field, Html, Icon, Tone, banner, button, card, card_flush, cmd, dot_pill, field, html,
    icon, kv, link, page_head, pill, table,
};

use super::audit::{Decided, result, signers, what};
use super::people::csrf_field;
use super::proposals::{Row, short_digest};
use crate::session::hex;
use crate::time;

fn state_pill(state: &str, live: bool) -> Html {
    if !live {
        return dot_pill("Server silent", Tone::Mute);
    }
    let tone = match state {
        "running" => Tone::Ok,
        "starting" => Tone::Info,
        "failed" => Tone::Bad,
        _ => Tone::Mute,
    };
    pill(state, tone)
}

fn address(node: &str, app: &str) -> String {
    format!("/apps/{node}/{app}")
}

/// An app on a server, as the list shows it.
#[derive(Debug)]
pub(crate) struct Listed<'a> {
    pub node: &'a str,
    pub app: &'a ReportApp,
    /// Whether the server is reporting now.
    pub live: bool,
}

/// Every app that a server reports.
pub(crate) fn list(apps: &[Listed<'_>], can_propose: bool, now: u64) -> Html {
    let actions =
        html! { @if can_propose { (link("New resource", "/proposals/new", Button::Primary)) } };
    let head = page_head(
        "Platform",
        "Apps",
        "What your servers report running, by server and environment. A change is proposed, signed in your terminal, and checked by the server.",
        actions,
    );
    if apps.is_empty() {
        return html! {
            (head)
            div class="empty" {
                (icon(Icon::Play))
                h2 { "No app runs yet" }
                p { "Propose a container by digest. It runs once it is signed and its server has checked it." }
                @if can_propose { (link("New resource", "/proposals/new", Button::Primary)) }
            }
        };
    }
    let rows: Vec<Vec<Html>> = apps
        .iter()
        .map(|listed| {
            let app = listed.app;
            vec![
                html! { a href=(address(listed.node, &app.name)) { b { (app.name) } } },
                html! { span class="mono mut" { (listed.node) " · " (app.environment) } },
                state_pill(&app.state, listed.live),
                html! {
                    span class="mono" { (app.image.registry) "/" (app.image.path) }
                    div class="small mono dim" { (short_digest(&hex(&app.image.digest))) }
                },
                html! { span class="mono" { (app.generation) } },
                html! { span class="mono mut" { (time::when(app.since, now)) } },
            ]
        })
        .collect();
    html! {
        (head)
        (card_flush("All apps", &format!("{}", apps.len()), Icon::Play, table(
            &["App", "Where", "State", "Image", "Version", "Since"],
            &rows,
        )))
    }
}

/// What one app's page shows.
#[derive(Debug)]
pub(crate) struct Shown<'a> {
    pub now: u64,
    pub node: &'a str,
    pub name: &'a str,
    /// What the server reports of it, and whether the server is reporting now.
    pub running: Option<(&'a ReportApp, bool)>,
    /// An Admin or an Operator proposes and reads logs.
    pub writer: bool,
    /// The server's address, when it is this machine. Horizon does not know where the others are.
    pub here: Option<&'a str>,
    /// What was proposed for it, newest first.
    pub proposals: &'a [Row],
    /// What the server decided about it, newest first.
    pub decided: &'a [Decided],
}

fn proposals_table(rows: &[Row], now: u64) -> Html {
    let body: Vec<Vec<Html>> = rows
        .iter()
        .map(|row| {
            vec![
                html! { a href=(format!("/proposals/{}", row.short)) { b { (if row.action == "remove" { "Remove" } else { "Deploy" }) } " " span class="mono dim" { (row.short) } } },
                html! { span class="mut" { (row.proposer) } },
                html! { span class="mono" { (row.signatures) } },
                html! { span class="mono mut" { (if row.standing.open() { format!("ends in {} min", (row.expires.saturating_sub(now) / 60).max(1)) } else { String::new() }) } },
                row.standing.pill(),
            ]
        })
        .collect();
    table(&["Change", "Proposed by", "Signed", "Time", "State"], &body)
}

fn decided_table(decided: &[Decided], now: u64) -> Html {
    let body: Vec<Vec<Html>> = decided
        .iter()
        .map(|d| {
            vec![
                html! { span class="mono mut" { (time::when(d.time, now)) } },
                what(d, true),
                result(d),
                signers(d),
            ]
        })
        .collect();
    table(&["When", "What", "Result", "Signed by"], &body)
}

pub(crate) fn one(s: &Shown<'_>) -> Html {
    let subtitle = match s.running {
        Some((app, _)) => format!("On {}, {}.", s.node, app.environment),
        None => format!("{} does not report it now.", s.node),
    };
    let actions = html! {
        @if let Some((app, live)) = s.running { (state_pill(&app.state, live)) }
        @if s.writer {
            (link("Logs", &format!("{}/logs", address(s.node, s.name)), Button::Second))
            (link("Propose a deploy", "/proposals/new", Button::Primary))
        }
    };
    html! {
        (page_head("Apps", s.name, &subtitle, actions))
        div class="row row-stretch" {
            div class="grow-3 stack" {
                @if let Some((app, _)) = s.running {
                    (card("What the server reports", "From its own signed report", Some(Icon::Play), html! {}, "", kv(&[
                        ("Image", html! { span class="mono" { (app.image.registry) "/" (app.image.path) } }),
                        ("Digest", html! { span class="mono" { "sha256:" (hex(&app.image.digest)) } }),
                        ("Version", html! { span class="mono" { (app.generation) } }),
                        ("Port on the server", html! { @match app.port { Some(port) => { span class="mono" { (port) } } None => { span class="dim" { "none" } } } }),
                        ("Restarts", html! { span class="mono" { (app.restarts) } }),
                        ("In this state since", html! { (time::when(app.since, s.now)) }),
                    ])))
                } @else {
                    div class="empty" {
                        (icon(Icon::Play))
                        p { "It may not have run yet, or it was removed. What happened to it is below." }
                    }
                }
                @if !s.proposals.is_empty() {
                    (card_flush("Proposed for it", "Newest first", Icon::Inbox, proposals_table(s.proposals, s.now)))
                }
                @if !s.decided.is_empty() {
                    (card_flush("What the server decided", "Its receipts, newest first", Icon::Log, decided_table(s.decided, s.now)))
                }
            }
            div class="grow-2 stack" {
                @if let Some(port) = s.running.and_then(|(app, _)| app.port) {
                    (card("Open it", "From your own computer", Some(Icon::Term), html! {}, "", html! {
                        (cmd(&format!("ssh -L 8080:127.0.0.1:{port} you@{}", s.here.unwrap_or("<address>"))))
                        p class="mut" { "Leave it running and open http://localhost:8080. The app listens on the server itself and not on the network. A reverse proxy on that server can use 127.0.0.1:" (port) "." }
                    }))
                }
                (card("How it is checked", "", Some(Icon::Shield), html! {}, "", html! {
                    p class="mut" { "The server signs each report and receipt with its own key, and Horizon checked it. To check them against your own copy of that key, run " span class="mono" { "sw receipts " (s.node) } "." }
                }))
            }
        }
    }
}

/// How far back the logs page asks, as its buttons send it, in seconds. `0` is the newest lines of any age.
pub(crate) const SINCE: [(&str, &str, u64); 4] = [
    ("Newest lines", "0", 0),
    ("Last 15 minutes", "900", 900),
    ("Last hour", "3600", 3600),
    ("Last day", "86400", 86_400),
];

/// What the server answered to a request for logs.
#[derive(Debug)]
pub(crate) struct Lines {
    pub header: Logs,
    /// The lines, as the server cleaned them.
    pub text: String,
}

/// What the logs page shows.
#[derive(Debug)]
pub(crate) struct LogsPage<'a> {
    pub now: u64,
    pub node: &'a str,
    pub name: &'a str,
    pub csrf: &'a str,
    /// What the lines field holds.
    pub lines: &'a str,
    pub error: &'a str,
    /// Why there are none, when the server could not be asked or did not answer.
    pub problem: Option<&'a str>,
    pub answer: Option<&'a Lines>,
}

pub(crate) fn logs(p: &LogsPage<'_>) -> Html {
    let base = format!("{}/logs", address(p.node, p.name));
    html! {
        (page_head(&format!("{} · {}", p.name, p.node), "Logs", "The server sends the newest lines when you ask. Only Admins and Operators read them, because an app can print a secret into its log.", link("Back to the app", &address(p.node, p.name), Button::Second)))
        @if let Some(problem) = p.problem { (banner(Tone::Warn, "No lines came", problem)) }
        (card("Ask the server", "", Some(Icon::Term), html! {}, "", html! {
            form method="post" action=(base) class="stack-sm" {
                (csrf_field(p.csrf))
                (field(&Field {
                    name: "lines",
                    label: "How many lines, 1 to 1000",
                    kind: "",
                    value: p.lines,
                    hint: "",
                    error: p.error,
                    mono: true,
                    readonly: false,
                    autofocus: false,
                    autocomplete: "",
                }))
                div class="row" {
                    @for (label, value, seconds) in SINCE {
                        (button(label, if seconds == 0 { Button::Primary } else { Button::Second }, "since", value))
                    }
                }
            }
        }))
        @if let Some(answer) = p.answer {
            (card("From the server", &format!("Signed by {} {}, and checked by Horizon", p.node, time::when(answer.header.time, p.now)), Some(Icon::Log), html! { span class="mono dim" { (answer.header.lines) @if answer.header.lines == 1 { " line" } @else { " lines" } } }, "card-flush", html! {
                @if answer.header.truncated {
                    p class="small text-note" { "There is more than this. The newest is shown." }
                }
                @if answer.text.is_empty() {
                    p class="small text-note" { "No lines in that time." }
                } @else {
                    pre class="text" { (answer.text) }
                }
            }))
            p class="small" { "To check the lines against your own copy of the server's key, run " span class="mono" { "sw logs " (p.node) " " (p.name) } "." }
        }
    }
}
