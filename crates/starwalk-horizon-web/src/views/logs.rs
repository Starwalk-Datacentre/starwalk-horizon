//! The logs page of an app, still in the old look (docs/mockup).

use sw_ui::{Button, Field, Html, Icon, Tone, banner, button, card, field, html, link, page_head};

use super::people::csrf_field;
use crate::seen::Lines;
use crate::time;

fn address(node: &str, app: &str) -> String {
    format!("/apps/{node}/{app}")
}

/// How far back the logs page asks, as its buttons send it, in seconds. `0` is the newest lines of any age.
pub(crate) const SINCE: [(&str, &str, u64); 4] = [
    ("Newest lines", "0", 0),
    ("Last 15 minutes", "900", 900),
    ("Last hour", "3600", 3600),
    ("Last day", "86400", 86_400),
];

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
            (card("From the server", &format!("Signed by {} {}, and checked by Horizon", p.node, time::when(answer.time, p.now)), Some(Icon::Log), html! { span class="mono dim" { (answer.lines) @if answer.lines == 1 { " line" } @else { " lines" } } }, "card-flush", html! {
                @if answer.more {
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
