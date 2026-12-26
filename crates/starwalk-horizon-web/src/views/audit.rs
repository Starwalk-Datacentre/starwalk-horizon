//! The node policy page: what each server says its policy is, and what was handed to it.

use sw_ui::{Html, Icon, Tone, card, card_flush, dot_pill, html, icon, page_head, table};

use crate::time;

fn empty(which: Icon, words: &str) -> Html {
    html! { div class="empty" { (icon(which)) p { (words) } } }
}

/// What a server says its policy is, in its newest report.
#[derive(Clone, Debug)]
pub(crate) struct Reported {
    pub node: String,
    pub cut: bool,
    /// The version, the start of the digest, and where it came from.
    pub policy: Option<(u32, String, &'static str)>,
    pub last: Option<u64>,
}

/// An owner's policy that Horizon was given to hand to servers.
#[derive(Clone, Debug)]
pub(crate) struct Sent {
    pub version: u32,
    pub digest: String,
    pub by: String,
    pub at: u64,
    /// The servers it was queued for.
    pub to: Vec<String>,
    pub text: String,
}

/// The node policy page: read only.
pub(crate) fn policy(reported: &[Reported], sent: &[Sent], links: bool, now: u64) -> Html {
    let rows: Vec<Vec<Html>> = reported
        .iter()
        .map(|r| {
            let name = if links {
                html! { a href=(format!("/servers/{}", r.node)) { b { (r.node) } } }
            } else {
                html! { b { (r.node) } }
            };
            let (version, digest, source) = match &r.policy {
                Some((version, digest, source)) => (
                    html! { span class="mono" { "v" (version) } },
                    html! { span class="mono dim" { (digest) } },
                    html! { (source) },
                ),
                None => (
                    html! { span class="dim" { "unknown" } },
                    html! { span class="dim" { "unknown" } },
                    html! { span class="dim" { "unknown" } },
                ),
            };
            let last = html! {
                @if r.cut { (dot_pill("Cut off", Tone::Mute)) }
                @else if let Some(at) = r.last { span class="mono mut" { (time::when(at, now)) } }
                @else { span class="dim" { "never" } }
            };
            vec![name, version, digest, source, last]
        })
        .collect();
    html! {
        (page_head("Trust", "Node policy", "Each server decides for itself what it will run and who may sign for it. Its policy changes when root on the server edits it, or when the server accepts a bundle that its owner keys signed. Horizon can do neither.", html! {}))
        (card_flush("Reported by each server", "From each server's newest signed report", Icon::Shield, html! {
            @if rows.is_empty() {
                (empty(Icon::Server, "No server yet."))
            } @else {
                (table(&["Server", "Version", "Digest", "From", "Last report"], &rows))
            }
        }))
        @for bundle in sent {
            (card(&format!("Policy bundle, version {}", bundle.version), &format!("Sent by {} {}, for {}", bundle.by, time::when(bundle.at, now), bundle.to.join(", ")), Some(Icon::File), html! { span class="mono dim" { (bundle.digest) } }, "card-flush", html! {
                pre class="text" { (bundle.text) }
            }))
        }
        @if sent.is_empty() {
            (card("Policy bundles", "", Some(Icon::File), html! {}, "", html! {
                p class="mut" { "None was sent through this Horizon. An Admin sends one with " span class="mono" { "sw bundle submit" } ", after its owner keys sign it." }
            }))
        }
    }
}
