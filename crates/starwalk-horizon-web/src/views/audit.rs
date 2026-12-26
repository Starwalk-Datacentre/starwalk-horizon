//! The audit log and the node policy pages (the Audit and Policy boards, as plain lists): what each server
//! decided, who signed in, what each server says its policy is, and what was handed to it. Horizon checked the
//! servers' signatures, which is not the same as you checking them, so the pages say who checked (C6 9).

use sw_store::{HeldReceipt, How, SignIn};
use sw_ui::{Html, Icon, Tone, card, card_flush, dot_pill, html, icon, page_head, table};

use super::proposals::why;
use crate::seen::{self, About};
use crate::time;
use sw_docs::v2::Action;

/// The start of a key's fingerprint, as OpenSSH writes it.
fn short_key(digest: &[u8; 32]) -> String {
    let text = sw_text::base64::encode(digest);
    format!("SHA256:{}…", text.chars().take(12).collect::<String>())
}

/// What a server decided about one item.
#[derive(Clone, Debug)]
pub(crate) struct Decided {
    pub node: String,
    pub time: u64,
    pub about: About,
    /// What a click did, and the person that Horizon named for it.
    pub clicked: Option<(Action, Option<String>)>,
    /// What was done. A receipt of 0.1.0 does not say.
    pub action: Option<Action>,
    pub app: Option<String>,
    pub generation: Option<u32>,
    pub reference: Option<String>,
    pub result: String,
    pub code: String,
    /// The people whose signatures counted. An owner's key has no person's name, so the start of its
    /// fingerprint stands for it.
    pub signers: Vec<String>,
    pub policy_version: u32,
}

impl Decided {
    /// From a receipt as it is stored. One that does not read is not shown: the parse process checked it, so
    /// that is a fault, and the caller logs it.
    pub(crate) fn of(held: &HeldReceipt) -> Option<Decided> {
        let receipt = seen::receipt(&held.document)?;
        let signers = receipt
            .signatures
            .into_iter()
            .filter(|s| matches!(s.result.as_str(), "counted" | "verified"))
            .filter_map(|s| s.person.or_else(|| s.key.map(|digest| short_key(&digest))))
            .collect();
        Some(Decided {
            node: held.node.clone(),
            time: receipt.time,
            about: receipt.about,
            action: receipt.action,
            clicked: receipt
                .action
                .filter(|_| receipt.about == About::Click)
                .map(|action| (action, receipt.by)),
            app: receipt.app,
            generation: receipt.generation,
            reference: receipt.reference,
            result: receipt.result,
            code: receipt.code,
            signers,
            policy_version: receipt.policy_version,
        })
    }
}

/// The result as a pill, with the reason under it when it is not `ok`.
pub(crate) fn result(decided: &Decided) -> Html {
    let pill = match decided.result.as_str() {
        "applied" => dot_pill("Applied", Tone::Ok),
        "installed" => dot_pill("Installed", Tone::Ok),
        "changed" => dot_pill("Changed", Tone::Info),
        "rolled_back" => dot_pill("Rolled back", Tone::Warn),
        "failed" => dot_pill("Failed", Tone::Bad),
        _ => dot_pill("Refused", Tone::Bad),
    };
    html! {
        (pill)
        @if decided.code != "ok" {
            div class="small" {
                span class="mono" { (decided.code) }
                @let words = why(&decided.code);
                @if !words.is_empty() && decided.about == About::Approval { " · " (words) }
            }
        }
    }
}

/// What the item was, with a link to the proposal when the reader may open one.
pub(crate) fn what(decided: &Decided, links: bool) -> Html {
    match decided.about {
        About::Approval => {
            let name = decided.app.as_deref().unwrap_or("An intent");
            html! {
                b { (name) }
                @if let Some(generation) = decided.generation { " version " (generation) }
                @if let Some(id) = &decided.reference {
                    @let short: String = id.chars().take(8).collect();
                    div class="small mono" {
                        @if links { a href=(format!("/proposals/{short}")) { (short) } } @else { (short) }
                    }
                }
            }
        }
        About::Click | About::Itself => {
            let name = decided.app.as_deref().unwrap_or("The server");
            html! {
                b { (name) }
                @match &decided.clicked {
                    Some((action, Some(by))) => div class="small mono" { (action.as_str()) ", clicked by " (by) },
                    Some((action, None)) => div class="small mono" { (action.as_str()) ", clicked" },
                    None => div class="small mono" { "the server by itself" },
                }
            }
        }
        About::Bundle => {
            html! { b { "Policy bundle" } div class="small mono" { "policy now v" (decided.policy_version) } }
        }
        About::Local => {
            html! { b { "On the server" } div class="small mono" { "policy now v" (decided.policy_version) } }
        }
    }
}

/// The people who signed, or a dash.
pub(crate) fn signers(decided: &Decided) -> Html {
    html! {
        @if decided.signers.is_empty() { span class="dim" { "none" } }
        @else { span { (decided.signers.join(", ")) } }
    }
}

fn empty(which: Icon, words: &str) -> Html {
    html! { div class="empty" { (icon(which)) p { (words) } } }
}

/// The audit log: receipts and sign ins, newest first.
pub(crate) fn log(decided: &[Decided], sign_ins: &[SignIn], links: bool, now: u64) -> Html {
    let receipts: Vec<Vec<Html>> = decided
        .iter()
        .map(|d| {
            vec![
                html! { span class="mono mut" { (time::when(d.time, now)) } },
                if links {
                    html! { a href=(format!("/servers/{}", d.node)) { (d.node) } }
                } else {
                    html! { (d.node) }
                },
                what(d, links),
                result(d),
                signers(d),
            ]
        })
        .collect();
    let people: Vec<Vec<Html>> = sign_ins
        .iter()
        .map(|s| {
            vec![
                html! { span class="mono mut" { (time::when(s.at, now)) } },
                html! { b { (s.person) } },
                html! { @match s.how { How::Password => "Password", How::Key => "sw, with a signing key" } },
                if s.ok {
                    dot_pill("Signed in", Tone::Ok)
                } else {
                    dot_pill("Refused", Tone::Bad)
                },
                html! { span class="mono dim" { (s.serial.chars().take(12).collect::<String>()) } },
            ]
        })
        .collect();
    html! {
        (page_head("Trust", "Audit log", "What each server decided, and who signed in. Horizon checked each server's signature. To check a server's receipts against your own copy of its key, run sw receipts with its name.", html! {}))
        (card_flush("What servers decided", "Newest first, the latest 200", Icon::Log, html! {
            @if receipts.is_empty() {
                (empty(Icon::Log, "No server has decided anything yet."))
            } @else {
                (table(&["When", "Server", "What", "Result", "Signed by"], &receipts))
            }
        }))
        (card_flush("Sign ins", "Newest first, kept for 90 days", Icon::Users, html! {
            @if people.is_empty() {
                (empty(Icon::Users, "Nobody has signed in yet."))
            } @else {
                (table(&["When", "Person", "How", "Result", "Certificate"], &people))
            }
        }))
    }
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
