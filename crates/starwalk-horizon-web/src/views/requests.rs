//! A request that waits for people, as its app, its server and the overview show it.

use sw_ui::page::{Need, Weight, command, head, many, note, tile};
use sw_ui::press::{Act, Look, go, submit};
use sw_ui::{Html, Icon, html};

use super::scene::{Scene, Sheet};
use super::short_digest;
use crate::http::Reply;
use crate::time::span;

/// Where a request stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Nobody approved it.
    Unsigned,
    /// Approved, and the server has not said anything.
    Sent,
    /// The server refused it in a way that can still change: another signature, or its clock.
    Refused(String),
}

#[derive(Clone, Debug)]
pub(crate) struct Request {
    pub short: String,
    /// "Deploy of photos".
    pub what: String,
    /// How many others came in the same list. One signature is for all of them.
    pub others: usize,
    /// `None` for a container in Docker, and for the server itself.
    pub app: Option<String>,
    pub node: String,
    /// It puts an app there, or changes one.
    pub deploys: bool,
    /// The images that it asks for.
    pub images: Vec<String>,
    pub reason: String,
    pub digest: String,
    pub by: String,
    pub expires: u64,
    /// Who signed it so far.
    pub signers: Vec<String>,
    /// The same signatures can be sent once more.
    pub again: bool,
    pub standing: Standing,
}

/// What the code of a refusal that is not the end means. The server gave it, and Horizon only explains it.
fn why(code: &str) -> &'static str {
    match code {
        "not_enough_signers" => "The policy asks for approvals of more users.",
        "unknown_signer" => {
            "The security key is not in the policy of the server. Root adds it on the server."
        }
        "key_type_denied" => "The policy accepts security keys only, and this was a software key.",
        "touch_required" => "The security key was not touched.",
        "verify_required" => "The policy asks for a PIN or a fingerprint too.",
        "scope_denied" => "The policy does not let this user approve it.",
        "bad_signature" => "A signature does not match the request.",
        "clock" | "not_yet" => "The clocks of the server and of Horizon do not agree.",
        "internal" => "Something went wrong on the server. Its log says what.",
        _ => "The server gave a reason that this version of Horizon does not know.",
    }
}

impl Request {
    /// Whether this user can move it on: somebody has to approve it, and they have not.
    pub(crate) fn asks(&self, person: &str) -> bool {
        self.standing != Standing::Sent && !self.signers.iter().any(|one| one == person)
    }

    pub(super) fn need(&self, to: String, now: u64) -> Need {
        Need {
            bad: false,
            tag: "Approval",
            mark: tile(Icon::Key, false),
            title: format!("{} is waiting for approval", self.what),
            what: format!(
                "Requested by {} for {}. Expires in {}.",
                self.by,
                self.node,
                span(self.expires.saturating_sub(now))
            ),
            more: html! {},
            since: String::new(),
            acts: go("Review", None, &to, Look::Outlined),
            to,
        }
    }

    /// The whole of it, with the command that shows and signs it on the user's own computer.
    pub(super) fn note(&self, scene: &Scene<'_>) -> Html {
        let title = match self.standing {
            Standing::Unsigned => format!("{} is waiting for approval", self.what),
            Standing::Sent => format!("{} was sent to {}", self.what, self.node),
            Standing::Refused(_) => format!("{} is not approved yet", self.what),
        };
        let signed = self.signers.join(", ");
        note(
            Weight::Warn,
            &title,
            html! {
                p {
                    "Requested by " (self.by) ". Expires in " (span(self.expires.saturating_sub(scene.now))) "."
                    @if let [image] = self.images.as_slice() { " Image: " code { (image) } "." }
                    @if self.images.len() > 1 { " Images: " @for (at, image) in self.images.iter().enumerate() { @if at > 0 { ", " } code { (image) } } "." }
                }
                @if self.others > 0 { p { "It came with " (many(self.others, "other request")) ". Your approval counts for all of them, and you see each one before you sign." } }
                @if !self.reason.is_empty() { p { "Reason: " (self.reason) } }
                @if !signed.is_empty() { p { "Approved by " (signed) "." @if self.standing == Standing::Sent { " The server has not answered yet." } } }
                @if let Standing::Refused(code) = &self.standing { p { (why(code)) " " code { (code) } } }
                @if scene.writer && self.standing != Standing::Sent {
                    p { "You approve it with your security key, in StarWalk on your own computer. It shows the whole request first. Without the window, run this:" }
                    (command(&format!("sw approve {}", self.short)))
                    p { "Digest: " code { (short_digest(&self.digest)) } }
                }
            },
            html! {
                @if scene.writer && self.standing != Standing::Sent {
                    form method="post" action=(format!("/requests/{}/open", self.short)) {
                        input type="hidden" name="csrf" value=(scene.csrf());
                        (submit(Act::Review, Look::Outlined))
                    }
                }
                @if scene.writer && self.again {
                    form method="post" action=(format!("/requests/{}/send", self.short)) {
                        input type="hidden" name="csrf" value=(scene.csrf());
                        (submit(Act::SendAgain, Look::Outlined))
                    }
                }
            },
        )
    }
}

/// The page after the button. It goes on to the window by itself, and stays for whoever has none.
pub(crate) fn opens(
    scene: &Scene<'_>,
    short: &str,
    what: &str,
    back: &str,
    address: &str,
) -> Reply {
    let title = "Review in StarWalk";
    scene.page_to(
        &Sheet {
            live: false,
            ..Sheet::live(title, "overview", &[("Overview", "/"), (title, "")])
        },
        html! {
            (head(title, html! { "The request for " (what) }, html! {}))
            (note(
                Weight::Plain,
                "StarWalk opens on this computer",
                html! {
                    p { "It shows the whole request, and you approve it there with your security key. The link works once, within 5 minutes." }
                    p { "If no window opens, run this instead:" }
                    (command(&format!("sw approve {short}")))
                },
                html! {
                    (go("Open StarWalk", Some(Icon::Open), address, Look::Outlined))
                    (go("Back", None, back, Look::Plain))
                },
            ))
        },
        address,
    )
}
