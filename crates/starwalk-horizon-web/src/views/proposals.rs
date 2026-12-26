//! Proposals: the list, one proposal with the command that signs it, and the two forms that make one (the
//! boards Proposals, Propose a deploy and Propose a removal). Horizon only holds what people ask for and what
//! they sign. The server decides, so the pages say what the server said and no more.

use sw_docs::{Action, Intent};
use sw_ui::{
    Button, Field, Html, Icon, Tone, banner, card, card_flush, cmd, dot_pill, field, html, kv,
    link, page_head, rail, submit, table,
};

use crate::time;

fn csrf_field(csrf: &str) -> Html {
    html! { input type="hidden" name="csrf" value=(csrf); }
}

/// Where a proposal stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// No one has signed it.
    Unsigned,
    /// Signed, and on its way to the server or waiting for its decision.
    Sent,
    /// Signed, and not yet handed to the server's outbox. Horizon tries again every few seconds.
    Unsent,
    /// The server refused it for want of signatures that count. Another signature can change that.
    Waiting(String),
    /// The server did it.
    Applied,
    /// The server did it, it failed its check, and the old version is back.
    RolledBack(String),
    /// Something went wrong that the server could not undo.
    Failed(String),
    /// The server refused it, and that is the end of this proposal.
    Refused(String),
    /// Its time ran out with no decision.
    Expired,
}

impl Standing {
    /// Whether people can still act on it.
    pub(crate) fn open(&self) -> bool {
        matches!(
            self,
            Standing::Unsigned | Standing::Sent | Standing::Unsent | Standing::Waiting(_)
        )
    }

    pub(crate) fn pill(&self) -> Html {
        match self {
            Standing::Unsigned => dot_pill("Waiting for signatures", Tone::Warn),
            Standing::Sent => dot_pill("Sent to the server", Tone::Mute),
            Standing::Unsent => dot_pill("Waiting to be sent", Tone::Warn),
            Standing::Waiting(_) => dot_pill("Needs another signature", Tone::Warn),
            Standing::Applied => dot_pill("Applied", Tone::Ok),
            Standing::RolledBack(_) => dot_pill("Rolled back", Tone::Warn),
            Standing::Failed(_) | Standing::Refused(_) => dot_pill("Refused", Tone::Bad),
            Standing::Expired => dot_pill("Ended", Tone::Mute),
        }
    }
}

/// What the server's code means, in words for people. The server gave the code, and Horizon only explains it.
pub(crate) fn why(code: &str) -> &'static str {
    match code {
        "not_enough_signers" => {
            "The signatures that counted are fewer than the policy asks for in this environment."
        }
        "unknown_signer" => {
            "The key that signed is not in the server's policy. Its owner has to add it, as root on the server."
        }
        "key_type_denied" => {
            "The policy takes security keys only, and the key that signed is a software key."
        }
        "touch_required" => {
            "A security key must be touched when it signs, and this signature was made with no touch."
        }
        "verify_required" => {
            "This environment asks for a PIN or a fingerprint with the touch, and none was used."
        }
        "scope_denied" => "The policy does not let this person do this to this app.",
        "bad_signature" => "A signature did not verify against the proposal.",
        "policy_denied" => {
            "The policy refuses what was asked: the registry, the memory or the CPU, or the number of apps."
        }
        "wrong_node" => "The server that read it is not the one it names.",
        "unknown_environment" | "wrong_environment" => {
            "The environment is not one this app belongs to on the server."
        }
        "old_generation" => {
            "A newer version of this app was applied already. Propose again to make a new one."
        }
        "generation_gap" => "The version number jumped too far ahead of the app's.",
        "replayed" => "The server has seen this proposal before.",
        "expired" => "It ended before the server read it.",
        "not_yet" | "clock" => {
            "The server's clock disagrees with Horizon's, or is not in step with time."
        }
        "state_lost" => {
            "The server lost its records and refuses everything until the old proposals have ended."
        }
        "bad_format" | "bad_version" | "too_large" => {
            "The server could not read it, or one of its values is outside what the policy allows."
        }
        "health_failed" => {
            "The new version did not pass its health check, so the old one is running again."
        }
        "start_failed" => "The new version did not start, so the old one is running again.",
        "pull_failed" => "The server could not pull the image from the registry.",
        "digest_mismatch" => {
            "The image that the registry gave has another digest than the proposal names."
        }
        "interrupted" => {
            "The server stopped in the middle of it. Look at what runs there, and propose again if it should."
        }
        "ok" => "",
        _ => "The server gave a reason that this page has no words for. The code is shown.",
    }
}

/// One line of a list.
#[derive(Clone, Debug)]
pub(crate) struct Row {
    pub short: String,
    /// `deploy` or `remove`.
    pub action: String,
    pub app: String,
    pub node: String,
    pub environment: String,
    pub proposer: String,
    pub expires: u64,
    pub signatures: usize,
    pub standing: Standing,
}

fn list_table(rows: &[&Row], now: u64) -> Html {
    let body: Vec<Vec<Html>> = rows
        .iter()
        .map(|row| {
            let left = if row.standing.open() {
                let seconds = row.expires.saturating_sub(now);
                if seconds >= 3600 {
                    format!("{} h left", seconds / 3600)
                } else {
                    format!("{} min left", (seconds / 60).max(1))
                }
            } else {
                String::new()
            };
            vec![
                html! { a href=(format!("/proposals/{}", row.short)) class="cell" { b { (if row.action == "remove" { "Remove" } else { "Deploy" }) " " (row.app) } } },
                html! { span class="mono mut" { (row.node) " · " (row.environment) } },
                html! { span class="mut" { (row.proposer) } },
                html! { span class="mono" { (row.signatures) } },
                html! { span class="mono mut" { (left) } },
                row.standing.pill(),
            ]
        })
        .collect();
    table(
        &["Change", "Where", "Proposed by", "Signed", "Time", "State"],
        &body,
    )
}

/// The list of proposals.
pub(crate) fn list(rows: &[Row], can_propose: bool, now: u64) -> Html {
    let open: Vec<&Row> = rows.iter().filter(|r| r.standing.open()).collect();
    let done: Vec<&Row> = rows
        .iter()
        .filter(|r| !r.standing.open() && r.standing != Standing::Expired)
        .collect();
    let ended: Vec<&Row> = rows
        .iter()
        .filter(|r| r.standing == Standing::Expired)
        .collect();
    let actions = if can_propose {
        html! {
            (link("Propose a removal", "/proposals/remove", Button::Second))
            (link("Propose a deploy", "/proposals/new", Button::Primary))
        }
    } else {
        html! {}
    };
    html! {
        (page_head("Workspace", "Proposals", "A proposal is a change waiting for people. It runs only after enough hardware keys have signed it and the server has checked its own policy.", actions))
        (card_flush("Waiting", &format!("{} open", open.len()), Icon::Inbox, html! {
            @if open.is_empty() {
                div class="empty" { p { "Nothing is waiting. Propose a change, and it appears here for people to sign in their terminal." } }
            } @else {
                (list_table(&open, now))
            }
        }))
        @if !done.is_empty() {
            (card_flush("Decided by the server", &format!("{}", done.len()), Icon::Check, list_table(&done, now)))
        }
        @if !ended.is_empty() {
            (card_flush("Ended with no decision", &format!("{}", ended.len()), Icon::Clock, list_table(&ended, now)))
        }
    }
}

/// A signature on a proposal.
#[derive(Clone, Debug)]
pub(crate) struct Signer {
    pub person: String,
    /// The key as `ssh-keygen -l` prints it, so that a person can tell which key signed.
    pub fingerprint: String,
    pub added: u64,
}

/// One proposal.
#[derive(Clone, Debug)]
pub(crate) struct Detail {
    pub short: String,
    pub intent: Intent,
    pub digest: String,
    pub standing: Standing,
    pub signers: Vec<Signer>,
    pub can_send_again: bool,
    pub csrf: String,
    pub now: u64,
}

fn limit(value: Option<u32>, unit: &str, otherwise: &str) -> String {
    value.map_or_else(|| otherwise.to_owned(), |n| format!("{n} {unit}"))
}

fn changes(intent: &Intent) -> Html {
    match &intent.action {
        Action::Deploy(deploy) => kv(&[
            ("Image", html! { span class="mono wrap" { (deploy.image) } }),
            (
                "Port",
                html! { span class="mono" { (deploy.port) " inside the container" } },
            ),
            (
                "Health check",
                html! { span class="mono" { (deploy.health) } },
            ),
            (
                "Wait for the check",
                html! { span class="mono" { (limit(deploy.health_wait, "seconds", "30 seconds")) } },
            ),
            (
                "Memory",
                html! { span class="mono" { (limit(deploy.memory_mb, "MB", "the policy's limit")) } },
            ),
            (
                "CPU",
                html! { span class="mono" { (limit(deploy.cpu_millis, "millicores", "no limit of its own")) } },
            ),
        ]),
        Action::Remove => kv(&[(
            "What it does",
            html! { span { "Stops the app and removes its containers, units, images and user on the server." } },
        )]),
    }
}

fn standing_banner(standing: &Standing, node: &str) -> Html {
    match standing {
        Standing::Unsigned => banner(
            Tone::Warn,
            "No one has signed yet",
            "Sign in your terminal with the command below. Nothing is sent to the server until someone has.",
        ),
        Standing::Sent => banner(
            Tone::Info,
            &format!("Sent to {node}"),
            "The server checks every signature against its own policy and answers with a receipt. This page shows it when it arrives.",
        ),
        Standing::Unsent => banner(
            Tone::Warn,
            &format!("Signed, and not yet sent to {node}"),
            "Horizon holds the signatures and has not handed them to the server. It tries again every few seconds, and its log says what is in the way.",
        ),
        Standing::Waiting(code) => banner(
            Tone::Warn,
            &format!("{node} refused it for the signatures, and it can still be signed"),
            &format!("{} The code is {code}.", why(code)),
        ),
        Standing::Applied => banner(
            Tone::Ok,
            &format!("{node} applied it"),
            "A signed receipt of the server is in the audit log.",
        ),
        Standing::RolledBack(code) => banner(
            Tone::Warn,
            &format!("{node} rolled it back"),
            &format!("{} The code is {code}.", why(code)),
        ),
        Standing::Failed(code) => banner(
            Tone::Bad,
            &format!("It went wrong on {node}"),
            &format!("{} The code is {code}.", why(code)),
        ),
        Standing::Refused(code) => banner(
            Tone::Bad,
            &format!("{node} refused it"),
            &format!(
                "{} The code is {code}. This proposal is over; propose again to try again.",
                why(code)
            ),
        ),
        Standing::Expired => banner(
            Tone::Mute,
            "It ended with no decision",
            "People did not sign in time. Propose it again if it is still wanted.",
        ),
    }
}

/// The short form of a digest, as the terminal shows it: the first six and the last four characters.
pub(crate) fn short_digest(full: &str) -> String {
    let hex = full.strip_prefix("sha256:").unwrap_or(full);
    match (hex.get(..6), hex.get(hex.len().saturating_sub(4)..)) {
        (Some(head), Some(tail)) => format!("{head}…{tail}"),
        _ => hex.to_owned(),
    }
}

/// The four steps of a proposal, each done, the one under way, or to come.
fn steps(
    standing: &Standing,
    signed: bool,
) -> [(&'static str, &'static str, &'static str, &'static str); 4] {
    let sign = match standing {
        Standing::Waiting(_) => "now",
        _ if signed => "done",
        Standing::Unsigned => "now",
        _ => "",
    };
    let verify = match standing {
        Standing::Sent => "now",
        Standing::Applied
        | Standing::RolledBack(_)
        | Standing::Failed(_)
        | Standing::Refused(_) => "done",
        _ => "",
    };
    let applied = if *standing == Standing::Applied {
        "done"
    } else {
        ""
    };
    [
        (
            "done",
            "Proposed",
            "Horizon wrote it down. It does nothing by itself.",
            "",
        ),
        (
            sign,
            "People sign",
            "In their terminal, with a hardware key and a touch.",
            "",
        ),
        (
            verify,
            "The server verifies",
            "It checks every signature against its own policy.",
            "",
        ),
        (
            applied,
            "Applied and healthy",
            "The server rolls it back if a check fails.",
            "",
        ),
    ]
}

/// A proposal's own page.
pub(crate) fn detail(d: &Detail) -> Html {
    let i = &d.intent;
    let verb = match &i.action {
        Action::Deploy(_) => "Deploy",
        Action::Remove => "Remove",
    };
    let title = format!("{verb} {}", i.app);
    let sub = format!(
        "On {} in {} · proposed by {} {}",
        i.node,
        i.environment,
        i.proposer,
        time::when(i.created, d.now)
    );
    let command = format!("sw approve {}", d.short);
    let left = i.expires.saturating_sub(d.now);
    let expires = if left == 0 || !d.standing.open() {
        format!("{} UTC", time::hm(i.expires))
    } else if left >= 3600 {
        format!("{} UTC, in {} h", time::hm(i.expires), left / 3600)
    } else {
        format!("{} UTC, in {} min", time::hm(i.expires), (left / 60).max(1))
    };
    let signed: Vec<Vec<Html>> = d
        .signers
        .iter()
        .map(|s| {
            vec![
                html! { b { (s.person) } },
                html! { span class="mono mut wrap" { (s.fingerprint) } },
                html! { span class="mono mut" { (time::when(s.added, d.now)) } },
            ]
        })
        .collect();
    html! {
        (page_head("Proposals", &title, &sub, link("Back to proposals", "/proposals", Button::Second)))
        (standing_banner(&d.standing, &i.node))
        div class="row row-stretch" {
            div class="grow-3 stack" {
                (card("What it asks for", "", Some(Icon::File), html! {}, "", kv(&[
                    ("Action", html! { span { (verb) } }),
                    ("App", html! { span class="mono" { (i.app) } }),
                    ("Server", html! { span class="mono" { (i.node) } }),
                    ("Environment", html! { span class="mono" { (i.environment) } }),
                    ("Version", html! { span class="mono" { (i.generation) } }),
                ])))
                (card("The change", "", None, html! {}, "", changes(i)))
                (card("Why", "", None, html! {}, "", html! { p { (i.reason) } }))
                (card_flush("Signatures", &format!("{}", d.signers.len()), Icon::Key, html! {
                    @if signed.is_empty() {
                        div class="empty" { p { "None yet." } }
                    } @else {
                        (table(&["Person", "Key", "Signed"], &signed))
                    }
                }))
            }
            div class="grow-2 stack" {
                @if d.standing.open() {
                    (card("Sign in your terminal", "On your own computer, with your security key", Some(Icon::Term), html! {}, "", html! {
                        div class="stack" {
                            (cmd(&command))
                            p class="mut" { "Your terminal prints these same fields and this digest. Compare them before you touch your key." }
                            (kv(&[
                                ("Digest", html! { span class="mono" { (short_digest(&d.digest)) } }),
                                ("Ends", html! { span class="mono" { (expires) } }),
                            ]))
                        }
                    }))
                } @else {
                    (card("Request digest", "", None, html! {}, "", kv(&[("Digest", html! { span class="mono" { (short_digest(&d.digest)) } })])))
                }
                (card("What happens", "", None, html! {}, "", rail(&steps(&d.standing, !d.signers.is_empty()))))
                @if d.can_send_again {
                    (card("Send it again", "", Some(Icon::Refresh), html! {}, "", html! {
                        form method="post" action=(format!("/proposals/{}/send", d.short)) class="stack" {
                            (csrf_field(&d.csrf))
                            p class="mut" { "If the owner of the server changed its policy, send the same signatures again. The server decides afresh." }
                            div { (submit("Send again", Button::Second)) }
                        }
                    }))
                }
            }
        }
    }
}

/// A problem with a field of a form, and what to say about it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Problems(pub Vec<(&'static str, String)>);

impl Problems {
    fn of(&self, name: &str) -> &str {
        self.0
            .iter()
            .find(|(field, _)| *field == name)
            .map_or("", |(_, text)| text.as_str())
    }

    pub(crate) fn any(&self) -> bool {
        !self.0.is_empty()
    }
}

/// What was typed into the deploy form.
#[derive(Clone, Debug)]
pub(crate) struct DeployForm {
    pub node: String,
    pub app: String,
    pub environment: String,
    pub image: String,
    pub port: String,
    /// `http` or `tcp`.
    pub health: String,
    pub path: String,
    pub memory: String,
    pub cpu: String,
    pub wait: String,
    pub reason: String,
    pub lifetime: String,
}

impl Default for DeployForm {
    fn default() -> DeployForm {
        DeployForm {
            node: String::new(),
            app: String::new(),
            environment: "production".to_owned(),
            image: String::new(),
            port: "8080".to_owned(),
            health: "http".to_owned(),
            path: "/".to_owned(),
            memory: String::new(),
            cpu: String::new(),
            wait: String::new(),
            reason: String::new(),
            lifetime: "3600".to_owned(),
        }
    }
}

/// The times that a form offers when the most that a server accepts is this many seconds. A server that accepts less
/// than an hour gets its own time.
pub(crate) fn lifetimes(most: u64) -> Vec<(u64, String)> {
    let mut found: Vec<(u64, String)> = [3600, 14_400, 43_200, 86_400]
        .into_iter()
        .filter(|seconds| *seconds <= most)
        .map(|seconds| (seconds, format!("In {}", spell(seconds))))
        .collect();
    if found.is_empty() {
        found.push((most, format!("In {}", spell(most))));
    }
    found
}

/// A time in words, rounded down to whole minutes.
pub(crate) fn spell(seconds: u64) -> String {
    let (n, what) = if seconds >= 3600 && seconds.is_multiple_of(3600) {
        (seconds / 3600, "hour")
    } else {
        (seconds / 60, "minute")
    };
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

fn lifetime_select(chosen: &str, longest: &[u64], error: &str) -> Html {
    let choices = lifetimes(longest.iter().copied().max().unwrap_or(3600));
    html! {
        div class="field" {
            label for="lifetime" { "Expires" }
            select class=(if error.is_empty() { "input" } else { "input input-bad" }) id="lifetime" name="lifetime" {
                @for (value, label) in &choices { option value=(value) selected[value.to_string() == chosen] { (label) } }
            }
            @if !error.is_empty() { span class="error" { (error) } }
            span class="hint" { "People must sign before then. Each server's rules set the longest it accepts, and no longer time is offered here." }
        }
    }
}

fn choice(
    name: &str,
    label: &str,
    value: &str,
    options: &[(String, String)],
    error: &str,
    hint: &str,
) -> Html {
    html! {
        div class="field" {
            label for=(name) { (label) }
            select class=(if error.is_empty() { "input" } else { "input input-bad" }) id=(name) name=(name) {
                @for (key, text) in options { option value=(key) selected[key == value] { (text) } }
            }
            @if !error.is_empty() { span class="error" { (error) } }
            @if !hint.is_empty() { span class="hint" { (hint) } }
        }
    }
}

/// The form that proposes a deploy.
pub(crate) fn deploy_form(
    csrf: &str,
    typed: &DeployForm,
    problems: &Problems,
    nodes: &[String],
    longest: &[u64],
) -> Html {
    let servers: Vec<(String, String)> = nodes.iter().map(|n| (n.clone(), n.clone())).collect();
    let environments = [("production", "production"), ("staging", "staging")]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .to_vec();
    let kinds = [("http", "HTTP"), ("tcp", "TCP")]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .to_vec();
    html! {
        (page_head("Proposals", "Propose a deploy", "Say what should run. This makes a proposal and nothing more. It runs only after enough hardware keys have signed it and the server has checked its own policy.", link("Cancel", "/proposals", Button::Second)))
        @if !problems.of("form").is_empty() {
            (banner(Tone::Bad, "The proposal was not made", problems.of("form")))
        }
        div class="row" {
            div class="grow-2" {
                form method="post" action="/proposals/new" class="stack" {
                    (csrf_field(csrf))
                    (card("Where", "", Some(Icon::Server), html! {}, "", html! {
                        div class="stack" {
                            (choice("node", "Server", &typed.node, &servers, problems.of("node"), ""))
                            (field(&Field { name: "app", label: "App", value: &typed.app, error: problems.of("app"), hint: "A new name makes a new app on this server. Lowercase letters, digits and hyphens, up to 40.", mono: true, ..Field::default() }))
                            (choice("environment", "Environment", &typed.environment, &environments, problems.of("environment"), "The policy on the server sets how many signers each environment needs."))
                        }
                    }))
                    (card("What runs", "By digest only. The server pulls the image from a registry its policy names.", Some(Icon::Play), html! {}, "", html! {
                        div class="stack" {
                            (field(&Field { name: "image", label: "Image", value: &typed.image, error: problems.of("image"), hint: "Registry, path and digest, such as docker.io/traefik/whoami@sha256:… A tag can move, so tags are refused.", mono: true, ..Field::default() }))
                            (field(&Field { name: "port", label: "Container port", value: &typed.port, error: problems.of("port"), hint: "The app listens here. The server publishes it on 127.0.0.1 only.", mono: true, ..Field::default() }))
                            (choice("health", "Health check", &typed.health, &kinds, problems.of("health"), "The server runs it from the host. HTTP expects a status from 200 to 399. TCP expects a connection that stays open."))
                            (field(&Field { name: "path", label: "Path", value: &typed.path, error: problems.of("path"), hint: "For HTTP only. Starts with a slash, no query.", mono: true, ..Field::default() }))
                        }
                    }))
                    (card("Limits", "A server never gives an app more than its policy allows.", Some(Icon::Sliders), html! {}, "", html! {
                        div class="stack" {
                            (field(&Field { name: "memory", label: "Memory (MB)", value: &typed.memory, error: problems.of("memory"), hint: "Optional, 16 to 65536. Left empty it is the limit of the policy.", mono: true, ..Field::default() }))
                            (field(&Field { name: "cpu", label: "CPU (millicores)", value: &typed.cpu, error: problems.of("cpu"), hint: "Optional, 50 to 64000. 1000 is one core.", mono: true, ..Field::default() }))
                            (field(&Field { name: "wait", label: "Wait (seconds)", value: &typed.wait, error: problems.of("wait"), hint: "Optional, 1 to 600, for the health check to pass. Left empty it is 30.", mono: true, ..Field::default() }))
                        }
                    }))
                    (card("For the people who sign", "", Some(Icon::Key), html! {}, "", html! {
                        div class="stack" {
                            (field(&Field { name: "reason", label: "Reason", value: &typed.reason, error: problems.of("reason"), hint: "One line. The people who sign read it.", ..Field::default() }))
                            (lifetime_select(&typed.lifetime, longest, problems.of("lifetime")))
                        }
                    }))
                    div { (submit("Propose deploy", Button::Primary)) }
                }
            }
            div class="grow-1 stack" {
                (card("What happens next", "", None, html! {}, "", rail(&[
                    ("", "Proposal made", "Horizon writes it down. Nothing runs yet.", ""),
                    ("", "People sign", "In their terminal, with sw approve, a hardware key and a touch.", ""),
                    ("", "The server verifies", "It checks every signature against its own policy.", ""),
                    ("", "Deploy and check", "It starts the new version beside the old, checks health, switches, and puts the old one back if a check fails.", ""),
                ])))
                (banner(Tone::Info, "When a value is refused", "Horizon checks the format of what you type. The server checks everything again, and its answer is final."))
            }
        }
    }
}

/// What was typed into the removal form.
#[derive(Clone, Debug, Default)]
pub(crate) struct RemovalForm {
    /// `server/app`.
    pub target: String,
    pub confirm: String,
    pub reason: String,
    pub lifetime: String,
}

/// The form that proposes a removal. `targets` are the apps that servers report: server, app, environment.
pub(crate) fn removal_form(
    csrf: &str,
    typed: &RemovalForm,
    problems: &Problems,
    targets: &[(String, String, String)],
    longest: &[u64],
) -> Html {
    let options: Vec<(String, String)> = targets
        .iter()
        .map(|(node, app, env)| (format!("{node}/{app}"), format!("{app} on {node} ({env})")))
        .collect();
    let lifetime = if typed.lifetime.is_empty() {
        "3600"
    } else {
        typed.lifetime.as_str()
    };
    html! {
        (page_head("Proposals", "Propose a removal", "Ask for an app to be taken away. This makes a proposal and nothing more. It runs only after enough hardware keys have signed it and the server has checked its own policy.", link("Cancel", "/proposals", Button::Second)))
        @if !problems.of("form").is_empty() {
            (banner(Tone::Bad, "The proposal was not made", problems.of("form")))
        }
        div class="row" {
            div class="grow-2" {
                @if targets.is_empty() {
                    (card("Nothing to remove", "", None, html! {}, "", html! { p { "No server reports an app yet. Deploy one first." } }))
                } @else {
                    form method="post" action="/proposals/remove" class="stack" {
                        (csrf_field(csrf))
                        (card("Ask for the removal", "", Some(Icon::Server), html! {}, "", html! {
                            div class="stack" {
                                (choice("target", "App", &typed.target, &options, problems.of("target"), ""))
                                (field(&Field { name: "confirm", label: "Type the app name to confirm", value: &typed.confirm, error: problems.of("confirm"), hint: "This stops a removal made by accident.", mono: true, ..Field::default() }))
                                (field(&Field { name: "reason", label: "Reason", value: &typed.reason, error: problems.of("reason"), hint: "One line. The people who sign read it.", ..Field::default() }))
                                (lifetime_select(lifetime, longest, problems.of("lifetime")))
                            }
                        }))
                        div { (submit("Propose removal", Button::Danger)) }
                    }
                }
            }
            div class="grow-1 stack" {
                (card("What a removal does", "", None, html! {}, "", rail(&[
                    ("", "Stops the app", "The app is down from the moment the server applies it.", ""),
                    ("", "Removes it", "Its containers, units, images, user and the user's home folder, and its log file.", ""),
                    ("", "Frees its port", "The port can go to another app.", ""),
                    ("", "Keeps the record", "The server keeps the app's record and its receipts, so the audit log still shows it.", ""),
                ])))
                (banner(Tone::Info, "Version 1 apps keep no data on the server", "They have no data directory, volume or mount. After a removal the server holds nothing of the app except its record and its receipts."))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Standing, steps};

    fn marks(standing: &Standing, signed: bool) -> [&'static str; 4] {
        steps(standing, signed).map(|step| step.0)
    }

    #[test]
    fn the_steps_follow_the_servers_answer() {
        assert_eq!(marks(&Standing::Unsigned, false), ["done", "now", "", ""]);
        assert_eq!(marks(&Standing::Sent, true), ["done", "done", "now", ""]);
        assert_eq!(marks(&Standing::Unsent, true), ["done", "done", "", ""]);
        assert_eq!(
            marks(&Standing::Waiting("unknown_signer".to_owned()), true),
            ["done", "now", "", ""]
        );
        assert_eq!(marks(&Standing::Applied, true), ["done"; 4]);
        for over in [
            Standing::Refused("policy_denied".to_owned()),
            Standing::RolledBack("health_failed".to_owned()),
        ] {
            assert_eq!(marks(&over, true), ["done", "done", "done", ""]);
        }
        assert_eq!(marks(&Standing::Expired, false), ["done", "", "", ""]);
    }
}
