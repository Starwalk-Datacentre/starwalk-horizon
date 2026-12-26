//! What happened, in one sentence each: who, what, and how it ended. It comes from the receipts of the servers, which
//! Horizon checked.

use sw_docs::v2::Action;
use sw_ui::page::{face, face_of};
use sw_ui::{Html, Icon, html};

use super::audit::Decided;
use crate::seen::{About, Receipt};
use crate::time;

/// What an action is called when it has been done, and when it has not.
const fn verbs(action: Action) -> (&'static str, &'static str) {
    match action {
        Action::Backup => ("backed up", "back up"),
        Action::Deploy => ("changed", "change"),
        Action::Lock => ("locked", "lock"),
        Action::MoveBack => ("moved back", "move back"),
        Action::Remove => ("removed", "remove"),
        Action::Restart => ("restarted", "restart"),
        Action::Restore => ("restored", "restore"),
        Action::SelfOff => (
            "turned off the automatic updates of",
            "turn off the automatic updates of",
        ),
        Action::Start => ("started", "start"),
        Action::Stop => ("stopped", "stop"),
        Action::Undo => ("rolled back", "roll back"),
        Action::Unlock => ("unlocked", "unlock"),
        Action::Update => ("updated", "update"),
    }
}

/// Why something was not done, or did not last. The code itself, when there are no better words.
fn why(code: &str) -> String {
    match code {
        "ok" => String::new(),
        "health_failed" => "the health check failed".to_owned(),
        "start_failed" => "it did not start".to_owned(),
        "pull_failed" => "the image could not be pulled".to_owned(),
        "digest_mismatch" => "the image was not the one that was named".to_owned(),
        "interrupted" => "the server stopped in the middle".to_owned(),
        "no_space" => "the disk is full".to_owned(),
        "registry_limit" => "the registry allows no more downloads for now".to_owned(),
        "source_gone" => "the image is no longer there".to_owned(),
        "locked" => "the server is locked".to_owned(),
        "expired" => "it came too late".to_owned(),
        "not_enough_signers" => "not enough people approved it".to_owned(),
        "policy_denied" | "scope_denied" => "the policy of the server does not allow it".to_owned(),
        "internal" => "the server had an internal error".to_owned(),
        other => other.replace('_', " "),
    }
}

/// The names of the people, as one says them.
fn people(names: &[String]) -> Html {
    html! {
        @for (at, name) in names.iter().enumerate() {
            @if at > 0 { @if at + 1 == names.len() { " and " } @else { ", " } }
            b { (name) }
        }
    }
}

/// Who did it. Nobody, for what a server did by itself.
fn who(decided: &Decided) -> (Html, Option<Html>) {
    let by = decided.clicked.as_ref().and_then(|(_, by)| by.clone());
    match (decided.about, by) {
        (About::Click, Some(by)) => (face(&by), Some(html! { b { (by) } })),
        (About::Local, _) => (
            face_of(Icon::Term),
            Some(html! { b { "Root on the server" } }),
        ),
        (About::Approval | About::Bundle, _) => match decided.signers.first() {
            Some(first) => (face(first), Some(people(&decided.signers))),
            None => (face_of(Icon::Shield), None),
        },
        _ => (face_of(Icon::Clock), None),
    }
}

/// The sentence of a receipt.
pub(crate) fn sentence(decided: &Decided) -> Html {
    said(decided, who(decided).1)
}

fn said(decided: &Decided, by: Option<Html>) -> Html {
    let node = html! { a href=(format!("/servers/{}", decided.node)) { (decided.node) } };
    let done = matches!(decided.result.as_str(), "applied" | "installed" | "changed");
    let reason = why(&decided.code);
    let what = match &decided.app {
        Some(app) => {
            html! { a href=(format!("/apps/{}/{app}", decided.node)) { (app) } " on " (node) }
        }
        None => node.clone(),
    };
    let of_policy = decided.about == About::Bundle
        || (decided.about == About::Local && decided.app.is_none() && decided.action.is_none());
    if of_policy {
        return html! {
            @if let Some(by) = by { (by) @if done { " changed the policy of " } @else { " could not change the policy of " } }
            @else { @if done { "The policy was changed on " } @else { "A change of the policy was refused by " } }
            (node)
            @if done { ", now version " (decided.policy_version) } @else if !reason.is_empty() { ": " (reason) }
        };
    }
    // A receipt of 0.1.0 does not say what the approval was for.
    let (past, verb) = decided.action.map_or(("changed", "change"), verbs);
    html! {
        @match (by, done) {
            (Some(by), true) => { (by) " " (past) " " (what) }
            (Some(by), false) => { (by) " could not " (verb) " " (what) }
            (None, true) => { (what) " was " (past) " automatically" }
            (None, false) => { (what) " could not be " (past) }
        }
        @if !done && !reason.is_empty() { ": " (reason) }
        @if decided.result == "rolled_back" { ". It was rolled back" }
    }
}

/// How an action of an app ended, for the person who pressed it, and whether it is good.
pub(crate) fn outcome(action: Action, app: &str, node: &str, end: &Receipt) -> (bool, String) {
    let (past, verb) = verbs(action);
    if end.result == "applied" {
        let mut letters = past.chars();
        let first = letters.next().map(|c| c.to_ascii_uppercase());
        let past: String = first.into_iter().chain(letters).collect();
        return (true, format!("{past} {app} on {node}."));
    }
    let reason = match why(&end.code) {
        reason if reason.is_empty() => reason,
        reason => format!(": {reason}"),
    };
    let back = if end.result == "rolled_back" {
        " It was rolled back."
    } else {
        ""
    };
    (
        false,
        format!("Could not {verb} {app} on {node}{reason}.{back}"),
    )
}

/// The list, newest first.
pub(crate) fn list(decided: &[Decided], now: u64) -> Html {
    html! {
        @if decided.is_empty() {
            p class="none" { "No activity yet." }
        } @else {
            ol class="events" {
                @for one in decided {
                    @let (sign, by) = who(one);
                    li class=[(!matches!(one.result.as_str(), "applied" | "installed" | "changed")).then_some("bad")] {
                        (sign)
                        p { (said(one, by)) }
                        time title=(time::when(one.time, now)) { (time::ago(one.time, now)) }
                    }
                }
            }
        }
    }
}

/// What was done to an app last, for its row: `Restarted by admin-ops`, and when.
pub(crate) fn last(decided: &Decided) -> (String, u64) {
    let (past, _) = decided.action.map_or(("changed", "change"), verbs);
    let done = matches!(decided.result.as_str(), "applied" | "installed" | "changed");
    let mut words: String = if done {
        past.to_owned()
    } else {
        format!("{} failed", decided.action.map_or("change", Action::as_str))
    };
    if let Some(first) = words.get(..1).map(str::to_uppercase) {
        words.replace_range(..1, &first);
    }
    let by = match &decided.clicked {
        Some((_, Some(by))) if done => format!(" by {by}"),
        None if done && !decided.signers.is_empty() => {
            format!(" by {}", decided.signers.join(", "))
        }
        _ => String::new(),
    };
    (format!("{words}{by}"), decided.time)
}
