//! What happened, in one sentence each: who, what, and how it ended. It comes from the receipts of the servers, which
//! Horizon checked.

use sw_docs::v2::Action;
use sw_store::HeldReceipt;
use sw_ui::page::{face, face_of};
use sw_ui::{Html, Icon, html};

use crate::seen::{self, About, Receipt};
use crate::time;

/// The start of a key's fingerprint, as OpenSSH writes it.
fn short_key(digest: &[u8; 32]) -> String {
    let text = sw_text::base64::encode(digest);
    format!("SHA256:{}…", text.chars().take(12).collect::<String>())
}

/// What a server decided about one item.
#[derive(Clone, Debug)]
pub(crate) struct Decided {
    pub node: String,
    /// When, by the server's clock.
    pub time: u64,
    /// When Horizon had the receipt.
    pub received: u64,
    /// Its place among the receipts of the server.
    pub place: String,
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
    /// What runs after it: name and version, and the start of the digest.
    pub images: Vec<(String, String)>,
    /// The container that did not start.
    pub container: Option<String>,
    pub undo_until: Option<u64>,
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
            received: held.received,
            place: receipt.place,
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
            images: receipt.images,
            container: receipt.container,
            undo_until: receipt.undo_until,
        })
    }

    /// When it happened. A server whose clock runs ahead is not believed beyond the time at which Horizon knew.
    pub(crate) fn at(&self) -> u64 {
        self.time.min(self.received)
    }

    /// Whether it was done, and stayed so.
    pub(crate) fn done(&self) -> bool {
        matches!(self.result.as_str(), "applied" | "installed" | "changed")
    }

    /// Who did it: the person that Horizon named for a click, or those who approved.
    pub(crate) fn people(&self) -> Vec<&str> {
        match &self.clicked {
            Some((_, by)) => by.iter().map(String::as_str).collect(),
            None => self.signers.iter().map(String::as_str).collect(),
        }
    }
}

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

/// Why something was not done, or did not last. The code itself, when it is one of a newer server.
pub(super) fn why(code: &str) -> String {
    let words = match code {
        // The last two come with a change that worked, and the sentence itself says it.
        "ok" | "journal_reset" | "policy_changed" => "",
        "health_failed" => "the health check failed",
        "start_failed" => "it did not start",
        "pull_failed" => "the image could not be pulled",
        "digest_mismatch" => "the image was not the one that was named",
        "interrupted" => "the server stopped in the middle",
        "no_space" => "the disk is full",
        "no_port" => "no port is free",
        "no_value" => "a value that it should take over is not there",
        "no_filter" => "the server cannot filter the app's network",
        "device_missing" => "a device that it needs is not there",
        "address_taken" => "another program uses that address",
        "cannot_lend" | "loan_failed" => "a folder could not be lent to it",
        "registry_limit" => "the registry allows no more downloads for now",
        "source_gone" => "the image is no longer there",
        "source_changed" => "Docker has something else there now",
        "copy_gone" => "that copy is no longer there",
        "copies_full" => "there are too many copies already",
        "nothing_ready" => "no update is ready",
        "nothing_to_undo" => "there is no version to go back to",
        "nothing_to_do" => "there was nothing to do",
        "locked" => "the server is locked",
        "busy" => "the server was busy with something else",
        "rate" => "too many actions came in a short time",
        "expired" => "it came too late",
        "replayed" => "the server has done it before",
        "clock" | "not_yet" => "the clocks of the server and of Horizon do not agree",
        "old_generation" => "the server has already seen a newer approval of it",
        "generation_gap" => "its version number jumped too far",
        "base_changed" => "somebody else had changed it first",
        "state_lost" => "the server lost its records of the approvals",
        "not_enough_signers" => "not enough people approved it",
        "unknown_signer" => "the security key is not in the policy of the server",
        "key_type_denied" => "the policy accepts security keys only",
        "touch_required" => "the security key was not touched",
        "verify_required" => "the policy asks for a PIN or a fingerprint",
        "bad_signature" => "the signature does not match",
        "policy_denied" | "scope_denied" | "click_denied" => {
            "the policy of the server does not allow it"
        }
        "power_widened" => "only root on the server can allow more",
        "old_version" => "the server has a newer policy",
        "wrong_node" => "it was meant for another server",
        "unknown_environment" | "wrong_environment" => {
            "the environment is not the one of the server"
        }
        "unknown_app" => "the server does not have it",
        "not_in_list" => "the signed list does not name it",
        "bad_format" | "bad_version" | "too_large" => "the server could not read it",
        "internal" => "the server had an internal error",
        other => return other.replace('_', " "),
    };
    words.to_owned()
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
pub(super) fn who(decided: &Decided) -> (Html, Option<Html>) {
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
    said(decided, who(decided).1, true)
}

/// The sentence, with links to the app and the server for those who may see them.
pub(super) fn said(decided: &Decided, by: Option<Html>, links: bool) -> Html {
    let link = |to: String, name: &str| {
        html! { @if links { a href=(to) { (name) } } @else { b { (name) } } }
    };
    let node = link(format!("/servers/{}", decided.node), &decided.node);
    let done = decided.done();
    let reason = why(&decided.code);
    let what = match &decided.app {
        Some(app) => {
            html! { (link(format!("/apps/{}/{app}", decided.node), app)) " on " (node) }
        }
        None => node.clone(),
    };
    if decided.code == "journal_reset" {
        return html! { (node) " lost its list of receipts and began a new one" };
    }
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
    let (past, verb) = done_with(decided);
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

/// The words for what a receipt says. The first approval of an app adds it. A receipt of 0.1.0 does not say what the
/// approval was for.
fn done_with(decided: &Decided) -> (&'static str, &'static str) {
    match decided.action {
        // The first is always one to add it, also when the receipt does not say so.
        Some(Action::Deploy) | None if decided.generation == Some(1) => ("added", "add"),
        Some(action) => verbs(action),
        None => ("changed", "change"),
    }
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
                    li class=[(!one.done()).then_some("bad")] {
                        (sign)
                        p { (said(one, by, true)) }
                        time title=(time::when(one.time, now)) { (time::ago(one.time, now)) }
                    }
                }
            }
        }
    }
}

/// What was done to an app last, for its row: `Restarted by admin-ops`, and when.
pub(crate) fn last(decided: &Decided) -> (String, u64) {
    let (past, _) = done_with(decided);
    let done = decided.done();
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

#[cfg(test)]
mod tests {
    use super::why;
    use sw_docs::reports::{OUTCOME_CODES, REFUSAL_CODES};
    use sw_docs::v2::receipt::NEW_REFUSALS;

    /// A page never shows the bare code of something that this version knows.
    #[test]
    fn every_code_of_a_receipt_has_words() {
        for code in REFUSAL_CODES
            .iter()
            .chain(&OUTCOME_CODES)
            .chain(&NEW_REFUSALS)
        {
            assert_ne!(why(code), code.replace('_', " "), "{code}");
        }
        assert_eq!(
            (why("ok"), why("some_new_code")),
            (String::new(), "some new code".to_owned())
        );
    }
}
