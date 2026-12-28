//! What becomes of a proposal once people sign it (C10 9.2): it goes to the node as a `WORK` file in the
//! outbox, with every signature held. The listener sends it. The node decides and its receipt comes back, and
//! `queue::clean` takes the file away once the receipt is in.
//!
//! A refusal for want of signatures that count is not an end: another signature can change it. So the file
//! is queued again when a signature has come that the node's last decision did not look at, and not otherwise.
//! One file for a proposal at a time keeps a receipt for the old one from taking away the new.

use sw_docs::WorkKind;
use sw_docs::v2::wire::{Parts, Work};
use sw_frame::{Frame, Kind};
use sw_horizon::outbox::{self, Asks};
use sw_sig::{fingerprint, sha256};
use sw_store::{Proposal, StoredSignature, View};
use sw_text::PublicKey;

use crate::seen;
use crate::state::App;

/// The most signatures that go with an item (C5 4).
const MOST_SIGNATURES: usize = 8;

/// What the node decided about a proposal, as its newest receipt says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Decision {
    /// `applied`, `refused`, `rolled_back`, `failed`.
    pub result: String,
    /// `ok`, a refusal code, or an outcome code.
    pub code: String,
    /// When the node decided.
    pub time: u64,
    /// The fingerprints of the keys that the node looked at.
    pub keys: Vec<[u8; 32]>,
    /// How many of those signatures counted.
    pub counted: usize,
}

impl Decision {
    /// Whether another signature could still change it. A refusal for the signatures is not an end, and
    /// nor is one that rests on the clock. Anything else is the end of this intent.
    pub(crate) fn is_final(&self) -> bool {
        if self.result != "refused" {
            return true;
        }
        !matches!(
            self.code.as_str(),
            "bad_signature"
                | "unknown_signer"
                | "key_type_denied"
                | "touch_required"
                | "verify_required"
                | "scope_denied"
                | "not_enough_signers"
                | "clock"
                | "not_yet"
                | "internal"
        )
    }
}

/// Where a proposal stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Progress {
    /// How many signatures Horizon holds.
    pub signatures: usize,
    /// Whether a file of it waits in the outbox.
    pub outstanding: bool,
    /// The newest decision of the node, if there is one.
    pub decision: Option<Decision>,
}

/// The newest receipt of an intent, read from `view.db`. A receipt that does not read is passed over and
/// logged: `view.db` holds what the parse process checked, so this is a fault and not an attack.
fn decision(app: &App, proposal: &Proposal) -> Option<Decision> {
    let path = app.layout.view_db();
    if !path.exists() {
        return None;
    }
    let view = View::open_read_only(&path)
        .map_err(|why| (app.log)(&format!("the view: {why}")))
        .ok()?;
    let held = view
        .receipts_of(&proposal.node, &proposal.id, &proposal.digest)
        .map_err(|why| (app.log)(&format!("the view: {why}")))
        .ok()?;
    held.iter().rev().find_map(|(_, document)| {
        let receipt = seen::receipt(document)?;
        Some(Decision {
            result: receipt.result,
            code: receipt.code,
            time: receipt.time,
            keys: receipt.signatures.iter().filter_map(|s| s.key).collect(),
            counted: receipt
                .signatures
                .iter()
                .filter(|s| s.result == "counted")
                .count(),
        })
    })
}

/// Whether a file of this proposal waits in the outbox.
fn outstanding(app: &App, proposal: &Proposal) -> bool {
    outbox::list(&app.layout, &proposal.node)
        .map(|names| {
            names
                .iter()
                .any(|name| name.id == proposal.id && name.asks == Asks::Work)
        })
        .unwrap_or(false)
}

/// Where a proposal stands now.
pub(crate) fn progress(app: &App, proposal: &Proposal, held: &[StoredSignature]) -> Progress {
    Progress {
        signatures: held.len(),
        outstanding: outstanding(app, proposal),
        decision: decision(app, proposal),
    }
}

/// The fingerprint of a registered key, as a receipt names it.
fn print(line: &str) -> Option<[u8; 32]> {
    fingerprint(PublicKey::parse(line).ok()?.blob()).ok()
}

/// Whether the file is to be queued: there is a signature, no file waits, and either the node has not decided
/// or its last decision was one that a signature can change and it did not look at one that is held now.
fn needs_send(held: &[StoredSignature], progress: &Progress) -> bool {
    if held.is_empty() || progress.outstanding {
        return false;
    }
    match &progress.decision {
        None => true,
        Some(decision) if decision.is_final() => false,
        Some(decision) => held
            .iter()
            .any(|s| print(&s.key).is_none_or(|fp| !decision.keys.contains(&fp))),
    }
}

/// What goes with an item that has neither files nor a list: this many signatures. The header has version 2, because
/// a server with 0.1.0 gets no work (C5 3).
const fn only_signatures(signatures: u32) -> Parts {
    Parts {
        files: None,
        list: None,
        signatures,
    }
}

/// A proposal with everything that came with it, as C5 5 lays it out after the header: the approval, its files, the list,
/// the signatures over the approval, those over the list. A server gets the list only when a signature is over it.
/// `whole` is for a person, who has to see the list to sign it.
///
/// # Errors
/// What went wrong, as text for the log.
pub(super) fn carried(
    app: &App,
    proposal: &Proposal,
    held: &[StoredSignature],
    whole: bool,
) -> Result<(Work, Vec<Vec<u8>>), String> {
    let (over_list, over_it): (Vec<_>, Vec<_>) = held.iter().partition(|s| s.over_list);
    let count = |n: usize| u32::try_from(n).map_err(|e| e.to_string());
    let (files, list) = {
        let people = app.people();
        let files = people.proposal_files(&proposal.id);
        let list = match &proposal.list {
            Some(digest) if whole || !over_list.is_empty() => {
                let bytes = people.proposal_list(digest).map_err(|e| e.to_string())?;
                Some((*digest, bytes.ok_or("the list is gone")?))
            }
            _ => None,
        };
        (files.map_err(|e| e.to_string())?, list)
    };
    let work = Work {
        kind: WorkKind::Intent,
        id: proposal.id.clone(),
        digest: sha256(&proposal.intent).map_err(|r| r.code().to_owned())?,
        parts: Parts {
            files: files.as_ref().map(|f| count(f.len())).transpose()?,
            list: match &list {
                Some((digest, _)) => Some((*digest, count(over_list.len())?)),
                None => None,
            },
            signatures: count(over_it.len())?,
        },
    };
    let mut parts = vec![proposal.intent.clone()];
    parts.extend(files);
    parts.extend(list.map(|(_, bytes)| bytes));
    parts.extend(over_it.iter().map(|s| s.signature.clone()));
    parts.extend(over_list.iter().map(|s| s.signature.clone()));
    Ok((work, parts))
}

/// Queues the file of a proposal with every signature held, in place of any that waits. Says whether it
/// queued one: not when there is no signature, or the node's outbox is full and the proposal waits.
///
/// # Errors
/// What went wrong, as text for the log.
pub(crate) fn queue(
    app: &App,
    proposal: &Proposal,
    held: &[StoredSignature],
) -> Result<bool, String> {
    if held.is_empty() || held.len() > MOST_SIGNATURES {
        return Ok(false);
    }
    let count = u32::try_from(held.len()).map_err(|e| e.to_string())?;
    let (work, carried) = carried(app, proposal, held, false)?;
    let mut parts = vec![work.to_bytes().map_err(|r| r.code().to_owned())?];
    parts.extend(carried);
    let frame = Frame::new(Kind::Work.byte(), parts)
        .to_bytes()
        .map_err(|r| r.as_str().to_owned())?;
    // One file of a proposal at a time, so that the answer to the old does not take the new away.
    for name in outbox::list(&app.layout, &proposal.node).map_err(|e| e.to_string())? {
        if name.id == proposal.id && name.asks == Asks::Work {
            outbox::remove(&app.layout, &proposal.node, &name).map_err(|e| e.to_string())?;
        }
    }
    let queued = outbox::queue(
        &app.layout,
        &proposal.node,
        &proposal.id,
        Asks::Work,
        &frame,
        app.now(),
    )
    .map_err(|e| e.to_string())?;
    if queued.is_none() {
        return Ok(false);
    }
    app.people()
        .set_sent(&proposal.id, count)
        .map_err(|e| e.to_string())?;
    Ok(true)
}

/// Queues an owner bundle for one node, in place of any of it that waits. Says whether it queued it: not when
/// the node's outbox is full.
///
/// # Errors
/// What went wrong, as text for the log.
pub(crate) fn queue_bundle(
    app: &App,
    node: &str,
    id: &str,
    policy: &[u8],
    signatures: &[&[u8]],
) -> Result<bool, String> {
    let work = Work {
        kind: WorkKind::Bundle,
        id: id.to_owned(),
        digest: sha256(policy).map_err(|r| r.code().to_owned())?,
        parts: only_signatures(u32::try_from(signatures.len()).map_err(|e| e.to_string())?),
    }
    .to_bytes()
    .map_err(|r| r.code().to_owned())?;
    let mut parts = vec![work, policy.to_vec()];
    parts.extend(signatures.iter().map(|s| s.to_vec()));
    let frame = Frame::new(Kind::Work.byte(), parts)
        .to_bytes()
        .map_err(|r| r.as_str().to_owned())?;
    for name in outbox::list(&app.layout, node).map_err(|e| e.to_string())? {
        if name.id == id && name.asks == Asks::Work {
            outbox::remove(&app.layout, node, &name).map_err(|e| e.to_string())?;
        }
    }
    let queued = outbox::queue(&app.layout, node, id, Asks::Work, &frame, app.now())
        .map_err(|e| e.to_string())?;
    Ok(queued.is_some())
}

/// Queues a proposal's file now, as a signature has come or a person asked for it again.
///
/// # Errors
/// What went wrong, as text for the log.
pub(crate) fn queue_by_id(app: &App, id: &str) -> Result<bool, String> {
    let (proposal, held) = {
        let people = app.people();
        let proposal = people.proposal(id).map_err(|e| e.to_string())?;
        let Some(proposal) = proposal else {
            return Ok(false);
        };
        let held = people.signatures(id).map_err(|e| e.to_string())?;
        (proposal, held)
    };
    queue(app, &proposal, &held)
}

/// A look at every proposal that has not ended: queues what is to be queued. Run now and then by the web
/// process, and it costs a few reads when there is nothing to do.
pub(crate) fn pass(app: &App) {
    let open = app.people().proposals(app.now(), 500);
    let open = match open {
        Ok(open) => open,
        Err(why) => {
            (app.log)(&format!("the proposals: {why}"));
            return;
        }
    };
    for proposal in open {
        let held = app.people().signatures(&proposal.id);
        let Ok(held) = held else { continue };
        if needs_send(&held, &progress(app, &proposal, &held))
            && let Err(why) = queue(app, &proposal, &held)
        {
            (app.log)(&format!("the outbox: {why}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision, Progress, needs_send};
    use sw_store::StoredSignature;

    fn held(keys: &[&str]) -> Vec<StoredSignature> {
        keys.iter()
            .map(|key| StoredSignature {
                key: (*key).to_owned(),
                person: "admin-ops".to_owned(),
                signature: b"sig".to_vec(),
                added: 1,
                over_list: false,
            })
            .collect()
    }

    fn refused(code: &str) -> Decision {
        Decision {
            result: "refused".to_owned(),
            code: code.to_owned(),
            time: 1,
            keys: Vec::new(),
            counted: 0,
        }
    }

    #[test]
    fn a_signature_that_the_nodes_last_decision_did_not_see_is_sent() {
        let waiting = |decision| Progress {
            signatures: 1,
            outstanding: false,
            decision,
        };
        // Nothing signed, nothing to send. Signed and no decision yet, send.
        assert!(!needs_send(&[], &waiting(None)));
        assert!(needs_send(&held(&["k"]), &waiting(None)));
        // A file that waits is left to the listener.
        let queued = Progress {
            signatures: 1,
            outstanding: true,
            decision: None,
        };
        assert!(!needs_send(&held(&["k"]), &queued));
        // An end is an end, and a refusal that signatures can change is not.
        let mut done = refused("old_generation");
        assert!(done.is_final());
        assert!(!needs_send(&held(&["k"]), &waiting(Some(done.clone()))));
        done.result = "applied".to_owned();
        done.code = "ok".to_owned();
        assert!(done.is_final());
        assert!(!refused("not_enough_signers").is_final());
        assert!(!refused("unknown_signer").is_final());
        // A key that is not a key has no fingerprint and is sent, which the node then refuses by name.
        assert!(needs_send(
            &held(&["not a key"]),
            &waiting(Some(refused("not_enough_signers")))
        ));
    }
}
