//! The proposals of the API (C8 5): the list, one with everything that came with it, and a signature. How they come here
//! is in [`super::sending`].

use std::sync::Arc;

use sw_api::Fail;
use sw_docs::v2::Action;
use sw_docs::v2::sending::Of;
use sw_docs::{Proposal as Listed, Proposals};
use sw_sig::{Namespace, Require, verify};
use sw_store::{Proposal, StoredSignature};
use sw_text::{PublicKey, Refusal};

use super::{Answer, from_refusal, internal, login, parts, relay, text};
use crate::door::Client;
use crate::state::App;

/// The most proposals that are looked at.
const MOST_LISTED: u32 = 500;
/// The most signatures a proposal takes (C5 4).
const MOST_SIGNATURES: usize = 8;

/// What has not ended and what its server has not decided for good, oldest first, with the signatures held.
pub(super) fn waiting(app: &App) -> Result<Vec<(Proposal, Vec<StoredSignature>)>, Fail> {
    let stored = app.people().proposals(app.now(), MOST_LISTED);
    let mut found = Vec::new();
    for proposal in stored.map_err(|why| internal(app, &why))? {
        let held = app.people().signatures(&proposal.id);
        let held = held.map_err(|why| internal(app, &why))?;
        let decision = relay::progress(app, &proposal, &held).decision;
        if !decision.is_some_and(|decision| decision.is_final()) {
            found.push((proposal, held));
        }
    }
    Ok(found)
}

/// A proposal as the list names it.
fn listed(proposal: Proposal, signatures: usize) -> Result<Listed, Fail> {
    let of = match (proposal.app, proposal.docker, proposal.environment) {
        (Some(name), None, Some(environment)) => Of::App { name, environment },
        (None, Some(container), Some(environment)) => Of::Docker {
            container,
            environment,
        },
        (None, None, None) => Of::Server,
        _ => return Err(Fail::Internal),
    };
    Ok(Listed {
        section: Listed::short(&proposal.id),
        id: proposal.id,
        node: proposal.node,
        of,
        action: Action::from_word(&proposal.action).ok_or(Fail::Internal)?,
        proposer: proposal.proposer,
        created: proposal.created,
        expires: proposal.expires,
        digest: proposal.digest,
        list: proposal.list,
        signatures: u32::try_from(signatures).map_err(|_| Fail::Internal)?,
    })
}

/// `GET /api/v1/proposals`: what has not ended and not been settled.
pub(super) fn list(app: &App) -> Answer {
    let items = waiting(app)?
        .into_iter()
        .map(|(proposal, held)| listed(proposal, held.len()))
        .collect::<Result<_, _>>()?;
    let list = Proposals {
        time: app.now(),
        items,
    };
    Ok(text(list.to_bytes().map_err(from_refusal)?))
}

/// These proposals as they stand now: the answer to a call that changed them.
pub(super) fn answer(app: &App, ids: &[&str]) -> Answer {
    let mut items = Vec::new();
    for id in ids {
        let (proposal, held) = held(app, id)?;
        items.push(listed(proposal, held.len())?);
    }
    items.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
    let list = Proposals {
        time: app.now(),
        items,
    };
    Ok(text(list.to_bytes().map_err(from_refusal)?))
}

fn held(app: &App, id: &str) -> Result<(Proposal, Vec<StoredSignature>), Fail> {
    let people = app.people();
    let proposal = people.proposal(id).map_err(|why| internal(app, &why))?;
    let held = people.signatures(id).map_err(|why| internal(app, &why))?;
    Ok((proposal.ok_or(Fail::NotFound)?, held))
}

/// `GET /api/v1/proposals/<id>`: the header, the approval, its files, its list, and the signatures held.
pub(super) fn one(app: &App, id: &str) -> Answer {
    let (proposal, held) = held(app, id)?;
    let (work, carried) =
        relay::carried(app, &proposal, &held, true).map_err(|why| internal(app, &why))?;
    let head = work.to_held_bytes().map_err(from_refusal)?;
    let mut list: Vec<&[u8]> = vec![&head];
    list.extend(carried.iter().map(Vec::as_slice));
    parts(&list)
}

/// `GET /api/v1/approvals/<digest>`: the text that people signed, also long after it was sent.
pub(super) fn approval(app: &App, digest: &[u8; 32]) -> Answer {
    let found = app.people().approval(digest);
    let found = found.map_err(|why| internal(app, &why))?;
    Ok(text(found.ok_or(Fail::NotFound)?))
}

/// The key of the caller that made this signature, and over which of the messages it is: each counts in its own
/// namespace only (C8 5.1). Horizon takes no more than that. The server checks everything again.
pub(super) fn key_of(
    app: &App,
    client: &Client,
    file: &[u8],
    messages: &[(&[u8], Namespace)],
) -> Result<(String, Namespace), Fail> {
    let keys = login::registered(app, &client.person)?;
    if keys.is_empty() {
        return Err(Fail::Forbidden);
    }
    let blobs: Vec<&[u8]> = keys.iter().map(PublicKey::blob).collect();
    let mut why = Fail::BadSignature;
    for (message, namespace) in messages {
        match verify(file, message, *namespace, &blobs, Require::Any) {
            Ok(verified) => {
                let key = keys.get(verified.index).ok_or(Fail::Internal)?;
                return Ok((key.to_string(), *namespace));
            }
            // A signature for this, by a key that is not one of theirs.
            Err(Refusal::UnknownSigner) => why = Fail::Forbidden,
            Err(Refusal::BadSignature) => {}
            Err(other) => return Err(from_refusal(other)),
        }
    }
    Err(why)
}

/// `POST /api/v1/proposals/<id>/signature`: one signature file, over the approval or over the list that it came with, by
/// a key that the caller registered. One over the list counts for every proposal of it that still waits.
pub(super) async fn sign(app: &Arc<App>, client: &Client, id: &str, body: &[u8]) -> Answer {
    let sent = sw_api::parts::parse(body)?;
    let [file] = sent.as_slice() else {
        return Err(Fail::BadFormat);
    };
    let _turn = app.changing.lock().await;
    let now = app.now();
    let (proposal, _) = held(app, id)?;
    if proposal.expires <= now {
        return Err(Fail::NotFound);
    }
    let list = match &proposal.list {
        Some(digest) => {
            let list = app.people().proposal_list(digest);
            list.map_err(|why| internal(app, &why))?
        }
        None => None,
    };
    let mut messages = vec![(proposal.intent.as_slice(), Namespace::Intent)];
    messages.extend(list.as_deref().map(|list| (list, Namespace::List)));
    let (key, namespace) = key_of(app, client, file, &messages)?;
    let over_list = namespace == Namespace::List;
    let of = match &proposal.list {
        Some(digest) if over_list => {
            let all = app.people().proposals_of_list(digest);
            all.map_err(|why| internal(app, &why))?
        }
        _ => vec![proposal],
    };
    let signature = StoredSignature {
        key,
        person: client.person.clone(),
        signature: file.to_vec(),
        added: now,
        over_list,
    };
    let mut signed = Vec::new();
    for one in of.iter().filter(|one| one.expires > now) {
        let held = app.people().signatures(&one.id);
        let held = held.map_err(|why| internal(app, &why))?;
        // One signature for each key, and no ninth.
        if held.len() >= MOST_SIGNATURES || held.iter().any(|s| s.key == signature.key) {
            continue;
        }
        let added = app.people().add_signature(&one.id, &signature);
        added.map_err(|why| internal(app, &why))?;
        signed.push(one.id.as_str());
    }
    if signed.is_empty() {
        return Err(Fail::Conflict);
    }
    let shorts: Vec<String> = signed.iter().map(|id| Listed::short(id)).collect();
    (app.log)(&format!("{} signed {}", client.person, shorts.join(", ")));
    for id in signed {
        if let Err(why) = relay::queue_by_id(app, id) {
            (app.log)(&format!("the outbox: {why}"));
        }
    }
    answer(app, &[id])
}
