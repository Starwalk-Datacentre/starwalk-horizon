//! The proposals of the API (C8 5): the list, one with its signatures, and a signature.

use std::sync::Arc;

use sw_api::Fail;
use sw_docs::{Proposal as Listed, Proposals};
use sw_sig::{Namespace, Require, verify};
use sw_store::StoredSignature;
use sw_text::PublicKey;

use super::{Answer, from_refusal, internal, login, parts, relay, text};
use crate::door::Client;
use crate::state::App;

/// The most proposals one list holds.
const MOST_LISTED: u32 = 500;
/// The most signatures a proposal takes (C5 4).
const MOST_SIGNATURES: usize = 8;

/// `GET /api/v1/proposals`: what has not ended and not been settled.
pub(super) fn list(app: &App) -> Answer {
    let now = app.now();
    let stored = app.people().proposals(now, MOST_LISTED);
    let stored = stored.map_err(|why| internal(app, &why))?;
    let mut items = Vec::new();
    for proposal in stored {
        let held = app.people().signatures(&proposal.id);
        let held = held.map_err(|why| internal(app, &why))?;
        // A proposal that the node has decided for good is no longer waiting for anyone.
        if relay::progress(app, &proposal, &held)
            .decision
            .is_some_and(|d| d.is_final())
        {
            continue;
        }
        items.push(Listed {
            section: Listed::short(&proposal.id),
            id: proposal.id,
            node: proposal.node,
            app: proposal.app,
            environment: proposal.environment,
            action: proposal.action,
            proposer: proposal.proposer,
            created: proposal.created,
            expires: proposal.expires,
            digest: proposal.digest,
            signatures: u32::try_from(held.len()).map_err(|_| Fail::Internal)?,
        });
    }
    let list = Proposals { time: now, items };
    Ok(text(list.to_bytes().map_err(from_refusal)?))
}

/// `GET /api/v1/proposals/<id>`: the intent, then the signatures held.
pub(super) fn one(app: &App, id: &str) -> Answer {
    let found = app.people().proposal(id);
    let proposal = found
        .map_err(|why| internal(app, &why))?
        .ok_or(Fail::NotFound)?;
    let held = app.people().signatures(id);
    let held = held.map_err(|why| internal(app, &why))?;
    let mut list: Vec<&[u8]> = vec![proposal.intent.as_slice()];
    list.extend(held.iter().map(|s| s.signature.as_slice()));
    parts(&list)
}

/// `POST /api/v1/proposals/<id>/signature`: one signature file, over the intent's exact bytes, by a key that
/// the caller registered (C8 5.1). Horizon takes no more than that. The node checks everything again.
pub(super) async fn sign(app: &Arc<App>, client: &Client, id: &str, body: &[u8]) -> Answer {
    let list = sw_api::parts::parse(body)?;
    let [file] = list.as_slice() else {
        return Err(Fail::BadFormat);
    };
    let _turn = app.changing.lock().await;
    let now = app.now();
    let found = app.people().proposal(id);
    let proposal = found
        .map_err(|why| internal(app, &why))?
        .filter(|p| p.expires > now)
        .ok_or(Fail::NotFound)?;
    let keys = login::registered(app, &client.person)?;
    if keys.is_empty() {
        return Err(Fail::Forbidden);
    }
    let blobs: Vec<&[u8]> = keys.iter().map(PublicKey::blob).collect();
    let verified = verify(
        file,
        &proposal.intent,
        Namespace::Intent,
        &blobs,
        Require::Any,
    )
    .map_err(|refusal| match refusal {
        // A good signature of a key that is not one of theirs.
        sw_text::Refusal::UnknownSigner => Fail::Forbidden,
        other => from_refusal(other),
    })?;
    let key = keys
        .get(verified.index)
        .map(ToString::to_string)
        .ok_or(Fail::Internal)?;
    let held = app.people().signatures(id);
    if held.map_err(|why| internal(app, &why))?.len() >= MOST_SIGNATURES {
        return Err(Fail::Conflict);
    }
    let added = app.people().add_signature(
        id,
        &StoredSignature {
            key,
            person: client.person.clone(),
            signature: file.to_vec(),
            added: now,
        },
    );
    let count = match added {
        Ok(count) => count,
        // One signature for each key.
        Err(why) if why.is_conflict() => return Err(Fail::Conflict),
        Err(why) => return Err(internal(app, &why)),
    };
    (app.log)(&format!(
        "{} signed proposal {}",
        client.person,
        &id[..8.min(id.len())]
    ));
    if let Err(why) = relay::queue_by_id(app, id) {
        (app.log)(&format!("the outbox: {why}"));
    }
    let list = Proposals {
        time: now,
        items: vec![Listed {
            section: Listed::short(&proposal.id),
            id: proposal.id,
            node: proposal.node,
            app: proposal.app,
            environment: proposal.environment,
            action: proposal.action,
            proposer: proposal.proposer,
            created: proposal.created,
            expires: proposal.expires,
            digest: proposal.digest,
            signatures: count,
        }],
    };
    Ok(text(list.to_bytes().map_err(from_refusal)?))
}
