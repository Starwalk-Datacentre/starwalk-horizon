//! `POST /api/v1/bundles` (C8 5): an owner's policy and its signatures, kept and queued for the nodes that it
//! names. Horizon can make no such thing and decides nothing: each node checks the signatures itself (C4).

use std::sync::Arc;

use sw_api::Fail;
use sw_docs::Star;
use sw_docs::v2::policy::Policy;
use sw_sig::{Namespace, Require, claimed_key, new_id, sha256, verify};
use sw_store::Bundle;

use super::{Answer, from_refusal, internal, relay, text};
use crate::door::Client;
use crate::state::App;
use crate::views;

/// The most signatures of a bundle (C4).
const MOST_SIGNATURES: usize = 3;

/// A signature file over the policy's exact bytes, by the key that it names. Whether that key may sign for a
/// node is the node's to say.
fn well_formed(signature: &[u8], policy: &[u8]) -> Result<(), Fail> {
    let key = claimed_key(signature).ok_or(Fail::BadSignature)?;
    verify(
        signature,
        policy,
        Namespace::Policy,
        &[key.blob()],
        Require::Any,
    )
    .map_err(|_| Fail::BadSignature)?;
    Ok(())
}

pub(super) async fn submit(app: &Arc<App>, client: &Client, body: &[u8]) -> Answer {
    let list = sw_api::parts::parse(body)?;
    let (policy, signatures) = list.split_first().ok_or(Fail::BadFormat)?;
    if !(1..=MOST_SIGNATURES).contains(&signatures.len()) {
        return Err(Fail::BadFormat);
    }
    let read = Policy::read(policy).map_err(from_refusal)?;
    for signature in signatures {
        well_formed(signature, policy)?;
    }
    let _turn = app.changing.lock().await;
    let targets: Vec<String> = views::nodes(app)
        .into_iter()
        .map(|n| n.name)
        .filter(|name| read.applies_to.contains(name))
        .collect();
    if targets.is_empty() {
        return Err(Fail::NotFound);
    }
    let bundle = Bundle {
        id: new_id().map_err(from_refusal)?,
        digest: sha256(policy).map_err(from_refusal)?,
        version: read.policy_version,
        applies_to: match &read.applies_to {
            Star::All => "*".to_owned(),
            Star::Only(names) => names.join(", "),
        },
        policy: policy.to_vec(),
        signatures: sw_api::parts::write(signatures)?,
        submitter: client.person.clone(),
        created: app.now(),
    };
    // Kept first, so that what goes out is always on record. One that was sent before keeps its name.
    let id = app
        .people()
        .add_bundle(&bundle, &targets)
        .map_err(|why| internal(app, &why))?;
    for node in &targets {
        if !relay::queue_bundle(app, node, &id, policy, signatures)
            .map_err(|why| internal(app, &why))?
        {
            (app.log)(&format!(
                "the outbox of {node} is full: policy {} did not go",
                read.policy_version
            ));
        }
    }
    (app.log)(&format!(
        "policy {} for {} was sent by {}",
        read.policy_version,
        targets.join(", "),
        client.person
    ));
    Ok(text(Vec::new()))
}
