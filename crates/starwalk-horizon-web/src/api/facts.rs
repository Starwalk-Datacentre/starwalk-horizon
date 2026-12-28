//! The call that has a server find something out (C8 5): `POST /api/v1/nodes/<name>/facts`. Horizon passes on the
//! server's own signed bytes, and `sw` checks them against the key that its Admin pinned.
//!
//! What can be asked about today is an image. The containers in Docker and the files that an app wrote come with the
//! parts that ask for them.

use std::sync::Arc;
use std::time::{Duration, Instant};

use sw_api::Fail;
use sw_docs::v2::wire::{Read, ReadKind};
use sw_horizon::outbox;
use sw_horizon::registry::{self, Lookup};
use sw_sig::new_id;
use sw_store::HeldFacts;

use super::journal::{queue, view};
use super::{Answer, from_refusal, internal, parts};
use crate::door::Client;
use crate::state::{App, lock};
use crate::views;

/// How often the view is looked at while an answer is awaited.
const LOOK: Duration = Duration::from_millis(200);

/// Puts a fresh id into the question, sends it, and gives what the server said, as it came.
pub(super) async fn ask(app: &Arc<App>, client: &Client, node: &str, asked: &[u8]) -> Answer {
    let asked = Read::parse(asked).map_err(from_refusal)?;
    let (ReadKind::Image, Some((source, tag))) = (asked.kind, &asked.image) else {
        return Err(Fail::BadFormat);
    };
    (app.log)(&format!(
        "{} asks {node} about {source}:{tag}",
        client.person
    ));
    let held = found(app, node, &asked).await?;
    parts(&[&held.document, &held.signature])
}

async fn found(app: &App, node: &str, asked: &Read) -> Result<HeldFacts, Fail> {
    if !matches!(registry::look(&app.layout, node), Lookup::Active(_)) {
        return Err(Fail::NotFound);
    }
    let now = app.now();
    let seen = views::node(view(app)?.as_ref(), node.to_owned(), false);
    let report = seen
        .report
        .as_ref()
        .filter(|_| seen.reporting(now))
        .ok_or(Fail::NodeOffline)?;
    if report.outdated {
        return Err(Fail::BadVersion);
    }
    let id = new_id().map_err(from_refusal)?;
    let question = Read {
        id: id.clone(),
        ..asked.clone()
    };
    let question = question.to_bytes().map_err(from_refusal)?;
    lock(&app.limits)
        .image(node, now)
        .map_err(|wait| Fail::Rate(u32::try_from(wait).unwrap_or(60)))?;

    let file = queue(app, node, &id, question)?;
    let deadline = Instant::now() + app.facts_wait;
    loop {
        tokio::time::sleep(LOOK).await;
        if let Some(view) = view(app)?
            && let Some(held) = view.facts(node, &id).map_err(|why| internal(app, &why))?
        {
            return Ok(held);
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    // It is not to reach the server later, for nobody waits any more.
    if let Err(why) = outbox::remove(&app.layout, node, &file) {
        (app.log)(&format!("the outbox: {why}"));
    }
    Err(Fail::Timeout)
}
