//! The calls that read what a node sent (C8 5): its receipts, and the newest lines of an app's log. Horizon
//! passes on the node's own signed bytes, and `sw` checks them against the key that its Admin pinned.

use std::sync::Arc;
use std::time::{Duration, Instant};

use sw_api::{Fail, MOST_LINES};
use sw_docs::v2::wire::{Lines, Read, ReadKind};
use sw_docs::wire;
use sw_frame::{Frame, Kind};
use sw_horizon::outbox::{self, Asks, Name};
use sw_horizon::registry::{self, Lookup};
use sw_sig::new_id;
use sw_store::{HeldLogs, View};

use super::{Answer, from_refusal, internal, parts, text};
use crate::door::Client;
use crate::state::{App, lock};
use crate::views;

/// The most receipts one call answers, which is 30 parts (C8 5).
const MOST_RECEIPTS: u32 = 15;
/// How often the view is looked at while the logs are awaited.
const LOOK: Duration = Duration::from_millis(200);
/// A node with 0.1.0 gives the lines of the last 7 days and no older.
const OLDEST: u64 = 7 * 86_400;
/// A node's clock and Horizon's agree to within this (C8 6).
const SKEW: u64 = 300;

/// The view, if a node has sent anything yet. One that cannot be read is a fault, and not an empty one.
pub(super) fn view(app: &App) -> Result<Option<View>, Fail> {
    let path = app.layout.view_db();
    if !path.exists() {
        return Ok(None);
    }
    View::open_read_only(&path)
        .map(Some)
        .map_err(|why| internal(app, &why))
}

/// `GET /api/v1/nodes/<name>/receipts?epoch=E&after=N`: the next receipts of a journal, in order, each with
/// its signature. With none left there is no body.
pub(super) fn receipts(app: &App, node: &str, epoch: u32, after: u32) -> Answer {
    // A node that was cut off keeps its history.
    if matches!(registry::look(&app.layout, node), Lookup::Missing) {
        return Err(Fail::NotFound);
    }
    let held = match view(app)? {
        Some(view) => view
            .receipts_after(node, epoch, after, MOST_RECEIPTS)
            .map_err(|why| internal(app, &why))?,
        None => Vec::new(),
    };
    if held.is_empty() {
        return Ok(text(Vec::new()));
    }
    let list: Vec<&[u8]> = held
        .iter()
        .flat_map(|r| [r.document.as_slice(), r.signature.as_slice()])
        .collect();
    parts(&list)
}

/// `POST /api/v1/nodes/<name>/logs`: the three parts of the node's `LOGS`, as they came.
pub(super) async fn logs(app: &Arc<App>, client: &Client, node: &str, asked: &[u8]) -> Answer {
    let asked = Read::parse(asked).map_err(from_refusal)?;
    let held = fetch(app, node, &asked).await?;
    // Not what was looked for: it may be a secret too.
    (app.log)(&format!(
        "the logs of {} on {node} were read by {}",
        asked.app.as_deref().unwrap_or("a container"),
        client.person
    ));
    parts(&[&held.document, &held.signature, &held.body])
}

/// The one read of logs that a node serves at a time. It ends when this goes, also when the caller has gone.
struct Turn<'a> {
    app: &'a App,
    node: &'a str,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        lock(&self.app.limits).logs_ended(self.node);
    }
}

/// Asks a node for lines of one app, and waits for its answer. The pages ask this way too. The id in the question is
/// not used: Horizon makes a fresh one.
pub(crate) async fn fetch(app: &App, node: &str, asked: &Read) -> Result<HeldLogs, Fail> {
    if asked.kind != ReadKind::Logs {
        return Err(Fail::BadFormat);
    }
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
    // The containers in Docker come with their list.
    let name = asked.app.as_deref().ok_or(Fail::NotFound)?;
    let known = report.apps.iter().find(|a| a.name == name);
    let containers = &known.ok_or(Fail::NotFound)?.containers;
    if asked
        .container
        .as_ref()
        .is_some_and(|c| containers.iter().all(|part| part.name != *c))
    {
        return Err(Fail::NotFound);
    }
    let id = new_id().map_err(from_refusal)?;
    let read = question(asked, &id, now, report.outdated)?;
    lock(&app.limits)
        .logs(node)
        .map_err(|wait| Fail::Rate(u32::try_from(wait).unwrap_or(2)))?;
    let _turn = Turn { app, node };

    let file = queue(app, node, &id, read)?;
    let deadline = Instant::now() + app.logs_wait;
    loop {
        tokio::time::sleep(LOOK).await;
        if let Some(view) = view(app)? {
            let held = view.logs(node, name).map_err(|why| internal(app, &why))?;
            if let Some(held) = held.filter(|held| held.id == id) {
                return Ok(held);
            }
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    // It is not to reach the node later, for nobody waits any more.
    if let Err(why) = outbox::remove(&app.layout, node, &file) {
        (app.log)(&format!("the outbox: {why}"));
    }
    Err(Fail::Timeout)
}

/// The `READ` for the logs, in the version that the server speaks. One with 0.1.0 knows the lines and the time where
/// they begin, and nothing else. It is not asked for more, because its answer would be to another question.
fn question(asked: &Read, id: &str, now: u64, outdated: bool) -> Result<Vec<u8>, Fail> {
    if !outdated {
        return Read {
            id: id.to_owned(),
            ..asked.clone()
        }
        .to_bytes()
        .map_err(from_refusal);
    }
    let Lines { lines, since, .. } = asked.lines;
    let simple = Lines {
        lines,
        since,
        ..Lines::default()
    };
    if asked.lines != simple {
        return Err(Fail::BadVersion);
    }
    wire::Read {
        id: id.to_owned(),
        logs: true,
        app: asked.app.clone(),
        lines: Some(lines.unwrap_or(MOST_LINES)),
        // One from before that is moved in, and so is one at the very edge, so that the node's clock does not put
        // it out.
        since: since.map(|t| t.max(now.saturating_sub(OLDEST - SKEW))),
    }
    .to_bytes()
    .map_err(from_refusal)
}

pub(super) fn queue(app: &App, node: &str, id: &str, read: Vec<u8>) -> Result<Name, Fail> {
    let frame = Frame::new(Kind::Read.byte(), vec![read])
        .to_bytes()
        .map_err(|why| internal(app, &why.as_str()))?;
    let queued = outbox::queue(&app.layout, node, id, Asks::Read, &frame, app.now())
        .map_err(|why| internal(app, &why))?;
    queued.ok_or_else(|| internal(app, &format!("the outbox of {node} is full")))
}
