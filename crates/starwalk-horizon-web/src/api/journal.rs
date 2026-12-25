//! The calls that read what a node sent (C8 5): its receipts, and the newest lines of an app's log. Horizon
//! passes on the node's own signed bytes, and `sw` checks them against the key that its Admin pinned.

use std::sync::Arc;
use std::time::{Duration, Instant};

use sw_api::Fail;
use sw_docs::{Read, v2};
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
/// A node gives the lines of the last 7 days and no older (C5 8).
const OLDEST: u64 = 7 * 86_400;
/// A node's clock and Horizon's agree to within this (C8 6).
const SKEW: u64 = 300;

/// The view, if a node has sent anything yet. One that cannot be read is a fault, and not an empty one.
fn view(app: &App) -> Result<Option<View>, Fail> {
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

/// `GET /api/v1/nodes/<name>/apps/<app>/logs?lines=N&since=T`: the three parts of the node's `LOGS`, as they
/// came.
pub(super) async fn logs(
    app: &Arc<App>,
    client: &Client,
    node: &str,
    name: &str,
    lines: u32,
    since: Option<u64>,
) -> Answer {
    let held = fetch(app, node, name, lines, since).await?;
    (app.log)(&format!(
        "the logs of {name} on {node} were read by {}",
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

/// Asks a node for the newest lines of one app, and waits for its answer. The pages ask this way too.
pub(crate) async fn fetch(
    app: &App,
    node: &str,
    name: &str,
    lines: u32,
    since: Option<u64>,
) -> Result<HeldLogs, Fail> {
    if !matches!(registry::look(&app.layout, node), Lookup::Active(_)) {
        return Err(Fail::NotFound);
    }
    let now = app.now();
    if since.is_some_and(|t| t.saturating_add(OLDEST + SKEW) < now) {
        return Err(Fail::BadFormat);
    }
    // One that is at the very edge is moved in, so that the node's clock does not put it out.
    let since = since.map(|t| t.max(now.saturating_sub(OLDEST - SKEW)));
    let seen = views::node(view(app)?.as_ref(), node.to_owned(), false);
    let report = seen
        .report
        .as_ref()
        .filter(|_| seen.reporting(now))
        .ok_or(Fail::NodeOffline)?;
    if !report.apps.iter().any(|a| a.name == name) {
        return Err(Fail::NotFound);
    }
    lock(&app.limits)
        .logs(node)
        .map_err(|wait| Fail::Rate(u32::try_from(wait).unwrap_or(2)))?;
    let _turn = Turn { app, node };

    let id = new_id().map_err(from_refusal)?;
    let file = ask(app, node, name, &id, lines, since, report.outdated)?;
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

/// Queues the `READ` for the logs, in the version that the server speaks.
fn ask(
    app: &App,
    node: &str,
    name: &str,
    id: &str,
    lines: u32,
    since: Option<u64>,
    outdated: bool,
) -> Result<Name, Fail> {
    let read = if outdated {
        Read {
            id: id.to_owned(),
            logs: true,
            app: Some(name.to_owned()),
            lines: Some(lines),
            since,
        }
        .to_bytes()
    } else {
        v2::wire::Read {
            id: id.to_owned(),
            kind: v2::wire::ReadKind::Logs,
            app: Some(name.to_owned()),
            container: None,
            docker: Vec::new(),
            image: None,
            lines: v2::wire::Lines {
                lines: Some(lines),
                since,
                ..v2::wire::Lines::default()
            },
        }
        .to_bytes()
    }
    .map_err(from_refusal)?;
    let frame = Frame::new(Kind::Read.byte(), vec![read])
        .to_bytes()
        .map_err(|why| internal(app, &why.as_str()))?;
    let queued = outbox::queue(&app.layout, node, id, Asks::Read, &frame, app.now())
        .map_err(|why| internal(app, &why))?;
    queued.ok_or_else(|| internal(app, &format!("the outbox of {node} is full")))
}
