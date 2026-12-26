//! The clicks (C8 5): what a person may do with an app that is on a server already. Horizon makes the click, sends it
//! once, and passes on what the server said. The server decides (C2 9.3).

use std::sync::Arc;
use std::time::{Duration, Instant};

use sw_api::Fail;
use sw_docs::v2::click::{Answer as Said, Ask, Click, Target};
use sw_frame::{Frame, Kind};
use sw_horizon::outbox::{self, Asks};
use sw_horizon::registry::{self, Lookup};
use sw_sig::new_id;

use super::journal::view;
use super::{Answer, from_refusal, internal, text};
use crate::door::Client;
use crate::state::{App, lock};
use crate::views;

/// How often the view is looked at while an answer is awaited.
const LOOK: Duration = Duration::from_millis(50);

/// `POST /api/v1/nodes/<name>/clicks`.
pub(super) async fn click(app: &Arc<App>, client: &Client, node: &str, asked: &[u8]) -> Answer {
    let ask = Ask::parse(asked).map_err(from_refusal)?;
    let said = send(app, &client.person, node, ask, None).await?;
    Ok(text(said.to_bytes().map_err(from_refusal)?))
}

/// Makes a click for a person, sends it once, and waits for what the server says. The pages click this way too.
///
/// A click that is not answered in time may have been carried out all the same: only its receipt says so.
///
/// `session` is that of the page it was pressed on. Wherever a click came from, the pages show it while it goes on, and
/// ask the server for a report when it has ended.
pub(crate) async fn send(
    app: &App,
    person: &str,
    node: &str,
    ask: Ask,
    session: Option<[u8; 32]>,
) -> Result<Said, Fail> {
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
    // A server with 0.1.0 knows no clicks.
    if report.outdated {
        return Err(Fail::BadVersion);
    }
    let id = new_id().map_err(from_refusal)?;
    let what = match &ask.target {
        Target::App(name) => format!("{} of {name}", ask.verb.as_str()),
        Target::Docker(_) => format!("{} of a container in Docker", ask.verb.as_str()),
        Target::Server => ask.verb.as_str().to_owned(),
    };
    let click = Click {
        id: id.clone(),
        node: node.to_owned(),
        created: now,
        verb: ask.verb,
        target: ask.target,
        by: person.to_owned(),
    };
    let frame = Frame::new(
        Kind::Click.byte(),
        vec![click.to_bytes().map_err(from_refusal)?],
    )
    .to_bytes()
    .map_err(|why| internal(app, &why.as_str()))?;
    let file = outbox::queue(&app.layout, node, &id, Asks::Click, &frame, now)
        .map_err(|why| internal(app, &why))?
        .ok_or(Fail::Busy)?;

    let deadline = Instant::now() + app.click_wait;
    let answered = loop {
        tokio::time::sleep(LOOK).await;
        if let Some(view) = view(app)?
            && let Some(answered) = view.answer(node, &id).map_err(|why| internal(app, &why))?
        {
            break Some(answered);
        }
        if Instant::now() >= deadline {
            break None;
        }
    };
    // It is sent once, and never later: nobody waits for it any more.
    if let Err(why) = outbox::remove(&app.layout, node, &file) {
        (app.log)(&format!("the outbox: {why}"));
    }
    let Some(answered) = answered else {
        (app.log)(&format!("{person} clicked {what} on {node}: no answer"));
        return Err(Fail::Timeout);
    };
    let refused = match (answered.status.as_str(), answered.code) {
        ("refused", Some(code)) => Some(code),
        _ => None,
    };
    (app.log)(&format!(
        "{person} clicked {what} on {node}: {}",
        refused.as_deref().unwrap_or("received")
    ));
    // A server with a fault of its own has not carried it out, and is not said to be busy.
    if refused.as_deref() == Some("internal") {
        return Err(Fail::Internal);
    }
    if refused.is_none() {
        lock(&app.pressed).taken(&click, session);
    }
    Ok(Said { id, refused })
}
