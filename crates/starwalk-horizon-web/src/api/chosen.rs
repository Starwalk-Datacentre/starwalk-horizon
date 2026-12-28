//! What a person chose for an app on a page, and the draft of an app (C8 5). The list of changes is the person's own:
//! nobody else is told that there is one. The draft is the app's, and Horizon keeps it as text and never reads it.

use std::sync::Arc;

use sw_api::Fail;
use sw_horizon::registry::{self, Lookup};
use sw_store::NewDraft;

use super::sending::MOST_KEPT;
use super::{Answer, internal, parts, text};
use crate::door::Client;
use crate::state::App;

/// The longest draft.
const MOST_DRAFT: usize = 262_144;

/// `GET /api/v1/nodes/<name>/apps/<app>/changes`: the caller's own list.
pub(super) fn changes(app: &App, client: &Client, node: &str, name: &str) -> Answer {
    let held = app.people().changes(&client.person, node, name);
    let held = held.map_err(|why| internal(app, &why))?;
    Ok(text(held.ok_or(Fail::NotFound)?))
}

/// `GET /api/v1/nodes/<name>/apps/<app>/draft`.
pub(super) fn draft(app: &App, node: &str, name: &str) -> Answer {
    let held = app.people().draft(node, name);
    let held = held.map_err(|why| internal(app, &why))?;
    parts(&[held.ok_or(Fail::NotFound)?.as_bytes()])
}

/// The bytes of a draft, as the text that Horizon keeps.
pub(super) fn draft_text(bytes: &[u8]) -> Result<&str, Fail> {
    if bytes.len() > MOST_DRAFT {
        return Err(Fail::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Fail::BadFormat)?;
    if text.contains('\0') {
        return Err(Fail::BadFormat);
    }
    Ok(text)
}

/// `PUT /api/v1/nodes/<name>/apps/<app>/draft`. The app may be a new one, which no server knows yet.
pub(super) async fn put_draft(
    app: &Arc<App>,
    client: &Client,
    node: &str,
    name: &str,
    body: &[u8],
) -> Answer {
    let all = sw_api::parts::parse(body)?;
    let [draft] = all.as_slice() else {
        return Err(Fail::BadFormat);
    };
    let draft = draft_text(draft)?;
    if !matches!(registry::look(&app.layout, node), Lookup::Active(_)) {
        return Err(Fail::NotFound);
    }
    let _turn = app.changing.lock().await;
    let kept = app.people().bytes_of(&client.person);
    let kept = kept.map_err(|why| internal(app, &why))?;
    let new = u64::try_from(draft.len()).map_err(|_| Fail::Internal)?;
    if kept.saturating_add(new) > MOST_KEPT {
        return Err(Fail::Busy);
    }
    let stored = app.people().put_draft(
        &NewDraft {
            node,
            app: name,
            draft,
            person: &client.person,
        },
        app.now(),
    );
    stored.map_err(|why| internal(app, &why))?;
    (app.log)(&format!(
        "{} changed the draft of {name} on {node}",
        client.person
    ));
    Ok(text(Vec::new()))
}
