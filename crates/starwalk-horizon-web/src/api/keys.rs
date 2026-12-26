//! `PUT /api/v1/keys` (C8 4): a person's signing keys, made exactly these.

use std::sync::Arc;

use sw_api::Fail;
use sw_docs::Keys;
use sw_store::Change;
use sw_text::KeyKind;

use super::{Answer, from_refusal, internal, text};
use crate::door::Client;
use crate::members::note;
use crate::state::App;

pub(super) async fn put(app: &Arc<App>, client: &Client, body: &[u8]) -> Answer {
    let doc = Keys::parse(body).map_err(from_refusal)?;
    // A person registers keys for themselves only.
    if doc.person != client.person {
        return Err(Fail::Forbidden);
    }
    // A software key only where root has allowed one (C9 7), as on the Keys page.
    if !app.config.software_keys && doc.keys.iter().any(|key| key.kind() == KeyKind::Software) {
        return Err(Fail::Forbidden);
    }
    let lines: Vec<String> = doc.keys.iter().map(ToString::to_string).collect();
    if lines
        .iter()
        .enumerate()
        .any(|(at, line)| lines.iter().take(at).any(|before| before == line))
    {
        return Err(Fail::BadFormat);
    }
    let _turn = app.changing.lock().await;
    let wanted: Vec<&str> = lines.iter().map(String::as_str).collect();
    let (before, stored) = {
        let mut people = app.people();
        let before = people
            .held_keys(&client.person)
            .map_err(|why| internal(app, &why))?;
        let stored = people.set_keys(&client.person, &wanted, app.now());
        (before, stored)
    };
    match stored {
        Ok(()) => {}
        // A key that another person holds.
        Err(why) if why.is_conflict() => return Err(Fail::Conflict),
        Err(why) => return Err(internal(app, &why)),
    }
    let person = &client.person;
    for held in &before {
        if !lines.contains(&held.key) {
            note(app, person, person, Change::KeyRemoved, &held.name);
        }
    }
    for line in &lines {
        if !before.iter().any(|held| held.key == *line) {
            note(app, person, person, Change::KeyAdded, "");
        }
    }
    (app.log)(&format!("signing keys set by {} with sw", client.person));
    Ok(text(doc.to_bytes().map_err(from_refusal)?))
}
