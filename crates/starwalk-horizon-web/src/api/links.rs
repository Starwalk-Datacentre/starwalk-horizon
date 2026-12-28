//! The link that opens StarWalk's window (C8 4.1). A button on a page makes a code for one person and one request. The
//! window gives the code back once, on a connection with that person's certificate, and gets a session of 15 minutes
//! that can read this request or this list of changes, read reports, ask a server for facts, and send one approval. No
//! key is touched for it, so it can do nothing that a key would have to be touched for: what it sends is signed, and
//! the server checks that.

use sw_api::{Call, Fail};
use sw_docs::SessionDoc;
use sw_docs::v2::Action;
use sw_docs::v2::open::{About, For, Open};
use sw_sig::new_id;

use super::{Answer, from_refusal, internal, text};
use crate::door::Client;
use crate::session::sha256;
use crate::state::{App, lock};

/// A code is good for this long.
pub(crate) const LIFE: u64 = 300;
/// The session of a link is good for this long.
const SESSION_LIFE: u64 = 900;
/// The most codes held at once, and for one person. Past them the oldest goes.
const MOST: usize = 1024;
const PER_PERSON: usize = 8;

/// A code that was made and not yet used.
pub(crate) struct Link {
    code: String,
    person: String,
    time: u64,
    about: About,
}

/// Makes the code of a link for this person and this request.
pub(crate) fn make(app: &App, person: &str, about: About) -> Result<String, Fail> {
    let now = app.now();
    let code = new_id().map_err(from_refusal)?;
    let mut links = lock(&app.links);
    links.retain(|held| now.saturating_sub(held.time) < LIFE);
    if links.iter().filter(|held| held.person == person).count() >= PER_PERSON
        && let Some(oldest) = links.iter().position(|held| held.person == person)
    {
        links.remove(oldest);
    }
    if links.len() >= MOST {
        links.remove(0);
    }
    links.push(Link {
        code: code.clone(),
        person: person.to_owned(),
        time: now,
        about,
    });
    Ok(code)
}

/// Drops the codes that are too old.
pub(crate) fn forget_old(app: &App) {
    let now = app.now();
    lock(&app.links).retain(|held| now.saturating_sub(held.time) < LIFE);
}

/// `POST /api/v1/open`: the code, for the session of its link. A code that anybody showed is gone, also when it was
/// not theirs. Why a code is refused is not said (C8 7).
pub(super) fn open(app: &App, client: &Client, body: &[u8]) -> Answer {
    let given = Open::parse(body).map_err(from_refusal)?;
    let taken = {
        let mut links = lock(&app.links);
        let at = links.iter().position(|held| held.code == given.code);
        at.map(|at| links.remove(at))
    };
    let link = taken.ok_or(Fail::NotFound)?;
    let now = app.now();
    if now.saturating_sub(link.time) >= LIFE || link.person != client.person {
        return Err(Fail::NotFound);
    }
    let token = new_id().map_err(from_refusal)?;
    let expires = now.saturating_add(SESSION_LIFE);
    let opened = app.people().open_link_session(
        &sha256(token.as_bytes()),
        &client.person,
        &client.digest,
        &link.about.to_string(),
        now,
        expires,
    );
    opened.map_err(|why| internal(app, &why))?;
    (app.log)(&format!("{} opened a request in StarWalk", client.person));
    let session = SessionDoc {
        person: client.person.clone(),
        token,
        expires,
        about: Some(link.about),
    };
    Ok(text(session.to_bytes().map_err(from_refusal)?))
}

/// What the session of a link may ask for. Every call that is not named here is refused, a new one too.
pub(super) fn may(app: &App, about: &About, call: &Call<'_>) -> Result<bool, Fail> {
    Ok(match (call, about) {
        (Call::Report(_) | Call::Approval(_) | Call::Facts(_), _) => true,
        // It came to agree to one request, or to write one.
        (Call::Signature(id), About::Approve(one)) => id == one,
        (Call::Send, About::Ask { .. } | About::Change { .. }) => true,
        // The list that the link is about, and no other.
        (Call::Changes { node, app }, About::Change { node: of, app: one }) => {
            node == of && app == one
        }
        // The draft of the app that is changed. Changing the draft is not for a link.
        (
            Call::Draft { node, app },
            About::Change { node: of, app: one }
            | About::Ask {
                action: Action::Deploy,
                node: of,
                what: For::App(one),
            },
        ) => node == of && app == one,
        // Whoever signs a list has to see all of it.
        (Call::Proposal(id), About::Approve(one)) => id == one || in_one_list(app, id, one)?,
        _ => false,
    })
}

/// Whether two requests came in the same list.
fn in_one_list(app: &App, one: &str, other: &str) -> Result<bool, Fail> {
    let list = |id: &str| {
        let found = app.people().proposal(id);
        let found = found.map_err(|why| internal(app, &why))?;
        Ok(found.and_then(|proposal| proposal.list))
    };
    let first = list(one)?;
    Ok(first.is_some() && first == list(other)?)
}

/// Whether the call sends what the session of a link sends once.
pub(super) fn sends(call: &Call<'_>) -> bool {
    matches!(call, Call::Send | Call::Signature(_))
}
