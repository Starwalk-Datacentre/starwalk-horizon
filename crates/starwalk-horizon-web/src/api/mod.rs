//! The API of contract C8 (`/api/v1/`), served on the people listener beside the pages. `sw` calls it.
//!
//! Every call comes in on a certificate that the door has let in, and all but signing in carry a token that
//! was opened on that same certificate. A call is checked in this order, and stops at the first refusal: the
//! shape of the request (`sw-api`), the limits, the body, the token, the role, and then what it asks for. A token that
//! the link of StarWalk's window gave may make only a few of the calls (C8 4.1).

mod bundles;
mod chosen;
pub(crate) mod clicks;
mod facts;
pub(crate) mod journal;
mod keys;
pub(crate) mod links;
mod login;
pub(crate) mod nodes;
mod proposals;
pub(crate) mod relay;
mod sending;

use std::sync::Arc;

use http_body_util::{BodyExt, Limited};
use hyper::StatusCode;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderValue, RETRY_AFTER};
use hyper::http::request::Parts;
use sw_api::{Body, Call, Fail, PARTS, TEXT};
use sw_docs::v2::open::About;
use sw_store::Role;
use sw_text::Refusal;

use crate::door::Client;
use crate::http::{Reply, respond};
use crate::session::sha256;
use crate::state::{App, lock};

pub(crate) use links::Link;
pub(crate) use login::Issued;

type Answer = Result<Reply, Fail>;

/// The answer to a call of the API.
pub(crate) async fn handle(
    app: &Arc<App>,
    client: &Client,
    head: &Parts,
    body: &mut Incoming,
) -> Reply {
    match run(app, client, head, body).await {
        Ok(reply) => reply,
        Err(fail) => failed(fail),
    }
}

async fn run(app: &Arc<App>, client: &Client, head: &Parts, body: &mut Incoming) -> Answer {
    let target = head
        .uri
        .path_and_query()
        .map_or_else(|| head.uri.path(), |p| p.as_str());
    let headers: Vec<(&str, &[u8])> = head
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
        .collect();
    let request = sw_api::check(head.method.as_str(), target, &headers)?;
    let now = app.now();
    {
        let mut limits = lock(&app.limits);
        limits.request(&client.person, now).map_err(rate)?;
        // An attempt to sign in is an answer: asking for a challenge proves nothing and is held to the 120 a minute.
        if request.call == Call::LoginAnswer {
            limits.login(&client.digest, now).map_err(rate)?;
        }
    }
    let bytes = read(app, body, request.length, &request.call).await?;
    let link = if request.call.needs_token() {
        authorise(app, client, request.token)?
    } else {
        None
    };
    if !role_may(&request.call, client.role) {
        return Err(Fail::Forbidden);
    }
    let Some(link) = link else {
        return dispatch(app, client, request.call, &bytes).await;
    };
    if !links::may(app, &link.about, &request.call)? {
        return Err(Fail::Forbidden);
    }
    if !links::sends(&request.call) {
        return dispatch(app, client, request.call, &bytes).await;
    }
    // Taken before it is used, so that two at the same moment do not both send. What was refused can be sent again.
    let first = app.people().use_link_session(&link.token);
    if !first.map_err(|why| internal(app, &why))? {
        return Err(Fail::Forbidden);
    }
    let answer = dispatch(app, client, request.call, &bytes).await;
    if answer.is_err() {
        let given_back = app.people().unuse_link_session(&link.token);
        given_back.map_err(|why| internal(app, &why))?;
    }
    answer
}

async fn dispatch(app: &Arc<App>, client: &Client, call: Call<'_>, bytes: &[u8]) -> Answer {
    match call {
        Call::Login => login::challenge(app, client),
        Call::LoginAnswer => login::answer(app, client, bytes),
        Call::Open => links::open(app, client, bytes),
        Call::PutKeys => keys::put(app, client, bytes).await,
        Call::Proposals => proposals::list(app),
        Call::Proposal(id) => proposals::one(app, id),
        Call::Approval(digest) => proposals::approval(app, &digest),
        Call::Send => sending::send(app, client, bytes).await,
        Call::Signature(id) => proposals::sign(app, client, id, bytes).await,
        Call::Report(node) => nodes::report(app, node),
        Call::Enrol { replace } => nodes::enrol(app, client, bytes, replace).await,
        Call::Revoke(node) => nodes::revoke(app, client, node).await,
        Call::Receipts { node, epoch, after } => journal::receipts(app, node, epoch, after),
        Call::Logs(node) => journal::logs(app, client, node, bytes).await,
        Call::Facts(node) => facts::ask(app, client, node, bytes).await,
        Call::Click(node) => clicks::click(app, client, node, bytes).await,
        Call::Changes { node, app: name } => chosen::changes(app, client, node, name),
        Call::Draft { node, app: name } => chosen::draft(app, node, name),
        Call::PutDraft { node, app: name } => {
            chosen::put_draft(app, client, node, name, bytes).await
        }
        Call::Bundle => bundles::submit(app, client, bytes).await,
    }
}

fn rate(wait: u64) -> Fail {
    Fail::Rate(u32::try_from(wait).unwrap_or(60))
}

/// The body, read to its declared length and no more, within the time a form gets. The call that can bring four times as
/// much has four times as long.
async fn read(
    app: &App,
    body: &mut Incoming,
    length: usize,
    call: &Call<'_>,
) -> Result<Vec<u8>, Fail> {
    if call.takes() == Body::None || length == 0 {
        return Ok(Vec::new());
    }
    let wait = match call {
        Call::Send => app.body_wait.saturating_mul(4),
        _ => app.body_wait,
    };
    let collected = tokio::time::timeout(wait, Limited::new(body, length).collect())
        .await
        .map_err(|_| Fail::BadFormat)?
        .map_err(|_| Fail::BadFormat)?;
    let bytes = collected.to_bytes();
    if bytes.len() != length {
        return Err(Fail::BadFormat);
    }
    Ok(bytes.to_vec())
}

/// The session of a link.
struct OfLink {
    /// The SHA-256 of its token.
    token: [u8; 32],
    about: About,
}

/// The token is one that was opened on this certificate, by this person, and has not ended (C8 4). For the session of a
/// link it says what that is about.
fn authorise(app: &App, client: &Client, token: Option<&str>) -> Result<Option<OfLink>, Fail> {
    let token = sha256(token.ok_or(Fail::Unauthorized)?.as_bytes());
    let found = app.people().api_session(&token);
    let session = found
        .map_err(|why| internal(app, &why))?
        .ok_or(Fail::Unauthorized)?;
    if session.expires <= app.now()
        || session.digest != client.digest
        || session.person != client.person
    {
        return Err(Fail::Unauthorized);
    }
    let Some(about) = session.about else {
        return Ok(None);
    };
    // What does not read opens nothing. It never becomes a session that may do more.
    let about = About::parse(&about).map_err(|why| internal(app, &why))?;
    Ok(Some(OfLink { token, about }))
}

/// What each role may call (C8 5, and C7 8 for the roles).
fn role_may(call: &Call<'_>, role: Role) -> bool {
    let writer = matches!(role, Role::Admin | Role::Operator);
    match call {
        // Any person with a registered key signs in and registers their own keys.
        Call::Login | Call::LoginAnswer | Call::Open | Call::PutKeys => true,
        Call::Proposals | Call::Proposal(_) | Call::Approval(_) => writer || role == Role::Viewer,
        Call::Send | Call::Signature(_) | Call::Logs(_) | Call::Facts(_) | Call::Click(_) => writer,
        Call::Changes { .. } | Call::Draft { .. } | Call::PutDraft { .. } => writer,
        // A report and the receipts are the audit log's, which an Auditor reads (C7 8).
        Call::Report(_) | Call::Receipts { .. } => true,
        Call::Revoke(_) | Call::Enrol { .. } | Call::Bundle => role == Role::Admin,
    }
}

/// A refusal as an answer: the status of C8 7 and a `starwalk-error`.
fn failed(fail: Fail) -> Reply {
    let status = StatusCode::from_u16(fail.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut reply = respond(status, TEXT, Bytes::from(fail.document()));
    if let Fail::Rate(seconds) = fail {
        reply
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(seconds));
    }
    reply
}

/// One StarWalk document as an answer.
fn text(bytes: Vec<u8>) -> Reply {
    respond(StatusCode::OK, TEXT, Bytes::from(bytes))
}

/// A list of parts as an answer.
fn parts(list: &[&[u8]]) -> Answer {
    let bytes = sw_api::parts::write(list)?;
    Ok(respond(StatusCode::OK, PARTS, Bytes::from(bytes)))
}

/// A fault of ours: logged, and the caller is told `internal` and nothing else.
fn internal(app: &App, why: &dyn std::fmt::Display) -> Fail {
    (app.log)(&format!("the api: {why}"));
    Fail::Internal
}

/// The refusal that a document's or a signature's reader gave, as the API says it.
fn from_refusal(refusal: Refusal) -> Fail {
    match refusal {
        Refusal::TooLarge => Fail::TooLarge,
        Refusal::BadVersion => Fail::BadVersion,
        Refusal::BadSignature => Fail::BadSignature,
        Refusal::UnknownSigner => Fail::Unauthorized,
        Refusal::BadFormat => Fail::BadFormat,
        _ => Fail::Internal,
    }
}
