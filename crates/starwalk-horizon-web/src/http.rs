//! What a request gets (plan section 4). The parser is hyper's. Ours are the checks that hyper does not make,
//! the security headers, the routes, and the session every page but the front door needs.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::request::Parts;
use hyper::{Method, Request, Response, StatusCode};
use tokio::sync::mpsc;

use crate::door::Client;
use crate::session::{self, Found, Signed};
use crate::state::{App, lock};
use crate::views::errors;
use crate::{
    activity, adding, apps, icons, login, logs, members, overview, policy, pressed, requests,
    search, servers, settings, signing, tuning,
};
use sw_form::Form;

pub(crate) type Reply = Response<Content>;

/// What a reply holds: all of it, or its beginning, and then what comes while the page is kept open.
#[derive(Debug)]
pub(crate) struct Content {
    first: Option<Bytes>,
    rest: Option<mpsc::Receiver<Bytes>>,
}

/// Where a page is cut that is kept open. No text of anybody else can be this, because `<` never stays one.
pub(crate) const CUT: &str = "<!--open-->";

impl Content {
    fn all(bytes: Bytes) -> Content {
        Content {
            first: (!bytes.is_empty()).then_some(bytes),
            rest: None,
        }
    }

    /// Keeps a page open at its cut. Gives the way to add to it, and the part after the cut, which ends the page.
    /// `None` for a page without one.
    pub(crate) fn open(&mut self) -> Option<(mpsc::Sender<Bytes>, Bytes)> {
        let whole = self.first.as_ref()?;
        let at = whole
            .windows(CUT.len())
            .position(|part| part == CUT.as_bytes())?;
        let (before, after) = (whole.slice(..at), whole.slice(at + CUT.len()..));
        let (add, rest) = mpsc::channel(4);
        self.first = Some(before);
        self.rest = Some(rest);
        Some((add, after))
    }
}

impl Body for Content {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if let Some(first) = self.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(first))));
        }
        match &mut self.rest {
            Some(rest) => rest
                .poll_recv(context)
                .map(|bytes| bytes.map(|bytes| Ok(Frame::data(bytes)))),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_none() && self.rest.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        let first = self.first.as_ref().map_or(0, Bytes::len);
        let first = u64::try_from(first).unwrap_or(u64::MAX);
        let mut hint = SizeHint::with_exact(first);
        if self.rest.is_some() {
            hint = SizeHint::new();
            hint.set_lower(first);
        }
        hint
    }
}

/// The most one form holds.
const MOST_BODY: usize = 16 * 1024;
/// The same for the settings of an app, which has a field for each of its variables. A draft holds no more (C8 5).
const MOST_LONG_BODY: usize = 64 * 1024;
/// How much of a request that is refused unread is read all the same, and thrown away.
const MOST_THROWN: usize = 1024 * 1024;

pub(crate) fn respond(status: StatusCode, content_type: &'static str, body: Bytes) -> Reply {
    let mut response = Response::new(Content::all(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in sw_ui::SECURITY_HEADERS {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000"),
    );
    response
}

pub(crate) fn page(status: StatusCode, html: sw_ui::Html) -> Reply {
    respond(
        status,
        "text/html; charset=utf-8",
        Bytes::from(html.into_string()),
    )
}

fn words(status: StatusCode, text: &'static str) -> Reply {
    respond(
        status,
        "text/plain; charset=utf-8",
        Bytes::from_static(text.as_bytes()),
    )
}

/// For a form that no page of ours sends.
pub(crate) fn bad_request() -> Reply {
    words(StatusCode::BAD_REQUEST, "bad request\n")
}

/// To another page of ours, after a form or in place of one.
pub(crate) fn redirect(to: &str) -> Reply {
    let mut response = words(StatusCode::SEE_OTHER, "");
    if let Ok(to) = HeaderValue::from_str(to) {
        response.headers_mut().insert(header::LOCATION, to);
    }
    response
}

pub(crate) fn with_cookie(mut response: Reply, cookie: HeaderValue) -> Reply {
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response
}

/// A file to keep. Its name is made of names of ours.
pub(crate) fn attachment(name: &str, content_type: &'static str, bytes: Bytes) -> Reply {
    let mut response = respond(StatusCode::OK, content_type, bytes);
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

fn asset(name: &str) -> Reply {
    match sw_ui::asset(name) {
        Some(asset) => {
            let mut response = respond(
                StatusCode::OK,
                asset.content_type,
                Bytes::from_static(asset.bytes),
            );
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static(if asset.forever {
                    "private, max-age=31536000, immutable"
                } else {
                    "private, max-age=300"
                }),
            );
            response
        }
        None => words(StatusCode::NOT_FOUND, "not found\n"),
    }
}

/// The fields of a form, bounded in size and in time.
async fn read_form<B>(app: &App, path: &str, headers: &HeaderMap, body: B) -> Result<Form, Reply>
where
    B: Body<Data = Bytes> + Send + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let long = path.starts_with("/apps/") && path.ends_with("/settings");
    let (most, fields) = if long {
        (MOST_LONG_BODY, sw_form::MOST_LISTED)
    } else {
        (MOST_BODY, sw_form::MOST_FIELDS)
    };
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or_else(|| words(StatusCode::LENGTH_REQUIRED, "length required\n"))?;
    if length > most {
        return Err(words(StatusCode::PAYLOAD_TOO_LARGE, "too large\n"));
    }
    let form_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim() == "application/x-www-form-urlencoded")
        });
    if !form_type {
        return Err(words(StatusCode::UNSUPPORTED_MEDIA_TYPE, "not a form\n"));
    }
    let collected = tokio::time::timeout(app.body_wait, Limited::new(body, most).collect())
        .await
        .map_err(|_| words(StatusCode::REQUEST_TIMEOUT, "too slow\n"))?
        .map_err(|_| words(StatusCode::BAD_REQUEST, "bad request\n"))?;
    Form::parse_of(&collected.to_bytes(), fields)
        .ok_or_else(|| words(StatusCode::BAD_REQUEST, "bad request\n"))
}

/// The answer to a request of a client that the door lets in.
pub(crate) async fn handle(app: Arc<App>, client: Client, request: Request<Incoming>) -> Reply {
    let (head, mut body) = request.into_parts();
    let reply = answer(&app, client, &head, &mut body).await;
    // One that waits to be asked for its body has not sent it.
    if !head.headers.contains_key(header::EXPECT) {
        let _ = tokio::time::timeout(app.body_wait, throw_away(&mut body)).await;
    }
    reply
}

/// Reads what is left of a request. A connection that is closed with something unread is reset, and the answer can be
/// lost with it: the person then sees a broken connection in place of the reason.
async fn throw_away(body: &mut Incoming) {
    let mut left = MOST_THROWN;
    while let Some(Ok(frame)) = body.frame().await {
        left = left.saturating_sub(frame.data_ref().map_or(0, Bytes::len));
        if left == 0 {
            return;
        }
    }
}

async fn answer(app: &Arc<App>, client: Client, head: &Parts, body: &mut Incoming) -> Reply {
    // The API is another kind of request: bodies that are documents, and a token in place of a cookie.
    if head.uri.path().starts_with("/api/v1/") {
        return crate::api::handle(app, &client, head, body).await;
    }
    // hyper reads a chunked body, and this server takes none: a length is named, or there is no body.
    if head.headers.contains_key(header::TRANSFER_ENCODING) {
        return words(StatusCode::BAD_REQUEST, "bad request\n");
    }
    let form = match head.method {
        Method::GET | Method::HEAD => None,
        Method::POST => match read_form(app, head.uri.path(), &head.headers, body).await {
            Ok(form) => Some(form),
            Err(reply) => return reply,
        },
        _ => return words(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n"),
    };
    let path = head.uri.path();
    if form.is_none()
        && let Some(name) = path.strip_prefix("/assets/")
    {
        return asset(name);
    }
    let allowed = lock(&app.limits).request(&client.person, app.now());
    if let Err(wait) = allowed {
        let mut response = page(StatusCode::TOO_MANY_REQUESTS, errors::rate(wait));
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(wait));
        return response;
    }
    match session::find(app, &client, &head.method, &head.headers) {
        Found::Signed(signed) => {
            // What the address asks for: a range of time, a filter. One that does not read asks for nothing.
            let query = head
                .uri
                .query()
                .and_then(|query| Form::parse(query.as_bytes()))
                .unwrap_or_default();
            signed_in(app, &client, &signed, head, &query, form).await
        }
        found => signed_out(app, &client, matches!(found, Found::Ended), path, form).await,
    }
}

/// With no session there is the front door and nothing else.
async fn signed_out(
    app: &Arc<App>,
    client: &Client,
    ended: bool,
    path: &str,
    form: Option<Form>,
) -> Reply {
    let response = match (form, path) {
        (None, "/" | "/sign-in") => login::front(app, client, ended),
        (None, _) => redirect("/"),
        (Some(form), "/sign-in") => login::sign_in(app, client, &form).await,
        (Some(form), "/activate") => login::activate(app, client, &form).await,
        (Some(_), _) => login::front(app, client, true),
    };
    if ended && !response.headers().contains_key(header::SET_COOKIE) {
        return with_cookie(response, session::cleared());
    }
    response
}

/// Whether a page of Horizon led here. Another site of the same domain, which may be an app that somebody took over, does
/// not count, and neither does a browser that does not say it.
fn from_here(headers: &HeaderMap) -> bool {
    headers
        .get(HeaderName::from_static("sec-fetch-site"))
        .is_some_and(|value| value.as_bytes() == b"same-origin")
}

async fn signed_in(
    app: &Arc<App>,
    client: &Client,
    signed: &Signed,
    head: &Parts,
    query: &Form,
    form: Option<Form>,
) -> Reply {
    let (method, path) = (&head.method, head.uri.path());
    // Every form carries the session's token (C7 7.2).
    if let Some(form) = &form
        && !session::csrf_holds(signed, form.get("csrf"))
    {
        return page(StatusCode::FORBIDDEN, errors::stale());
    }
    let ctx = members::Ctx {
        app,
        client,
        signed,
    };
    let parts: Vec<&str> = path.strip_prefix('/').unwrap_or(path).split('/').collect();
    match (form, parts.as_slice()) {
        (None, [""]) => overview::show(&ctx, query),
        (None, ["sign-in" | "activate"]) => redirect("/"),
        (Some(_), ["sign-out"]) => login::sign_out(app, signed),
        (Some(_), ["requests", short, "send"]) => requests::send_again(&ctx, short).await,
        (Some(_), ["requests", short, "open"]) => requests::open(&ctx, short),
        // Where they were in 0.1.0.
        (None, ["proposals"]) => redirect("/"),
        (None, ["proposals", short]) => requests::moved(&ctx, short),
        (None, ["apps"]) => apps::list(&ctx, query),
        (None, ["apps", node, name]) => apps::show(&ctx, node, name, query),
        (Some(form), ["apps", node, name]) => pressed::app(&ctx, node, name, &form).await,
        (Some(_), ["apps", node, name, "changes"]) => adding::go_on(&ctx, node, name),
        (None, ["apps", node, name, "settings"]) => tuning::show(&ctx, node, name),
        (Some(form), ["apps", node, name, "settings"]) => tuning::choose(&ctx, node, name, &form),
        (Some(_), ["apps", node, name, "remove"]) => tuning::remove(&ctx, node, name),
        (None, ["apps", node, name, "activity"]) => apps::activity(&ctx, node, name, query),
        // Each of the two asks a server, which a request for the headers alone does not.
        (None, ["apps", node, name, "logs"]) if *method == Method::GET => {
            logs::show(&ctx, node, name, query)
        }
        (None, ["apps", node, name, "logs", "download"]) if *method == Method::GET => {
            logs::download(&ctx, node, name, query).await
        }
        (None, ["apps", node, name, "icon"]) => {
            icons::show(&ctx, icons::Of::App(node, name), query)
        }
        (Some(form), ["apps", node, name, "icon"]) => {
            icons::choose(&ctx, icons::Of::App(node, name), &form)
        }
        (None, ["servers", name, "icon"]) => icons::show(&ctx, icons::Of::Server(name), query),
        (Some(form), ["servers", name, "icon"]) => {
            icons::choose(&ctx, icons::Of::Server(name), &form)
        }
        (None, ["activity"]) => activity::show(&ctx, query),
        (None, ["activity", "export"]) => activity::export(&ctx, query),
        // Where it was in 0.1.0.
        (None, ["audit"]) => redirect("/activity"),
        (None, ["search"]) => search::show(&ctx, query, from_here(&head.headers)),
        (None, ["policy"]) => policy::list(&ctx),
        (None, ["servers", name, "policy"]) => policy::show(&ctx, name, query),
        (None, ["servers"]) => servers::list(&ctx),
        (Some(form), ["servers", name]) => pressed::server(&ctx, name, &form).await,
        (None, ["servers", name, "activity"]) => servers::activity(&ctx, name, query),
        (None, ["add-server"]) => servers::add(&ctx),
        (None, ["add-app"]) => adding::form(&ctx, query),
        (Some(form), ["add-app"]) => adding::add(&ctx, &form),
        (None, ["servers", name]) => servers::show(&ctx, name, query),
        (None, ["servers", name, "remove"]) => servers::removal_form(&ctx, name),
        (Some(form), ["servers", name, "remove"]) => servers::remove(&ctx, name, &form).await,
        (None, ["keys", "add"]) => signing::page(&ctx, ("", ""), ""),
        (Some(form), ["keys", "add"]) => signing::add(&ctx, &form).await,
        (Some(_), ["keys", id, "remove"]) => signing::remove(&ctx, id).await,
        (None, ["users"]) => members::list(&ctx),
        (None, ["users", name]) => members::show(&ctx, name),
        (None, ["invite-user"]) => members::invite_form(&ctx),
        (Some(form), ["invite-user"]) => members::invite(&ctx, &form).await,
        (None, ["users", name, "renew"]) => members::renew_form(&ctx, name),
        (Some(form), ["users", name, "renew"]) => members::new_package(&ctx, name, &form).await,
        (Some(_), ["users", name, "reset"]) => members::reset(&ctx, name).await,
        (Some(_), ["users", name, "revoke"]) => members::revoke(&ctx, name).await,
        (None, ["settings"]) => settings::show(&ctx, ""),
        (None, ["settings", part]) => settings::show(&ctx, part),
        (Some(form), ["settings", "session"]) => settings::session(&ctx, &form).await,
        // Where they were in 0.1.0.
        (None, ["keys"]) => redirect(&format!("/users/{}", client.person)),
        (None, ["people"]) => redirect("/users"),
        // A download is taken once: a request for its headers alone must not take it.
        (None, ["download", token]) if *method == Method::GET => members::download(&ctx, token),
        (None, ["renew"]) => members::renew_offer(&ctx),
        (Some(_), ["renew"]) => members::renew(&ctx).await,
        _ => page(StatusCode::NOT_FOUND, errors::not_found()),
    }
}
