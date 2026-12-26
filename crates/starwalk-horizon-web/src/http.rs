//! What a request gets (plan section 4). The parser is hyper's. Ours are the checks that hyper does not make,
//! the security headers, the routes, and the session every page but the front door needs.

use std::sync::Arc;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};

use crate::door::Client;
use crate::session::{self, Found, Signed};
use crate::state::{App, lock};
use crate::views::errors;
use crate::{apps, audit, login, members, overview, pressed, proposals, servers, signing};
use sw_horizon::form::Form;

pub(crate) type Reply = Response<Full<Bytes>>;

/// The most one form holds.
const MOST_BODY: usize = 16 * 1024;

pub(crate) fn respond(status: StatusCode, content_type: &'static str, body: Bytes) -> Reply {
    let mut response = Response::new(Full::new(body));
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

/// A package, as a file.
pub(crate) fn attachment(name: &str, bytes: &[u8]) -> Reply {
    let mut response = respond(
        StatusCode::OK,
        "application/x-pkcs12",
        Bytes::copy_from_slice(bytes),
    );
    if let Ok(value) = HeaderValue::from_str(&format!(
        "attachment; filename=\"starwalk-access-{name}.p12\""
    )) {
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
async fn read_form<B>(app: &App, headers: &HeaderMap, body: B) -> Result<Form, Reply>
where
    B: Body<Data = Bytes> + Send + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or_else(|| words(StatusCode::LENGTH_REQUIRED, "length required\n"))?;
    if length > MOST_BODY {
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
    let collected = tokio::time::timeout(app.body_wait, Limited::new(body, MOST_BODY).collect())
        .await
        .map_err(|_| words(StatusCode::REQUEST_TIMEOUT, "too slow\n"))?
        .map_err(|_| words(StatusCode::BAD_REQUEST, "bad request\n"))?;
    Form::parse(&collected.to_bytes())
        .ok_or_else(|| words(StatusCode::BAD_REQUEST, "bad request\n"))
}

/// The answer to a request of a client that the door lets in.
pub(crate) async fn handle(app: Arc<App>, client: Client, request: Request<Incoming>) -> Reply {
    let (head, body) = request.into_parts();
    // The API is another kind of request: bodies that are documents, and a token in place of a cookie.
    if head.uri.path().starts_with("/api/v1/") {
        return crate::api::handle(&app, &client, &head, body).await;
    }
    // hyper reads a chunked body, and this server takes none: a length is named, or there is no body.
    if head.headers.contains_key(header::TRANSFER_ENCODING) {
        return words(StatusCode::BAD_REQUEST, "bad request\n");
    }
    let form = match head.method {
        Method::GET | Method::HEAD => None,
        Method::POST => match read_form(&app, &head.headers, body).await {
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
        let mut response = page(StatusCode::TOO_MANY_REQUESTS, errors::rate(&app, wait));
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(wait));
        return response;
    }
    match session::find(&app, &client, &head.method, &head.headers) {
        Found::Signed(signed) => {
            // What the address asks for: a range of time, a filter. One that does not read asks for nothing.
            let query = head
                .uri
                .query()
                .and_then(|query| Form::parse(query.as_bytes()))
                .unwrap_or_default();
            signed_in(&app, &client, &signed, &head.method, path, &query, form).await
        }
        found => signed_out(&app, &client, matches!(found, Found::Ended), path, form).await,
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

async fn signed_in(
    app: &Arc<App>,
    client: &Client,
    signed: &Signed,
    method: &Method,
    path: &str,
    query: &Form,
    form: Option<Form>,
) -> Reply {
    // Every form carries the session's token (C7 7.2).
    if let Some(form) = &form
        && !session::csrf_holds(signed, form.get("csrf"))
    {
        return page(StatusCode::FORBIDDEN, errors::stale(app));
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
        (None, ["proposals"]) => proposals::list(&ctx),
        (None, ["proposals", "new"]) => proposals::deploy_form(&ctx),
        (Some(form), ["proposals", "new"]) => proposals::deploy(&ctx, &form).await,
        (None, ["proposals", "remove"]) => proposals::removal_form(&ctx),
        (Some(form), ["proposals", "remove"]) => proposals::removal(&ctx, &form).await,
        (None, ["proposals", short]) => proposals::show(&ctx, short),
        (Some(_), ["proposals", short, "send"]) => proposals::send_again(&ctx, short).await,
        (None, ["apps"]) => apps::list(&ctx, query),
        (None, ["apps", node, name]) => apps::show(&ctx, node, name, query),
        (Some(form), ["apps", node, name]) => pressed::app(&ctx, node, name, &form).await,
        (None, ["apps", node, name, "activity"]) => apps::activity(&ctx, node, name),
        (None, ["apps", node, name, "logs"]) => apps::logs_form(&ctx, node, name),
        (Some(form), ["apps", node, name, "logs"]) => apps::logs(&ctx, node, name, &form).await,
        (None, ["audit"]) => audit::log(&ctx),
        (None, ["policy"]) => audit::policy(&ctx),
        (None, ["servers"]) => servers::list(&ctx),
        (Some(form), ["servers", name]) => pressed::server(&ctx, name, &form).await,
        (None, ["servers", name, "activity"]) => servers::activity(&ctx, name),
        (None, ["add-server"]) => servers::add(&ctx),
        (None, ["servers", name]) => servers::show(&ctx, name, query),
        (None, ["servers", name, "remove"]) => servers::removal_form(&ctx, name),
        (Some(form), ["servers", name, "remove"]) => servers::remove(&ctx, name, &form).await,
        (None, ["keys"]) => signing::page(&ctx, "", ""),
        (Some(form), ["keys"]) => signing::add(&ctx, &form).await,
        (Some(form), ["keys", "remove"]) => signing::remove(&ctx, &form).await,
        (None, ["people"]) => members::list(&ctx),
        (None, ["add-person"]) => members::add_form(&ctx),
        (Some(form), ["add-person"]) => members::add(&ctx, &form).await,
        (None, ["people", name]) => members::manage(&ctx, name),
        (Some(form), ["people", name, "package"]) => members::new_package(&ctx, name, &form).await,
        (Some(_), ["people", name, "reset"]) => members::reset(&ctx, name).await,
        (Some(form), ["people", name, "revoke"]) => members::revoke(&ctx, name, &form).await,
        // A download is taken once: a request for its headers alone must not take it.
        (None, ["download", token]) if *method == Method::GET => members::download(&ctx, token),
        (None, ["renew"]) => members::renew_offer(&ctx),
        (Some(_), ["renew"]) => members::renew(&ctx).await,
        _ => page(StatusCode::NOT_FOUND, errors::not_found(app)),
    }
}
