//! What a request gets (plan section 4). The parser is hyper's. Ours are the checks that hyper does not make,
//! the security headers, and until sign in comes (step 1.4c) one page that says where this is.

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};

use crate::door::Client;

/// Nothing is loaded from anywhere else, and nothing frames a page (plan section 4).
const POLICY: &str = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; \
form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

fn respond(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
        (header::CONTENT_SECURITY_POLICY, POLICY),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

/// The answer to a request of a client that the door lets in.
pub(crate) fn answer<B>(request: &Request<B>, _client: &Client) -> Response<Full<Bytes>> {
    // hyper reads a chunked body, and this server takes none: a length is named, or there is no body.
    if request.headers().contains_key(header::TRANSFER_ENCODING) {
        return respond(StatusCode::BAD_REQUEST, "bad request\n");
    }
    if request.method() == Method::POST && !request.headers().contains_key(header::CONTENT_LENGTH) {
        return respond(StatusCode::LENGTH_REQUIRED, "length required\n");
    }
    match (request.method(), request.uri().path()) {
        (&Method::GET, "/") => respond(StatusCode::OK, "StarWalk Horizon\n"),
        _ => respond(StatusCode::NOT_FOUND, "not found\n"),
    }
}
