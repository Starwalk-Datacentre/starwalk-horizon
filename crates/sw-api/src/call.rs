//! The routes of C8 5: a method and a target in, one [`Call`] out. Anything else is a refusal.

use sw_text::Scalar;

use crate::Fail;

/// The default and the most lines of a logs call (C8 5).
pub const DEFAULT_LINES: u32 = 200;
/// The most lines of a logs call.
pub const MOST_LINES: u32 = 1000;

/// What a request asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call<'a> {
    /// `POST /api/v1/login`
    Login,
    /// `POST /api/v1/login/answer`
    LoginAnswer,
    /// `POST /api/v1/open`: the code of a link, for its session (C8 4.1).
    Open,
    /// `PUT /api/v1/keys`
    PutKeys,
    /// `GET /api/v1/proposals`
    Proposals,
    /// `POST /api/v1/proposals`: approvals that `sw` wrote.
    Send,
    /// `GET /api/v1/approvals/<digest>`: the text of an approval, by its SHA-256.
    Approval([u8; 32]),
    /// `GET /api/v1/proposals/<id>`
    Proposal(&'a str),
    /// `POST /api/v1/proposals/<id>/signature`
    Signature(&'a str),
    /// `GET /api/v1/nodes/<name>/report`
    Report(&'a str),
    /// `GET /api/v1/nodes/<name>/receipts?epoch=E&after=N`
    Receipts {
        /// The node.
        node: &'a str,
        /// The journal epoch.
        epoch: u32,
        /// The receipts after this `rseq`.
        after: u32,
    },
    /// `POST /api/v1/nodes/<name>/logs`. What is asked for stands in the body, so that a word that somebody looks for
    /// is in no address.
    Logs(&'a str),
    /// `POST /api/v1/nodes/<name>/facts`: the server finds something out.
    Facts(&'a str),
    /// `POST /api/v1/nodes/<name>/clicks`
    Click(&'a str),
    /// `GET /api/v1/nodes/<name>/apps/<app>/changes`: what the caller chose for this app on a page.
    Changes {
        /// The node.
        node: &'a str,
        /// The app.
        app: &'a str,
    },
    /// `GET /api/v1/nodes/<name>/apps/<app>/draft`
    Draft {
        /// The node.
        node: &'a str,
        /// The app.
        app: &'a str,
    },
    /// `PUT /api/v1/nodes/<name>/apps/<app>/draft`
    PutDraft {
        /// The node.
        node: &'a str,
        /// The app.
        app: &'a str,
    },
    /// `POST /api/v1/nodes/<name>/revoke`
    Revoke(&'a str),
    /// `POST /api/v1/nodes`, with `?replace=1` to enrol a name again.
    Enrol {
        /// Whether the name may be taken already.
        replace: bool,
    },
    /// `POST /api/v1/bundles`
    Bundle,
}

/// What a call carries as its body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    /// Nothing.
    None,
    /// One StarWalk document.
    Text,
    /// A list of parts.
    Parts,
}

impl Call<'_> {
    /// The body this call takes.
    #[must_use]
    pub const fn takes(&self) -> Body {
        match self {
            Call::Login
            | Call::Proposals
            | Call::Proposal(_)
            | Call::Approval(_)
            | Call::Report(_)
            | Call::Receipts { .. }
            | Call::Changes { .. }
            | Call::Draft { .. }
            | Call::Revoke(_) => Body::None,
            Call::Open | Call::PutKeys | Call::Logs(_) | Call::Facts(_) | Call::Click(_) => {
                Body::Text
            }
            Call::LoginAnswer
            | Call::Send
            | Call::Signature(_)
            | Call::PutDraft { .. }
            | Call::Enrol { .. }
            | Call::Bundle => Body::Parts,
        }
    }

    /// The most bytes of its body (C8 3).
    #[must_use]
    pub const fn most(&self) -> usize {
        match self {
            Call::Send => crate::MOST_SENDING,
            _ => crate::MOST_REQUEST,
        }
    }

    /// The method the call is made with.
    #[must_use]
    pub const fn method(&self) -> &'static str {
        match self {
            Call::Proposals
            | Call::Proposal(_)
            | Call::Approval(_)
            | Call::Report(_)
            | Call::Receipts { .. }
            | Call::Changes { .. }
            | Call::Draft { .. } => "GET",
            Call::PutKeys | Call::PutDraft { .. } => "PUT",
            _ => "POST",
        }
    }

    /// Whether the call needs a token. Signing in and the code of a link are how a person gets one, so those do not.
    #[must_use]
    pub const fn needs_token(&self) -> bool {
        !matches!(self, Call::Login | Call::LoginAnswer | Call::Open)
    }
}

/// A number the way C1 writes a `uint`: `0`, or digits with no leading zero, at most 4294967295.
fn uint(text: &str) -> Option<u32> {
    if text.is_empty() || text.len() > 10 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    text.parse().ok()
}

/// The pairs of a query, each key one of `allowed` and used once, with a value of letters and digits.
fn query<'a>(text: Option<&'a str>, allowed: &[&str]) -> Result<Vec<(&'a str, &'a str)>, Fail> {
    let Some(text) = text else {
        return Ok(Vec::new());
    };
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for pair in text.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Fail::BadFormat)?;
        let plain = !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric());
        if !allowed.contains(&key) || !plain || pairs.iter().any(|(k, _)| *k == key) {
            return Err(Fail::BadFormat);
        }
        pairs.push((key, value));
    }
    Ok(pairs)
}

fn value<'a>(pairs: &[(&'a str, &'a str)], key: &str) -> Option<&'a str> {
    pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

fn id(text: &str) -> Result<&str, Fail> {
    Scalar::Id.parse(text).map_err(|_| Fail::NotFound)?;
    Ok(text)
}

fn digest(text: &str) -> Result<[u8; 32], Fail> {
    let value = Scalar::Digest.parse(text).map_err(|_| Fail::NotFound)?;
    value.as_digest().copied().ok_or(Fail::Internal)
}

fn name(text: &str) -> Result<&str, Fail> {
    Scalar::Name.parse(text).map_err(|_| Fail::NotFound)?;
    Ok(text)
}

/// The call of a method and a request target.
///
/// # Errors
/// [`Fail::NotFound`] for a path or a method that is no route, or an id or name that is not one, and
/// [`Fail::BadFormat`] for a query that is not what the route takes.
pub fn route<'a>(method: &str, target: &'a str) -> Result<Call<'a>, Fail> {
    let (path, search) = match target.split_once('?') {
        Some((path, search)) => (path, Some(search)),
        None => (target, None),
    };
    let rest = path.strip_prefix("/api/v1/").ok_or(Fail::NotFound)?;
    let parts: Vec<&str> = rest.split('/').collect();
    let call = match (method, parts.as_slice()) {
        ("POST", ["login"]) => Call::Login,
        ("POST", ["login", "answer"]) => Call::LoginAnswer,
        ("POST", ["open"]) => Call::Open,
        ("PUT", ["keys"]) => Call::PutKeys,
        ("GET", ["proposals"]) => Call::Proposals,
        ("POST", ["proposals"]) => Call::Send,
        ("GET", ["proposals", given]) => Call::Proposal(id(given)?),
        ("POST", ["proposals", given, "signature"]) => Call::Signature(id(given)?),
        ("GET", ["approvals", given]) => Call::Approval(digest(given)?),
        ("GET", ["nodes", node, "report"]) => Call::Report(name(node)?),
        ("GET", ["nodes", node, "receipts"]) => {
            let pairs = query(search, &["epoch", "after"])?;
            let both = |key| value(&pairs, key).and_then(uint).ok_or(Fail::BadFormat);
            return Ok(Call::Receipts {
                node: name(node)?,
                epoch: both("epoch")?,
                after: both("after")?,
            });
        }
        ("POST", ["nodes", node, "logs"]) => Call::Logs(name(node)?),
        ("POST", ["nodes", node, "facts"]) => Call::Facts(name(node)?),
        ("POST", ["nodes", node, "clicks"]) => Call::Click(name(node)?),
        ("GET", ["nodes", node, "apps", app, "changes"]) => Call::Changes {
            node: name(node)?,
            app: name(app)?,
        },
        ("GET", ["nodes", node, "apps", app, "draft"]) => Call::Draft {
            node: name(node)?,
            app: name(app)?,
        },
        ("PUT", ["nodes", node, "apps", app, "draft"]) => Call::PutDraft {
            node: name(node)?,
            app: name(app)?,
        },
        ("POST", ["nodes", node, "revoke"]) => Call::Revoke(name(node)?),
        ("POST", ["nodes"]) => {
            let pairs = query(search, &["replace"])?;
            let replace = match value(&pairs, "replace") {
                None => false,
                Some("1") => true,
                Some(_) => return Err(Fail::BadFormat),
            };
            return Ok(Call::Enrol { replace });
        }
        ("POST", ["bundles"]) => Call::Bundle,
        _ => return Err(Fail::NotFound),
    };
    // A route that takes no query takes none.
    if search.is_some() {
        return Err(Fail::BadFormat);
    }
    Ok(call)
}

#[cfg(test)]
mod tests {
    use super::{Call, route};
    use crate::Fail;

    const ID: &str = "7k2f9qxm4a8b6c3d5e1g0h2j4n";

    #[test]
    fn every_route_of_c8_is_found() {
        fn get(t: &str) -> Result<Call<'_>, Fail> {
            route("GET", t)
        }
        fn post(t: &str) -> Result<Call<'_>, Fail> {
            route("POST", t)
        }
        assert_eq!(post("/api/v1/login"), Ok(Call::Login));
        assert_eq!(post("/api/v1/login/answer"), Ok(Call::LoginAnswer));
        assert_eq!(post("/api/v1/open"), Ok(Call::Open));
        assert_eq!(route("PUT", "/api/v1/keys"), Ok(Call::PutKeys));
        assert_eq!(get("/api/v1/proposals"), Ok(Call::Proposals));
        assert_eq!(post("/api/v1/proposals"), Ok(Call::Send));
        let one = format!("/api/v1/proposals/{ID}");
        assert_eq!(get(&one), Ok(Call::Proposal(ID)));
        let sign = format!("/api/v1/proposals/{ID}/signature");
        assert_eq!(post(&sign), Ok(Call::Signature(ID)));
        let approval = format!("/api/v1/approvals/sha256:{}", "0a".repeat(32));
        assert_eq!(get(&approval), Ok(Call::Approval([10; 32])));
        assert_eq!(get("/api/v1/nodes/app-1/report"), Ok(Call::Report("app-1")));
        assert_eq!(
            get("/api/v1/nodes/app-1/receipts?epoch=2&after=15"),
            Ok(Call::Receipts {
                node: "app-1",
                epoch: 2,
                after: 15
            })
        );
        assert_eq!(post("/api/v1/nodes/app-1/logs"), Ok(Call::Logs("app-1")));
        assert_eq!(post("/api/v1/nodes/app-1/facts"), Ok(Call::Facts("app-1")));
        assert_eq!(post("/api/v1/nodes/app-1/clicks"), Ok(Call::Click("app-1")));
        assert_eq!(
            post("/api/v1/nodes/app-1/revoke"),
            Ok(Call::Revoke("app-1"))
        );
        let (node, app) = ("app-1", "photos");
        let draft = "/api/v1/nodes/app-1/apps/photos/draft";
        assert_eq!(get(draft), Ok(Call::Draft { node, app }));
        assert_eq!(route("PUT", draft), Ok(Call::PutDraft { node, app }));
        assert_eq!(
            get("/api/v1/nodes/app-1/apps/photos/changes"),
            Ok(Call::Changes { node, app })
        );
        assert_eq!(post("/api/v1/nodes"), Ok(Call::Enrol { replace: false }));
        assert_eq!(
            post("/api/v1/nodes?replace=1"),
            Ok(Call::Enrol { replace: true })
        );
        assert_eq!(post("/api/v1/bundles"), Ok(Call::Bundle));
    }

    #[test]
    fn what_is_no_route_is_not_found_and_a_bad_query_is_bad_format() {
        // Another method, another prefix, a name that is not one, a trailing slash.
        assert_eq!(route("GET", "/api/v1/login"), Err(Fail::NotFound));
        assert_eq!(route("DELETE", "/api/v1/keys"), Err(Fail::NotFound));
        assert_eq!(route("GET", "/api/v1/open"), Err(Fail::NotFound));
        // The code stands in the body and never in an address.
        assert_eq!(route("POST", "/api/v1/open?code=a"), Err(Fail::BadFormat));
        assert_eq!(route("GET", "/api/v2/proposals"), Err(Fail::NotFound));
        assert_eq!(route("GET", "/proposals"), Err(Fail::NotFound));
        assert_eq!(route("GET", "/api/v1/proposals/"), Err(Fail::NotFound));
        assert_eq!(route("GET", "/api/v1/proposals/ABC"), Err(Fail::NotFound));
        // A digest has one form.
        let hex = "0a".repeat(32);
        for given in [
            hex.clone(),
            format!("sha256:{}", hex.to_uppercase()),
            format!("sha256:{hex}0"),
            format!("sha256%3A{hex}"),
            "sha256:".to_owned(),
            String::new(),
        ] {
            let path = format!("/api/v1/approvals/{given}");
            assert_eq!(route("GET", &path), Err(Fail::NotFound), "{given}");
        }
        assert_eq!(
            route("GET", "/api/v1/nodes/App-1/report"),
            Err(Fail::NotFound)
        );
        assert_eq!(
            route("GET", "/api/v1/nodes/a%2Fb/report"),
            Err(Fail::NotFound)
        );
        // A query: a route with none takes none, and the others take only what they name, once.
        assert_eq!(route("GET", "/api/v1/proposals?x=1"), Err(Fail::BadFormat));
        assert_eq!(route("GET", "/api/v1/proposals?"), Err(Fail::BadFormat));
        assert_eq!(
            route("GET", "/api/v1/nodes/n/receipts?epoch=1"),
            Err(Fail::BadFormat),
            "after is missing"
        );
        assert_eq!(
            route("GET", "/api/v1/nodes/n/receipts?epoch=1&epoch=1&after=0"),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            route("GET", "/api/v1/nodes/n/receipts?epoch=01&after=0"),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            route("GET", "/api/v1/nodes/n/receipts?epoch=4294967296&after=0"),
            Err(Fail::BadFormat)
        );
        // What is asked of a log never stands in the address.
        assert_eq!(
            route("POST", "/api/v1/nodes/n/logs?find=x"),
            Err(Fail::BadFormat)
        );
        assert_eq!(route("GET", "/api/v1/nodes/n/logs"), Err(Fail::NotFound));
        assert_eq!(route("GET", "/api/v1/nodes/n/facts"), Err(Fail::NotFound));
        assert_eq!(
            route("GET", "/api/v1/nodes/n/apps/a/logs"),
            Err(Fail::NotFound)
        );
        // A list of changes comes from a page and never from outside. A name is a name.
        for (method, target) in [
            ("PUT", "/api/v1/nodes/n/apps/a/changes"),
            ("POST", "/api/v1/nodes/n/apps/a/changes"),
            ("DELETE", "/api/v1/nodes/n/apps/a/changes"),
            ("POST", "/api/v1/nodes/n/apps/a/draft"),
            ("GET", "/api/v1/nodes/n/apps/A/changes"),
            ("GET", "/api/v1/nodes/N/apps/a/changes"),
            ("GET", "/api/v1/nodes/n/apps/A/draft"),
            ("PUT", "/api/v1/nodes/N/apps/a/draft"),
            ("GET", "/api/v1/nodes/n/apps//changes"),
        ] {
            assert_eq!(route(method, target), Err(Fail::NotFound), "{target}");
        }
        let of_whom = "/api/v1/nodes/n/apps/a/changes?by=admin-ops";
        assert_eq!(route("GET", of_whom), Err(Fail::BadFormat));
        assert_eq!(
            route("POST", "/api/v1/nodes?replace=2"),
            Err(Fail::BadFormat)
        );
        assert_eq!(
            route("POST", "/api/v1/nodes?replace=1&x=1"),
            Err(Fail::BadFormat)
        );
    }
}
