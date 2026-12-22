//! The refusals of C8 7.

use std::fmt;

use sw_docs::ErrorDoc;

/// Why a call was refused. Each has a status and a `code`, and the body of the answer is a `starwalk-error`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// 400 `bad_format`: the body, or the request, is not valid.
    BadFormat,
    /// 400 `bad_version`.
    BadVersion,
    /// 400 `bad_signature`.
    BadSignature,
    /// 401 `unauthorized`: no token, one that has ended, or one on another certificate.
    Unauthorized,
    /// 403 `forbidden`: the role does not allow it, or the key is not the caller's.
    Forbidden,
    /// 404 `not_found`.
    NotFound,
    /// 409 `conflict`: a signature already given, or a node name taken.
    Conflict,
    /// 413 `too_large`.
    TooLarge,
    /// 429 `rate`, with the seconds to wait.
    Rate(u32),
    /// 503 `busy`.
    Busy,
    /// 503 `node_offline`: the node has no session.
    NodeOffline,
    /// 504 `timeout`: a node did not answer a read in time.
    Timeout,
    /// 500 `internal`.
    Internal,
}

impl Fail {
    /// The HTTP status.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Fail::BadFormat | Fail::BadVersion | Fail::BadSignature => 400,
            Fail::Unauthorized => 401,
            Fail::Forbidden => 403,
            Fail::NotFound => 404,
            Fail::Conflict => 409,
            Fail::TooLarge => 413,
            Fail::Rate(_) => 429,
            Fail::Busy | Fail::NodeOffline => 503,
            Fail::Timeout => 504,
            Fail::Internal => 500,
        }
    }

    /// The `code` of the `starwalk-error`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Fail::BadFormat => "bad_format",
            Fail::BadVersion => "bad_version",
            Fail::BadSignature => "bad_signature",
            Fail::Unauthorized => "unauthorized",
            Fail::Forbidden => "forbidden",
            Fail::NotFound => "not_found",
            Fail::Conflict => "conflict",
            Fail::TooLarge => "too_large",
            Fail::Rate(_) => "rate",
            Fail::Busy => "busy",
            Fail::NodeOffline => "node_offline",
            Fail::Timeout => "timeout",
            Fail::Internal => "internal",
        }
    }

    /// The refusal of a code, for a reader that knows it. `rate` takes its `retry` from the document.
    #[must_use]
    pub fn of(code: &str, retry: Option<u32>) -> Option<Fail> {
        [
            Fail::BadFormat,
            Fail::BadVersion,
            Fail::BadSignature,
            Fail::Unauthorized,
            Fail::Forbidden,
            Fail::NotFound,
            Fail::Conflict,
            Fail::TooLarge,
            Fail::Rate(retry.unwrap_or(0)),
            Fail::Busy,
            Fail::NodeOffline,
            Fail::Timeout,
            Fail::Internal,
        ]
        .into_iter()
        .find(|fail| fail.code() == code)
    }

    /// The body of the answer: a `starwalk-error`. It never holds text from the caller.
    #[must_use]
    pub fn document(self) -> Vec<u8> {
        let doc = ErrorDoc {
            code: self.code().to_owned(),
            retry: match self {
                Fail::Rate(seconds) => Some(seconds),
                _ => None,
            },
        };
        // The codes are the form of one, so this does not fail. If it ever did, no body is better than a wrong one.
        doc.to_bytes().unwrap_or_default()
    }

    /// The refusal in a `starwalk-error`, or `None` when the bytes are not one.
    #[must_use]
    pub fn from_document(bytes: &[u8]) -> Option<Fail> {
        let doc = ErrorDoc::parse(bytes).ok()?;
        Fail::of(&doc.code, doc.retry)
    }
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Fail {}
