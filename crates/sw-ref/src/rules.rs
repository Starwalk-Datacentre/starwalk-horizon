//! Rules of C5 and C6 that the field tables state in words and a schema cannot hold: the words
//! that `bye` may carry, what goes with what in an acknowledgement and in a read, and which keys
//! of a receipt belong to an intent only. A rule that is broken is `bad_format`.

use crate::schemas::{BYE, CONFIG, ERROR, PERSON, READ, WORKACK};
use crate::text::{self, Doc, Refuse};

/// The codes a `starwalk-bye` may carry (C5 5).
pub const BYE_CODES: [&str; 13] = [
    "bad_format",
    "bad_version",
    "too_large",
    "bad_signature",
    "unknown_signer",
    "busy",
    "rate",
    "denied",
    "replaced",
    "idle",
    "timeout",
    "shutdown",
    "internal",
];

/// The codes a `starwalk-workack` may carry with `refused` (C5 5).
pub const WORKACK_CODES: [&str; 4] = ["too_large", "bad_format", "busy", "internal"];

/// A `starwalk-bye`: its `code` is one of the words of C5 5.
///
/// # Errors
///
/// `bad_format`, `bad_version`, `too_large`.
pub fn check_bye(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &BYE)?;
    if !doc.get("code").is_some_and(|c| BYE_CODES.contains(&c)) {
        return Err(Refuse::bad("a code that bye does not carry"));
    }
    Ok(doc)
}

/// A `starwalk-workack`: a `code` with `refused` and only then, one of the four words of C5 5.
///
/// # Errors
///
/// `bad_format`, `bad_version`, `too_large`.
pub fn check_workack(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &WORKACK)?;
    match (doc.get("status"), doc.get("code")) {
        (Some("refused"), Some(code)) if !WORKACK_CODES.contains(&code) => {
            Err(Refuse::bad("a code that workack does not carry"))
        }
        (Some("refused"), None) => Err(Refuse::bad("refused without a code")),
        (Some("refused"), _) | (_, None) => Ok(doc),
        _ => Err(Refuse::bad("a code with a status that is not refused")),
    }
}

/// A `starwalk-config`: the local node is named only in single machine mode (C9 7).
///
/// # Errors
///
/// `bad_format`, `bad_version`, `too_large`.
pub fn check_config(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &CONFIG)?;
    if doc.has("node") && doc.get("mode") != Some("single") {
        return Err(Refuse::bad("a node is named in single machine mode only"));
    }
    Ok(doc)
}

/// A `starwalk-person`: the hash is argon2id (C9 8, C7 7.2).
///
/// # Errors
///
/// `bad_format`, `bad_version`, `too_large`.
pub fn check_person(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &PERSON)?;
    if !doc.get("hash").is_some_and(|h| h.starts_with("$argon2id$")) {
        return Err(Refuse::bad("a hash that is not argon2id"));
    }
    Ok(doc)
}

/// A `starwalk-read`: `app` with `logs` and only then, `lines` and `since` only with it (C5 5).
///
/// # Errors
///
/// `bad_format`, `bad_version`, `too_large`.
pub fn check_read(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &READ)?;
    if doc.get("kind") == Some("report") && (doc.has("app") || doc.has("lines") || doc.has("since"))
    {
        return Err(Refuse::bad("app, lines and since go with logs only"));
    }
    if doc.get("kind") == Some("logs") && !doc.has("app") {
        return Err(Refuse::bad("logs of no app"));
    }
    Ok(doc)
}

/// A `starwalk-error`: `retry` comes only with `rate` (C8 7).
///
/// # Errors
///
/// `bad_format`, `bad_version`, `too_large`.
pub fn check_error(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &ERROR)?;
    if doc.has("retry") && doc.get("code") != Some("rate") {
        return Err(Refuse::bad("retry goes with rate only"));
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Code;

    fn code(r: Result<Doc, Refuse>) -> Option<Code> {
        r.err().map(|e| e.code)
    }

    #[test]
    fn bye_carries_the_words_of_c5() {
        for word in BYE_CODES {
            let doc = format!("format = starwalk-bye\nversion = 1\ncode = {word}\n");
            assert_eq!(code(check_bye(doc.as_bytes())), None, "{word}");
        }
        let other = "format = starwalk-bye\nversion = 1\ncode = ok\n";
        assert_eq!(code(check_bye(other.as_bytes())), Some(Code::BadFormat));
    }

    #[test]
    fn workack_and_read_have_their_pairs() {
        let ack = |status: &str, code: &str| {
            let tail = if code.is_empty() {
                String::new()
            } else {
                format!("code = {code}\n")
            };
            format!(
                "format = starwalk-workack\nversion = 1\nid = 7k2f9qxm4a8b6c3d5e1g0h2j4n\nstatus = {status}\n{tail}"
            )
        };
        assert_eq!(code(check_workack(ack("received", "").as_bytes())), None);
        assert_eq!(code(check_workack(ack("refused", "busy").as_bytes())), None);
        assert_eq!(
            code(check_workack(ack("refused", "").as_bytes())),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(check_workack(ack("refused", "rate").as_bytes())),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(check_workack(ack("received", "busy").as_bytes())),
            Some(Code::BadFormat)
        );
        let read = |extra: &str, kind: &str| {
            format!(
                "format = starwalk-read\nversion = 1\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\nkind = {kind}\n{extra}"
            )
        };
        assert_eq!(code(check_read(read("", "report").as_bytes())), None);
        assert_eq!(
            code(check_read(read("app = shop\n", "report").as_bytes())),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(check_read(
                read("app = shop\nlines = 5\n", "logs").as_bytes()
            )),
            None
        );
        assert_eq!(
            code(check_read(read("", "logs").as_bytes())),
            Some(Code::BadFormat)
        );
    }
}
