//! The rules of C10 that come after a document parses: which keys each verb of a call takes,
//! the rules of the state document and of the record of a node's serials, the reader of the two
//! fixed lines of a receipt, and the table of who may ask the issuer for what.

use std::collections::BTreeSet;

use crate::prim::sha256;
use crate::schemas::{HCALL, ICALL, NODESERIALS, NODESTATE};
use crate::text::{self, Doc, Refuse};
use crate::types;

/// The keys a verb takes: the ones it needs, and the ones it may also have (C10 4.2, 4.3, 8).
#[derive(Debug, Clone, Copy)]
pub struct VerbRule {
    /// The verb.
    pub verb: &'static str,
    /// Keys that must be there.
    pub required: &'static [&'static str],
    /// Keys that may be there.
    pub optional: &'static [&'static str],
}

const fn verb(
    verb: &'static str,
    required: &'static [&'static str],
    optional: &'static [&'static str],
) -> VerbRule {
    VerbRule {
        verb,
        required,
        optional,
    }
}

/// The verbs of the helper's two doors.
pub static HELPER_VERBS: [VerbRule; 10] = [
    verb("decide", &["kind"], &[]),
    verb("find", &["digest"], &[]),
    verb("receipts", &["epoch", "rseq"], &[]),
    verb("report", &["cert_expires"], &[]),
    verb("logs", &["id", "app"], &["lines", "since"]),
    verb("enrol-begin", &["node"], &["replace"]),
    verb("enrol-finish", &["owner"], &[]),
    verb("install-bundle", &[], &[]),
    verb("reload", &[], &[]),
    verb("key", &[], &[]),
];

/// The operations of the issuer.
pub static ISSUER_VERBS: [VerbRule; 6] = [
    verb("init", &["org", "address"], &[]),
    verb("issue-person", &["name"], &[]),
    verb("issue-node", &["node", "public_key"], &["serial"]),
    verb("revoke", &["kind", "who", "reason"], &["serial"]),
    verb("server-certs", &[], &[]),
    verb("export-keys", &["reason"], &[]),
];

/// The keys of the `OK` answer of a verb, where it has any. Nothing else is in the answer.
pub static HELPER_ANSWERS: [(&str, &[&str]); 1] = [("receipts", &["epoch", "rseq"])];
/// The keys of the `OK` answer of an issuer operation.
pub static ISSUER_ANSWERS: [(&str, &[&str]); 2] = [
    ("issue-person", &["serial", "digest", "passphrase"]),
    ("issue-node", &["serial"]),
];

/// The words that `reason` may be, for the operations that limit it.
const REASONS: [(&str, &[&str]); 2] = [
    (
        "revoke",
        &["revoked", "replaced", "lost", "left", "recovered"],
    ),
    ("export-keys", &["seal", "backup"]),
];

fn rule_for(rules: &'static [VerbRule], name: &str) -> Result<&'static VerbRule, Refuse> {
    rules
        .iter()
        .find(|r| r.verb == name)
        .ok_or(Refuse::bad("a verb that does not exist"))
}

fn meets(doc: &Doc, rule: &VerbRule) -> bool {
    let keys: BTreeSet<&str> = doc.top_keys().collect();
    rule.required.iter().all(|k| keys.contains(k))
        && keys
            .iter()
            .all(|k| rule.required.contains(k) || rule.optional.contains(k))
}

/// A call to the helper for one verb: it parses as `starwalk-hcall` and has exactly the keys of
/// the verb.
///
/// # Errors
///
/// `bad_format` and `bad_version`, and `too_large`.
pub fn check_hcall(raw: &[u8], name: &str) -> Result<Doc, Refuse> {
    let rule = rule_for(&HELPER_VERBS, name)?;
    let doc = text::check(raw, &HCALL)?;
    if !meets(&doc, rule) {
        return Err(Refuse::bad(
            "the keys of the call are not the keys of the verb",
        ));
    }
    Ok(doc)
}

/// A call to the issuer for one operation, with the rules of that operation: the reasons it
/// allows, and a `serial` that goes with `kind = person` and with nothing else.
///
/// # Errors
///
/// As for [`check_hcall`].
pub fn check_icall(raw: &[u8], name: &str) -> Result<Doc, Refuse> {
    let rule = rule_for(&ISSUER_VERBS, name)?;
    let doc = text::check(raw, &ICALL)?;
    if !meets(&doc, rule) {
        return Err(Refuse::bad(
            "the keys of the call are not the keys of the operation",
        ));
    }
    if let Some((_, words)) = REASONS.iter().find(|(n, _)| *n == name)
        && !doc.get("reason").is_some_and(|r| words.contains(&r))
    {
        return Err(Refuse::bad("a reason this operation does not allow"));
    }
    if name == "revoke" && (doc.get("kind") == Some("person")) != doc.has("serial") {
        return Err(Refuse::bad(
            "a serial goes with kind person and with nothing else",
        ));
    }
    Ok(doc)
}

fn answer_meets(doc: &Doc, answers: &[(&str, &[&str])], name: &str) -> bool {
    let want: BTreeSet<&str> = answers
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, keys)| keys.iter().copied().collect())
        .unwrap_or_default();
    doc.top_keys().collect::<BTreeSet<&str>>() == want
}

/// The first part of an `OK` answer of the helper: exactly the keys the verb answers with.
///
/// # Errors
///
/// As for [`check_hcall`].
pub fn check_hcall_answer(raw: &[u8], name: &str) -> Result<Doc, Refuse> {
    rule_for(&HELPER_VERBS, name)?;
    let doc = text::check(raw, &HCALL)?;
    // `reload` alone may say why the policy file cannot be used (C10 4.2).
    let says_why = name == "reload" && doc.top_keys().eq(["invalid"]);
    if !says_why && !answer_meets(&doc, &HELPER_ANSWERS, name) {
        return Err(Refuse::bad(
            "the keys of the answer are not the keys of the verb",
        ));
    }
    Ok(doc)
}

/// The first part of an `OK` answer of the issuer.
///
/// # Errors
///
/// As for [`check_hcall`].
pub fn check_icall_answer(raw: &[u8], name: &str) -> Result<Doc, Refuse> {
    rule_for(&ISSUER_VERBS, name)?;
    let doc = text::check(raw, &ICALL)?;
    if !answer_meets(&doc, &ISSUER_ANSWERS, name) {
        return Err(Refuse::bad(
            "the keys of the answer are not the keys of the operation",
        ));
    }
    Ok(doc)
}

/// The record of a node's serials (C10 8): `previous` and `previous_issued` go together, and the
/// previous serial is another one. The two dates are not compared.
///
/// # Errors
///
/// `bad_format`.
pub fn check_nodeserials(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &NODESERIALS)?;
    if doc.has("previous") != doc.has("previous_issued") {
        return Err(Refuse::bad("previous and previous_issued go together"));
    }
    if doc.has("previous") && doc.get("previous") == doc.get("serial") {
        return Err(Refuse::bad("previous must be another serial"));
    }
    Ok(doc)
}

/// Most app records in a state document (C10 6.1).
pub const MAX_APPS: usize = 200;
/// Most remembered intent ids in a state document (C10 6.1).
pub const MAX_SEEN: usize = 250;

/// The name of an app's system user: `swa-` and the first 16 hex characters of the SHA-256 of
/// the app's name (C9 9).
#[must_use]
pub fn user_of(app: &str) -> String {
    let digest = crate::prim::hex(&sha256(app.as_bytes()));
    format!("swa-{}", digest.get(..16).unwrap_or(""))
}

fn is_app_user(user: &str) -> bool {
    user.strip_prefix("swa-")
        .is_some_and(|h| types::is_hex(h, 16))
}

/// The state document and the rules the helper applies to it after it parses (C10 6.1).
///
/// # Errors
///
/// `too_large` for more records than the caps, `bad_format` for a rule that is broken.
pub fn check_nodestate(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &NODESTATE)?;
    let apps: Vec<_> = doc.sections_of("app").collect();
    if doc.has("bundle_version") != doc.has("bundle_digest") {
        return Err(Refuse::bad("bundle_version and bundle_digest go together"));
    }
    // C10 6.1: a remembered id names its section, so the name is an `id`.
    if doc
        .sections_of("seen")
        .any(|seen| !types::check(types::Ty::Id, &seen.name))
    {
        return Err(Refuse::bad("a remembered id that is not an id"));
    }
    let mut ports = BTreeSet::new();
    let mut users = BTreeSet::new();
    for app in apps {
        let open = ["open_id", "open_digest", "open_action"]
            .iter()
            .filter(|k| app.get(k).is_some())
            .count();
        if open != 0 && open != 3 {
            return Err(Refuse::bad("an open record that is not whole"));
        }
        if app.get("removed").is_some() && (app.get("port").is_some() || open != 0) {
            return Err(Refuse::bad("a removed app with a port or an open record"));
        }
        if let Some(port) = app.get("port")
            && (types::uint_value(port).is_none_or(|p| p < 1024) || !ports.insert(port))
        {
            return Err(Refuse::bad("a port under 1024, or a port used twice"));
        }
        let user = app.get("user").unwrap_or("");
        if !is_app_user(user) || !users.insert(user) {
            return Err(Refuse::bad(
                "a user name that is not swa- and 16 hex, or used twice",
            ));
        }
        // C10 6.1: the user comes from the app's name.
        if user != user_of(&app.name) {
            return Err(Refuse::bad("a user that the app's name does not give"));
        }
    }
    Ok(doc)
}

/// The two fixed lines of a receipt that the listener reads by position (C10 9.3, C6 5): the
/// `epoch` and the `rseq`. Lines 1 to 5 must lie in the first 512 bytes.
///
/// # Errors
///
/// `bad_format` for any difference.
pub fn receipt_position(receipt: &[u8]) -> Result<(u64, u64), Refuse> {
    let most = if receipt.starts_with(b"format = starwalk-receipt\nversion = 2\n") {
        65536
    } else {
        16384
    };
    if receipt.len() > most || !receipt.ends_with(b"\n") {
        return Err(Refuse::bad("not a receipt: size or the final LF"));
    }
    let head = receipt.get(..receipt.len().min(512)).unwrap_or(receipt);
    // Bytes and not text: nothing else of the receipt is read, so what it holds does not matter here.
    let mut lines = head.split(|c| *c == b'\n');
    let mut next = || lines.next().ok_or(Refuse::bad("fewer than five lines"));
    let (first, second, third, fourth, fifth) = (next()?, next()?, next()?, next()?, next()?);
    // the fifth line must be complete: there is an LF after it inside the first 512 bytes
    if head.iter().filter(|c| **c == b'\n').count() < 5 {
        return Err(Refuse::bad(
            "the five lines do not end in the first 512 bytes",
        ));
    }
    if first != b"format = starwalk-receipt"
        || !matches!(second, b"version = 1" | b"version = 2")
        || !third.starts_with(b"node = ")
    {
        return Err(Refuse::bad("the first three lines are not the fixed ones"));
    }
    let number = |line: &[u8], key: &str| {
        std::str::from_utf8(line)
            .ok()
            .and_then(|line| line.strip_prefix(key))
            .and_then(|rest| rest.strip_prefix(" = "))
            .and_then(types::uint_value)
            .ok_or(Refuse::bad("epoch or rseq is not a uint"))
    };
    Ok((number(fourth, "epoch")?, number(fifth, "rseq")?))
}

/// Who may ask the issuer for what, by socket and by the peer's user (C10 8).
pub static ISSUER_ALLOW: [(&str, &str, &[&str]); 4] = [
    (
        "issuer.sock",
        "swh-web",
        &["issue-person", "issue-node", "revoke"],
    ),
    ("issuer.sock", "swh-agent", &["issue-node"]),
    ("issuer-setup.sock", "swh-setup", &["init", "issue-person"]),
    (
        "issuer-root.sock",
        "root",
        &[
            "issue-person",
            "issue-node",
            "revoke",
            "server-certs",
            "export-keys",
        ],
    ),
];

/// May this user ask for this operation on this socket?
#[must_use]
pub fn issuer_allowed(socket: &str, user: &str, op: &str) -> bool {
    ISSUER_ALLOW
        .iter()
        .any(|(s, u, ops)| *s == socket && *u == user && ops.contains(&op))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Code;

    fn code<T>(r: Result<T, Refuse>) -> Code {
        r.err().unwrap().code
    }

    #[test]
    fn calls_meet_the_rules_of_their_verbs() {
        let report = b"format = starwalk-hcall\nversion = 1\ncert_expires = 1800195000\n";
        assert!(check_hcall(report, "report").is_ok());
        assert_eq!(code(check_hcall(report, "find")), Code::BadFormat);
        assert_eq!(
            code(check_hcall(
                b"format = starwalk-hcall\nversion = 1\n",
                "report"
            )),
            Code::BadFormat
        );
        assert!(check_hcall(b"format = starwalk-hcall\nversion = 1\n", "reload").is_ok());
        assert_eq!(code(check_hcall(report, "nope")), Code::BadFormat);
        let extra = [&report[..], b"node = app-1\n"].concat();
        assert_eq!(code(check_hcall(&extra, "report")), Code::BadFormat);
        let logs = b"format = starwalk-hcall\nversion = 1\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\napp = shop\nlines = 3\nsince = 1797603400\n";
        assert!(check_hcall(logs, "logs").is_ok());
    }

    #[test]
    fn revoke_and_reasons() {
        let person = b"format = starwalk-icall\nversion = 1\nserial = 3c7e9a1f5b2d48e0a6c1d9f4b7e2a053\nkind = person\nwho = admin-old\nreason = revoked\n";
        let node =
            b"format = starwalk-icall\nversion = 1\nkind = node\nwho = app-2\nreason = revoked\n";
        assert!(check_icall(person, "revoke").is_ok());
        assert!(check_icall(node, "revoke").is_ok());
        let node_with_serial = b"format = starwalk-icall\nversion = 1\nserial = 9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e\nkind = node\nwho = app-2\nreason = revoked\n";
        assert_eq!(
            code(check_icall(node_with_serial, "revoke")),
            Code::BadFormat
        );
        let person_without = b"format = starwalk-icall\nversion = 1\nkind = person\nwho = admin-old\nreason = revoked\n";
        assert_eq!(code(check_icall(person_without, "revoke")), Code::BadFormat);
        let export = b"format = starwalk-icall\nversion = 1\nreason = seal\n";
        assert!(check_icall(export, "export-keys").is_ok());
        let lost = b"format = starwalk-icall\nversion = 1\nreason = lost\n";
        assert_eq!(code(check_icall(lost, "export-keys")), Code::BadFormat);
    }

    #[test]
    fn answers_have_exactly_their_keys() {
        let ok = b"format = starwalk-hcall\nversion = 1\nepoch = 1797599000\nrseq = 2\n";
        assert!(check_hcall_answer(ok, "receipts").is_ok());
        assert_eq!(code(check_hcall_answer(ok, "find")), Code::BadFormat);
        assert!(check_hcall_answer(b"format = starwalk-hcall\nversion = 1\n", "find").is_ok());
        let node =
            b"format = starwalk-icall\nversion = 1\nserial = 5c1e7b4d0a93f2e86d1b3c5a7f409a02\n";
        assert!(check_icall_answer(node, "issue-node").is_ok());
        assert_eq!(
            code(check_icall_answer(node, "issue-person")),
            Code::BadFormat
        );
    }

    #[test]
    fn the_position_of_a_receipt() {
        let receipt = b"format = starwalk-receipt\nversion = 1\nnode = app-1\nepoch = 1797599000\nrseq = 2\nprev = x\n";
        assert_eq!(receipt_position(receipt).unwrap(), (1797599000, 2));
        for bad in [
            &b"format = starwalk-receipt\nversion = 1\nnode = app-1\nepoch = 1\nrseq = 02\nprev = x\n"[..],
            b"format = starwalk-receipt\nversion = 1\nnode = app-1\nrseq = 2\nepoch = 1\nprev = x\n",
            b"format = starwalk-receipt\nversion = 3\nnode = app-1\nepoch = 1\nrseq = 2\n",
            b"format = starwalk-report\nversion = 1\nnode = app-1\nepoch = 1\nrseq = 2\n",
            b"format = starwalk-receipt\nversion = 1\nname = app-1\nepoch = 1\nrseq = 2\n",
            b"format = starwalk-receipt\nversion = 1\nnode = app-1\nepoch = 1\nrseq = 2",
            b"format = starwalk-receipt\nversion = 1\nnode = app-1\nepoch = 4294967296\nrseq = 2\n",
            b"",
        ] {
            assert_eq!(code(receipt_position(bad)), Code::BadFormat);
        }
        // a long node line pushes the two lines past the first 512 bytes
        let long = format!(
            "format = starwalk-receipt\nversion = 1\nnode = {}\nepoch = 1\nrseq = 2\n",
            "a".repeat(500)
        );
        assert_eq!(code(receipt_position(long.as_bytes())), Code::BadFormat);
    }

    #[test]
    fn who_may_ask_the_issuer() {
        assert!(!issuer_allowed("issuer.sock", "swh-agent", "revoke"));
        assert!(issuer_allowed("issuer.sock", "swh-web", "issue-node"));
        assert!(!issuer_allowed("issuer.sock", "swh-web", "export-keys"));
        assert!(!issuer_allowed("issuer-root.sock", "root", "init"));
        assert!(issuer_allowed("issuer-setup.sock", "swh-setup", "init"));
        assert!(!issuer_allowed("issuer-setup.sock", "swh-web", "init"));
    }

    #[test]
    fn app_users_are_swa_and_sixteen_hex() {
        assert_eq!(user_of("shop"), "swa-8d9001d32c6a703d");
        assert_eq!(user_of("blog"), "swa-def53e95f1fc7a2a");
    }
}
