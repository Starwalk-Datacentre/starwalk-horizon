//! The caps on the number of sections that C6 and C7 state for their documents: at most 200
//! apps in a report, at most 8 signature sections in a receipt and at most 300 entries in the
//! denylist. A cap that is passed is `too_large`: a limit was passed (C1 7). And the rules of the
//! receipt: `rseq` is at least 1, `ref`, `app` and `generation` belong to an intent only, `code` and
//! the `result` of a signature are words of closed lists, and the signatures are numbered from 1.

use crate::schemas::{DENYLIST, RECEIPT, REPORT};
use crate::text::{self, Doc, Refuse};

/// Most `[app]` sections in a report (C6 6).
pub const MAX_REPORT_APPS: usize = 200;
/// Most `[signature]` sections in a receipt (C6 5).
pub const MAX_RECEIPT_SIGNATURES: usize = 8;
/// Most `[serial]` entries in the denylist (C7 10).
pub const MAX_DENYLIST_ENTRIES: usize = 300;

/// A report: parses under C6 6, with at most 200 apps.
///
/// # Errors
///
/// `too_large`, `bad_format`, `bad_version`.
pub fn check_report(raw: &[u8]) -> Result<Doc, Refuse> {
    text::check(raw, &REPORT)
}

/// A receipt: parses under C6 5, with at most 8 signature sections and the rules above.
///
/// # Errors
///
/// `too_large`, `bad_format`, `bad_version`.
pub fn check_receipt(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &RECEIPT)?;
    if doc
        .get("rseq")
        .and_then(crate::types::uint_value)
        .is_none_or(|n| n < 1)
    {
        return Err(Refuse::bad("rseq is at least 1"));
    }
    if doc.get("kind") != Some("intent")
        && (doc.has("ref") || doc.has("app") || doc.has("generation"))
    {
        return Err(Refuse::bad(
            "ref, app and generation are for an intent only",
        ));
    }
    let refusal = is_refusal_of_version_1;
    if !doc
        .get("code")
        .is_some_and(|code| code == "ok" || refusal(code) || ENDINGS.contains(&code))
    {
        return Err(Refuse::bad("a code that no receipt has"));
    }
    for (n, signature) in (1..).zip(doc.sections_of("signature")) {
        if signature.name != format!("{n}") {
            return Err(Refuse::bad("the signatures are numbered from 1"));
        }
        if !signature
            .get("result")
            .is_some_and(|r| r == "counted" || r == "verified" || refusal(r))
        {
            return Err(Refuse::bad("a result that no signature has"));
        }
    }
    Ok(doc)
}

/// A refusal code that a receipt of version 1 may have. Version 2 has these and more.
#[must_use]
pub fn is_refusal_of_version_1(code: &str) -> bool {
    REFUSALS.iter().any(|(_, codes)| codes.contains(&code))
}

/// The refusal codes, by the contract that names them.
const REFUSALS: [(&str, &[&str]); 3] = [
    (
        "C1 7",
        &[
            "too_large",
            "bad_format",
            "bad_version",
            "bad_signature",
            "unknown_signer",
            "expired",
            "not_yet",
            "clock",
            "busy",
            "internal",
        ],
    ),
    (
        "C2 5",
        &[
            "key_type_denied",
            "wrong_node",
            "unknown_environment",
            "wrong_environment",
            "touch_required",
            "verify_required",
            "scope_denied",
            "not_enough_signers",
            "replayed",
            "old_generation",
            "generation_gap",
            "state_lost",
            "policy_denied",
        ],
    ),
    ("C4 5", &["old_version", "power_widened"]),
];

/// The codes of a receipt of version 1 for something that was not refused and did not go well, or that
/// happened on the node itself (C6 5 and 5.1).
const ENDINGS: [&str; 7] = [
    "health_failed",
    "pull_failed",
    "digest_mismatch",
    "start_failed",
    "journal_reset",
    "policy_changed",
    "interrupted",
];

/// The denylist: parses under C7 10, with at most 300 entries, each serial 32 lowercase hex characters, and no
/// serial twice.
///
/// # Errors
///
/// `too_large`, `bad_format`, `bad_version`.
pub fn check_denylist(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &DENYLIST)?;
    let mut seen: Vec<&str> = Vec::new();
    for entry in doc.sections_of("serial") {
        // C7 4 writes a serial as 32 lowercase hex characters, and C7 10 lists each one for an entry.
        let hex = entry.name.len() == 32
            && entry
                .name
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !hex {
            return Err(Refuse::bad("a serial is 32 lowercase hex characters"));
        }
        // The text is silent on a serial that is there twice. Both readers take the stricter reading.
        if seen.contains(&entry.name.as_str()) {
            return Err(Refuse::bad("a serial is there twice"));
        }
        seen.push(&entry.name);
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Code;

    #[test]
    fn denylist_at_300_and_301() {
        let make = |n: usize| {
            let mut text =
                String::from("format = starwalk-denylist\nversion = 1\nupdated = 1797603000\n");
            for i in 0..n {
                text.push_str(&format!(
                    "\n[serial {i:032x}]\nkind = node\nwho = app-2\ntime = 1797500000\nreason = replaced\n"
                ));
            }
            text.into_bytes()
        };
        assert!(check_denylist(&make(300)).is_ok());
        assert_eq!(check_denylist(&make(301)).unwrap_err().code, Code::TooLarge);
    }

    #[test]
    fn receipt_signature_sections() {
        let make = |n: usize| {
            let mut text = format!(
                "format = starwalk-receipt\nversion = 1\nnode = app-1\nepoch = 1\nrseq = 1\nprev = sha256:{0}\ntime = 1\nkind = bundle\ndigest = sha256:{0}\nresult = installed\ncode = ok\npolicy_version = 1\n",
                "0".repeat(64)
            );
            for i in 1..=n {
                text.push_str(&format!(
                    "\n[signature {i}]\nkey = SHA256:{}\nresult = counted\n",
                    "A".repeat(43)
                ));
            }
            text.into_bytes()
        };
        assert!(check_receipt(&make(8)).is_ok());
        assert_eq!(check_receipt(&make(9)).unwrap_err().code, Code::TooLarge);
    }
}
