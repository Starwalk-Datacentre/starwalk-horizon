#![cfg(test)]
//! The product and the second reader agree on every case they both read (docs/phase1-plan.md
//! step 1.1): accept or refuse, the code, and the canonical bytes.

use std::path::PathBuf;

use sw_check::vectors::{self, LATER};

/// The cases that the product's interface cannot express, and why: the product takes a namespace
/// from the list of C1 6.1 only, and it has no call for a verb that does not exist. The frame
/// reader refuses such a verb by its type byte (step 1.2). A new one must be added here by hand.
const NOT_EXPRESSIBLE: [&str; 8] = [
    "hcall/verb-nothing-called-this",
    "hcall-2/verb-nothing-called-this",
    "icall/verb-nothing-called-this",
    "sshsig/valid-namespace-of-2772-bytes-in-a-file-of-4095-bytes",
    "sshsig/valid-namespace-of-2773-bytes-in-a-file-of-4099-bytes",
    "sshsig/wrong-namespace-empty",
    "sshsig/wrong-namespace-in-upper-case",
    "sshsig/wrong-namespace-one-letter-longer",
];

fn folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors")
}

#[test]
fn product_agrees_with_vectors() {
    let report = vectors::run(&folder()).unwrap();

    let differ: Vec<String> = report
        .mismatches
        .iter()
        .map(|m| {
            format!(
                "{}/{}: second reader `{}`, product `{}`",
                m.group, m.case, m.expected, m.got
            )
        })
        .collect();
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    assert!(
        report.unknown.is_empty(),
        "groups that sw-check does not know: {:?}",
        report.unknown
    );
    assert_eq!(report.not_expressible, NOT_EXPRESSIBLE);

    // Every group that is read has cases, so that an emptied folder cannot pass.
    assert!(report.checked.values().all(|n| *n > 0));
    assert_eq!(report.checked.len(), 55);
    assert!(report.total() > 3600, "{} cases", report.total());
    // And every group that waits for a later step is still on disk.
    assert_eq!(report.later.len(), LATER.len());
}

/// The cases of `sw-ref more` come as lines, and a verdict that is not the product's is shown.
#[test]
fn a_line_with_another_verdict_is_a_difference() {
    let hex = |text: &str| -> String { text.bytes().map(|b| format!("{b:02x}")).collect() };
    let order = hex("1.*\n1.10\n1.9\n");
    let line = |verdict: &str| format!("line-order in:{order} verdict:{}\n", hex(verdict));
    let lines = line("accept first\n") + &line("accept second\n");
    let report = vectors::run_lines(lines.as_bytes()).unwrap();
    assert_eq!(report.total(), 2);
    let differs: Vec<&str> = report.mismatches.iter().map(|m| m.case.as_str()).collect();
    assert_eq!(differs, ["line-2"]);
    let unknown = vectors::run_lines("another in:00 verdict:00\n".as_bytes()).unwrap();
    assert_eq!(unknown.unknown, ["another"]);
    for bad in [
        "line-order in:0",
        "line-order in:zz verdict:00",
        "line-order",
    ] {
        assert!(vectors::run_lines(bad.as_bytes()).is_err(), "{bad}");
    }
}
