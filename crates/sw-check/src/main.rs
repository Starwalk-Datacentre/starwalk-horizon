//! `sw-check`: run the product's readers over files. A development tool, never released.
//!
//! `sw-check vectors [folder]` compares the product with the second reader's cases. The folder is
//! `tests/vectors` of this repository when none is given. Exit status 0 when every case agrees.
//!
//! `sw-check lines <file>` does the same with the cases of `sw-ref more`, one on each line.
//!
//! `sw-check refusals` shows the example intent accepted, and then refused once for each of the 21
//! reasons of C2 5. Exit status 0 when each gives its own code.
//!
//! `sw-check chain <node> <key file> <journal>` checks the receipts of a node's journal against
//! its report key, as `sw` will. Exit status 0 when the chain holds.
//!
//! `sw-check intent [--now <seconds>] <node> <policy> <intent> [<signature>]...` decides one intent
//! as a node with an empty state would. `sw-check bundle [--in-force <policy>] <node> <owner>
//! <policy> [<signature>]...` decides one bundle. Exit status 0 when accepted, 1 when not.

use std::fs::File;
use std::io::{BufReader, Write, stderr, stdout};
use std::path::PathBuf;
use std::process::ExitCode;

use sw_check::{apply, chain, refusals, vectors};

const USAGE: &str = "usage: sw-check vectors [folder]
       sw-check lines <file>
       sw-check refusals
       sw-check chain <node> <key file> <journal>
       sw-check intent [--now <seconds>] <node> <policy> <intent> [<signature>]...
       sw-check bundle [--in-force <policy>] <node> <owner> <policy> [<signature>]...";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["vectors"] => run_vectors(None),
        ["vectors", folder] => run_vectors(Some(folder)),
        ["lines", file] => run_lines(file),
        ["refusals"] => run_refusals(),
        ["chain", node, key, journal] => run_chain(node, key, journal),
        ["intent", rest @ ..] => report(apply::intent_from_files(rest)),
        ["bundle", rest @ ..] => report(apply::bundle_from_files(rest)),
        _ => usage(),
    }
}

/// Checks a journal. 0 when the chain holds, 1 when not, 2 when the files cannot be read.
fn run_chain(node: &str, key: &str, journal: &str) -> ExitCode {
    let checked = std::fs::read_to_string(key)
        .map_err(|e| format!("{key}: {e}"))
        .and_then(|key| {
            let journal = std::fs::read(journal).map_err(|e| format!("{journal}: {e}"))?;
            chain::check(node, &key, &journal)
        });
    match checked {
        Ok(found) => {
            let mut out = stdout().lock();
            for line in &found.lines {
                let _ = writeln!(out, "{line}");
            }
            if found.held {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(why) => {
            let _ = writeln!(stderr(), "{why}");
            ExitCode::from(2)
        }
    }
}

fn usage() -> ExitCode {
    let _ = writeln!(stderr(), "{USAGE}");
    ExitCode::from(2)
}

/// Prints what a decision said. Accepted is 0, anything else 1, and bad arguments 2.
fn report(answer: Result<apply::Answer, apply::Failed>) -> ExitCode {
    match answer {
        Ok(answer) => {
            let mut out = stdout().lock();
            for line in &answer.lines {
                let _ = writeln!(out, "{line}");
            }
            if answer.accepted {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(apply::Failed::Usage) => usage(),
        Err(error) => {
            let _ = writeln!(stderr(), "{error}");
            ExitCode::from(2)
        }
    }
}

fn run_refusals() -> ExitCode {
    let examples = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples");
    let table = match refusals::run(&examples) {
        Ok(table) => table,
        Err(error) => {
            let _ = writeln!(stderr(), "{}: {error}", examples.display());
            return ExitCode::from(2);
        }
    };
    let mut out = stdout().lock();
    for shown in &table {
        let marked = if shown.test_keys { " (test keys)" } else { "" };
        let _ = writeln!(out, "{:<20} {}{marked}", shown.got, shown.change);
    }
    if refusals::all_shown(&table) {
        let _ = writeln!(out, "accepted, and each of the 21 refusals of C2 5.");
        ExitCode::SUCCESS
    } else {
        let _ = writeln!(out, "something above is not what it was meant to be.");
        ExitCode::FAILURE
    }
}

fn run_vectors(folder: Option<&str>) -> ExitCode {
    let folder = folder.map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors"),
        PathBuf::from,
    );
    show(&folder.display().to_string(), vectors::run(&folder))
}

fn run_lines(file: &str) -> ExitCode {
    let report = File::open(file).and_then(|f| vectors::run_lines(BufReader::new(f)));
    show(file, report)
}

/// Prints what a run found. 0 when the two readers agree, 1 when not, 2 when `from` cannot be read.
fn show(from: &str, report: std::io::Result<vectors::Report>) -> ExitCode {
    let report = match report {
        Ok(report) => report,
        Err(error) => {
            let _ = writeln!(stderr(), "{from}: {error}");
            return ExitCode::from(2);
        }
    };
    let mut out = stdout().lock();
    for mismatch in &report.mismatches {
        let _ = writeln!(
            out,
            "differs: {}/{}: second reader `{}`, product `{}`",
            mismatch.group, mismatch.case, mismatch.expected, mismatch.got
        );
    }
    for case in &report.not_expressible {
        let _ = writeln!(out, "not read, the product cannot express it: {case}");
    }
    for group in &report.unknown {
        let _ = writeln!(out, "a group that sw-check does not know: {group}");
    }
    let later: usize = report.later.values().sum();
    let _ = writeln!(
        out,
        "{} cases read in {} groups, {} differ. {later} cases in {} groups wait for later steps.",
        report.total(),
        report.checked.len(),
        report.mismatches.len(),
        report.later.len()
    );
    if report.mismatches.is_empty() && report.unknown.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
