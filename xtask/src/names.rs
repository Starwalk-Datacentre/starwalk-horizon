//! Every test and fuzz target that the contracts name must exist (docs/phase1-plan.md section 14).
//! This replaces tests/rust/names.sh and gives the same answers.
//!
//! The table is tests/rust/names.tsv: contract, name, step, kind (`test` or `fuzz`). A fuzz target
//! is the file fuzz/fuzz_targets/<name>.rs. A test is a `#[test]` function with that name somewhere
//! under crates/, except in the second reader (crates/sw-ref): its tests do not count for the product.
//!
//! A step is `1.N`, a step of docs/phase1-plan.md, or `2.N`, part N of docs/plan-0.2.0.md. `--step 2.1` requires
//! only the names of that part and of everything before it. `--report` lists nothing and exits 0 whatever is
//! missing.

use crate::out::{after, before, say, warn};
use std::fs;
use std::path::Path;

/// The version of the work and the step in it. All steps of 1 come before those of 2.
type Step = (u32, u32);

struct Row {
    contract: String,
    name: String,
    step: Step,
    step_text: String,
    fuzz: bool,
}

pub(crate) fn run(args: &[String]) -> u8 {
    let mut upto = (u32::MAX, u32::MAX);
    let mut report = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--report" => report = true,
            "--step" => match args.next().and_then(|s| step_number(s)) {
                Some(n) => upto = n,
                None => return usage(),
            },
            _ => return usage(),
        }
    }
    let table = match fs::read_to_string("tests/rust/names.tsv") {
        Ok(t) => t,
        Err(e) => {
            warn(&format!("cannot read tests/rust/names.tsv: {e}"));
            return 2;
        }
    };
    let rows = match parse_table(&table) {
        Ok(rows) => rows,
        Err(why) => {
            warn(&format!("tests/rust/names.tsv: {why}"));
            return 2;
        }
    };
    let mut sources = Vec::new();
    collect_sources(Path::new("crates"), &mut sources);

    let (mut checked, mut present, mut missing) = (0usize, 0usize, 0usize);
    for row in rows.iter().filter(|r| r.step <= upto) {
        checked += 1;
        let found = if row.fuzz {
            Path::new("fuzz/fuzz_targets")
                .join(format!("{}.rs", row.name))
                .is_file()
        } else {
            sources.iter().any(|text| has_fn(text, &row.name))
        };
        if found {
            present += 1;
        } else {
            missing += 1;
            if !report {
                say(&format!(
                    "missing: {} {} (step {}, {})",
                    row.contract,
                    row.name,
                    row.step_text,
                    if row.fuzz { "fuzz" } else { "test" }
                ));
            }
        }
    }
    say(&format!(
        "named tests: {checked} required, {present} present, {missing} missing"
    ));
    u8::from(!report && missing > 0)
}

fn usage() -> u8 {
    warn("usage: cargo xtask names [--step 1.N|2.N] [--report]");
    64
}

/// `1.4` is step 4 of the first plan, and `2.1` part 1 of the second. Anything else is not a step.
fn step_number(text: &str) -> Option<Step> {
    let (plan, step) = text.split_once('.')?;
    let plan = plan.parse().ok().filter(|plan| matches!(plan, 1 | 2))?;
    Some((plan, step.parse().ok()?))
}

fn parse_table(table: &str) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    for (number, line) in table.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [contract, name, step, kind] = fields.as_slice() else {
            return Err(format!("line {}: expected 4 columns", number + 1));
        };
        let step_value =
            step_number(step).ok_or_else(|| format!("line {}: bad step {step:?}", number + 1))?;
        let fuzz = match *kind {
            "fuzz" => true,
            "test" => false,
            other => return Err(format!("line {}: bad kind {other:?}", number + 1)),
        };
        rows.push(Row {
            contract: (*contract).to_string(),
            name: (*name).to_string(),
            step: step_value,
            step_text: (*step).to_string(),
            fuzz,
        });
    }
    Ok(rows)
}

/// The text of every `.rs` file below `dir`, except the second reader. Symbolic links are skipped.
fn collect_sources(dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.ends_with("crates/sw-ref") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            collect_sources(&path, out);
        } else if meta.is_file()
            && path.extension().is_some_and(|e| e == "rs")
            && let Ok(text) = fs::read_to_string(&path)
        {
            out.push(text);
        }
    }
}

/// `fn`, white space, the name, optional white space, then `(`.
/// Whether the function that starts at the end of `head` has `#[test]` among the lines of attributes and
/// comments above it.
fn is_test(head: &str) -> bool {
    head.lines()
        .rev()
        .skip(1)
        .map(str::trim)
        .take_while(|line| line.starts_with("#[") || line.starts_with("//") || line.is_empty())
        .any(|line| line == "#[test]")
}

fn has_fn(text: &str, name: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = after(text, from).find(name) {
        let start = from + rel;
        let head = before(text, start);
        let trimmed = head.trim_end();
        let spaced = trimmed.len() < head.len();
        let opens = after(text, start + name.len())
            .trim_start()
            .starts_with('(');
        if spaced && opens && trimmed.ends_with("fn") && is_test(before(text, start)) {
            return true;
        }
        from = start + 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{has_fn, parse_table, step_number};

    #[test]
    fn functions_are_found_by_name() {
        assert!(has_fn("#[test]\nfn text_roundtrip() {}", "text_roundtrip"));
        assert!(has_fn(
            "    #[test]\n    /// Both ways.\n    #[cfg(unix)]\n    fn   text_roundtrip  () {}",
            "text_roundtrip"
        ));
        // A function that is not a test does not count, also after one that is.
        assert!(!has_fn("pub fn text_roundtrip(x: u8) {}", "text_roundtrip"));
        assert!(!has_fn(
            "#[test]\nfn a() {\n}\n\nfn text_roundtrip() {}",
            "text_roundtrip"
        ));
        assert!(!has_fn("fn text_roundtrip_more() {}", "text_roundtrip"));
        assert!(!has_fn("fn not_text_roundtrip() {}", "text_roundtrip"));
        assert!(!has_fn("let text_roundtrip = 1;", "text_roundtrip"));
        assert!(!has_fn("fntext_roundtrip()", "text_roundtrip"));
    }

    #[test]
    fn steps() {
        assert_eq!(step_number("1.4"), Some((1, 4)));
        assert_eq!(step_number("2.1"), Some((2, 1)));
        assert!(step_number("1.10") < step_number("2.1"));
        for bad in ["1.", ".1", "1", "3.1", "0.1", "1.1.1", "", "2"] {
            assert_eq!(step_number(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_table() {
        let rows =
            parse_table("# a comment\n\nC1\ttext_parse\t1.1\tfuzz\nC1\ttext_types\t1.1\ttest\n")
                .unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].fuzz && !rows[1].fuzz);
        assert!(parse_table("C1\ttext_parse\t1.1\n").is_err());
        assert!(parse_table("C1\ttext_parse\tsoon\tfuzz\n").is_err());
        assert!(parse_table("C1\ttext_parse\t1.1\tother\n").is_err());
    }
}
