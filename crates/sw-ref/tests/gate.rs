//! The gate of step 1.1 as tests: the program `sw-ref` run the way a person runs it. The worked
//! examples are made again byte for byte, the vectors on disk are the ones the program makes, and
//! both commands fail with status 1 when something differs.

// These files are tests: a failed unwrap is a failed test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sw-ref"))
        .args(args)
        .current_dir(repo())
        .output()
        .unwrap()
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sw-ref-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn files_below(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, rel: &str, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(base).unwrap().flatten() {
            let name = entry.file_name().to_str().unwrap().to_string();
            let path = format!("{rel}{name}");
            if entry.file_type().unwrap().is_dir() {
                walk(&entry.path(), &format!("{path}/"), out);
            } else {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, "", &mut out);
    out.sort();
    out
}

#[test]
fn examples_check_succeeds_on_the_committed_examples() {
    let out = run(&["examples", "--check"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(text(&out).contains("60 made again byte for byte, 0 differ, 0 missing, 0 not known"));
}

#[test]
fn examples_write_makes_the_committed_tree_in_another_folder() {
    let target = scratch("examples-write");
    let out = run(&["examples", "--write", target.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let committed = repo().join("docs").join("contracts").join("examples");
    let made = files_below(&target);
    assert_eq!(made, files_below(&committed));
    for path in &made {
        assert_eq!(
            std::fs::read(target.join(path)).unwrap(),
            std::fs::read(committed.join(path)).unwrap(),
            "{path}"
        );
    }
    std::fs::remove_dir_all(&target).unwrap();
}

#[test]
fn examples_check_says_which_files_differ_and_exits_1() {
    let copy = scratch("examples-copy");
    let committed = repo().join("docs").join("contracts").join("examples");
    for path in files_below(&committed) {
        let to = copy.join(&path);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(committed.join(&path), to).unwrap();
    }
    // one byte changed, one file removed, one file added
    let mut intent = std::fs::read(copy.join("intent")).unwrap();
    intent[40] ^= 1;
    std::fs::write(copy.join("intent"), intent).unwrap();
    std::fs::remove_file(copy.join("wire").join("hello")).unwrap();
    std::fs::write(copy.join("extra"), b"x").unwrap();
    let out = run(&["examples", "--check", "--from", copy.to_str().unwrap()]);
    let shown = text(&out);
    assert_eq!(out.status.code(), Some(1), "{shown}");
    assert!(shown.contains("differs: intent"), "{shown}");
    assert!(shown.contains("missing: wire/hello"), "{shown}");
    assert!(shown.contains("not known to sw-ref: extra"), "{shown}");
    std::fs::remove_dir_all(&copy).unwrap();
}

#[test]
fn examples_check_says_a_fixed_signature_that_does_not_verify() {
    let copy = scratch("examples-fixed");
    let committed = repo().join("docs").join("contracts").join("examples");
    for path in files_below(&committed) {
        let to = copy.join(&path);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(committed.join(&path), to).unwrap();
    }
    let mut sig = std::fs::read(copy.join("wire").join("report.sig")).unwrap();
    sig[100] = if sig[100] == b'A' { b'B' } else { b'A' };
    std::fs::write(copy.join("wire").join("report.sig"), sig).unwrap();
    let out = run(&["examples", "--check", "--from", copy.to_str().unwrap()]);
    let shown = text(&out);
    assert_eq!(out.status.code(), Some(1), "{shown}");
    assert!(
        shown.contains("fixed file failed its check: wire/report.sig"),
        "{shown}"
    );
    std::fs::remove_dir_all(&copy).unwrap();
}

#[test]
fn the_phase_0_checks_pass_and_print_their_counts() {
    let out = run(&["checks"]);
    let shown = text(&out);
    assert_eq!(out.status.code(), Some(0), "{shown}");
    assert!(shown.contains("0 failures"), "{shown}");
    assert!(
        shown.contains("mutations, batch D: 24000 mutations of 16 documents"),
        "{shown}"
    );
}

#[test]
fn vectors_on_disk_are_the_ones_the_program_makes() {
    let out = run(&["vectors", "--check"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
}

#[test]
fn vectors_check_exits_1_when_a_file_differs_is_missing_or_is_extra() {
    let copy = scratch("vectors-copy");
    let committed = repo().join("tests").join("vectors");
    for path in files_below(&committed) {
        if !path.contains('/') {
            continue;
        }
        let to = copy.join(&path);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(committed.join(&path), to).unwrap();
    }
    let first = files_below(&copy)[0].clone();
    std::fs::write(copy.join(&first), b"changed\n").unwrap();
    let second = files_below(&copy)[1].clone();
    std::fs::remove_file(copy.join(&second)).unwrap();
    std::fs::write(copy.join("intent").join("stray.in"), b"x").unwrap();
    let out = run(&["vectors", "--check", "--dir", copy.to_str().unwrap()]);
    let shown = text(&out);
    assert_eq!(out.status.code(), Some(1), "{shown}");
    assert!(shown.contains(&format!("differs: {first}")), "{shown}");
    assert!(shown.contains(&format!("missing: {second}")), "{shown}");
    assert!(
        shown.contains("not made by sw-ref: intent/stray.in"),
        "{shown}"
    );
    // and --write puts it right again
    let out = run(&["vectors", "--write", "--dir", copy.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        run(&["vectors", "--check", "--dir", copy.to_str().unwrap()])
            .status
            .code(),
        Some(0)
    );
    std::fs::remove_dir_all(&copy).unwrap();
}

#[test]
fn a_command_that_is_not_understood_exits_2() {
    assert_eq!(run(&[]).status.code(), Some(2));
    assert_eq!(run(&["examples"]).status.code(), Some(2));
    assert_eq!(run(&["examples", "--write"]).status.code(), Some(2));
    assert_eq!(run(&["nonsense"]).status.code(), Some(2));
}
