//! A program that uses the vectors, in the way the README of `tests/vectors/` describes: read the
//! files of each case, work out the verdict, and compare it with `<case>.verdict`. It uses the
//! same function as the generator, `sw_ref::vectors::evaluate::evaluate`, and so it shows that the
//! files on disk are enough to give every verdict.

// These files are tests: a failed unwrap is a failed test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sw_ref::vectors::evaluate::{Files, evaluate};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("vectors")
}

/// The cases of one group: name, and files by extension.
fn cases_of(group: &Path) -> BTreeMap<String, Files> {
    let mut cases: BTreeMap<String, Files> = BTreeMap::new();
    for entry in std::fs::read_dir(group).unwrap().flatten() {
        let file = entry.file_name().to_str().unwrap().to_string();
        let (name, ext) = file.rsplit_once('.').unwrap();
        cases
            .entry(name.to_string())
            .or_default()
            .insert(ext.to_string(), std::fs::read(entry.path()).unwrap());
    }
    cases
}

#[test]
fn every_case_on_disk_gives_the_verdict_it_names() {
    let mut count = 0usize;
    let mut wrong = Vec::new();
    for group in std::fs::read_dir(vectors()).unwrap().flatten() {
        if !group.file_type().unwrap().is_dir() {
            continue;
        }
        let group_name = group.file_name().to_str().unwrap().to_string();
        for (name, files) in cases_of(&group.path()) {
            let stored = files.get("verdict").expect("a case without a verdict");
            // one line, ending in LF
            let stored = std::str::from_utf8(stored).unwrap();
            assert!(
                stored.ends_with('\n') && stored.matches('\n').count() == 1,
                "{group_name}/{name}"
            );
            if evaluate(&group_name, &files) != stored.trim_end_matches('\n') {
                wrong.push(format!("{group_name}/{name}"));
            }
            count += 1;
        }
    }
    assert!(count > 1000, "only {count} cases on disk");
    assert!(wrong.is_empty(), "{wrong:?}");
}

#[test]
fn the_whole_set_is_small_enough() {
    fn size(dir: &Path) -> u64 {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| {
                let meta = e.metadata().unwrap();
                if meta.is_dir() {
                    size(&e.path())
                } else {
                    meta.len()
                }
            })
            .sum()
    }
    assert!(size(&vectors()) <= sw_ref::vectors::MAX_TOTAL_BYTES as u64);
}
