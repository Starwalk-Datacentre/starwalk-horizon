//! The test vectors: plain files that any implementation can use.
//!
//! `tests/vectors/<group>/<case>.in` is the input bytes exactly, and `<case>.verdict` is one line:
//! `accept sha256:<64 hex of the canonical bytes>` or `refuse <code>`. A few groups need more
//! than one input, and then the case has more files, named by their extension. `tests/vectors/README.md`
//! says which. This module makes the set, writes it, and checks that what is on disk is what it
//! makes. Every verdict is the answer of this crate's own reader.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use crate::prim::{hex, sha256};
use crate::text::Refuse;

mod approval_cases;
mod changes_cases;
pub mod docs;
pub mod ecdsa_cases;
pub mod evaluate;
mod facts_cases;
pub mod frame_cases;
mod lookup_cases;
pub mod more;
pub mod mutations;
pub mod sig_cases;
pub mod text_cases;
pub mod v2_cases;

/// The most bytes the whole set may take. It was 2 MiB before revision 23 added a dozen formats.
pub const MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// One case: the files that make it, by extension, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    /// The group, which is the folder.
    pub group: String,
    /// The name of the case, the start of each file name.
    pub name: String,
    /// The files: extension without the dot, and the bytes. Always holds `verdict`.
    pub files: BTreeMap<String, Vec<u8>>,
}

/// All the cases.
#[derive(Debug, Clone, Default)]
pub struct Set {
    /// The cases, in the order they were made.
    pub cases: Vec<Case>,
}

impl Set {
    /// Adds a case. `verdict` is the one line, without the LF.
    pub fn add(&mut self, group: &str, name: &str, files: Vec<(&str, Vec<u8>)>, verdict: &str) {
        let mut map: BTreeMap<String, Vec<u8>> = files
            .into_iter()
            .map(|(ext, bytes)| (ext.to_string(), bytes))
            .collect();
        map.insert("verdict".to_string(), format!("{verdict}\n").into_bytes());
        self.cases.push(Case {
            group: group.to_string(),
            name: name.to_string(),
            files: map,
        });
    }

    /// How many cases each group has, sorted by group.
    #[must_use]
    pub fn counts(&self) -> BTreeMap<&str, usize> {
        let mut counts = BTreeMap::new();
        for c in &self.cases {
            *counts.entry(c.group.as_str()).or_insert(0) += 1;
        }
        counts
    }

    /// The number of bytes in all the files.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.cases
            .iter()
            .flat_map(|c| c.files.values())
            .map(Vec::len)
            .sum()
    }

    /// Every file, as its path below the vectors folder and its bytes.
    #[must_use]
    pub fn files(&self) -> BTreeMap<String, &[u8]> {
        let mut out = BTreeMap::new();
        for c in &self.cases {
            for (ext, bytes) in &c.files {
                out.insert(format!("{}/{}.{ext}", c.group, c.name), bytes.as_slice());
            }
        }
        out
    }

    /// Are the names good, and unique inside their group? Returns what is wrong, if anything.
    #[must_use]
    pub fn problems(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut bad = Vec::new();
        let good = |s: &str| {
            !s.is_empty()
                && s.len() <= 100
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                && !s.starts_with('-')
        };
        for c in &self.cases {
            if !good(&c.group) || !good(&c.name) {
                bad.push(format!(
                    "a name that is not allowed: {}/{}",
                    c.group, c.name
                ));
            }
            if !seen.insert((c.group.clone(), c.name.clone())) {
                bad.push(format!("a case made twice: {}/{}", c.group, c.name));
            }
        }
        if self.total_bytes() > MAX_TOTAL_BYTES {
            bad.push(format!(
                "the set is {} bytes, over 4 MiB",
                self.total_bytes()
            ));
        }
        bad
    }
}

/// The verdict line of a document that was read.
#[must_use]
pub fn verdict(result: &Result<Vec<u8>, Refuse>) -> String {
    match result {
        Ok(canonical) => format!("accept sha256:{}", hex(&sha256(canonical))),
        Err(e) => format!("refuse {}", e.code.as_str()),
    }
}

/// What differs between a set and a folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// Files that are on disk and byte for byte what the set makes.
    pub same: usize,
    /// Files that are on disk and different.
    pub differ: Vec<String>,
    /// Files the set makes that are not on disk.
    pub missing: Vec<String>,
    /// Files on disk that the set does not make.
    pub extra: Vec<String>,
}

impl Diff {
    /// Nothing differs.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.differ.is_empty() && self.missing.is_empty() && self.extra.is_empty()
    }
}

/// The files of `dir` that belong to the set: below a group folder, with a known kind of name.
/// `README.md` at the top is not one.
fn files_on_disk(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(groups) = std::fs::read_dir(dir) else {
        return out;
    };
    for group in groups.flatten() {
        let Some(g) = group.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if g.starts_with('.') || !group.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(files) = std::fs::read_dir(group.path()) else {
            continue;
        };
        for file in files.flatten() {
            if let Some(f) = file.file_name().to_str()
                && !f.starts_with('.')
            {
                out.push(format!("{g}/{f}"));
            }
        }
    }
    out.sort();
    out
}

/// Compares the set with the folder.
#[must_use]
pub fn compare(dir: &Path, set: &Set) -> Diff {
    let mut diff = Diff::default();
    let made = set.files();
    for (path, bytes) in &made {
        match std::fs::read(dir.join(path)) {
            Ok(on_disk) if on_disk == *bytes => diff.same += 1,
            Ok(_) => diff.differ.push(path.clone()),
            Err(_) => diff.missing.push(path.clone()),
        }
    }
    for path in files_on_disk(dir) {
        if !made.contains_key(&path) {
            diff.extra.push(path);
        }
    }
    diff
}

/// Writes the set into `dir`, makes the folder match it exactly, and removes the files of the
/// set that are no longer made. Returns the number of files written and removed.
///
/// # Errors
///
/// The error of the first write that fails.
pub fn write(dir: &Path, set: &Set) -> io::Result<(usize, usize)> {
    let made = set.files();
    let mut removed = 0usize;
    for path in files_on_disk(dir) {
        if !made.contains_key(&path) {
            std::fs::remove_file(dir.join(&path))?;
            removed += 1;
        }
    }
    let mut written = 0usize;
    for (path, bytes) in &made {
        let file = dir.join(path);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if std::fs::read(&file).ok().as_deref() != Some(*bytes) {
            std::fs::write(&file, bytes)?;
            written += 1;
        }
    }
    Ok((written, removed))
}

/// Where `tests/vectors` is: below the current folder or one of its parents, or next to this
/// crate.
#[must_use]
pub fn locate() -> Option<std::path::PathBuf> {
    let relative = Path::new("tests").join("vectors");
    let mut here = std::env::current_dir().ok();
    while let Some(dir) = here {
        let candidate = dir.join(&relative);
        if candidate.is_dir() {
            return Some(candidate);
        }
        // the folder may not exist yet: a repository is recognised by its workspace file
        if dir.join("Cargo.toml").is_file() && dir.join("docs").join("contracts").is_dir() {
            return Some(candidate);
        }
        here = dir.parent().map(Path::to_path_buf);
    }
    let from_crate = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(&relative);
    from_crate
        .parent()
        .is_some_and(Path::is_dir)
        .then_some(from_crate)
}

/// Makes the whole set, from the examples in `examples_dir` (the committed folder: some
/// examples are fixed data that is read from it).
///
/// # Errors
///
/// What went wrong, in a few words, if the examples cannot be made.
pub fn generate(examples_dir: &Path) -> Result<Set, String> {
    let fixed = crate::examples::Fixed::read(examples_dir);
    let built = crate::examples::build(&fixed).map_err(|e| crate::checks::describe(&e))?;
    let mut set = Set::default();
    docs::add_all(&mut set, &built, &fixed)?;
    sig_cases::add_all(&mut set, &built, &fixed)?;
    frame_cases::add_all(&mut set, &built, &fixed)?;
    mutations::add_all(&mut set, &built, &fixed)?;
    text_cases::add_all(&mut set)?;
    v2_cases::add_all(&mut set, &built)?;
    let problems = set.problems();
    if problems.is_empty() {
        Ok(set)
    } else {
        Err(problems.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn examples() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("docs")
            .join("contracts")
            .join("examples")
    }

    #[test]
    fn the_set_is_made_and_every_intended_verdict_holds() {
        let set = generate(&examples()).unwrap();
        assert!(set.problems().is_empty(), "{:?}", set.problems());
        assert!(!set.cases.is_empty());
        let mut wrong = Vec::new();
        for case in &set.cases {
            let stored = line_of(case.files.get("verdict").map_or(&[][..], Vec::as_slice));
            if evaluate::evaluate(&case.group, &case.files) != stored {
                wrong.push(format!("{}/{}", case.group, case.name));
            }
        }
        assert!(
            wrong.is_empty(),
            "verdicts that reading the files does not give: {wrong:?}"
        );
    }

    fn line_of(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes)
            .trim_end_matches('\n')
            .to_string()
    }
}
