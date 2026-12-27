//! The second reader must stay independent of the product. crates/sw-ref may depend on aws-lc-rs
//! and on nothing else, and no product crate may depend on sw-ref. A second reading that shares
//! code with the first is not a second reading (docs/phase1-plan.md, step 1.1).
//!
//! It reads the Cargo.toml files as text: it finds the names in the dependency tables.
//!
//! The node programs carry as few crates of others as they can. The number was measured at step
//! 1.2 and may only go down (docs/phase1-plan.md section 8). `cargo tree` counts them.

use crate::out::{say, warn};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

/// What the second reader may depend on: raw primitives, from the one crypto library.
const ALLOWED: &[&str] = &["aws-lc-rs"];

const READER: &str = "sw-ref";

/// The crates of others in each node program. A rise needs a written reason.
const NODE_CRATES: &[(&str, usize)] = &[
    ("starwalk-node", 17),
    ("starwalk-node-priv", 12),
    // An HTTPS client, in a program without files and rights (docs/plan-0.2.0.md section 5).
    ("starwalk-node-lookup", 25),
];

const NODE_TARGETS: &[&str] = &["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"];

pub(crate) fn run() -> u8 {
    let mut problems = Vec::new();

    match fs::read_to_string(Path::new("crates").join(READER).join("Cargo.toml")) {
        Ok(text) => {
            for dep in dependency_names(&text) {
                if !ALLOWED.contains(&dep.as_str()) {
                    problems.push(format!(
                        "crates/{READER} depends on {dep}: only {} may be used",
                        ALLOWED.join(", ")
                    ));
                }
            }
        }
        Err(e) => problems.push(format!("cannot read crates/{READER}/Cargo.toml: {e}")),
    }

    let mut manifests = vec!["xtask/Cargo.toml".to_string()];
    if let Ok(entries) = fs::read_dir("crates") {
        for entry in entries.flatten() {
            if entry.file_name() != READER
                && let Some(path) = entry.path().join("Cargo.toml").to_str()
            {
                manifests.push(path.to_string());
            }
        }
    }
    manifests.sort();
    for manifest in &manifests {
        if let Ok(text) = fs::read_to_string(manifest)
            && dependency_names(&text).iter().any(|d| d == READER)
        {
            problems.push(format!(
                "{manifest} depends on {READER}: a product crate must not"
            ));
        }
    }

    let ours: Vec<String> = fs::read_dir("crates")
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    for &(program, limit) in NODE_CRATES {
        for target in NODE_TARGETS {
            match tree(program, target).map(|tree| count_of_others(&tree, &ours)) {
                Ok(found) if found > limit => problems.push(format!(
                    "{program} has {found} crates of others on {target}: the limit is {limit}"
                )),
                Ok(found) if found < limit => say(&format!(
                    "{program} has {found} crates of others on {target}: lower the limit of {limit}"
                )),
                Ok(found) => say(&format!(
                    "{program} has {found} crates of others on {target}"
                )),
                Err(why) => problems.push(why),
            }
        }
    }

    for problem in &problems {
        warn(problem);
    }
    if problems.is_empty() {
        say(&format!(
            "{READER} depends on aws-lc-rs only, and no product crate depends on it"
        ));
        0
    } else {
        1
    }
}

/// Everything that is compiled into a program, one crate a line.
fn tree(program: &str, target: &str) -> Result<String, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args(["tree", "--locked", "--edges", "normal", "--prefix", "none"])
        .args(["--package", program, "--target", target])
        .output()
        .map_err(|e| format!("cannot run cargo tree: {e}"))?;
    if !out.status.success() {
        let said = String::from_utf8_lossy(&out.stderr);
        return Err(format!("cargo tree of {program} failed: {}", said.trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// How many crates in the output of `cargo tree` are not ours. Two versions of a crate are two.
fn count_of_others(tree: &str, ours: &[String]) -> usize {
    tree.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            Some((words.next()?, words.next()?))
        })
        .filter(|(name, _)| !ours.iter().any(|o| o == name))
        .collect::<BTreeSet<_>>()
        .len()
}

/// The names in the dependency tables of a Cargo.toml: `[dependencies]`, `[dev-dependencies]`,
/// `[build-dependencies]`, their target specific forms, and `[dependencies.name]` tables.
fn dependency_names(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_table = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let header = header.trim_end_matches(']').trim_start_matches('[').trim();
            in_table = false;
            for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if header == kind || header.ends_with(&format!(".{kind}")) {
                    in_table = true;
                } else if let Some((_, name)) = header.rsplit_once(&format!("{kind}.")) {
                    names.push(name.trim_matches('"').to_string());
                }
            }
        } else if in_table && let Some((key, _)) = line.split_once('=') {
            let key = key.trim();
            let name = key.split('.').next().unwrap_or(key).trim_matches('"');
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::{count_of_others, dependency_names};

    #[test]
    fn only_the_crates_of_others_are_counted_each_once() {
        let tree = "starwalk-node v0.1.0 (/x/crates/starwalk-node)\nrustix v1.0.0\n\
                    rustix v1.0.0 (*)\nuntrusted v0.7.1\nuntrusted v0.9.0\n\n";
        assert_eq!(count_of_others(tree, &["starwalk-node".to_owned()]), 3);
    }

    #[test]
    fn names_in_every_kind_of_table() {
        let toml = "[package]\nname = \"x\"\n\n[dependencies]\naws-lc-rs.workspace = true\nsw-text = { path = \"../sw-text\" }\n\n\
                    [dev-dependencies]\n# a comment\nother = \"1\"\n\n[target.'cfg(unix)'.dependencies]\nrustix = \"1\"\n\n\
                    [build-dependencies.cc]\nversion = \"1\"\n\n[lints]\nworkspace = true\n";
        let names = dependency_names(toml);
        for expected in ["aws-lc-rs", "sw-text", "other", "rustix", "cc"] {
            assert!(
                names.iter().any(|n| n == expected),
                "{expected} in {names:?}"
            );
        }
        assert!(!names.iter().any(|n| n == "name" || n == "workspace"));
    }

    #[test]
    fn a_manifest_without_dependencies() {
        assert!(
            dependency_names("[package]\nname = \"x\"\n[lints]\nworkspace = true\n").is_empty()
        );
    }
}
