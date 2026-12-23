//! The release workflow's own checks (contract C9 3 and 4), for `.github/workflows/release.yml`.
//!
//! `release-version` checks that a tag is on main and is `v` and the workspace's version, which every program
//! reports, and hands the version to the workflow. `release-verify <folder>` checks the files of a release as a
//! person would, before anything is published: the names, `SHA256SUMS` over all of them, each signature
//! against the release workflow at this tag, the provenance, and the lists of crates. It needs `cosign` and
//! `gh`. With `--unsigned`, for a dry run, it checks the names and `SHA256SUMS` alone.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use crate::out::{say, warn};

/// The repository, and who vouches for the identity that signs. `get.sh` and `sw` hold the same.
const REPOSITORY: &str = "Starwalk-Datacentre/starwalk-horizon";
const ISSUER: &str = "https://token.actions.githubusercontent.com";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const PROCESSORS: [&str; 2] = ["x86_64", "aarch64"];
const SUMS: &str = "SHA256SUMS";

/// The archives and the two installers. Each has a signature beside it, and so has `SHA256SUMS`.
fn signed(version: &str) -> Vec<String> {
    let mut files = vec!["get.sh".to_owned(), "node-install.sh".to_owned()];
    for arch in PROCESSORS {
        files.push(format!("starwalk-{version}-{arch}.tar.gz"));
        for os in ["linux", "macos"] {
            files.push(format!("sw-{version}-{os}-{arch}.tar.gz"));
        }
    }
    files
}

/// The files that `SHA256SUMS` lists. A dry run has no provenance.
fn listed(version: &str, dry: bool) -> BTreeSet<String> {
    let mut files: BTreeSet<String> = signed(version).into_iter().collect();
    for arch in PROCESSORS {
        for kind in ["spdx", "cdx"] {
            files.insert(format!("starwalk-{version}-{arch}.{kind}.json"));
        }
    }
    if !dry {
        files.insert(format!("starwalk-{version}.intoto.jsonl"));
    }
    files
}

/// Every file of the folder of a release.
fn expected(version: &str, dry: bool) -> BTreeSet<String> {
    let mut files = listed(version, dry);
    files.insert(SUMS.to_owned());
    if !dry {
        for file in signed(version).iter().map(String::as_str).chain([SUMS]) {
            files.insert(format!("{file}.sigstore.json"));
        }
    }
    files
}

fn run_in(folder: &Path, program: &str, args: &[&str]) -> Result<(), String> {
    say(&format!("$ {program} {}", args.join(" ")));
    let status = Command::new(program)
        .args(args)
        .current_dir(folder)
        .status()
        .map_err(|e| format!("{program}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} refused: {status}"))
    }
}

/// The folder holds the files of the release and nothing else.
fn names(folder: &Path, version: &str, dry: bool) -> Result<(), String> {
    let mut found = BTreeSet::new();
    for entry in fs::read_dir(folder).map_err(|e| format!("{}: {e}", folder.display()))? {
        let name = entry.map_err(|e| e.to_string())?.file_name();
        found.insert(name.to_string_lossy().into_owned());
    }
    let wanted = expected(version, dry);
    let missing: Vec<&String> = wanted.difference(&found).collect();
    let extra: Vec<&String> = found.difference(&wanted).collect();
    if missing.is_empty() && extra.is_empty() {
        return Ok(());
    }
    Err(format!("missing: {missing:?}, not of a release: {extra:?}"))
}

/// `SHA256SUMS` lists exactly the files of the release, and each matches.
fn sums(folder: &Path, version: &str, dry: bool) -> Result<(), String> {
    let text = fs::read_to_string(folder.join(SUMS)).map_err(|e| format!("{SUMS}: {e}"))?;
    let names: BTreeSet<String> = text
        .lines()
        .filter_map(|line| line.split_once("  "))
        .map(|(_, name)| name.to_owned())
        .collect();
    let wanted = listed(version, dry);
    if names != wanted {
        return Err(format!("{SUMS} lists {names:?}, not {wanted:?}"));
    }
    run_in(folder, "sha256sum", &["-c", "--strict", "--quiet", SUMS])
}

/// Each signature is that of the release workflow at this tag: what `get.sh` and `sw` ask of `cosign`.
fn signatures(folder: &Path) -> Result<(), String> {
    let identity = format!(
        "https://github.com/{REPOSITORY}/.github/workflows/release.yml@refs/tags/v{VERSION}"
    );
    for file in signed(VERSION).iter().map(String::as_str).chain([SUMS]) {
        let bundle = format!("{file}.sigstore.json");
        run_in(
            folder,
            "cosign",
            &[
                "verify-blob",
                "--bundle",
                &bundle,
                "--certificate-identity",
                &identity,
                "--certificate-oidc-issuer",
                ISSUER,
                file,
            ],
        )?;
    }
    Ok(())
}

/// The provenance names `release-build.yml` at this tag as the builder of every archive and list of crates,
/// from the file that ships and from GitHub's own store; and each release archive has its list attested.
fn provenance(folder: &Path) -> Result<(), String> {
    let builder = format!("{REPOSITORY}/.github/workflows/release-build.yml");
    let tag = format!("refs/tags/v{VERSION}");
    let bundle = format!("starwalk-{VERSION}.intoto.jsonl");
    let common = [
        "--repo",
        REPOSITORY,
        "--signer-workflow",
        &builder,
        "--source-ref",
        &tag,
        "--deny-self-hosted-runners",
    ];
    let verify = |file: &str, more: &[&str]| {
        let mut args = vec!["attestation", "verify", file];
        args.extend(common);
        args.extend(more);
        run_in(folder, "gh", &args)
    };
    for file in listed(VERSION, false) {
        let built = file.ends_with(".tar.gz") || file.ends_with(".json");
        if !built {
            continue;
        }
        verify(&file, &["--bundle", &bundle])?;
        verify(&file, &[])?;
        if file.starts_with("starwalk-") && file.ends_with(".tar.gz") {
            verify(
                &file,
                &["--predicate-type", "https://spdx.dev/Document/v2.3"],
            )?;
        }
    }
    Ok(())
}

/// Each list of crates names some that we know are in the programs: an empty one would mean that the programs
/// no longer say what they are made of.
fn crates(folder: &Path) -> Result<(), String> {
    for arch in PROCESSORS {
        for kind in ["spdx", "cdx"] {
            let file = format!("starwalk-{VERSION}-{arch}.{kind}.json");
            let text =
                fs::read_to_string(folder.join(&file)).map_err(|e| format!("{file}: {e}"))?;
            for name in ["aws-lc-rs", "rustls"] {
                if !text.contains(&format!("\"{name}\"")) {
                    return Err(format!("{file} does not name the crate {name}"));
                }
            }
        }
    }
    Ok(())
}

/// The installers are the two of the repository.
fn installers(folder: &Path) -> Result<(), String> {
    for (file, from) in [
        ("get.sh", "packaging/get.sh"),
        ("node-install.sh", "packaging/node/node-install.sh"),
    ] {
        let shipped = fs::read(folder.join(file)).map_err(|e| format!("{file}: {e}"))?;
        if shipped != fs::read(from).map_err(|e| format!("{from}: {e}"))? {
            return Err(format!("{file} is not {from}"));
        }
    }
    Ok(())
}

fn check(folder: &Path, dry: bool) -> Result<(), String> {
    names(folder, VERSION, dry)?;
    installers(folder)?;
    sums(folder, VERSION, dry)?;
    crates(folder)?;
    if dry {
        return Ok(());
    }
    signatures(folder)?;
    provenance(folder)
}

pub(crate) fn verify(args: &[String]) -> u8 {
    let (folder, dry) = match args {
        [folder] => (folder, false),
        [folder, unsigned] if unsigned == "--unsigned" => (folder, true),
        _ => {
            warn("usage: cargo xtask release-verify <folder> [--unsigned]");
            return 64;
        }
    };
    match check(Path::new(folder), dry) {
        Ok(()) if dry => {
            say("the files of the release are right. Nothing is signed: this was a dry run");
            0
        }
        Ok(()) => {
            say("the release verifies");
            0
        }
        Err(why) => {
            warn(&why);
            1
        }
    }
}

/// Whether a version is a pre release, if this ref may release it: a tag must be `v` and the version.
fn releasable(ref_type: &str, ref_name: &str, version: &str) -> Result<bool, String> {
    if ref_type == "tag" && ref_name.strip_prefix('v') != Some(version) {
        return Err(format!(
            "the tag {ref_name} is not v{version}, the version in Cargo.toml"
        ));
    }
    Ok(version.contains('-'))
}

/// A release is cut from main: a tag made on an old checkout would build whatever it points at.
fn on_main(commit: &str) -> Result<(), String> {
    let ancestor = Command::new("git")
        .args(["merge-base", "--is-ancestor", commit, "origin/main"])
        .status()
        .map_err(|e| format!("git: {e}"))?;
    if ancestor.success() {
        Ok(())
    } else {
        Err(format!(
            "{commit} is not on main. Delete the tag, pull main and tag again"
        ))
    }
}

fn hand_over() -> Result<(), String> {
    let read = |name: &str| std::env::var(name).map_err(|_| format!("{name} is not set"));
    let ref_type = read("GITHUB_REF_TYPE")?;
    let prerelease = releasable(&ref_type, &read("GITHUB_REF_NAME")?, VERSION)?;
    if ref_type == "tag" {
        on_main(&read("GITHUB_SHA")?)?;
    }
    let lines = format!("version={VERSION}\nprerelease={prerelease}\n");
    say(lines.trim_end());
    let output = read("GITHUB_OUTPUT")?;
    fs::OpenOptions::new()
        .append(true)
        .open(&output)
        .and_then(|mut file| file.write_all(lines.as_bytes()))
        .map_err(|e| format!("{output}: {e}"))
}

pub(crate) fn version(args: &[String]) -> u8 {
    if !args.is_empty() {
        warn("usage: cargo xtask release-version");
        return 64;
    }
    match hand_over() {
        Ok(()) => 0,
        Err(why) => {
            warn(&why);
            1
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::Path;

    use super::{ISSUER, REPOSITORY, expected, listed, releasable};

    #[test]
    fn a_tag_is_the_version_and_a_hyphen_marks_a_pre_release() {
        assert_eq!(releasable("tag", "v0.1.0", "0.1.0"), Ok(false));
        assert_eq!(releasable("tag", "v0.1.0-rc.1", "0.1.0-rc.1"), Ok(true));
        assert_eq!(releasable("branch", "main", "0.1.0-rc.1"), Ok(true));
        for wrong in ["0.1.0", "v0.1.1", "v0.1.0-rc.1"] {
            assert!(releasable("tag", wrong, "0.1.0").is_err(), "{wrong}");
        }
    }

    #[test]
    fn the_files_of_c9_3() {
        let files = expected("0.1.0", false);
        for file in [
            "get.sh.sigstore.json",
            "node-install.sh.sigstore.json",
            "starwalk-0.1.0-aarch64.tar.gz.sigstore.json",
            "sw-0.1.0-macos-x86_64.tar.gz",
            "starwalk-0.1.0-x86_64.cdx.json",
            "starwalk-0.1.0.intoto.jsonl",
            "SHA256SUMS.sigstore.json",
        ] {
            assert!(files.contains(file), "{file}");
        }
        assert_eq!(listed("0.1.0", false).len(), 13);
        assert_eq!(files.len(), 13 + 1 + 9);
        assert_eq!(expected("0.1.0", true).len(), 12 + 1);
    }

    /// `get.sh` installs the release it comes with (C9 5), so its version moves with `Cargo.toml`.
    #[test]
    fn get_sh_names_this_release() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../packaging/get.sh");
        let text = std::fs::read_to_string(path).unwrap();
        let named: Vec<&str> = text
            .lines()
            .filter_map(|l| l.strip_prefix("release="))
            .collect();
        assert_eq!(named, [super::VERSION]);
    }

    #[test]
    fn get_sh_and_sw_check_the_identity_that_is_signed() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for file in ["packaging/get.sh", "crates/sw-release/src/lib.rs"] {
            let text = std::fs::read_to_string(root.join(file)).unwrap();
            for words in [
                REPOSITORY,
                ISSUER,
                ".github/workflows/release.yml@refs/tags/v",
            ] {
                assert!(text.contains(words), "{file}: {words}");
            }
        }
    }
}
