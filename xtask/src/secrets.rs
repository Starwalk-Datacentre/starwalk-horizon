//! No private key in the tree (CLAUDE.md: no secrets, keys, tokens or customer data in this repo).
//! This replaces tests/rust/no-secrets.sh.
//!
//! It looks, in every file that git knows about (tracked, or untracked and not ignored), for the
//! line that opens a private key block, and for the file names that keys usually have. The only
//! certificates in the tree are the public ones under docs/contracts/examples/.

use crate::out::{say, warn};
use std::fs;
use std::process::Command;

/// The two parts of the line that opens a private key block. They are kept apart here so that
/// this file does not contain that line and does not flag itself.
const OPEN: &[u8] = b"BEGIN ";
const KIND: &[u8] = b"PRIVATE KEY";

pub(crate) fn run() -> u8 {
    let files = match tree_files() {
        Ok(files) => files,
        Err(why) => {
            warn(&format!("cannot list the files of the tree: {why}"));
            return 2;
        }
    };
    let mut hits = Vec::new();
    let mut names = Vec::new();
    for file in &files {
        if is_key_file_name(file) {
            names.push(file.as_str());
        }
        if let Ok(bytes) = fs::read(file)
            && has_private_key_header(&bytes)
        {
            hits.push(file.as_str());
        }
    }
    if !hits.is_empty() {
        say(&format!("private key material in: {}", hits.join(" ")));
    }
    if !names.is_empty() {
        say(&format!("key file names: {}", names.join(" ")));
    }
    if hits.is_empty() && names.is_empty() {
        say("no private keys in the tree");
        0
    } else {
        1
    }
}

/// Tracked files, and untracked files that are not ignored.
fn tree_files() -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err("git ls-files failed".to_string());
    }
    Ok(output
        .stdout
        .split(|b| *b == 0)
        .filter(|name| !name.is_empty())
        .filter_map(|name| String::from_utf8(name.to_vec()).ok())
        .collect())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The opening line of a private key block: `OPEN`, then upper case letters, digits and spaces
/// that contain `KIND`.
fn has_private_key_header(bytes: &[u8]) -> bool {
    let mut from = 0usize;
    while let Some(rel) = find(bytes.get(from..).unwrap_or(&[]), OPEN) {
        let start = from + rel + OPEN.len();
        let rest = bytes.get(start..).unwrap_or(&[]);
        let run = rest
            .iter()
            .take_while(|b| matches!(b, b'A'..=b'Z' | b'0'..=b'9' | b' '))
            .count();
        if find(rest.get(..run).unwrap_or(&[]), KIND).is_some() {
            return true;
        }
        from += rel + 1;
    }
    false
}

/// `id_rsa`, `id_ed25519`, `id_ecdsa` (with or without `_sk`), and `*.key`, `*.p12`, `*.pfx`.
fn is_key_file_name(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    for stem in ["id_rsa", "id_ed25519", "id_ecdsa"] {
        if base == stem || base.strip_prefix(stem) == Some("_sk") {
            return true;
        }
    }
    path.ends_with(".key") || path.ends_with(".p12") || path.ends_with(".pfx")
}

#[cfg(test)]
mod tests {
    use super::{has_private_key_header, is_key_file_name};

    fn header(kind: &str) -> Vec<u8> {
        // built from pieces, so that this file never holds the whole line
        [
            b"-----BEG".as_slice(),
            b"IN ",
            kind.as_bytes(),
            b"-----\nabc\n",
        ]
        .concat()
    }

    #[test]
    fn private_key_blocks_are_found() {
        for kind in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "EC PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
        ] {
            assert!(has_private_key_header(&header(kind)), "{kind}");
        }
    }

    #[test]
    fn public_material_is_not() {
        assert!(!has_private_key_header(&header("CERTIFICATE")));
        assert!(!has_private_key_header(&header("PUBLIC KEY")));
        assert!(!has_private_key_header(b"nothing here"));
        assert!(!has_private_key_header(b"BEGIN "));
        // a lower case word ends the run
        assert!(!has_private_key_header(&header("x private key")));
    }

    #[test]
    fn a_second_opening_is_still_found() {
        let mut bytes = b"BEGIN a note, and then ".to_vec();
        bytes.extend_from_slice(&header("PRIVATE KEY"));
        assert!(has_private_key_header(&bytes));
    }

    #[test]
    fn key_file_names() {
        for name in [
            "id_rsa",
            "a/b/id_ed25519",
            "id_ed25519_sk",
            "x.key",
            "docs/a.p12",
            "k.pfx",
            "id_ecdsa",
        ] {
            assert!(is_key_file_name(name), "{name}");
        }
        for name in [
            "id_rsa.pub",
            "id_ed25519_sk.pub",
            "keys.md",
            "monkey",
            "a.keys",
            "docs/contracts/examples/a.pem",
        ] {
            assert!(!is_key_file_name(name), "{name}");
        }
    }
}
