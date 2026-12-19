//! The `sshsig` vectors against OpenSSH. C1 6 says every signature is checked by `ssh-keygen -Y
//! verify` as well, and the plan wants the two to agree. This test runs `ssh-keygen` on each case
//! of the group `sshsig` and compares accept and refuse. It does nothing on a machine where
//! `ssh-keygen` is missing or cannot verify.
//!
//! Three kinds of case are left out, because the contract is stricter than OpenSSH there on
//! purpose. OpenSSH does not look at the `reserved` string, and C1 6.4 step 3 refuses a signature
//! whose reserved string is not empty. OpenSSH has no size limit on a signature file, and C1 3.6
//! sets one of 4096 bytes. And not every build of OpenSSH checks that the second half of a
//! signature is below the group order, which C1 6.4 requires: 9.6 on Ubuntu 24.04 and 10.0 on
//! Debian 13 accept one that is not, and 10.5 on macOS refuses it.

// These files are tests: a failed unwrap is a failed test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("vectors")
        .join("sshsig")
}

/// Does `ssh-keygen` accept this signature? Any of the keys of the case may be the one.
fn openssh_accepts(work: &Path, msg: &[u8], sig: &[u8], keys: &str, ns: &[u8]) -> Option<bool> {
    let ns = std::str::from_utf8(ns).ok()?;
    let sig_file = work.join("sig");
    std::fs::write(&sig_file, sig).unwrap();
    let lines: Vec<&str> = keys.lines().filter(|l| !l.is_empty()).collect();
    let allowed = work.join("allowed");
    let text: String = lines
        .iter()
        .enumerate()
        .map(|(i, k)| format!("p{i} {k}\n"))
        .collect();
    std::fs::write(&allowed, text).unwrap();
    for i in 0..lines.len() {
        let mut child = Command::new("ssh-keygen")
            .args(["-Y", "verify", "-f"])
            .arg(&allowed)
            .args(["-I", &format!("p{i}"), "-n", ns, "-s"])
            .arg(&sig_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        // the message may be longer than a pipe holds: it is small here, and the write may fail if
        // ssh-keygen has already refused
        let _ = child.stdin.take()?.write_all(msg);
        if child.wait().ok()?.success() {
            return Some(true);
        }
    }
    Some(false)
}

#[test]
fn openssh_agrees_with_the_sshsig_vectors() {
    let work = std::env::temp_dir().join(format!("sw-ref-openssh-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    // the first valid example must pass, or ssh-keygen is not able to do this here
    let probe = |name: &str| {
        let read = |ext: &str| std::fs::read(vectors().join(format!("{name}.{ext}"))).unwrap();
        openssh_accepts(
            &work,
            &read("msg"),
            &read("sig"),
            &String::from_utf8(read("keys")).unwrap(),
            &read("ns"),
        )
    };
    if probe("valid-intent-admin-lead") != Some(true) {
        let _ = writeln!(
            std::io::stderr(),
            "ssh-keygen cannot verify here: test skipped"
        );
        std::fs::remove_dir_all(&work).unwrap();
        return;
    }
    let mut compared = 0usize;
    let mut disagreements = Vec::new();
    for entry in std::fs::read_dir(vectors()).unwrap().flatten() {
        let file = entry.file_name().to_str().unwrap().to_string();
        let Some(name) = file.strip_suffix(".verdict") else {
            continue;
        };
        let verdict = std::fs::read_to_string(entry.path()).unwrap();
        let read = |ext: &str| std::fs::read(vectors().join(format!("{name}.{ext}"))).unwrap();
        // where the contract is stricter than OpenSSH on purpose
        if verdict.starts_with("refuse too_large")
            || name == "reserved-string-not-empty"
            || name == "second-half-of-the-signature-not-below-the-group-order"
        {
            continue;
        }
        let ours = verdict.starts_with("accept");
        let theirs = openssh_accepts(
            &work,
            &read("msg"),
            &read("sig"),
            &String::from_utf8(read("keys")).unwrap(),
            &read("ns"),
        );
        compared += 1;
        if theirs != Some(ours) {
            disagreements.push(format!("{name}: ours {verdict:?}, OpenSSH {theirs:?}"));
        }
    }
    std::fs::remove_dir_all(&work).unwrap();
    assert!(compared > 40, "only {compared} cases were compared");
    assert!(disagreements.is_empty(), "{disagreements:#?}");
}
