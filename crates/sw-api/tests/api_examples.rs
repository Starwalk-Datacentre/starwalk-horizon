//! C8 `api_examples`: the files in `docs/contracts/examples/api/` parse and write back byte for byte, and the two
//! signatures verify with our verifier and with OpenSSH.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use sw_docs::v2::allowed::Allowed;
use sw_docs::v2::changes::Changes;
use sw_docs::v2::click::{Answer, Ask};
use sw_docs::v2::open::Open;
use sw_docs::v2::wire::Work;
use sw_docs::{Challenge, Enrol, ErrorDoc, Keys, NodeConf, Proposals, Sending, SessionDoc, SwConf};
use sw_sig::{Namespace, Require, verify};
use sw_text::PublicKey;

fn folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples/api")
}

fn file(name: &str) -> Vec<u8> {
    std::fs::read(folder().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The key of a line of an `allowed_signers` file: `name namespaces="…" type key`.
fn signer(name: &str) -> PublicKey {
    let line = String::from_utf8(file(name)).unwrap();
    let mut words = line.split_ascii_whitespace().skip(2);
    PublicKey::parse(&format!(
        "{} {}",
        words.next().unwrap(),
        words.next().unwrap()
    ))
    .unwrap()
}

/// OpenSSH's own check, where `ssh-keygen` is installed: `None` when it is not.
fn openssh(
    allowed: &str,
    who: &str,
    namespace: &str,
    signature: &str,
    message: &[u8],
) -> Option<bool> {
    let run = |namespace: &str| {
        let mut child = Command::new("ssh-keygen")
            .current_dir(folder())
            .args([
                "-Y", "verify", "-f", allowed, "-I", who, "-n", namespace, "-s", signature,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        child.stdin.take()?.write_all(message).ok()?;
        Some(child.wait().ok()?.success())
    };
    let right = run(namespace)?;
    // The wrong namespace never verifies (C8 8).
    Some(right && run("starwalk-intent") == Some(false))
}

#[test]
fn api_examples() {
    // Every document parses and is the one form of its bytes.
    let bytes = file("challenge");
    assert_eq!(Challenge::parse(&bytes).unwrap().to_bytes().unwrap(), bytes);
    let bytes = file("session");
    assert_eq!(
        SessionDoc::parse(&bytes).unwrap().to_bytes().unwrap(),
        bytes
    );
    // The code of a link, and the session that it gives. Only that one says what it is about.
    assert_eq!(SessionDoc::parse(&bytes).unwrap().about, None);
    let bytes = file("open");
    assert_eq!(Open::parse(&bytes).unwrap().to_bytes().unwrap(), bytes);
    // The publishers that a person allowed before.
    let bytes = file("allowed");
    let allowed = Allowed::parse(&bytes).unwrap();
    assert_eq!(allowed.publishers.len(), 2);
    assert_eq!(allowed.to_bytes().unwrap(), bytes);
    let bytes = file("session-link");
    let link = SessionDoc::parse(&bytes).unwrap();
    assert_eq!(
        link.about.as_ref().unwrap().to_string(),
        "deploy app-1 photos"
    );
    assert_eq!(link.to_bytes().unwrap(), bytes);
    let bytes = file("keys");
    assert_eq!(Keys::parse(&bytes).unwrap().to_bytes().unwrap(), bytes);
    let bytes = file("proposals");
    assert_eq!(Proposals::parse(&bytes).unwrap().to_bytes().unwrap(), bytes);
    // What is sent for the two of a list, and what Horizon holds of one of them.
    let bytes = file("sending");
    let sending = Sending::parse(&bytes).unwrap();
    assert_eq!((sending.approvals, sending.parts()), (2, 5));
    assert_eq!(sending.to_bytes().unwrap(), bytes);
    // What a person chose for the second of the two on a page.
    let bytes = file("changes");
    let changes = Changes::parse(&bytes).unwrap();
    assert_eq!((changes.app.as_str(), changes.changes.len()), ("photos", 5));
    assert_eq!(changes.to_bytes().unwrap(), bytes);
    let bytes = file("held");
    let held = Work::parse_held(&bytes).unwrap();
    assert_eq!(held.to_held_bytes().unwrap(), bytes);
    let bytes = file("error");
    assert_eq!(ErrorDoc::parse(&bytes).unwrap().to_bytes().unwrap(), bytes);
    let bytes = file("ask");
    assert_eq!(Ask::parse(&bytes).unwrap().to_bytes().unwrap(), bytes);
    let bytes = file("answer");
    assert_eq!(Answer::parse(&bytes).unwrap().to_bytes().unwrap(), bytes);
    let bytes = file("enrol");
    assert_eq!(Enrol::parse(&bytes).unwrap().to_bytes().unwrap(), bytes);
    let bytes = file("nodeconf");
    assert_eq!(NodeConf::parse(&bytes).unwrap().to_bytes().unwrap(), bytes);
    let bytes = file("sw.conf");
    assert_eq!(SwConf::parse(&bytes).unwrap().to_bytes().unwrap(), bytes);

    // The sign in's signature is the key's, over the challenge, in its own namespace and no other.
    let challenge = file("challenge");
    let key = signer("allowed_signers_request");
    let verified = verify(
        &file("challenge.sig"),
        &challenge,
        Namespace::Request,
        &[key.blob()],
        Require::Any,
    )
    .unwrap();
    assert!(verified.user_present(), "the example key was touched");
    assert!(
        verify(
            &file("challenge.sig"),
            &challenge,
            Namespace::Intent,
            &[key.blob()],
            Require::Any
        )
        .is_err()
    );

    // The proof of an enrolment is the new TLS key's, over the document.
    let enrol = file("enrol");
    let new_key = signer("allowed_signers_enrol");
    assert_eq!(Enrol::parse(&enrol).unwrap().public_key, new_key);
    assert!(
        verify(
            &file("enrol.sig"),
            &enrol,
            Namespace::Csr,
            &[new_key.blob()],
            Require::Software
        )
        .is_ok()
    );
    assert!(
        verify(
            &file("enrol.sig"),
            &enrol,
            Namespace::Request,
            &[new_key.blob()],
            Require::Software
        )
        .is_err()
    );

    // And OpenSSH says the same.
    match openssh(
        "allowed_signers_request",
        "admin-ops",
        "starwalk-request",
        "challenge.sig",
        &challenge,
    ) {
        Some(ok) => assert!(
            ok,
            "OpenSSH refused the sign in's signature, or took it for another namespace"
        ),
        None => {
            eprintln!("ssh-keygen is not installed: the OpenSSH part of api_examples is skipped")
        }
    }
    if let Some(ok) = openssh(
        "allowed_signers_enrol",
        "app-3",
        "starwalk-csr",
        "enrol.sig",
        &enrol,
    ) {
        assert!(ok, "OpenSSH refused the enrolment's proof");
    }
}
