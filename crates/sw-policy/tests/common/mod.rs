#![cfg(test)]
#![allow(dead_code)]
//! Shared by the tests of `sw-policy`: the worked examples with test keys in place of theirs, an
//! intent signed by them, and an empty node.

use std::fs;
use std::path::PathBuf;

use sw_docs::{NodeState, OwnerFile, Policy};
use sw_policy::intent::{self, Decision, Node};
use sw_policy::{Code, Reading};
use sw_sig::Namespace;
use sw_testkit::TestKey;

/// A time inside the example intent's life: it was made at 1797603410 and ends at 1797607010.
pub(crate) const NOW: u64 = 1_797_603_500;

/// The seeds of the test keys, by who holds them.
pub(crate) const DEV: u8 = 1;
pub(crate) const LEAD: u8 = 2;
pub(crate) const OPS: u8 = 3;
pub(crate) const STRANGER: u8 = 4;
pub(crate) const DEV_SECOND: u8 = 5;
pub(crate) const OWNER: u8 = 9;

pub(crate) fn key(seed: u8) -> TestKey {
    TestKey::new(seed).unwrap()
}

pub(crate) fn hardware_line(seed: u8) -> String {
    key(seed).hardware().unwrap().to_string()
}

pub(crate) fn example(path: &str) -> String {
    let mut file = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    file.push("../../docs/contracts/examples");
    file.push(path);
    String::from_utf8(fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display())))
        .unwrap()
}

/// `text` with the first `from` replaced by `to`. `from` must be there.
pub(crate) fn change(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from:?} is not in the text");
    text.replacen(from, to, 1)
}

/// The example policy of C3 with the test keys of DEV, LEAD and OPS in place of its keys.
pub(crate) fn policy_text() -> String {
    let mut text = example("policy");
    for (person, seed) in [("admin-dev", DEV), ("admin-lead", LEAD), ("admin-ops", OPS)] {
        let header = format!("[signer {person}]\nkey_1 = ");
        let from = text.find(&header).unwrap() + header.len();
        let to = from + text[from..].find('\n').unwrap();
        text.replace_range(from..to, &hardware_line(seed));
    }
    text
}

pub(crate) fn policy(text: &str) -> Policy {
    Policy::parse(text.as_bytes()).unwrap()
}

/// The example intent of C2.
pub(crate) fn intent_text() -> String {
    example("intent")
}

/// A hardware signature over an intent, touched and not verified.
pub(crate) fn signed(seed: u8, intent: &str) -> Vec<u8> {
    signed_with(seed, intent, 0x01)
}

pub(crate) fn signed_with(seed: u8, intent: &str, flags: u8) -> Vec<u8> {
    key(seed)
        .sign_hardware(Namespace::Intent, intent.as_bytes(), flags, 1)
        .unwrap()
}

/// The node `app-1` with an empty state.
pub(crate) fn empty_state() -> NodeState {
    NodeState {
        node: "app-1".to_owned(),
        epoch: 1_797_599_000,
        seq: 1,
        bundle: None,
        quarantine_until: None,
        created: 1_797_599_000,
        apps: Vec::new(),
        seen: Vec::new(),
    }
}

/// What is decided, and with what code when refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Accepted,
    Busy,
    Refused(Code),
}

pub(crate) fn outcome(decision: &Decision) -> Outcome {
    match decision {
        Decision::Accepted(_) => Outcome::Accepted,
        Decision::Busy => Outcome::Busy,
        Decision::Refused { code, .. } => Outcome::Refused(*code),
    }
}

/// One decision in one line: a node, a policy text (or none), a state, an intent, signatures and
/// a clock.
pub(crate) struct Case {
    pub(crate) node: &'static str,
    pub(crate) policy: Option<String>,
    pub(crate) state: NodeState,
    pub(crate) intent: String,
    pub(crate) signatures: Vec<Vec<u8>>,
    pub(crate) clock: Reading,
}

impl Case {
    /// The example intent, signed by the two people production asks for: accepted.
    pub(crate) fn good() -> Case {
        let intent = intent_text();
        let signatures = vec![signed(LEAD, &intent), signed(DEV, &intent)];
        Case {
            node: "app-1",
            policy: Some(policy_text()),
            state: empty_state(),
            intent,
            signatures,
            clock: Reading {
                now: NOW,
                synchronised: true,
            },
        }
    }

    /// The intent with one change, signed again by the same two.
    pub(crate) fn intent_changed(mut self, from: &str, to: &str) -> Case {
        self.intent = change(&self.intent, from, to);
        self.signatures = vec![signed(LEAD, &self.intent), signed(DEV, &self.intent)];
        self
    }

    pub(crate) fn policy_changed(mut self, from: &str, to: &str) -> Case {
        let text = self.policy.unwrap();
        self.policy = Some(change(&text, from, to));
        self
    }

    pub(crate) fn signed_by(mut self, signatures: Vec<Vec<u8>>) -> Case {
        self.signatures = signatures;
        self
    }

    pub(crate) fn decide(&self) -> Decision {
        let policy = self.policy.as_deref().map(policy);
        let node = Node {
            name: self.node,
            policy: policy.as_ref(),
            state: &self.state,
        };
        let signatures: Vec<&[u8]> = self.signatures.iter().map(Vec::as_slice).collect();
        intent::decide(&node, self.intent.as_bytes(), &signatures, &self.clock)
    }

    pub(crate) fn outcome(&self) -> Outcome {
        outcome(&self.decide())
    }
}

/// An owner file that trusts the OWNER test key, or more keys with `required` of them.
pub(crate) fn owner(required: u32, seeds: &[u8]) -> OwnerFile {
    let mut text = format!("format = starwalk-owner\nversion = 1\nrequired = {required}\n");
    for (at, seed) in seeds.iter().enumerate() {
        text.push_str(&format!("key_{} = {}\n", at + 1, hardware_line(*seed)));
    }
    OwnerFile::parse(text.as_bytes()).unwrap()
}
