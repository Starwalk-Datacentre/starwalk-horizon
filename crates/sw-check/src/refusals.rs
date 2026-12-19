//! What the plan asks to be shown (docs/phase1-plan.md step 1.1): the example intent and policy,
//! accepted with their two real signatures, then refused once for each of the 21 reasons of C2 5.
//!
//! Most refusals change the node and not the intent, so they keep the example's own signatures.
//! Five need an intent or a signature that the example's keys never made. Those are signed with
//! test keys (`sw-testkit`), put in place of the example's keys in the policy, and say so.

use std::fs;
use std::io;
use std::path::Path;

use sw_docs::{AppRecord, NodeState, Policy, Seen};
use sw_policy::intent::{Decision, Node, decide};
use sw_policy::{Code, Reading};
use sw_sig::Namespace;
use sw_testkit::{Fault, TestKey};

/// A time inside the example intent's life.
const NOW: u64 = 1_797_603_500;

/// One line of the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    /// The code wanted, or `None` for the accepted case.
    pub wanted: Option<Code>,
    /// What changed from the accepted case.
    pub change: &'static str,
    /// True when the case is signed with test keys and not with the example's.
    pub test_keys: bool,
    /// What the node decided: `accepted`, `busy` or the refusal code.
    pub got: String,
}

/// Why the table could not be built.
#[derive(Debug)]
pub enum Failed {
    /// An example file could not be read.
    Read(io::Error),
    /// An example did not have the text a case changes.
    Example(&'static str),
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failed::Read(error) => write!(f, "{error}"),
            Failed::Example(what) => write!(f, "the examples have changed: {what}"),
        }
    }
}

impl From<io::Error> for Failed {
    fn from(error: io::Error) -> Failed {
        Failed::Read(error)
    }
}

impl From<Fault> for Failed {
    fn from(fault: Fault) -> Failed {
        Failed::Example(fault.0)
    }
}

/// The inputs of one decision.
#[derive(Clone)]
struct Case {
    node: &'static str,
    policy: String,
    state: NodeState,
    intent: Vec<u8>,
    signatures: Vec<Vec<u8>>,
    now: u64,
    synchronised: bool,
}

impl Case {
    fn decide(&self) -> Result<String, Failed> {
        let policy = Policy::parse(self.policy.as_bytes())
            .map_err(|_| Failed::Example("a changed policy does not parse"))?;
        let node = Node {
            name: self.node,
            policy: Some(&policy),
            state: &self.state,
        };
        let signatures: Vec<&[u8]> = self.signatures.iter().map(Vec::as_slice).collect();
        let clock = Reading {
            now: self.now,
            synchronised: self.synchronised,
        };
        Ok(match decide(&node, &self.intent, &signatures, &clock) {
            Decision::Accepted(_) => "accepted".to_owned(),
            Decision::Busy => "busy".to_owned(),
            Decision::Refused { code, .. } => code.to_string(),
        })
    }
}

fn change(text: &str, from: &str, to: &str) -> Result<String, Failed> {
    if text.contains(from) {
        Ok(text.replacen(from, to, 1))
    } else {
        Err(Failed::Example("a text to change is not there"))
    }
}

/// The text of the examples' policy with test keys in place of its three keys.
fn with_test_keys(policy: &str) -> Result<String, Failed> {
    let mut lines = Vec::new();
    let mut seed = 0u8;
    for line in policy.lines() {
        if line.starts_with("key_1 = ") {
            seed += 1;
            lines.push(format!("key_1 = {}", TestKey::new(seed)?.hardware()?));
        } else {
            lines.push(line.to_owned());
        }
    }
    Ok(lines.join("\n") + "\n")
}

/// The signatures of `admin-lead` and `admin-dev` over `intent`, with test keys: the example
/// policy lists admin-dev first and admin-lead second.
fn test_signed(intent: &str, flags: u8) -> Result<Vec<Vec<u8>>, Failed> {
    [2u8, 1]
        .into_iter()
        .map(|seed| {
            Ok(
                TestKey::new(seed)?.sign_hardware(
                    Namespace::Intent,
                    intent.as_bytes(),
                    flags,
                    1,
                )?,
            )
        })
        .collect()
}

fn empty_state() -> NodeState {
    NodeState {
        node: "app-1".to_owned(),
        epoch: 1,
        seq: 1,
        bundle: None,
        quarantine_until: None,
        created: NOW - 1000,
        apps: Vec::new(),
        seen: Vec::new(),
    }
}

/// The accepted case and then the 21 refusals, in the order of C2 5. `examples` is
/// `docs/contracts/examples`.
///
/// # Errors
/// The examples cannot be read, or have changed.
pub fn run(examples: &Path) -> Result<Vec<Shown>, Failed> {
    let read = |name: &str| fs::read(examples.join(name));
    let policy = String::from_utf8(read("policy")?)
        .map_err(|_| Failed::Example("the policy is not text"))?;
    let intent = String::from_utf8(read("intent")?)
        .map_err(|_| Failed::Example("the intent is not text"))?;
    let good = Case {
        node: "app-1",
        policy: policy.clone(),
        state: empty_state(),
        intent: intent.clone().into_bytes(),
        signatures: vec![
            read("intent.admin-lead.sig")?,
            read("intent.admin-dev.sig")?,
        ],
        now: NOW,
        synchronised: true,
    };
    let test_policy = with_test_keys(&policy)?;
    let resigned = |from: &str, to: &str, flags: u8| -> Result<Case, Failed> {
        let text = change(&intent, from, to)?;
        Ok(Case {
            policy: test_policy.clone(),
            signatures: test_signed(&text, flags)?,
            intent: text.into_bytes(),
            ..good.clone()
        })
    };
    let policy_changed = |from: &str, to: &str| -> Result<Case, Failed> {
        Ok(Case {
            policy: change(&good.policy, from, to)?,
            ..good.clone()
        })
    };
    let app = |generation: u32| AppRecord {
        name: "shop".to_owned(),
        environment: "production".to_owned(),
        generation,
        port: Some(20_000),
        user: "swa-8d9001d32c6a703d".to_owned(),
        removed: None,
        open: None,
    };

    // The `[app shop]` pin goes with the environment it names.
    let without_production = change(
        &change(&policy, "[environment production]\nsigners = 2\n\n", "")?,
        "[app shop]\nenvironment = production\n\n",
        "",
    )?;
    let mut corrupted = good.signatures.clone();
    if let Some(byte) = corrupted.get_mut(0).and_then(|file| file.get_mut(150)) {
        *byte = if *byte == b'A' { b'B' } else { b'A' };
    }
    let other_keys = with_test_keys(&policy)?;

    let cases: Vec<(Option<Code>, &'static str, bool, Case)> = vec![
        (None, "nothing: the example as it is", false, good.clone()),
        (
            Some(Code::TooLarge),
            "9 signature files",
            false,
            Case {
                signatures: good.signatures.iter().cycle().take(9).cloned().collect(),
                ..good.clone()
            },
        ),
        (
            Some(Code::BadSignature),
            "one character of the first signature changed, and only that one given",
            false,
            Case {
                signatures: corrupted.into_iter().take(1).collect(),
                ..good.clone()
            },
        ),
        (
            Some(Code::UnknownSigner),
            "the policy lists other keys",
            false,
            Case {
                policy: other_keys,
                ..good.clone()
            },
        ),
        (
            Some(Code::BadFormat),
            "a second space in a line, signed",
            true,
            resigned("node = app-1", "node =  app-1", 0x01)?,
        ),
        (
            Some(Code::BadVersion),
            "version = 2, signed",
            true,
            resigned("version = 1", "version = 2", 0x01)?,
        ),
        (
            Some(Code::Clock),
            "the node's clock is not synchronised",
            false,
            Case {
                synchronised: false,
                ..good.clone()
            },
        ),
        (
            Some(Code::NotYet),
            "the node's clock is 61 seconds behind the intent",
            false,
            Case {
                now: 1_797_603_410 - 61,
                ..good.clone()
            },
        ),
        (
            Some(Code::Expired),
            "the node's clock is at the intent's expiry",
            false,
            Case {
                now: 1_797_607_010,
                ..good.clone()
            },
        ),
        (
            Some(Code::WrongNode),
            "another node decides",
            false,
            Case {
                node: "app-2",
                ..good.clone()
            },
        ),
        (
            Some(Code::UnknownEnvironment),
            "the policy has no production",
            false,
            Case {
                policy: without_production,
                ..good.clone()
            },
        ),
        (
            Some(Code::WrongEnvironment),
            "the policy pins shop to staging",
            false,
            policy_changed(
                "[app shop]\nenvironment = production",
                "[app shop]\nenvironment = staging",
            )?,
        ),
        (
            Some(Code::KeyTypeDenied),
            "a software key signs, with software keys off",
            true,
            Case {
                policy: test_policy.clone(),
                signatures: vec![
                    TestKey::new(1)?.sign_software(Namespace::Intent, intent.as_bytes())?,
                ],
                ..good.clone()
            },
        ),
        (
            Some(Code::TouchRequired),
            "both keys sign without a touch",
            true,
            resigned("node = app-1", "node = app-1", 0x00)?,
        ),
        (
            Some(Code::VerifyRequired),
            "production asks for a PIN too",
            false,
            policy_changed("signers = 2", "signers = 2\nverify_required = yes")?,
        ),
        (
            Some(Code::ScopeDenied),
            "neither signer may act on shop",
            false,
            Case {
                policy: change(&policy, "apps = shop", "apps = blog")?
                    .replace("apps = *", "apps = blog"),
                ..good.clone()
            },
        ),
        (
            Some(Code::NotEnoughSigners),
            "one signature",
            false,
            Case {
                signatures: good.signatures.iter().take(1).cloned().collect(),
                ..good.clone()
            },
        ),
        (
            Some(Code::Replayed),
            "the node has accepted this id",
            false,
            Case {
                state: NodeState {
                    seen: vec![Seen {
                        id: "7k2f9qxm4a8b6c3d5e1g0h2j4n".to_owned(),
                        expires: 1_797_607_010,
                    }],
                    ..empty_state()
                },
                ..good.clone()
            },
        ),
        (
            Some(Code::OldGeneration),
            "shop is at generation 42 already",
            false,
            Case {
                state: NodeState {
                    apps: vec![app(42)],
                    ..empty_state()
                },
                ..good.clone()
            },
        ),
        (
            Some(Code::GenerationGap),
            "generation 1001 for a new app, signed",
            true,
            resigned("generation = 42", "generation = 1001", 0x01)?,
        ),
        (
            Some(Code::StateLost),
            "the node lost its state and is waiting",
            false,
            Case {
                state: NodeState {
                    quarantine_until: Some(NOW + 100),
                    ..empty_state()
                },
                ..good.clone()
            },
        ),
        (
            Some(Code::PolicyDenied),
            "the policy allows another registry",
            false,
            policy_changed(
                "registries = registry.example.com",
                "registries = other.example.com",
            )?,
        ),
    ];

    cases
        .into_iter()
        .map(|(wanted, change, test_keys, case)| {
            Ok(Shown {
                wanted,
                change,
                test_keys,
                got: case.decide()?,
            })
        })
        .collect()
}

/// True when every case gave what it wanted and every refusal of C2 5 is there.
#[must_use]
pub fn all_shown(table: &[Shown]) -> bool {
    let wanted: Vec<Code> = table.iter().filter_map(|s| s.wanted).collect();
    wanted == Code::INTENT
        && table.iter().all(|s| {
            s.got
                == s.wanted
                    .map_or("accepted".to_owned(), |code| code.to_string())
        })
}
