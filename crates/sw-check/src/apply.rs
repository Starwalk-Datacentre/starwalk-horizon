//! `sw-check intent` and `sw-check bundle`: one decision over files that a person names, on a node
//! with an empty state, with the clock of this machine or a time given.

use std::fmt;
use std::fs;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use sw_docs::{NodeState, OwnerFile, Policy};
use sw_policy::{Reading, Signature, Weight, bundle, intent};

/// What a decision said, to be printed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// Whether it was accepted.
    pub accepted: bool,
    /// The lines to print.
    pub lines: Vec<String>,
}

/// Why no decision could be made.
#[derive(Debug)]
pub enum Failed {
    /// The arguments are not of the shape that the usage line shows.
    Usage,
    /// A file could not be read.
    Read(String, io::Error),
    /// A file that the node trusts, or needs, cannot be read as what it is.
    Bad(&'static str, String),
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failed::Usage => f.write_str("usage"),
            Failed::Read(path, error) => write!(f, "{path}: {error}"),
            Failed::Bad(what, why) => write!(f, "{what}: {why}"),
        }
    }
}

fn read(path: &str) -> Result<Vec<u8>, Failed> {
    fs::read(path).map_err(|e| Failed::Read(path.to_owned(), e))
}

fn policy_at(path: &str) -> Result<Policy, Failed> {
    Policy::parse(&read(path)?).map_err(|code| Failed::Bad("the policy", code.to_string()))
}

/// An empty state for a node, as a fresh enrolment leaves it.
fn empty_state(node: &str, now: u64) -> NodeState {
    NodeState {
        node: node.to_owned(),
        epoch: 0,
        seq: 0,
        bundle: None,
        quarantine_until: None,
        created: now,
        apps: Vec::new(),
        seen: Vec::new(),
    }
}

fn signature_line(signature: &Signature) -> String {
    let mut line = format!("signature {}: ", signature.index + 1);
    line.push_str(&match signature.weight {
        Weight::Counted => "counted".to_owned(),
        Weight::NotCounted(code) => code.to_string(),
        Weight::NotWeighed => "verified".to_owned(),
    });
    if let Some(person) = &signature.person {
        line.push_str(&format!(", {person}"));
    }
    if let (Some(flags), Some(counter)) = (signature.flags, signature.counter) {
        line.push_str(&format!(", flags {flags}, counter {counter}"));
    }
    line
}

/// `[--now <seconds>] <node> <policy> <intent> [<signature>]...`
///
/// # Errors
/// Arguments of another shape, or a file that cannot be read.
pub fn intent_from_files(args: &[&str]) -> Result<Answer, Failed> {
    let (now, args) = match args {
        ["--now", time, rest @ ..] => (time.parse().map_err(|_| Failed::Usage)?, rest),
        _ => (
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
            args,
        ),
    };
    let [node, policy, item, signatures @ ..] = args else {
        return Err(Failed::Usage);
    };
    let policy = policy_at(policy)?;
    let item = read(item)?;
    let signatures = signatures
        .iter()
        .map(|path| read(path))
        .collect::<Result<Vec<_>, _>>()?;
    let signatures: Vec<&[u8]> = signatures.iter().map(Vec::as_slice).collect();
    let state = empty_state(node, now);
    let decided = intent::decide(
        &intent::Node {
            name: node,
            policy: Some(&policy),
            state: &state,
        },
        &item,
        &signatures,
        &Reading {
            now,
            synchronised: true,
        },
    );
    Ok(match decided {
        intent::Decision::Accepted(accepted) => {
            let parsed = &accepted.intent;
            let digest: String = accepted.digest.iter().map(|b| format!("{b:02x}")).collect();
            let mut lines = vec![
                format!(
                    "accepted: {} {} on {} ({}), generation {}",
                    parsed.action.name(),
                    parsed.app,
                    parsed.node,
                    parsed.environment,
                    parsed.generation
                ),
                format!("request digest sha256:{digest}"),
            ];
            lines.extend(accepted.signatures.iter().map(signature_line));
            Answer {
                accepted: true,
                lines,
            }
        }
        intent::Decision::Refused { code, signatures } => {
            let mut lines = vec![format!("refused: {code}")];
            lines.extend(signatures.iter().map(signature_line));
            Answer {
                accepted: false,
                lines,
            }
        }
        intent::Decision::Busy => Answer {
            accepted: false,
            lines: vec!["busy".to_owned()],
        },
    })
}

/// `[--in-force <policy>] <node> <owner> <policy> [<signature>]...`
///
/// # Errors
/// Arguments of another shape, or a file that cannot be read.
pub fn bundle_from_files(args: &[&str]) -> Result<Answer, Failed> {
    let (in_force, args) = match args {
        ["--in-force", path, rest @ ..] => (Some(policy_at(path)?), rest),
        _ => (None, args),
    };
    let [node, owner, policy, signatures @ ..] = args else {
        return Err(Failed::Usage);
    };
    let owner = OwnerFile::parse(&read(owner)?)
        .map_err(|code| Failed::Bad("the owner file", code.to_string()))?;
    let policy = read(policy)?;
    let signatures = signatures
        .iter()
        .map(|path| read(path))
        .collect::<Result<Vec<_>, _>>()?;
    let signatures: Vec<&[u8]> = signatures.iter().map(Vec::as_slice).collect();
    let state = empty_state(node, 0);
    let decided = bundle::decide(
        &bundle::Node {
            name: node,
            owner: &owner,
            in_force: in_force.as_ref(),
            state: &state,
        },
        &policy,
        &signatures,
    );
    Ok(match decided {
        bundle::Decision::Install(install) => {
            let digest: String = install.digest.iter().map(|b| format!("{b:02x}")).collect();
            let mut lines = vec![
                format!(
                    "installed: policy version {}",
                    install.policy.policy_version
                ),
                format!("policy digest sha256:{digest}"),
            ];
            lines.extend(install.signatures.iter().map(signature_line));
            Answer {
                accepted: true,
                lines,
            }
        }
        bundle::Decision::Refused { code, signatures } => {
            let mut lines = vec![format!("refused: {code}")];
            lines.extend(signatures.iter().map(signature_line));
            Answer {
                accepted: false,
                lines,
            }
        }
        // An empty state holds no earlier bundle.
        bundle::Decision::Duplicate { .. } => Answer {
            accepted: false,
            lines: vec!["duplicate".to_owned()],
        },
    })
}
