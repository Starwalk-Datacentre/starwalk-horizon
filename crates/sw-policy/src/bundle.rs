//! What a node does with a policy bundle: the steps of C4 5 in their order.

use sw_docs::bundle::{MAX_POLICY_BYTES, MAX_SIGNATURE_FILES};
use sw_docs::{NodeState, OwnerFile, Policy};
use sw_sig::{Namespace, Require, sha256};
use sw_text::MAX_SIGNATURE_FILE_BYTES;

use crate::signatures::{Looked, look};
use crate::{Code, Signature, Weight};

/// What the node knows when it decides.
#[derive(Clone, Copy, Debug)]
pub struct Node<'a> {
    /// The node's own name.
    pub name: &'a str,
    /// The keys it trusts for bundles.
    pub owner: &'a OwnerFile,
    /// The policy in force, or none.
    pub in_force: Option<&'a Policy>,
    /// The node's state.
    pub state: &'a NodeState,
}

/// A bundle that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Install {
    /// The policy to put in place.
    pub policy: Policy,
    /// The SHA-256 of its bytes.
    pub digest: [u8; 32],
    /// Each signature, with whether it counted.
    pub signatures: Vec<Signature>,
    /// The state to save before the files change (C10 6.1).
    pub state: NodeState,
}

/// What the node decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Refused, with the code that goes in the receipt.
    Refused {
        /// Why.
        code: Code,
        /// Each signature that was looked at.
        signatures: Vec<Signature>,
    },
    /// The same bytes as the last bundle accepted: the receipt already written answers it
    /// (C4 5).
    Duplicate {
        /// The SHA-256 of the bytes, which finds that receipt.
        digest: [u8; 32],
    },
    /// To be installed.
    Install(Box<Install>),
}

/// Steps 1 to 4: what a bundle must be for a node of this name with this owner file.
///
/// An owner signature counts when the key was touched (C4 5 step 2): without it, a key that was
/// set up to sign with no touch could change a fleet with nobody present.
///
/// # Errors
/// The code of the step that failed, with each signature that was looked at.
pub fn check(
    policy: &[u8],
    signatures: &[&[u8]],
    owner: &OwnerFile,
    node: &str,
) -> Result<(Policy, Vec<Signature>), (Code, Vec<Signature>)> {
    let records = signed(policy, signatures, owner, MAX_POLICY_BYTES)?;
    // Step 3: the policy and the rules of C3 3.3.
    let parsed = match Policy::parse(policy) {
        Ok(parsed) => parsed,
        Err(refusal) => return Err((refusal.into(), records)),
    };
    // Step 4.
    if !parsed.applies_to.contains(node) {
        return Err((Code::WrongNode, records));
    }
    Ok((parsed, records))
}

/// Steps 1 and 2: the sizes, with at most `most` bytes in the policy, and the owner's signatures.
pub(crate) fn signed(
    policy: &[u8],
    signatures: &[&[u8]],
    owner: &OwnerFile,
    most: usize,
) -> Result<Vec<Signature>, (Code, Vec<Signature>)> {
    // Step 1.
    if policy.len() > most
        || signatures.len() > MAX_SIGNATURE_FILES
        || signatures
            .iter()
            .any(|file| file.len() > MAX_SIGNATURE_FILE_BYTES)
    {
        return Err((Code::TooLarge, Vec::new()));
    }
    // Step 2: nothing in the policy is read before its signatures are checked.
    let blobs: Vec<&[u8]> = owner.keys.iter().map(|key| key.blob()).collect();
    let Looked {
        mut records,
        verified,
    } = look(
        policy,
        signatures,
        Namespace::Policy,
        &blobs,
        Require::Hardware,
        |_, code| code,
    );
    let failure = records.iter().find_map(|r| match r.weight {
        Weight::NotCounted(code) => Some(code),
        _ => None,
    });
    let mut keys: Vec<usize> = Vec::new();
    for (at, found) in &verified {
        let weight = if found.user_present() {
            if !keys.contains(&found.index) {
                keys.push(found.index);
            }
            Weight::Counted
        } else {
            Weight::NotCounted(Code::NotEnoughSigners)
        };
        if let Some(record) = records.get_mut(*at) {
            record.weight = weight;
        }
    }
    let required = usize::try_from(owner.required).unwrap_or(usize::MAX);
    if keys.len() < required {
        // With none counted, the reason of the first that failed says more than the count.
        let code = match (keys.is_empty(), failure) {
            (true, Some(code)) => code,
            _ => Code::NotEnoughSigners,
        };
        return Err((code, records));
    }
    Ok(records)
}

/// Decides one bundle.
#[must_use]
pub fn decide(node: &Node<'_>, policy: &[u8], signatures: &[&[u8]]) -> Decision {
    let (parsed, records) = match check(policy, signatures, node.owner, node.name) {
        Ok(passed) => passed,
        Err((code, signatures)) => return Decision::Refused { code, signatures },
    };
    let digest = match sha256(policy) {
        Ok(digest) => digest,
        Err(refusal) => {
            return Decision::Refused {
                code: refusal.into(),
                signatures: records,
            };
        }
    };
    // A second delivery of the last bundle is answered and not decided again.
    if node.state.bundle.is_some_and(|(_, held)| held == digest) {
        return Decision::Duplicate { digest };
    }
    // Step 5: newer than the last bundle, and newer than the policy in force. Two floors, so that
    // a lost state cannot let an old bundle back.
    let version = parsed.policy_version;
    if node.state.bundle.is_some_and(|(held, _)| version <= held)
        || node
            .in_force
            .is_some_and(|in_force| version <= in_force.policy_version)
    {
        return Decision::Refused {
            code: Code::OldVersion,
            signatures: records,
        };
    }
    // Step 6: a bundle turns no power on. With no policy in force, every power is off.
    let held = |power: fn(&Policy) -> bool| node.in_force.is_some_and(power);
    if (parsed.power_config && !held(|p| p.power_config))
        || (parsed.power_self_update && !held(|p| p.power_self_update))
        || (parsed.power_software_keys && !held(|p| p.power_software_keys))
    {
        return Decision::Refused {
            code: Code::PowerWidened,
            signatures: records,
        };
    }
    let mut state = node.state.clone();
    state.bundle = Some((version, digest));
    Decision::Install(Box::new(Install {
        policy: parsed,
        digest,
        signatures: records,
        state,
    }))
}

/// The steps of C4 5 step 7, one call each, so that a stop between any two can be tried.
pub trait Installer {
    /// The state of the server.
    type State;
    /// What a step can fail with.
    type Error;
    /// Saves the node's state, which records the version and the digest first (C10 6.1).
    ///
    /// # Errors
    /// A fault of the node.
    fn save_state(&mut self, state: &Self::State) -> Result<(), Self::Error>;
    /// Writes the policy to a temporary file beside `policy`, with the checks of C3 4.
    ///
    /// # Errors
    /// A fault of the node.
    fn write_temporary(&mut self, policy: &[u8]) -> Result<(), Self::Error>;
    /// Flushes the temporary file to disk.
    ///
    /// # Errors
    /// A fault of the node.
    fn flush_temporary(&mut self) -> Result<(), Self::Error>;
    /// Keeps the old file as `policy.prev`.
    ///
    /// # Errors
    /// A fault of the node.
    fn keep_previous(&mut self) -> Result<(), Self::Error>;
    /// Renames the temporary file into place, in one step.
    ///
    /// # Errors
    /// A fault of the node.
    fn rename_into_place(&mut self) -> Result<(), Self::Error>;
    /// Updates `policy.last-good`.
    ///
    /// # Errors
    /// A fault of the node.
    fn write_last_good(&mut self, policy: &[u8]) -> Result<(), Self::Error>;
}

/// Puts a decided bundle in place, in the order of C4 5 step 7. `state` is the one with the bundle in it. The first step that fails stops
/// it: before the rename the old policy stays in force, after it the new one does.
///
/// # Errors
/// The step's own.
pub fn install<I: Installer>(
    installer: &mut I,
    state: &I::State,
    policy: &[u8],
) -> Result<(), I::Error> {
    installer.save_state(state)?;
    installer.write_temporary(policy)?;
    installer.flush_temporary()?;
    installer.keep_previous()?;
    installer.rename_into_place()?;
    installer.write_last_good(policy)
}
