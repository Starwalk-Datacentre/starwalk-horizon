//! What a server of today does with a policy bundle: the steps of C4 5, and what a bundle cannot do (C4 6). A bundle
//! has a policy of version 1 or 2. What version 1 does not say is closed.

use sw_docs::OwnerFile;
use sw_docs::v2::nodestate::NodeState;
use sw_docs::v2::policy::{Environment, Policy, Rights};
use sw_sig::sha256;

use crate::bundle::signed;
use crate::files::Form;
use crate::{Code, Signature};

/// What the server knows when it decides.
#[derive(Clone, Copy, Debug)]
pub struct Node<'a> {
    /// Its name.
    pub name: &'a str,
    /// The keys it trusts for bundles.
    pub owner: &'a OwnerFile,
    /// The policy in force, or none.
    pub in_force: Option<&'a Policy>,
    /// Its state.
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

/// What the server decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Refused, with the code that goes in the receipt.
    Refused {
        /// Why.
        code: Code,
        /// Each signature that was looked at.
        signatures: Vec<Signature>,
    },
    /// The same bytes as the last bundle accepted: the receipt already written answers it (C4 5).
    Duplicate {
        /// The SHA-256 of the bytes, which finds that receipt.
        digest: [u8; 32],
    },
    /// To be installed.
    Install(Box<Install>),
}

/// The steps 1 to 6 of C4 5.
#[must_use]
pub fn decide(node: &Node<'_>, policy: &[u8], signatures: &[&[u8]]) -> Decision {
    let most = usize::try_from(Policy::MAX_BYTES).unwrap_or(usize::MAX);
    let records = match signed(policy, signatures, node.owner, most) {
        Ok(records) => records,
        Err((code, signatures)) => return Decision::Refused { code, signatures },
    };
    match accept(node, policy) {
        Ok(Some((policy, digest))) => {
            let mut state = node.state.clone();
            state.bundle = Some((policy.policy_version, digest));
            Decision::Install(Box::new(Install {
                policy,
                digest,
                signatures: records,
                state,
            }))
        }
        Ok(None) => Decision::Duplicate {
            digest: node.state.bundle.map_or([0; 32], |(_, digest)| digest),
        },
        Err(code) => Decision::Refused {
            code,
            signatures: records,
        },
    }
}

/// Steps 3 to 6, for bytes that the owner signed. `None` for the bundle that was accepted last.
fn accept(node: &Node<'_>, bytes: &[u8]) -> Result<Option<(Policy, [u8; 32])>, Code> {
    let policy = Policy::read(bytes)?;
    if !policy.applies_to.contains(node.name) {
        return Err(Code::WrongNode);
    }
    let digest = sha256(bytes).map_err(|_| Code::Internal)?;
    if node.state.bundle.is_some_and(|(_, held)| held == digest) {
        return Ok(None);
    }
    // Two floors, so that a lost state cannot let an old bundle back.
    let version = policy.policy_version;
    let bundle = node.state.bundle.map_or(0, |(held, _)| held);
    let in_force = node.in_force.map_or(0, |held| held.policy_version);
    if version <= bundle.max(in_force) {
        return Err(Code::OldVersion);
    }
    if widens(&policy, node.in_force) {
        return Err(Code::PowerWidened);
    }
    Ok(Some((policy, digest)))
}

/// Whether a policy allows anything that the one in force does not (C4 6). With none in force, all is closed.
#[must_use]
pub fn widens(new: &Policy, held: Option<&Policy>) -> bool {
    let had = |power: fn(&Policy) -> bool| held.is_some_and(power);
    let powers: [fn(&Policy) -> bool; 5] = [
        |p| p.power_config,
        |p| p.power_self_update,
        |p| p.power_server_docker,
        |p| p.power_server_network,
        |p| p.power_software_keys,
    ];
    let environments = held.map_or(&[][..], |held| &held.environments);
    let wider_environment = |new: &Environment| match held.and_then(|h| h.environment(&new.name)) {
        Some(old) => wider(new, old),
        // One that is new gets at most what one of today has.
        None => !is_closed(new) && environments.iter().all(|old| wider(new, old)),
    };
    powers.iter().any(|&power| power(new) && !had(power))
        || !within(&new.devices, held.map_or(&[], |h| &h.devices))
        || !within(&new.more_devices, held.map_or(&[], |h| &h.more_devices))
        || !within(&new.mirrors, held.map_or(&[], |h| &h.mirrors))
        // The card that is not named is a card too: the one that leads to the internet.
        || new.home_card != held.and_then(|h| h.home_card.clone())
        || (new.docker.is_some() && new.docker != held.and_then(|h| h.docker.clone()))
        || new.environments.iter().any(wider_environment)
}

/// Whether a click, a page or a person may do more in one environment than in another.
fn wider(new: &Environment, old: &Environment) -> bool {
    let lent = |folder: &String| old.lend.iter().any(|of| is_inside(folder, of));
    !within(&new.clicks, &old.clicks)
        || !within(&new.accesses, &old.accesses)
        || (new.rights != Rights::None && old.rights == Rights::None)
        || !new.lend.iter().all(lent)
}

/// It has no click, no access, no rights and no folder, so it is not wider than anything.
fn is_closed(environment: &Environment) -> bool {
    environment.clicks.is_empty()
        && environment.accesses.is_empty()
        && environment.lend.is_empty()
        && environment.rights == Rights::None
}

fn within<T: PartialEq>(new: &[T], old: &[T]) -> bool {
    new.iter().all(|one| old.contains(one))
}

/// Whether a folder is another one or lies in it.
fn is_inside(folder: &str, of: &str) -> bool {
    folder
        .strip_prefix(of)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}
