#![cfg(test)]
//! The tests of C4 that a node's decision needs: `bundle_order`, `bundle_quorum`,
//! `bundle_floor`, `bundle_powers` and `bundle_install`.

mod common;

use common::{DEV, LEAD, OWNER, STRANGER, change, empty_state, example, key, owner, policy_text};
use sw_docs::{NodeState, OwnerFile};
use sw_policy::Code;
use sw_policy::bundle::{Decision, Install, Installer, Node, decide, install};
use sw_policy::files::{Facts, Folder, InForce, Kind, Opened, PolicyFiles, load};
use sw_sig::{Namespace, sha256};

const OWNER_SECOND: u8 = 10;

/// An owner signature over a policy, touched.
fn signed(seed: u8, policy: &str) -> Vec<u8> {
    key(seed)
        .sign_hardware(Namespace::Policy, policy.as_bytes(), 0x01, 1)
        .unwrap()
}

/// The policy as the bundle carries it: version 7 for `app-1`.
fn bundle_policy() -> String {
    policy_text()
}

/// The policy in force, one version older.
fn in_force() -> String {
    change(&policy_text(), "policy_version = 7", "policy_version = 6")
}

struct Case {
    node: &'static str,
    owner: OwnerFile,
    in_force: Option<String>,
    state: NodeState,
    policy: String,
    signatures: Vec<Vec<u8>>,
}

impl Case {
    fn good() -> Case {
        let policy = bundle_policy();
        let signatures = vec![signed(OWNER, &policy)];
        Case {
            node: "app-1",
            owner: owner(1, &[OWNER]),
            in_force: Some(in_force()),
            state: empty_state(),
            policy,
            signatures,
        }
    }

    /// The bundle's policy with one change, signed again by the owner.
    fn policy_changed(mut self, from: &str, to: &str) -> Case {
        self.policy = change(&self.policy, from, to);
        self.signatures = vec![signed(OWNER, &self.policy)];
        self
    }

    fn decide(&self) -> Decision {
        let in_force = self.in_force.as_deref().map(common::policy);
        let node = Node {
            name: self.node,
            owner: &self.owner,
            in_force: in_force.as_ref(),
            state: &self.state,
        };
        let signatures: Vec<&[u8]> = self.signatures.iter().map(Vec::as_slice).collect();
        decide(&node, self.policy.as_bytes(), &signatures)
    }

    fn code(&self) -> Option<Code> {
        match self.decide() {
            Decision::Refused { code, .. } => Some(code),
            Decision::Duplicate { .. } | Decision::Install(_) => None,
        }
    }

    fn accepted(&self) -> Install {
        match self.decide() {
            Decision::Install(install) => *install,
            other => panic!("not installed: {other:?}"),
        }
    }
}

#[test]
fn bundle_order() {
    let install = Case::good().accepted();
    assert_eq!(install.state.bundle.map(|(v, _)| v), Some(7));

    let good = Case::good;
    let mut cases = Vec::new();

    // Step 1.
    let mut too_large = good();
    too_large.signatures = vec![signed(OWNER, "x"); 4];
    cases.push((Code::TooLarge, too_large));
    // Step 2.
    let mut bad_signature = good();
    bad_signature.signatures = vec![signed(OWNER, "another policy")];
    cases.push((Code::BadSignature, bad_signature));
    let mut unknown = good();
    unknown.signatures = vec![signed(STRANGER, &unknown.policy)];
    cases.push((Code::UnknownSigner, unknown));
    let mut none = good();
    none.signatures = Vec::new();
    cases.push((Code::NotEnoughSigners, none));
    // Step 3.
    cases.push((
        Code::BadFormat,
        good().policy_changed("max_validity = 3600", "max_validity = 30"),
    ));
    cases.push((
        Code::BadVersion,
        good().policy_changed("version = 1\n", "version = 2\n"),
    ));
    // Step 4.
    let mut elsewhere = good();
    elsewhere.node = "app-2";
    cases.push((Code::WrongNode, elsewhere));
    // Step 5.
    let mut old = good();
    old.in_force = Some(bundle_policy());
    cases.push((Code::OldVersion, old));
    // Step 6.
    cases.push((
        Code::PowerWidened,
        good().policy_changed("power_software_keys = no", "power_software_keys = yes"),
    ));

    let reached: Vec<Code> = cases.iter().map(|(code, _)| *code).collect();
    assert_eq!(reached, Code::BUNDLE);
    for (code, case) in &cases {
        assert_eq!(case.code(), Some(*code), "{code}");
    }

    // With two things wrong, the earlier step names it.
    let mut sizes_first = good();
    sizes_first.signatures = vec![signed(STRANGER, "x"); 4];
    assert_eq!(sizes_first.code(), Some(Code::TooLarge));
    // The signatures before the text.
    let mut unsigned = good();
    unsigned.policy = "not a policy\n".to_owned();
    assert_eq!(unsigned.code(), Some(Code::BadSignature));
    // The text before the node.
    let mut broken_elsewhere = good().policy_changed("apps_max = 20", "apps_max = 201");
    broken_elsewhere.node = "app-2";
    assert_eq!(broken_elsewhere.code(), Some(Code::BadFormat));
    // The node before the version.
    let mut old_elsewhere = good();
    old_elsewhere.node = "app-2";
    old_elsewhere.in_force = Some(bundle_policy());
    assert_eq!(old_elsewhere.code(), Some(Code::WrongNode));
    // The version before the powers.
    let mut old_and_wide =
        good().policy_changed("power_software_keys = no", "power_software_keys = yes");
    old_and_wide.in_force = Some(bundle_policy());
    assert_eq!(old_and_wide.code(), Some(Code::OldVersion));
}

#[test]
fn bundle_quorum() {
    let two = |signatures: &[(u8, &str)]| {
        let mut case = Case::good();
        case.owner = owner(2, &[OWNER, OWNER_SECOND]);
        case.signatures = signatures
            .iter()
            .map(|(seed, text)| signed(*seed, text))
            .collect();
        case
    };
    let policy = bundle_policy();
    // One signature of two.
    assert_eq!(
        two(&[(OWNER, &policy)]).code(),
        Some(Code::NotEnoughSigners)
    );
    // Two signatures from one key count once.
    assert_eq!(
        two(&[(OWNER, &policy), (OWNER, &policy)]).code(),
        Some(Code::NotEnoughSigners)
    );
    // Two keys.
    assert_eq!(
        two(&[(OWNER, &policy), (OWNER_SECOND, &policy)]).code(),
        None
    );
    // A key that is an admin's and not an owner's counts for nothing.
    assert_eq!(
        two(&[(DEV, &policy), (LEAD, &policy)]).code(),
        Some(Code::UnknownSigner)
    );
    assert_eq!(
        two(&[(OWNER, &policy), (DEV, &policy)]).code(),
        Some(Code::NotEnoughSigners)
    );
    // An owner key may be one on P-256, as the chip of a computer makes them.
    let mut chip = Case::good();
    let line = key(OWNER).chip().unwrap();
    chip.owner = OwnerFile::parse(
        format!("format = starwalk-owner\nversion = 1\nrequired = 1\nkey_1 = {line}\n").as_bytes(),
    )
    .unwrap();
    assert_eq!(chip.code(), Some(Code::UnknownSigner));
    for (flags, code) in [(0x01, None), (0x00, Some(Code::NotEnoughSigners))] {
        chip.signatures = vec![
            key(OWNER)
                .sign_chip(Namespace::Policy, chip.policy.as_bytes(), flags, 1)
                .unwrap(),
        ];
        assert_eq!(chip.code(), code);
    }
    // A signature with no touch does not count.
    let mut untouched = Case::good();
    untouched.signatures = vec![
        key(OWNER)
            .sign_hardware(Namespace::Policy, untouched.policy.as_bytes(), 0x00, 1)
            .unwrap(),
    ];
    assert_eq!(untouched.code(), Some(Code::NotEnoughSigners));
    // Nor does an intent signature over the same bytes: the namespace differs.
    let mut wrong_use = Case::good();
    wrong_use.signatures = vec![
        key(OWNER)
            .sign_hardware(Namespace::Intent, wrong_use.policy.as_bytes(), 0x01, 1)
            .unwrap(),
    ];
    assert_eq!(wrong_use.code(), Some(Code::BadSignature));
}

#[test]
fn bundle_floor() {
    // The state is lost: the policy in force still sets a floor.
    let mut lost = Case::good();
    lost.in_force = Some(change(
        &policy_text(),
        "policy_version = 7",
        "policy_version = 9",
    ));
    assert_eq!(lost.code(), Some(Code::OldVersion));
    // A bundle equal to the policy in force, and one lower than it.
    let mut equal = Case::good();
    equal.in_force = Some(bundle_policy());
    assert_eq!(equal.code(), Some(Code::OldVersion));
    // The highest bundle accepted is the other floor, even when the policy in force is older.
    let mut recorded = Case::good();
    recorded.state.bundle = Some((7, [1; 32]));
    assert_eq!(recorded.code(), Some(Code::OldVersion));
    recorded.state.bundle = Some((6, [1; 32]));
    assert_eq!(recorded.code(), None);
    // With no policy in force at all, the recorded version still holds.
    let mut bare = Case::good();
    bare.in_force = None;
    assert_eq!(bare.code(), None);
    bare.state.bundle = Some((8, [1; 32]));
    assert_eq!(bare.code(), Some(Code::OldVersion));
    // The same bytes again are a duplicate and not a refusal; the same version with other bytes
    // is old.
    let first = Case::good().accepted();
    let mut again = Case::good();
    again.state = first.state.clone();
    again.in_force = Some(bundle_policy());
    assert_eq!(
        again.decide(),
        Decision::Duplicate {
            digest: first.digest
        }
    );
    let mut other = Case::good().policy_changed("apps_max = 20", "apps_max = 19");
    other.state = first.state;
    assert_eq!(other.code(), Some(Code::OldVersion));
}

#[test]
fn bundle_powers() {
    // From no to yes is refused.
    let widened =
        Case::good().policy_changed("power_software_keys = no", "power_software_keys = yes");
    assert_eq!(widened.code(), Some(Code::PowerWidened));
    // From yes to no is accepted, and from yes to yes.
    let yes = change(
        &in_force(),
        "power_software_keys = no",
        "power_software_keys = yes",
    );
    let mut narrowed = Case::good();
    narrowed.in_force = Some(yes.clone());
    assert_eq!(narrowed.code(), None);
    let mut kept =
        Case::good().policy_changed("power_software_keys = no", "power_software_keys = yes");
    kept.in_force = Some(yes);
    assert_eq!(kept.code(), None);
    // With no policy in force, every power is off.
    let mut bare =
        Case::good().policy_changed("power_software_keys = no", "power_software_keys = yes");
    bare.in_force = None;
    assert_eq!(bare.code(), Some(Code::PowerWidened));
}

/// The node's files, and a stop after a number of steps.
#[derive(Clone)]
struct Disk {
    state: NodeState,
    policy: Vec<u8>,
    previous: Option<Vec<u8>>,
    temporary: Option<Vec<u8>>,
    last_good: Option<Vec<u8>>,
    steps_left: usize,
}

impl Disk {
    fn step(&mut self) -> Result<(), ()> {
        if self.steps_left == 0 {
            return Err(());
        }
        self.steps_left -= 1;
        Ok(())
    }
}

impl Installer for Disk {
    type State = NodeState;
    type Error = ();

    fn save_state(&mut self, state: &NodeState) -> Result<(), ()> {
        self.step()?;
        self.state = state.clone();
        Ok(())
    }

    fn write_temporary(&mut self, policy: &[u8]) -> Result<(), ()> {
        self.step()?;
        self.temporary = Some(policy.to_vec());
        Ok(())
    }

    fn flush_temporary(&mut self) -> Result<(), ()> {
        self.step()
    }

    fn keep_previous(&mut self) -> Result<(), ()> {
        self.step()?;
        self.previous = Some(self.policy.clone());
        Ok(())
    }

    fn rename_into_place(&mut self) -> Result<(), ()> {
        self.step()?;
        self.policy = self.temporary.take().ok_or(())?;
        Ok(())
    }

    fn write_last_good(&mut self, policy: &[u8]) -> Result<(), ()> {
        self.step()?;
        self.last_good = Some(policy.to_vec());
        Ok(())
    }
}

impl PolicyFiles for Disk {
    fn policy(&self) -> Option<Opened> {
        Some(Opened {
            facts: Facts {
                kind: Kind::File,
                uid: 0,
                gid: 0,
                mode: 0o644,
                len: self.policy.len() as u64,
            },
            folders: vec![Folder {
                uid: 0,
                mode: 0o755,
            }],
            bytes: self.policy.clone(),
        })
    }

    fn last_good(&self) -> Option<Vec<u8>> {
        self.last_good.clone()
    }
}

#[test]
fn bundle_install() {
    let case = Case::good();
    let accepted = case.accepted();
    let old = in_force().into_bytes();
    let new = case.policy.clone().into_bytes();
    let start = Disk {
        state: empty_state(),
        policy: old.clone(),
        previous: None,
        temporary: None,
        last_good: Some(old.clone()),
        steps_left: 0,
    };

    // A stop after each step leaves either the old policy or the new one, never a mix, and the
    // node always loads one of the two.
    for steps in 0..=6 {
        let mut disk = start.clone();
        disk.steps_left = steps;
        let done = install(&mut disk, &accepted.state, &new);
        assert_eq!(done.is_ok(), steps == 6, "after {steps} steps");
        assert!(disk.policy == old || disk.policy == new, "after {steps}");
        // The rename is the fifth step.
        assert_eq!(disk.policy == new, steps >= 5, "after {steps}");
        let loaded = load("app-1", &disk);
        let in_force: InForce = loaded.in_force.unwrap();
        assert!(!loaded.invalid, "after {steps}");
        assert_eq!(in_force.bytes, disk.policy, "after {steps}");
        // The version is recorded before any file changes (C10 6.1).
        if disk.policy == new {
            assert_eq!(disk.state.bundle, accepted.state.bundle);
        }
        // What the recorded digest says is true of the file, or the start says it was not.
        if let Some((_, digest)) = disk.state.bundle {
            let in_place = sha256(&disk.policy).unwrap();
            assert_eq!(digest == in_place, steps >= 5, "after {steps}");
        }
        assert_eq!(
            disk.previous.is_some(),
            steps >= 4,
            "after {steps}: the old file is kept before the rename"
        );
    }
    let mut disk = start;
    disk.steps_left = 6;
    install(&mut disk, &accepted.state, &new).unwrap();
    assert_eq!(disk.policy, new);
    assert_eq!(disk.previous, Some(old));
    assert_eq!(disk.last_good, Some(new));
    assert_eq!(example("policy").len(), bundle_policy().len());
}
