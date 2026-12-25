#![cfg(test)]
//! A policy bundle on a server of today (C4 5 and 6), and the policy file of either version (C3 4 and 5).

mod common;

use common::{OWNER, STRANGER, change, example, key, owner, policy_text};
use sw_docs::v2::nodestate::NodeState;
use sw_docs::v2::policy::{
    Access, Click, Device, DeviceKind, Environment, Mirror, Policy, Rights, Set,
};
use sw_policy::files::{Facts, Folder, Form, Kind, Loaded, Opened, PolicyFiles, explain, load};
use sw_policy::v2::bundle::{Decision, Node, decide, widens};
use sw_policy::{Code, Weight};
use sw_sig::{Namespace, sha256};

fn today() -> Policy {
    Policy::parse(example("policy-2").as_bytes()).unwrap()
}

/// The same with the next number.
fn next() -> Policy {
    let mut policy = today();
    policy.policy_version += 1;
    policy
}

fn state() -> NodeState {
    NodeState {
        node: "app-1".to_owned(),
        epoch: 1,
        seq: 1,
        bundle: None,
        quarantine_until: None,
        created: 1,
        locked: None,
        clicks: None,
        used: Vec::new(),
    }
}

fn run(held: Option<&Policy>, state: &NodeState, bytes: &[u8], seed: u8) -> Decision {
    let owner = owner(1, &[OWNER]);
    let signature = key(seed)
        .sign_hardware(Namespace::Policy, bytes, 0x01, 1)
        .unwrap();
    let node = Node {
        name: "app-1",
        owner: &owner,
        in_force: held,
        state,
    };
    decide(&node, bytes, &[&signature])
}

/// What comes of a bundle on a server with this policy: `None` when it is installed.
fn code(held: &Policy, new: &Policy) -> Option<Code> {
    match run(Some(held), &state(), &new.to_bytes().unwrap(), OWNER) {
        Decision::Install(install) => {
            assert_eq!(&install.policy, new);
            None
        }
        Decision::Refused { code, signatures } => {
            assert_eq!(signatures[0].weight, Weight::Counted);
            Some(code)
        }
        Decision::Duplicate { .. } => panic!("a duplicate"),
    }
}

type Change = fn(&mut Policy);

/// Each line of C4 6 alone, against a policy that is closed at that place and open everywhere else.
#[test]
fn bundle_cannot_widen_anything() {
    let closed: [(&str, Change, Change); 15] = [
        ("server docker", |_| {}, |p| p.power_server_docker = true),
        ("server network", |_| {}, |p| p.power_server_network = true),
        ("software keys", |_| {}, |p| p.power_software_keys = true),
        (
            "a kind",
            |p| p.devices = vec![DeviceKind::Graphics],
            |p| {
                p.devices = vec![DeviceKind::Graphics, DeviceKind::Serial];
            },
        ),
        (
            "a device",
            |_| {},
            |p| {
                p.more_devices = vec![Device {
                    name: "stick".to_owned(),
                    path: "/dev/ttyUSB7".to_owned(),
                }];
            },
        ),
        (
            "the path of a device",
            |p| p.more_devices = vec![device("/dev/ttyUSB7")],
            |p| p.more_devices = vec![device("/dev/ttyUSB8")],
        ),
        ("a card", |_| {}, |p| p.home_card = Some("eth1".to_owned())),
        (
            "the other card",
            |p| p.home_card = Some("eth1".to_owned()),
            |p| {
                p.home_card = None;
            },
        ),
        (
            "a mirror",
            |_| {},
            |p| p.mirrors = vec![mirror("mirror.example.com")],
        ),
        (
            "another mirror",
            |p| p.mirrors = vec![mirror("mirror.example.com")],
            |p| p.mirrors = vec![mirror("other.example.com")],
        ),
        (
            "Docker",
            |p| p.docker = None,
            |p| {
                p.docker = Some("production".to_owned());
            },
        ),
        (
            "a click",
            |p| p.environments[0].clicks = vec![Click::Stop],
            |p| p.environments[0].clicks = vec![Click::Restart, Click::Stop],
        ),
        (
            "an access",
            |p| p.environments[0].accesses = vec![Access::Home],
            |p| p.environments[0].accesses = vec![Access::Docker, Access::Home],
        ),
        (
            "the rights",
            |p| p.environments[0].rights = Rights::None,
            |p| {
                p.environments[0].rights = Rights::Usual;
            },
        ),
        (
            "a folder beside",
            |p| p.environments[0].lend = vec!["/mnt/films".to_owned()],
            // The start of its name is the same, and it lies beside it.
            |p| p.environments[0].lend = vec!["/mnt/films2".to_owned()],
        ),
    ];
    for (what, close, open) in closed {
        let (mut held, mut new) = (today(), next());
        close(&mut held);
        close(&mut new);
        assert_eq!(code(&held, &new), None, "{what}");
        open(&mut new);
        assert_eq!(code(&held, &new), Some(Code::PowerWidened), "{what}");
        // Without a policy in force everything is closed.
        assert!(widens(&new, None), "{what}");
    }

    // Everything can be taken away.
    let mut held = today();
    held.power_software_keys = true;
    held.power_server_docker = true;
    held.mirrors = vec![mirror("mirror.example.com")];
    let mut new = next();
    new.docker = None;
    new.devices = Vec::new();
    for environment in &mut new.environments {
        environment.clicks = Vec::new();
        environment.accesses = Vec::new();
        environment.rights = Rights::None;
        environment.lend = Vec::new();
    }
    assert_eq!(code(&held, &new), None);
    // A folder inside one of today is no more than that one.
    let mut inside = next();
    inside.environments[0].lend = vec!["/media/films".to_owned(), "/mnt".to_owned()];
    assert_eq!(code(&today(), &inside), None);
    // The people, the environments, the limits and the waiting time are what a bundle is for.
    let mut people = next();
    people.environments[0].signers = 1;
    people.environments[0].wait_days_min = 7;
    people.memory_mb_per_app = Some(4096);
    people.signers[0].person = "admin-new".to_owned();
    assert_eq!(code(&today(), &people), None);
}

fn device(path: &str) -> Device {
    Device {
        name: "stick".to_owned(),
        path: path.to_owned(),
    }
}

fn mirror(from: &str) -> Mirror {
    Mirror {
        registry: "docker.io".to_owned(),
        from: from.to_owned(),
    }
}

#[test]
fn new_environment_gets_no_more_than_one_of_today() {
    let mut held = today();
    // One may click and lend nothing. The other lends and has no click.
    let [first, second] = &mut held.environments[..] else {
        panic!("two environments");
    };
    first.lend = Vec::new();
    first.rights = Rights::None;
    first.accesses = Vec::new();
    second.clicks = Vec::new();
    second.lend = vec!["/mnt".to_owned()];
    let with = |environment: Environment| {
        let mut new = held.clone();
        new.policy_version += 1;
        new.environments.push(environment);
        new.environments.sort_by(|a, b| a.name.cmp(&b.name));
        code(&held, &new)
    };
    let named = |of: &Environment| Environment {
        name: "testing".to_owned(),
        ..of.clone()
    };
    // As much as either of the two, or less.
    assert_eq!(with(named(&held.environments[0])), None);
    assert_eq!(with(named(&held.environments[1])), None);
    assert_eq!(with(Environment::new("testing", Set::Strict)), None);
    // What both have together is more than one has.
    let mut both = named(&held.environments[0]);
    both.lend = vec!["/mnt".to_owned()];
    assert_eq!(with(both), Some(Code::PowerWidened));
    assert_eq!(
        with(Environment::new("testing", Set::Normal)),
        Some(Code::PowerWidened)
    );

    // A policy of version 1 has no click to give, so a bundle cannot bring them (C3 3.5).
    let old = Policy::read(policy_text().as_bytes()).unwrap();
    let mut new = next();
    new.policy_version = old.policy_version + 1;
    assert_eq!(code(&old, &new), Some(Code::PowerWidened));
    let environments: Vec<String> = old.environments.iter().map(|e| e.name.clone()).collect();
    new.environments = environments
        .iter()
        .map(|name| Environment::new(name, Set::Strict))
        .collect();
    new.docker = None;
    new.devices = Vec::new();
    assert_eq!(code(&old, &new), None);
}

/// The steps before that one, in their order, and the floors of step 5.
#[test]
fn a_bundle_of_either_version_is_decided_in_order() {
    let new = next().to_bytes().unwrap();
    let digest = sha256(&new).unwrap();
    let refused = |decision: Decision| match decision {
        Decision::Refused { code, .. } => Some(code),
        _ => None,
    };
    let held = today();
    let known = state();
    let one = |bytes: &[u8]| refused(run(Some(&held), &known, bytes, OWNER));

    assert_eq!(one(&vec![b'x'; 131_073]), Some(Code::TooLarge));
    // Nothing in it is read before the signature is good.
    let stranger = run(Some(&held), &known, b"no policy", STRANGER);
    assert_eq!(refused(stranger), Some(Code::UnknownSigner));
    assert_eq!(one(b"no policy"), Some(Code::BadFormat));
    let text = String::from_utf8(new.clone()).unwrap();
    let third = change(&text, "version = 2\n", "version = 3\n");
    assert_eq!(one(third.as_bytes()), Some(Code::BadVersion));
    let elsewhere = change(&text, "applies_to = app-1", "applies_to = app-2");
    assert_eq!(one(elsewhere.as_bytes()), Some(Code::WrongNode));
    assert_eq!(one(example("policy-2").as_bytes()), Some(Code::OldVersion));

    // The state remembers it, and then it is a duplicate, while the same number with other bytes is old.
    let Decision::Install(install) = run(Some(&held), &known, &new, OWNER) else {
        panic!("not installed");
    };
    assert_eq!(install.digest, digest);
    assert_eq!(
        install.state.bundle,
        Some((install.policy.policy_version, digest))
    );
    let again = run(Some(&install.policy), &install.state, &new, OWNER);
    assert_eq!(again, Decision::Duplicate { digest });
    let mut other = install.policy.clone();
    other.max_validity = 600;
    let other = other.to_bytes().unwrap();
    // Also when the policy in force went back by hand.
    let other = run(Some(&held), &install.state, &other, OWNER);
    assert_eq!(refused(other), Some(Code::OldVersion));

    // A policy of version 1 is a bundle too. It takes the clicks away.
    let old = policy_text();
    let Decision::Install(install) = run(Some(&held), &known, old.as_bytes(), OWNER) else {
        panic!("not installed");
    };
    assert!(install.policy.opens_nothing_new());
}

struct OnDisk {
    file: Option<Vec<u8>>,
    last_good: Option<Vec<u8>>,
}

impl OnDisk {
    fn opened(&self) -> Option<Opened> {
        let bytes = self.file.clone()?;
        Some(Opened {
            facts: Facts {
                kind: Kind::File,
                uid: 0,
                gid: 0,
                mode: 0o644,
                len: bytes.len() as u64,
            },
            folders: vec![Folder {
                uid: 0,
                mode: 0o755,
            }],
            bytes,
        })
    }
}

impl PolicyFiles for OnDisk {
    fn policy(&self) -> Option<Opened> {
        self.opened()
    }

    fn last_good(&self) -> Option<Vec<u8>> {
        self.last_good.clone()
    }
}

#[test]
fn a_policy_file_of_either_version_loads() {
    let new = example("policy-2");
    let old = policy_text();
    let load_of = |file: &str, last_good: Option<&str>| {
        let files = OnDisk {
            file: Some(file.as_bytes().to_vec()),
            last_good: last_good.map(|text| text.as_bytes().to_vec()),
        };
        let loaded: Loaded<Policy> = load("app-1", &files);
        (loaded, explain::<Policy>("app-1", files.opened().as_ref()))
    };
    let (loaded, why) = load_of(&new, None);
    assert_eq!((loaded.invalid, why), (false, None));
    assert_eq!(loaded.in_force.unwrap().policy, today());

    let (loaded, why) = load_of(&old, None);
    assert_eq!((loaded.invalid, why), (false, None));
    assert!(loaded.in_force.unwrap().policy.opens_nothing_new());

    // A mistake in either is named with its line, and the rules from before hold.
    let mistakes = [
        (
            change(&new, "wait_days_min = 0\n", "wait_days_min = soon\n"),
            "line 22: a value that this setting does not take",
        ),
        (
            change(&old, "max_validity = 3600", "max_validity = long"),
            "line 5: a value that this setting does not take",
        ),
        (
            change(&new, "version = 2\n", "version = 3\n"),
            "line 2: a version that this program does not know",
        ),
        (
            change(&new, "applies_to = app-1", "applies_to = app-2"),
            "applies_to does not name this server, app-1",
        ),
    ];
    for (text, want) in mistakes {
        let (loaded, why) = load_of(&text, Some(&old));
        assert_eq!(why.as_deref(), Some(want));
        assert!(loaded.invalid && !loaded.keep_as_last_good);
        assert_eq!(loaded.in_force.unwrap().bytes, old.as_bytes());
    }
    assert_eq!(<Policy as Form>::MAX_BYTES, 131_072);
}
