#![cfg(test)]
//! The decision on an approval of version 2: the steps of C2 5 in their order, the signers of C2 4, the replay rules
//! of C2 6 and the server's rules of C3.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{DEV, DEV_SECOND, LEAD, OPS, STRANGER, change, example, key};
use sw_docs::policy::{AppPin, Signer, Star};
use sw_docs::v2::approval::{
    Approval, Ask, Change, Deploy, File, ForDocker, Lent, List, Mount, OfApp, Power, Rights, Scope,
    What,
};
use sw_docs::v2::appstate::{AppState, Open};
use sw_docs::v2::nodestate::NodeState;
use sw_docs::v2::policy::{
    Access, Click, Device, DeviceKind, Environment, Policy, Rights as Rule, Set,
};
use sw_docs::v2::report::Updates;
use sw_docs::v2::{Action, CopyReason, DataCopy, Running, Step, Used, Version};
use sw_policy::v2::approval::{Accepted, Decision, Item, Refused, Signed, decide, fits};
use sw_policy::v2::click::{InForce, Look, Server, ended};
use sw_policy::{Code, Reading, Weight};
use sw_sig::{Namespace, sha256};
use sw_text::Source;

/// When the example was made. It lives an hour.
const MADE: u64 = 1_798_106_400;
const NOW: u64 = MADE + 60;
const BEFORE: [u8; 32] = [4; 32];
const FILE: &[u8] = b"port: 1883";

/// How somebody signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum With {
    Touch(u8),
    NoTouch(u8),
    Pin(u8),
    Software(u8),
    /// The key on P-256 of the same seed, with these flags.
    Chip(u8, u8),
}

/// A server that knows the app `shop`, and an approval that changes it, signed by the two people whom production
/// asks for. Each test changes one thing.
#[derive(Clone)]
struct World {
    policy: Option<Policy>,
    state: NodeState,
    apps: BTreeMap<String, AppState>,
    damaged: BTreeSet<String>,
    running: BTreeSet<String>,
    look: Look,
    clock: Reading,
    approval: Approval,
    files: Vec<u8>,
    signers: Vec<With>,
    /// The list, and who signed it.
    list: Option<(Vec<u8>, Vec<With>)>,
    /// What is changed in the text before it is signed.
    edits: Vec<(&'static str, &'static str)>,
    /// What is changed after it was signed.
    changed_after: bool,
}

fn signer(person: &str, seeds: &[u8]) -> Signer {
    Signer {
        person: person.to_owned(),
        keys: seeds.iter().map(|&s| key(s).hardware().unwrap()).collect(),
        apps: Star::All,
        actions: Star::Only(vec!["deploy".to_owned(), "remove".to_owned()]),
    }
}

fn running(container: &str, digest: u8) -> Running {
    Running {
        container: container.to_owned(),
        source: Source {
            registry: "docker.io".to_owned(),
            path: "library/nginx".to_owned(),
        },
        tag: Some("1.29.4".to_owned()),
        digest: [digest; 32],
        seen: MADE - 86_400,
    }
}

/// An app of today that runs, with a step to go back and a way back to Docker.
fn app(name: &str) -> AppState {
    let user = sw_docs::nodestate::app_user(&sha256(name.as_bytes()).unwrap());
    AppState {
        app: name.to_owned(),
        environment: "production".to_owned(),
        generation: 7,
        user,
        form: 2,
        approval: Some(BEFORE),
        removed: None,
        data_kept: false,
        stopped: false,
        self_off: false,
        undo_until: Some(NOW + 86_400),
        docker_until: Some(NOW + 86_400),
        open: None,
        ports: Vec::new(),
        runs: vec![running("web", 5)],
        before: Vec::new(),
        not_again: Vec::new(),
        copies: vec![copy(MADE - 500, CopyReason::Deploy)],
        clicked: Vec::new(),
        used: Vec::new(),
    }
}

fn copy(time: u64, why: CopyReason) -> DataCopy {
    DataCopy {
        time,
        why,
        mb: 10,
        approval: BEFORE,
    }
}

fn node_state() -> NodeState {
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

impl World {
    fn new() -> World {
        let mut policy = Policy::parse(example("policy-2").as_bytes()).unwrap();
        policy.signers = vec![
            signer("admin-dev", &[DEV, DEV_SECOND]),
            signer("admin-lead", &[LEAD]),
            signer("admin-ops", &[OPS]),
        ];
        let mut approval = Approval::parse(example("intent-2").as_bytes()).unwrap();
        approval.ask = match approval.ask {
            Ask::App(_, Change::Deploy(mut deploy)) => {
                deploy.files.insert(
                    "broker-conf".to_owned(),
                    File {
                        digest: sha256(FILE).unwrap(),
                        bytes: 10,
                        exec: false,
                    },
                );
                deploy.containers[0].mounts.push(Mount {
                    what: What::File("broker-conf".to_owned()),
                    write: false,
                    path: "/etc/broker.conf".to_owned(),
                });
                let of = OfApp {
                    name: "shop".to_owned(),
                    environment: "production".to_owned(),
                    generation: 8,
                    base: Some(BEFORE),
                };
                Ask::App(of, Change::Deploy(deploy))
            }
            other => other,
        };
        let mut world = World {
            policy: Some(policy),
            state: node_state(),
            apps: [("shop".to_owned(), app("shop"))].into(),
            damaged: BTreeSet::new(),
            running: BTreeSet::new(),
            look: Look {
                up: Some(true),
                ready: true,
                no_filter: false,
                in_force: Some(InForce {
                    fits: true,
                    updates_by_touch: false,
                    updates_by_itself: false,
                    server_access: false,
                }),
            },
            clock: Reading {
                now: NOW,
                synchronised: true,
            },
            approval,
            files: FILE.to_vec(),
            signers: vec![With::Touch(LEAD), With::Touch(DEV)],
            list: None,
            edits: Vec::new(),
            changed_after: false,
        };
        world.environment().signers = 2;
        world
    }

    /// The same server with another thing to do to `shop`.
    fn asking(change: Change) -> World {
        let mut world = World::new();
        world.ask(change);
        world
    }

    fn ask(&mut self, change: Change) {
        if !matches!(change, Change::Deploy(_)) {
            self.files.clear();
        }
        match &mut self.approval.ask {
            Ask::App(_, asked) => *asked = change,
            other => panic!("{other:?}"),
        }
    }

    /// An `unlock`, which is about no app.
    fn unlocking(named: u64) -> World {
        let mut world = World::new();
        world.approval.ask = Ask::Unlock(named);
        world.files.clear();
        world.state.locked = Some(MADE);
        world
    }

    fn policy(&mut self) -> &mut Policy {
        self.policy.as_mut().unwrap()
    }

    fn environment(&mut self) -> &mut Environment {
        let environments = &mut self.policy().environments;
        environments
            .iter_mut()
            .find(|e| e.name == "production")
            .unwrap()
    }

    fn of(&mut self) -> &mut OfApp {
        match &mut self.approval.ask {
            Ask::App(of, _) => of,
            other => panic!("{other:?}"),
        }
    }

    fn deploy(&mut self) -> &mut Deploy {
        match &mut self.approval.ask {
            Ask::App(_, Change::Deploy(deploy)) => deploy,
            other => panic!("{other:?}"),
        }
    }

    fn shop(&mut self) -> &mut AppState {
        self.apps.get_mut("shop").unwrap()
    }

    fn text(&self) -> Vec<u8> {
        let mut text = String::from_utf8(self.approval.to_bytes().unwrap()).unwrap();
        for (from, to) in &self.edits {
            text = change(&text, from, to);
        }
        text.into_bytes()
    }

    fn digest(&self) -> [u8; 32] {
        sha256(&self.text()).unwrap()
    }

    fn decide(&self) -> Decision {
        let mut text = self.text();
        let sign = |namespace: Namespace, bytes: &[u8], all: &[With]| -> Vec<Vec<u8>> {
            all.iter()
                .map(|with| match *with {
                    With::Touch(seed) => key(seed).sign_hardware(namespace, bytes, 0x01, 1),
                    With::NoTouch(seed) => key(seed).sign_hardware(namespace, bytes, 0x00, 1),
                    With::Pin(seed) => key(seed).sign_hardware(namespace, bytes, 0x05, 1),
                    With::Software(seed) => key(seed).sign_software(namespace, bytes),
                    With::Chip(seed, flags) => key(seed).sign_chip(namespace, bytes, flags, 1),
                })
                .map(Result::unwrap)
                .collect()
        };
        let own = sign(Namespace::Intent, &text, &self.signers);
        let over_list = self
            .list
            .as_ref()
            .map(|(list, signers)| sign(Namespace::List, list, signers));
        if self.changed_after {
            // The last letter of the text, so that it is still one.
            let last = text.len() - 2;
            text[last] ^= 1;
        }
        self.decide_with(&text, &own, over_list.as_deref())
    }

    fn decide_with(&self, text: &[u8], own: &[Vec<u8>], over_list: Option<&[Vec<u8>]>) -> Decision {
        let own: Vec<&[u8]> = own.iter().map(Vec::as_slice).collect();
        let over_list: Vec<&[u8]> = over_list
            .unwrap_or_default()
            .iter()
            .map(Vec::as_slice)
            .collect();
        let look = self.look;
        let looked = move |_: &str| look;
        let server = Server {
            name: "app-1",
            policy: self.policy.as_ref(),
            state: &self.state,
            apps: &self.apps,
            damaged: &self.damaged,
            running: &self.running,
            newest: 41,
            look: &looked,
        };
        let item = Item {
            text: Signed {
                bytes: text,
                signatures: &own,
            },
            files: &self.files,
            list: self.list.as_ref().map(|(list, _)| Signed {
                bytes: list,
                signatures: &over_list,
            }),
        };
        decide(&server, &item, &self.clock)
    }

    /// What comes of it: the code, or `Ok`. Whatever is accepted can be saved, and reads back the same.
    fn run(&self) -> Result<Accepted, Code> {
        match self.decide() {
            Decision::Accepted(accepted) => {
                if let Some(state) = &accepted.state {
                    let bytes = state.to_bytes().unwrap();
                    assert_eq!(NodeState::parse(&bytes).as_ref(), Ok(state));
                }
                if let Some(app) = &accepted.app {
                    let bytes = app.to_bytes().unwrap();
                    assert_eq!(AppState::parse(&bytes).as_ref(), Ok(app));
                }
                assert_eq!(accepted.digest, self.digest());
                Ok(*accepted)
            }
            Decision::Busy => Err(Code::Busy),
            Decision::Refused(refused) => Err(refused.code),
        }
    }

    fn refused(&self) -> Refused {
        match self.decide() {
            Decision::Refused(refused) => *refused,
            other => panic!("{other:?}"),
        }
    }

    fn code(&self) -> Option<Code> {
        self.run().err()
    }
}

/// One thing that is wrong.
type Fault = (Code, fn(&mut World));

/// Every refusal of steps 1 to 9, in the order of C2 5.
const FAULTS: [Fault; 27] = [
    (Code::TooLarge, |w| {
        w.signers = vec![With::Touch(LEAD); 9];
    }),
    (Code::BadSignature, |w| w.changed_after = true),
    (Code::UnknownSigner, |w| {
        w.signers = vec![With::Touch(STRANGER)];
    }),
    (Code::KeyTypeDenied, |w| {
        w.signers = vec![With::Software(LEAD)];
    }),
    (Code::BadVersion, |w| {
        w.edits.insert(0, ("version = 2", "version = 3"));
    }),
    (Code::BadFormat, |w| {
        w.edits.insert(0, ("node = ", "node =  "));
    }),
    (Code::NotInList, |w| {
        let approvals = [[1; 32], [2; 32]].into();
        let list = List { approvals }.to_bytes().unwrap();
        // Nobody signed the list, so that the signatures over the text decide.
        w.list = Some((list, Vec::new()));
    }),
    // It lives longer than the server's rules allow.
    (Code::BadFormat, |w| w.policy().max_validity = 3599),
    (Code::DigestMismatch, |w| w.files = b"port: 1884".to_vec()),
    (Code::Clock, |w| w.clock.synchronised = false),
    (Code::NotYet, |w| w.clock.now = MADE - 61),
    (Code::Expired, |w| w.clock.now = MADE + 3600),
    (Code::WrongNode, |w| w.approval.node = "app-2".to_owned()),
    (Code::UnknownEnvironment, |w| {
        w.of().environment = "qa".to_owned();
    }),
    (Code::WrongEnvironment, |w| {
        w.policy().apps = vec![AppPin {
            app: "shop".to_owned(),
            environment: "staging".to_owned(),
        }];
    }),
    (Code::UnknownApp, |w| {
        w.apps.clear();
        w.ask(Change::Stop);
    }),
    (Code::TouchRequired, |w| {
        w.signers = vec![With::NoTouch(LEAD), With::NoTouch(DEV)];
    }),
    (Code::VerifyRequired, |w| {
        w.environment().verify_required = true;
    }),
    (Code::ScopeDenied, |w| {
        for signer in &mut w.policy().signers {
            signer.apps = Star::Only(vec!["blog".to_owned()]);
        }
    }),
    (Code::NotEnoughSigners, |w| {
        w.signers = vec![With::Touch(DEV)];
    }),
    (Code::StateLost, |w| {
        w.state.quarantine_until = Some(NOW + 1);
    }),
    (Code::Replayed, |w| {
        let used = Used {
            id: w.approval.id.clone(),
            until: MADE + 3600,
        };
        w.shop().used = vec![used];
    }),
    (Code::OldGeneration, |w| w.of().generation = 7),
    (Code::GenerationGap, |w| w.of().generation = 1008),
    (Code::BaseChanged, |w| w.shop().approval = Some([3; 32])),
    (Code::PolicyDenied, |w| {
        w.policy().registries = vec!["ghcr.io".to_owned()];
    }),
    // With no rules at all nothing is asked but the sizes.
    (Code::PolicyDenied, |w| w.policy = None),
];

#[test]
fn an_approval_is_refused_by_the_first_step_that_fails() {
    assert_eq!(World::new().code(), None);
    let mut reached = BTreeSet::new();
    let (last, steps) = FAULTS.split_last().unwrap();
    for (at, (code, wrong)) in steps.iter().enumerate() {
        let mut world = World::new();
        wrong(&mut world);
        assert_eq!(world.code(), Some(*code), "{code} alone");
        reached.insert(code.as_str());
        // With a later fault beside it the earlier one is named. The earlier one is made last, because some two
        // change the same thing.
        for (other, also) in &steps[at + 1..] {
            // The three of step 2 are said of one signature each, in the order of C1 6.4.
            let one = [Code::BadSignature, Code::UnknownSigner, Code::KeyTypeDenied];
            // What brings no files has none with other contents.
            let no_files = (*code, *other) == (Code::DigestMismatch, Code::UnknownApp);
            if no_files || (one.contains(code) && one.contains(other)) {
                continue;
            }
            let mut world = World::new();
            also(&mut world);
            wrong(&mut world);
            assert_eq!(world.code(), Some(*code), "{code} with {other}");
        }
    }
    let mut world = World::new();
    last.1(&mut world);
    assert_eq!(world.code(), Some(last.0));
    steps[1].1(&mut world);
    assert_eq!(world.code(), Some(last.0));
    steps[0].1(&mut world);
    assert_eq!(world.code(), Some(Code::TooLarge));

    for (code, world) in nothing_to_do() {
        assert_eq!(world.code(), Some(code), "{code}");
        reached.insert(code.as_str());
        // Whoever has no say learns nothing of the app.
        let mut stranger = world.clone();
        stranger.signers = vec![With::Touch(STRANGER)];
        assert_eq!(stranger.code(), Some(Code::UnknownSigner));
        let mut other_base = world;
        other_base.of().base = None;
        assert_eq!(other_base.code(), Some(Code::BaseChanged), "{code}");
    }
    let all: BTreeSet<&str> = Code::APPROVAL.iter().map(|code| code.as_str()).collect();
    assert_eq!(reached, all);
}

/// Step 10: what the state says of the app.
fn nothing_to_do() -> Vec<(Code, World)> {
    let with = |change: Change, wrong: fn(&mut World)| {
        let mut world = World::asking(change);
        assert_eq!(world.code(), None, "{:?}", world.approval.ask);
        wrong(&mut world);
        world
    };
    let take = |container: &str, digest: u8| {
        Change::Update(vec![Version {
            container: container.to_owned(),
            tag: "1.29.4".to_owned(),
            digest: [digest; 32],
        }])
    };
    let mut deploy = World::new();
    deploy.look.no_filter = true;
    let mut found = vec![
        (Code::NoFilter, deploy),
        (
            Code::NothingToDo,
            with(Change::Stop, |w| {
                w.shop().stopped = true;
                w.look.up = Some(false);
            }),
        ),
        (
            Code::NothingToDo,
            with(Change::Restart, |w| w.shop().stopped = true),
        ),
        // The first deploy failed, so there is nothing that could stop.
        (
            Code::NothingToDo,
            with(Change::Stop, |w| w.shop().runs.clear()),
        ),
        (
            Code::NothingToDo,
            with(Change::MoveBack, |w| w.shop().docker_until = Some(NOW - 1)),
        ),
        (
            Code::NothingToDo,
            with(take("web", 6), |w| w.ask(take_same())),
        ),
        (Code::NothingReady, {
            let mut world = World::asking(take("web", 6));
            world.ask(take("other", 6));
            world
        }),
        (
            Code::NothingReady,
            with(Change::Update(Vec::new()), |w| w.look.ready = false),
        ),
        (
            Code::NothingToUndo,
            with(Change::Undo, |w| w.shop().undo_until = Some(NOW - 1)),
        ),
        (
            Code::CopiesFull,
            with(Change::Backup, |w| {
                w.shop().copies = (0..5).map(|n| copy(MADE + n, CopyReason::Backup)).collect();
            }),
        ),
        (
            Code::CopyGone,
            with(Change::Restore(MADE - 500), |w| w.shop().copies.clear()),
        ),
    ];
    // Whatever starts an app needs the filter.
    for change in [
        Change::Start,
        Change::Restart,
        Change::Undo,
        Change::Update(Vec::new()),
        take("web", 6),
        Change::Restore(MADE - 500),
    ] {
        let mut world = World::asking(change);
        world.look.no_filter = true;
        found.push((Code::NoFilter, world));
    }
    found
}

/// The version that runs already.
fn take_same() -> Change {
    Change::Update(vec![Version {
        container: "web".to_owned(),
        tag: "1.29.4".to_owned(),
        digest: [5; 32],
    }])
}

#[test]
fn an_accepted_approval_is_written_down_first() {
    let world = World::new();
    let accepted = world.run().unwrap();
    assert_eq!(accepted.approval, world.approval);
    assert_eq!((accepted.done, &accepted.state), (false, &None));
    let new = accepted.app.unwrap();
    let open = Open {
        id: Some(world.approval.id.clone()),
        digest: world.digest(),
        action: Action::Deploy,
        step: Step::Fetch,
        rseq: 41,
        copy: None,
    };
    let used = Used {
        id: world.approval.id.clone(),
        until: MADE + 3600,
    };
    // Nothing else of the app is another, the approval in force least of all: nothing was done yet.
    let expected = AppState {
        generation: 8,
        open: Some(open),
        used: vec![used],
        ..world.apps["shop"].clone()
    };
    assert_eq!(new, expected);
    let counted = |s: &sw_policy::Signature| (s.person.clone(), s.weight, s.list);
    assert_eq!(
        accepted.signatures.iter().map(counted).collect::<Vec<_>>(),
        ["admin-lead", "admin-dev"].map(|p| (Some(p.to_owned()), Weight::Counted, None))
    );

    // An app that the server does not know.
    let mut world = World::new();
    world.of().name = "blog".to_owned();
    world.of().generation = 1;
    world.of().base = None;
    let new = world.run().unwrap().app.unwrap();
    assert_eq!((new.form, new.approval, new.generation), (2, None, 1));
    assert_eq!(new.environment, "production");
    assert!(new.check_user(|bytes| sha256(bytes).unwrap()).is_ok());
    // A generation may be 1000 higher and no more.
    for (generation, code) in [(1000, None), (1001, Some(Code::GenerationGap))] {
        world.of().generation = generation;
        assert_eq!(world.code(), code);
    }

    // Where each action begins.
    for (change, action, step) in [
        (Change::Backup, Action::Backup, Step::Copy),
        (Change::MoveBack, Action::MoveBack, Step::Start),
        (Change::Remove { delete: true }, Action::Remove, Step::Start),
        (Change::Restore(MADE - 500), Action::Restore, Step::Copy),
        (Change::Restart, Action::Restart, Step::Start),
        (Change::Stop, Action::Stop, Step::Start),
        (Change::Undo, Action::Undo, Step::Copy),
        (Change::Update(Vec::new()), Action::Update, Step::Fetch),
    ] {
        let open = World::asking(change).run().unwrap().app.unwrap().open;
        let open = open.unwrap();
        assert_eq!((open.action, open.step), (action, step));
    }
}

#[test]
fn a_refusal_says_what_it_was_about() {
    // Nobody signed it whom the server knows: nothing in it is believed, not even its name.
    let mut world = World::new();
    world.signers = vec![With::Touch(STRANGER)];
    let refused = world.refused();
    assert_eq!(
        (refused.code, refused.approval),
        (Code::UnknownSigner, None)
    );
    assert_eq!(refused.signatures[0].person, None);
    assert_eq!(
        refused.signatures[0].fingerprint,
        Some(sha256(key(STRANGER).hardware().unwrap().blob()).unwrap())
    );
    // Somebody known signed it.
    world.signers.push(With::Touch(DEV));
    let refused = world.refused();
    assert_eq!(refused.code, Code::NotEnoughSigners);
    assert_eq!(refused.approval, Some(world.approval.clone()));
    let weights: Vec<Weight> = refused.signatures.iter().map(|s| s.weight).collect();
    assert_eq!(
        weights,
        [Weight::NotCounted(Code::UnknownSigner), Weight::Counted]
    );
    // It ended before anybody was counted.
    world.clock.synchronised = false;
    assert_eq!(world.refused().signatures[1].weight, Weight::NotWeighed);
    // No signature at all.
    world.signers.clear();
    assert_eq!(world.code(), Some(Code::BadSignature));
}

/// A list that names this approval and another.
fn list_with(world: &World) -> Vec<u8> {
    let approvals = [world.digest(), [9; 32]].into();
    List { approvals }.to_bytes().unwrap()
}

#[test]
fn list_signature_counts_once_per_key() {
    let mut world = World::new();
    // One over the text and one over the list, by two people.
    world.signers = vec![With::Touch(LEAD)];
    world.list = Some((list_with(&world), vec![With::Touch(DEV)]));
    let accepted = world.run().unwrap();
    let list = sha256(&world.list.as_ref().unwrap().0).unwrap();
    let lists: Vec<_> = accepted.signatures.iter().map(|s| s.list).collect();
    assert_eq!(lists, [None, Some(list)]);
    let places: Vec<_> = accepted.signatures.iter().map(|s| s.index).collect();
    assert_eq!(places, [0, 1]);
    // The list alone is enough.
    world.signers.clear();
    world.list.as_mut().unwrap().1.push(With::Touch(LEAD));
    assert_eq!(world.code(), None);
    // The same key over both is one person, and so are two keys of one.
    for (own, over_list) in [(LEAD, LEAD), (DEV, DEV_SECOND)] {
        world.signers = vec![With::Touch(own)];
        world.list = Some((list_with(&world), vec![With::Touch(over_list)]));
        assert_eq!(world.code(), Some(Code::NotEnoughSigners), "{own}");
    }
    // Eight signatures in all, however they are shared out.
    world.signers = vec![With::Touch(LEAD); 4];
    world.list = Some((list_with(&world), vec![With::Touch(DEV); 4]));
    assert_eq!(world.code(), None);
    world.signers.push(With::Touch(LEAD));
    assert_eq!(world.code(), Some(Code::TooLarge));
}

#[test]
fn a_signature_counts_in_its_own_namespace_only() {
    let mut world = World::new();
    world.list = Some((list_with(&world), Vec::new()));
    let (text, list) = (world.text(), list_with(&world));
    let sign = |namespace, bytes: &[u8]| key(LEAD).sign_hardware(namespace, bytes, 0x01, 1);
    for (own, over_list) in [
        // Over the right bytes, made as the other thing.
        (sign(Namespace::List, &text), sign(Namespace::Intent, &list)),
        // Each in the place of the other.
        (sign(Namespace::List, &list), sign(Namespace::Intent, &text)),
    ] {
        let decision = world.decide_with(&text, &[own.unwrap()], Some(&[over_list.unwrap()]));
        let Decision::Refused(refused) = decision else {
            panic!("{decision:?}")
        };
        assert_eq!(refused.code, Code::BadSignature);
    }
}

#[test]
fn approval_not_in_list() {
    let mut world = World::new();
    let named = list_with(&world);
    let all = vec![With::Touch(LEAD), With::Touch(DEV)];
    world.list = Some((named, all.clone()));
    world.signers.clear();
    assert_eq!(world.code(), None);
    // The list stays, and Horizon puts another text beside it.
    world.approval.reason = Some("Another one".to_owned());
    assert_eq!(world.code(), Some(Code::NotInList));
    // Its own signatures do not help when the list that came along does not name it.
    world.signers = all.clone();
    assert_eq!(world.code(), Some(Code::NotInList));
    world.list = None;
    assert_eq!(world.code(), None);
    // A list has rules of its own.
    let good = String::from_utf8(list_with(&world)).unwrap();
    for (from, to, code) in [
        ("version = 1", "version = 2", Code::BadVersion),
        ("approval = ", "approval =  ", Code::BadFormat),
    ] {
        world.list = Some((change(&good, from, to).into_bytes(), all.clone()));
        assert_eq!(world.code(), Some(code));
    }
    // An unknown version of the text comes before the form of the list.
    world.edits.push(("version = 2", "version = 3"));
    assert_eq!(world.code(), Some(Code::BadVersion));
    let long = vec![b'x'; 2049];
    world.list = Some((long, all));
    assert_eq!(world.code(), Some(Code::TooLarge));
}

#[test]
fn files_match_their_digests() {
    let mut world = World::new();
    let second = b"second file".to_vec();
    let deploy = world.deploy();
    deploy.files.insert(
        "a-first".to_owned(),
        File {
            digest: sha256(&second).unwrap(),
            bytes: 11,
            exec: true,
        },
    );
    let mount = Mount {
        what: What::File("a-first".to_owned()),
        write: false,
        path: "/a-first".to_owned(),
    };
    deploy.containers[0].mounts.insert(0, mount);
    // They stand in the order of their sections.
    let right = [&second[..], FILE].concat();
    for (files, code) in [
        (right.clone(), None),
        ([FILE, &second[..]].concat(), Some(Code::DigestMismatch)),
        ([&right[..], b"x"].concat(), Some(Code::BadFormat)),
        (right[..20].to_vec(), Some(Code::BadFormat)),
        (Vec::new(), Some(Code::BadFormat)),
        (vec![0; 524_289], Some(Code::TooLarge)),
    ] {
        world.files = files;
        assert_eq!(world.code(), code);
    }
    // Something that needs no file brings none.
    let mut world = World::asking(Change::Stop);
    world.files = b"x".to_vec();
    assert_eq!(world.code(), Some(Code::BadFormat));
}

#[test]
fn a_key_in_a_chip_is_a_hardware_key() {
    let mut world = World::new();
    let chip = key(OPS).chip().unwrap();
    world.policy().signers[0].keys.push(chip.clone());
    world.signers = vec![With::Touch(LEAD), With::Chip(OPS, 0x01)];
    let accepted = world.run().unwrap();
    let ended = &accepted.signatures[1];
    assert_eq!(ended.person.as_deref(), Some("admin-dev"));
    assert_eq!((ended.flags, ended.counter), (Some(1), Some(1)));
    assert_eq!(ended.fingerprint, Some(sha256(chip.blob()).unwrap()));

    // It counts once, although no two of its signatures have the same bytes.
    world.signers = vec![With::Chip(OPS, 0x01), With::Chip(OPS, 0x01)];
    assert_eq!(world.refused().code, Code::NotEnoughSigners);
    // It wants a touch, and the fingerprint where the server asks for it.
    world.signers = vec![With::Chip(OPS, 0x00)];
    assert_eq!(world.refused().code, Code::TouchRequired);
    world.environment().verify_required = true;
    world.signers = vec![With::Chip(OPS, 0x01)];
    assert_eq!(world.refused().code, Code::VerifyRequired);
    world.signers = vec![With::Pin(LEAD), With::Chip(OPS, 0x05)];
    assert_eq!(world.code(), None);
    // One that no rule names signs nothing.
    world.signers = vec![With::Pin(LEAD), With::Chip(STRANGER, 0x05)];
    assert_eq!(world.refused().code, Code::NotEnoughSigners);
}

#[test]
fn how_many_people_must_sign() {
    let one = |change: Change| {
        let mut world = World::asking(change);
        world.signers = vec![With::Touch(LEAD)];
        world.code()
    };
    let take = Change::Update(vec![Version {
        container: "web".to_owned(),
        tag: "1.29.5".to_owned(),
        digest: [6; 32],
    }]);
    // What adds nothing takes one person, also where two are asked for.
    for change in [
        Change::Backup,
        Change::Restart,
        Change::Stop,
        Change::Undo,
        Change::Update(Vec::new()),
    ] {
        assert_eq!(one(change.clone()), None, "{change:?}");
    }
    let mut start = World::asking(Change::Start);
    start.shop().stopped = true;
    start.signers = vec![With::Touch(LEAD)];
    assert_eq!(start.code(), None);
    for change in [
        take,
        Change::MoveBack,
        Change::Remove { delete: false },
        Change::Restore(MADE - 500),
    ] {
        assert_eq!(one(change.clone()), Some(Code::NotEnoughSigners));
        assert_eq!(World::asking(change).code(), None);
    }
    // Who may deploy may not take anything away.
    for (change, code) in [
        (Change::Restart, None),
        (Change::Remove { delete: true }, Some(Code::ScopeDenied)),
        (Change::Restore(MADE - 500), Some(Code::ScopeDenied)),
        (Change::MoveBack, Some(Code::ScopeDenied)),
    ] {
        let mut world = World::asking(change);
        for signer in &mut world.policy().signers {
            signer.actions = Star::Only(vec!["deploy".to_owned()]);
        }
        assert_eq!(world.code(), code);
    }
    // One that does not count beside one that does.
    let mut world = World::new();
    world.signers = vec![With::NoTouch(LEAD), With::Touch(DEV)];
    let refused = world.refused();
    assert_eq!(refused.code, Code::NotEnoughSigners);
    assert_eq!(
        refused.signatures[0].weight,
        Weight::NotCounted(Code::TouchRequired)
    );
    // A PIN where the environment asks for it.
    let mut world = World::new();
    world.environment().verify_required = true;
    world.signers = vec![With::Pin(LEAD), With::Pin(DEV)];
    assert_eq!(world.code(), None);
    // A software key counts only where root allows it, and never where a PIN is asked for.
    let mut world = World::asking(Change::Restart);
    world.policy().power_software_keys = true;
    world.policy().signers[1].keys = vec![key(LEAD).software().unwrap()];
    world.signers = vec![With::Software(LEAD)];
    assert_eq!(world.code(), None);
    world.environment().verify_required = true;
    assert_eq!(world.code(), Some(Code::VerifyRequired));
    world.policy().power_software_keys = false;
    assert_eq!(world.code(), Some(Code::KeyTypeDenied));
}

#[test]
fn base_changed_when_two_people_change_one_app() {
    // Two people looked at the same app and each wrote a change.
    let first = World::new();
    let mut second = World::new();
    second.approval.id = "4m8v1x7c5n2b9k4j6h0g8f3d2s".to_owned();
    second.of().generation = 9;
    let mut done = first.run().unwrap().app.unwrap();
    // As long as the first runs, the second waits.
    second.apps.insert("shop".to_owned(), done.clone());
    second.running.insert("shop".to_owned());
    assert_eq!(second.code(), Some(Code::Busy));
    second.running.clear();

    // The first one failed, and the approval in force is still the one that both saw.
    let mut failed = done.clone();
    ended(&mut failed, false);
    assert_eq!(failed.approval, Some(BEFORE));
    second.apps.insert("shop".to_owned(), failed);
    assert_eq!(second.code(), None);

    // The first one is in force. Now the second was written for something that is not there any more.
    ended(&mut done, true);
    done.approval = Some(first.digest());
    second.apps.insert("shop".to_owned(), done);
    assert_eq!(second.code(), Some(Code::BaseChanged));
    second.of().base = None;
    assert_eq!(second.code(), Some(Code::BaseChanged));
    second.of().base = Some(first.digest());
    assert_eq!(second.code(), None);

    // An app of 0.1.0 has none, and neither has one that is new.
    let mut old = World::new();
    old.shop().form = 1;
    old.shop().approval = None;
    assert_eq!(old.code(), Some(Code::BaseChanged));
    old.of().base = None;
    assert_eq!(old.code(), None);
}

#[test]
fn an_app_of_0_1_0_takes_five_actions() {
    for (change, code) in [
        (Change::Restart, None),
        (Change::Stop, None),
        (Change::Remove { delete: true }, None),
        (Change::Update(Vec::new()), Some(Code::NothingReady)),
        (take_same(), Some(Code::NothingReady)),
        (Change::Undo, Some(Code::NothingToUndo)),
        (Change::Backup, Some(Code::NothingToDo)),
        (Change::MoveBack, Some(Code::NothingToDo)),
        (Change::Restore(MADE - 500), Some(Code::CopyGone)),
    ] {
        let mut world = World::asking(change.clone());
        world.of().base = None;
        world.look.in_force = None;
        let shop = world.shop();
        shop.form = 1;
        shop.approval = None;
        shop.undo_until = None;
        shop.docker_until = None;
        shop.copies.clear();
        assert_eq!(world.code(), code, "{change:?}");
    }
}

#[test]
fn an_approval_is_used_once() {
    let mut world = World::new();
    let app = world.run().unwrap().app.unwrap();
    let mut closed = app.clone();
    ended(&mut closed, true);
    world.apps.insert("shop".to_owned(), closed);
    assert_eq!(world.code(), Some(Code::Replayed));
    // The id of a click, and one that another app used.
    let id = world.approval.id.clone();
    let used = vec![Used {
        id,
        until: MADE + 3600,
    }];
    for by_app in [false, true] {
        let mut world = World::new();
        if by_app {
            let mut blog = app.clone();
            blog.app = "blog".to_owned();
            blog.used = used.clone();
            world.apps.insert("blog".to_owned(), blog);
        } else {
            world.state.used = used.clone();
        }
        assert_eq!(world.code(), Some(Code::Replayed));
    }

    // 250 ids are remembered for an app. When there is no room, the approval waits and nothing is written down.
    let mut world = World::new();
    let ids = |until: u64| -> Vec<Used> {
        (0..250)
            .map(|n| Used {
                id: format!("7k2f9qxm4a8b6c3d5e1g0h{n:04}"),
                until,
            })
            .collect()
    };
    world.shop().used = ids(NOW - 60);
    assert_eq!(world.code(), Some(Code::Busy));
    world.shop().used = ids(NOW - 61);
    assert_eq!(world.run().unwrap().app.unwrap().used.len(), 1);
}

#[test]
fn lost_state_waits() {
    let mut world = World::new();
    for (until, code) in [(NOW + 1, Some(Code::StateLost)), (NOW, None)] {
        world.state.quarantine_until = Some(until);
        assert_eq!(world.code(), code);
    }
    // Also what is about no app.
    let mut unlock = World::unlocking(MADE);
    unlock.state.quarantine_until = Some(NOW + 1);
    assert_eq!(unlock.code(), Some(Code::StateLost));
    // One damaged file is about that app alone.
    let mut world = World::new();
    world.apps.clear();
    world.damaged.insert("shop".to_owned());
    world.of().base = None;
    assert_eq!(world.code(), Some(Code::StateLost));
    world.ask(Change::Stop);
    assert_eq!(world.code(), Some(Code::StateLost));
    let mut world = World::new();
    world.damaged.insert("blog".to_owned());
    assert_eq!(world.code(), None);
}

#[test]
fn a_removed_app() {
    let gone = |kept: bool, at: u64, change: Change| {
        let mut world = World::asking(change);
        world.of().base = None;
        let shop = world.shop();
        shop.removed = Some(at);
        shop.data_kept = kept;
        shop.runs.clear();
        world
    };
    let again = |world: &World| match &World::new().approval.ask {
        Ask::App(_, change) => {
            let mut world = world.clone();
            world.ask(change.clone());
            world.files = FILE.to_vec();
            world
        }
        _ => unreachable!(),
    };
    // It is there for as long as its data is.
    let delete = Change::Remove { delete: true };
    for (kept, change, code) in [
        (false, delete.clone(), Some(Code::UnknownApp)),
        (true, delete.clone(), None),
        (
            true,
            Change::Remove { delete: false },
            Some(Code::NothingToDo),
        ),
        (true, Change::Start, Some(Code::NothingToDo)),
        (true, Change::MoveBack, Some(Code::NothingToDo)),
        (true, Change::Restore(MADE - 500), None),
    ] {
        assert_eq!(gone(kept, NOW - 5, change).code(), code);
    }
    // An old approval cannot bring it back, and its environment is still known.
    let world = gone(false, NOW - 86_460, delete.clone());
    let mut old = again(&world);
    assert_eq!(old.code(), None);
    old.of().generation = 7;
    assert_eq!(old.code(), Some(Code::OldGeneration));
    old.of().environment = "staging".to_owned();
    assert_eq!(old.code(), Some(Code::WrongEnvironment));
    // A day later nothing is known of it any more.
    let mut old = again(&gone(false, NOW - 86_461, delete));
    old.of().generation = 1;
    old.of().environment = "staging".to_owned();
    old.signers = vec![With::Touch(LEAD)];
    let new = old.run().unwrap().app.unwrap();
    assert_eq!((new.environment.as_str(), new.generation), ("staging", 1));
    assert_eq!((new.removed, new.copies), (None, Vec::new()));
}

#[test]
fn an_app_stays_in_its_environment() {
    // Fewer people sign for staging, so nobody may call a production app so.
    let mut known = World::new();
    known.of().environment = "staging".to_owned();
    assert_eq!(known.code(), Some(Code::WrongEnvironment));
    let mut world = World::new();
    world.of().name = "blog".to_owned();
    world.of().base = None;
    world.of().environment = "staging".to_owned();
    assert_eq!(world.code(), None);
    let pin = |environment: &str| {
        vec![AppPin {
            app: "blog".to_owned(),
            environment: environment.to_owned(),
        }]
    };
    world.policy().apps = pin("production");
    assert_eq!(world.code(), Some(Code::WrongEnvironment));
    world.policy().apps = pin("staging");
    assert_eq!(world.code(), None);
}

#[test]
fn unlock_names_the_lock() {
    let world = World::unlocking(MADE);
    let accepted = world.run().unwrap();
    assert!(accepted.done && accepted.app.is_none());
    let state = accepted.state.unwrap();
    assert_eq!(state.locked, None);
    assert_eq!(
        state.used,
        vec![Used {
            id: world.approval.id.clone(),
            until: MADE + 3600
        }]
    );
    // Once, and never for the next lock.
    let mut again = world.clone();
    again.state = state;
    again.state.locked = Some(MADE + 30);
    assert_eq!(again.code(), Some(Code::Replayed));
    let mut other = World::unlocking(MADE - 1);
    assert_eq!(other.code(), Some(Code::NothingToDo));
    other.state.locked = None;
    assert_eq!(other.code(), Some(Code::NothingToDo));

    // As many people as the strictest environment that takes clicks asks for.
    let mut world = World::unlocking(MADE);
    world.signers = vec![With::Touch(LEAD)];
    assert_eq!(world.code(), Some(Code::NotEnoughSigners));
    world.environment().clicks.clear();
    assert_eq!(world.code(), None);
    // Somebody who may deploy every app.
    world.policy().signers[1].apps = Star::Only(vec!["shop".to_owned()]);
    assert_eq!(world.code(), Some(Code::ScopeDenied));
    // Other approvals work on a locked server.
    let mut world = World::new();
    world.state.locked = Some(MADE);
    assert_eq!(world.code(), None);
}

#[test]
fn a_container_in_docker_is_not_known_yet() {
    let mut world = World::new();
    world.files.clear();
    let ask = |environment: &str| Ask::Docker {
        container: [7; 32],
        environment: environment.to_owned(),
        action: ForDocker::Restart,
    };
    world.approval.ask = ask("production");
    assert_eq!(world.code(), Some(Code::UnknownApp));
    // Its environment is the one that the server's rules name.
    world.approval.ask = ask("staging");
    assert_eq!(world.code(), Some(Code::WrongEnvironment));
    world.policy().docker = None;
    world.approval.ask = ask("production");
    assert_eq!(world.code(), Some(Code::WrongEnvironment));
}

#[test]
fn an_approval_that_comes_too_soon_waits() {
    let mut world = World::new();
    world.running = ["a", "b", "c"].map(str::to_owned).into();
    assert_eq!(world.code(), None);
    world.running.insert("d".to_owned());
    assert_eq!(world.code(), Some(Code::Busy));
    // What must be refused is refused at once, also then.
    world.of().generation = 7;
    assert_eq!(world.code(), Some(Code::OldGeneration));
    // The app is at work.
    let mut world = World::asking(Change::Restart);
    world.shop().open = Some(Open {
        id: None,
        digest: [1; 32],
        action: Action::Stop,
        step: Step::Start,
        rseq: 1,
        copy: None,
    });
    assert_eq!(world.code(), Some(Code::Busy));
}

#[test]
fn an_app_too_many() {
    let mut world = World::new();
    world.of().name = "blog".to_owned();
    world.of().base = None;
    for (most, code) in [(2, None), (1, Some(Code::PolicyDenied))] {
        world.policy().apps_max = Some(most);
        assert_eq!(world.code(), code);
    }
    // A damaged one counts, and one that was removed does not.
    world.policy().apps_max = Some(2);
    world.damaged.insert("other".to_owned());
    assert_eq!(world.code(), Some(Code::PolicyDenied));
    world.shop().removed = Some(NOW - 5);
    assert_eq!(world.code(), None);
    // One that is there already can always be changed.
    let mut world = World::new();
    world.policy().apps_max = Some(1);
    assert_eq!(world.code(), None);
}

/// The approval in force must still fit when an action brings it to life again.
#[test]
fn a_daily_action_needs_a_fitting_approval() {
    for (change, code) in [
        (Change::Restart, Some(Code::PolicyDenied)),
        (Change::Undo, Some(Code::PolicyDenied)),
        (Change::Update(Vec::new()), Some(Code::PolicyDenied)),
        (Change::Stop, None),
        (Change::Backup, None),
        (Change::Remove { delete: true }, None),
    ] {
        let mut world = World::asking(change.clone());
        world.look.in_force = world.look.in_force.map(|f| InForce { fits: false, ..f });
        assert_eq!(world.code(), code, "{change:?}");
        // One that cannot be read fits nothing.
        world.look.in_force = None;
        assert_eq!(world.code(), code, "{change:?}");
    }
    // It is asked before there is something to do.
    let mut world = World::asking(Change::Undo);
    world.look.in_force = None;
    world.shop().undo_until = None;
    assert_eq!(world.code(), Some(Code::PolicyDenied));
}

type Rules = fn(&mut Policy);
type App = fn(&mut Deploy);

/// Each rule of a server and of its environment, with an app that keeps it and one that does not.
#[test]
fn an_app_keeps_the_rules_of_its_server() {
    fn environment(policy: &mut Policy) -> &mut Environment {
        &mut policy.environments[0]
    }
    fn gets(deploy: &mut Deploy, power: Power) {
        deploy.containers[0].access = vec![power];
    }
    fn device(deploy: &mut Deploy, name: &str, path: &str) {
        let power = Power::Device {
            name: name.to_owned(),
            path: path.to_owned(),
            inside: path.to_owned(),
        };
        gets(deploy, power);
    }
    fn lend(deploy: &mut Deploy, path: &str) {
        let lent = Lent {
            path: path.to_owned(),
            user: (1000, 1000),
        };
        deploy.lent.insert("photos".to_owned(), lent);
    }
    const SAME: Rules = |_| {};
    let table: &[(&str, Rules, App, bool)] = &[
        ("as it is", SAME, |_| {}, true),
        (
            "a registry",
            SAME,
            |d| d.containers[0].image.registry = "docker.io.example.com".to_owned(),
            false,
        ),
        (
            "an image of no registry still names one",
            |p| p.registries = vec!["ghcr.io".to_owned()],
            |d| {
                d.containers[0].line = None;
                d.containers[0].digest = None;
                d.containers[0].image_id = Some([1; 32]);
            },
            false,
        ),
        (
            "memory, at the limit",
            |p| p.memory_mb_per_app = Some(512),
            |d| d.memory_mb = Some(512),
            true,
        ),
        (
            "memory, above it",
            |p| p.memory_mb_per_app = Some(512),
            |d| d.memory_mb = Some(513),
            false,
        ),
        (
            "memory without a number gets the limit",
            |p| p.memory_mb_per_app = Some(512),
            |_| {},
            true,
        ),
        (
            "processor",
            |p| p.cpu_millis_per_app = Some(500),
            |d| d.cpu_millis = Some(501),
            false,
        ),
        (
            "named memory",
            |p| environment(p).memory_named = true,
            |_| {},
            false,
        ),
        (
            "named memory, named",
            |p| environment(p).memory_named = true,
            |d| d.memory_mb = Some(64),
            true,
        ),
        (
            "waiting too short",
            |p| environment(p).wait_days_min = 4,
            |d| d.wait_days = 3,
            false,
        ),
        (
            "waiting long enough",
            |p| environment(p).wait_days_min = 4,
            |d| d.wait_days = 4,
            true,
        ),
        (
            "rights",
            |p| environment(p).rights = Rule::None,
            |_| {},
            false,
        ),
        (
            "no rights",
            |p| environment(p).rights = Rule::None,
            |d| d.containers[0].rights = Rights::Only(Vec::new()),
            true,
        ),
        (
            "an access",
            SAME,
            |d| gets(d, Power::Containers(Scope::Own)),
            true,
        ),
        (
            "an access that is not allowed",
            |p| environment(p).accesses.retain(|a| *a != Access::Vpn),
            |d| gets(d, Power::Vpn),
            false,
        ),
        (
            "the server's own Docker",
            SAME,
            |d| gets(d, Power::ServerDocker),
            false,
        ),
        ("open at home", SAME, |d| d.open_home = true, true),
        (
            "open at home, not allowed",
            |p| environment(p).accesses.retain(|a| *a != Access::Open),
            |d| d.open_home = true,
            false,
        ),
        (
            "graphics",
            SAME,
            |d| device(d, "graphics", "/dev/dri"),
            true,
        ),
        (
            "graphics, one card",
            SAME,
            |d| device(d, "graphics", "/dev/dri/renderD128"),
            true,
        ),
        (
            "a kind that is not lent",
            |p| p.devices = vec![DeviceKind::Serial],
            |d| device(d, "graphics", "/dev/dri"),
            false,
        ),
        (
            "a name that says graphics",
            SAME,
            |d| device(d, "graphics", "/dev/ttyUSB0"),
            false,
        ),
        (
            "a name beside the folder",
            SAME,
            |d| device(d, "graphics", "/dev/driver"),
            false,
        ),
        (
            "serial",
            SAME,
            |d| device(d, "serial", "/dev/ttyACM0"),
            true,
        ),
        (
            "serial, by name",
            SAME,
            |d| device(d, "serial", "/dev/serial/by-id/usb-1"),
            true,
        ),
        (
            "a console",
            SAME,
            |d| device(d, "serial", "/dev/tty1"),
            false,
        ),
        ("tuner", SAME, |d| device(d, "tuner", "/dev/dvb"), true),
        (
            "a device that root named",
            |p| {
                p.more_devices = vec![Device {
                    name: "stick".to_owned(),
                    path: "/dev/stick".to_owned(),
                }];
            },
            |d| device(d, "stick", "/dev/stick"),
            true,
        ),
        (
            "that name for another device",
            |p| {
                p.more_devices = vec![Device {
                    name: "stick".to_owned(),
                    path: "/dev/stick".to_owned(),
                }];
            },
            |d| device(d, "stick", "/dev/stick2"),
            false,
        ),
        (
            "a disk, whatever root wrote",
            |p| {
                p.more_devices = vec![Device {
                    name: "disk".to_owned(),
                    path: "/dev/sda".to_owned(),
                }];
            },
            |d| device(d, "disk", "/dev/sda"),
            false,
        ),
        (
            "devices are not allowed here",
            |p| environment(p).accesses.retain(|a| *a != Access::Device),
            |d| device(d, "graphics", "/dev/dri"),
            false,
        ),
        ("a folder", SAME, |d| lend(d, "/mnt/photos"), true),
        ("a folder itself", SAME, |d| lend(d, "/mnt"), true),
        (
            "a folder beside it",
            SAME,
            |d| lend(d, "/mnt2/photos"),
            false,
        ),
        ("a folder above it", SAME, |d| lend(d, "/"), false),
        (
            "a folder that is never lent",
            |p| environment(p).lend = vec!["/etc".to_owned()],
            |d| lend(d, "/etc/ssh"),
            false,
        ),
        ("by itself", SAME, |d| d.updates = Updates::SelfDone, true),
        (
            "by itself, where updates take a touch",
            |p| environment(p).clicks.retain(|c| *c != Click::Update),
            |d| d.updates = Updates::SelfDone,
            false,
        ),
        (
            "by itself, with the server's own network",
            |p| environment(p).accesses.push(Access::ServerNetwork),
            |d| {
                d.updates = Updates::SelfDone;
                gets(d, Power::ServerNetwork);
            },
            false,
        ),
        (
            "with the server's own network",
            |p| environment(p).accesses.push(Access::ServerNetwork),
            |d| gets(d, Power::ServerNetwork),
            true,
        ),
    ];
    for (what, rules, app, expected) in table {
        let mut world = World::new();
        rules(world.policy());
        app(world.deploy());
        let deploy = world.deploy().clone();
        let policy = world.policy.clone().unwrap();
        assert_eq!(
            fits(&policy, &policy.environments[0], &deploy),
            *expected,
            "{what}"
        );
        // A click asks the same.
        let in_force = InForce::of(&policy, "production", &deploy);
        assert_eq!(in_force.fits, *expected, "{what}");
    }

    // Every container is asked, not the first alone.
    let mut world = World::new();
    let mut second = world.deploy().containers[0].clone();
    second.name = "worker".to_owned();
    second.image.registry = "elsewhere.example.com".to_owned();
    world.deploy().containers.push(second);
    assert_eq!(world.code(), Some(Code::PolicyDenied));

    // A server with the strict rules, and one whose file is of version 1.
    let mut world = World::new();
    *world.environment() = Environment::new("production", Set::Strict);
    assert_eq!(world.code(), Some(Code::PolicyDenied));
    let deploy = world.deploy();
    deploy.memory_mb = Some(64);
    deploy.containers[0].rights = Rights::Only(Vec::new());
    assert_eq!(world.code(), None);
    let old = Policy::read(common::policy_text().as_bytes()).unwrap();
    assert!(!fits(
        &old,
        old.environment("production").unwrap(),
        world.deploy()
    ));

    // What a click learns of it besides.
    let policy = world.policy().clone();
    let deploy = world.deploy();
    deploy.updates = Updates::Touch;
    deploy.containers[0].access = vec![Power::ServerDocker];
    let said = InForce::of(&policy, "production", deploy);
    assert!(said.updates_by_touch && said.server_access && !said.fits);
    deploy.containers[0].access.clear();
    assert!(!InForce::of(&policy, "gone", deploy).fits);
}
